//! `PluginExtractorAdapter`: bridges live plugin extractor runtimes into `ads_extract::FormatExtractor`.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_extract::{
    AttemptEmitter, BoundedChildSpillWriter, CancelToken, ChildStreamData, ContainerQuotaState,
    ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractOutcome,
    ExtractorCapabilities, ExtractorTier, FormatExtractor, OwnedRecordField, ProbeInfo, ProbeMatch,
    acquire_root_admission_if_needed, validate_safe_archive_entry_path,
};
use ads_plugin::{ADS_ERR_INVALID_ARGUMENT, ADS_ERR_RESOURCE_LIMIT, PluginError};
use ads_types::LocatorSegment;

use crate::types::{
    CancelSignal, RuntimeChildStream, RuntimeExtractOutcome, RuntimeExtractorCapabilities,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeOffsetMap, RuntimeProgressInfo,
    RuntimeRecordField,
};

use super::{
    ADS_ERR_CANCELLED_STATUS, ExtractorRuntimeBackend, MeteredChildStream,
    build_runtime_extract_context, convert_offset_map, map_escalate_reason,
    map_plugin_error_to_extract_error, map_probe_match, map_skip_reason, parse_structural_unit,
    probe_info_to_runtime,
};

/// Adapts any live plugin extractor runtime (`NativeInProcess`, `OutOfProcessPool`, `WasmSandbox`)
/// into [`ads_extract::FormatExtractor`].
pub struct PluginExtractorAdapter {
    plugin_id: String,
    tier: ExtractorTier,
    priority: u16,
    extensions: Vec<String>,
    mime_types: Vec<String>,
    runtime_caps: RuntimeExtractorCapabilities,
    backend: Arc<dyn ExtractorRuntimeBackend>,
}

impl fmt::Debug for PluginExtractorAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginExtractorAdapter")
            .field("plugin_id", &self.plugin_id)
            .field("tier", &self.tier)
            .field("priority", &self.priority)
            .field("runtime_caps", &self.runtime_caps)
            .finish_non_exhaustive()
    }
}

impl PluginExtractorAdapter {
    /// Creates a [`PluginExtractorAdapter`] from explicit capabilities and backend.
    #[must_use]
    pub fn new(
        plugin_id: impl Into<String>,
        tier: ExtractorTier,
        runtime_caps: RuntimeExtractorCapabilities,
        backend: Arc<dyn ExtractorRuntimeBackend>,
    ) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            tier,
            priority: 100,
            extensions: Vec::new(),
            mime_types: Vec::new(),
            runtime_caps,
            backend,
        }
    }

    /// Queries `extractor_capabilities()` from `backend` and builds a [`PluginExtractorAdapter`].
    pub fn from_backend(
        plugin_id: impl Into<String>,
        tier: ExtractorTier,
        fallback_format_name: impl Into<String>,
        backend: Arc<dyn ExtractorRuntimeBackend>,
    ) -> Result<Self, PluginError> {
        let runtime_caps = backend.extractor_capabilities(None)?.unwrap_or_else(|| {
            let fmt = fallback_format_name.into();
            RuntimeExtractorCapabilities {
                supported_formats: vec![fmt.clone()],
                format_name: fmt,
                ..RuntimeExtractorCapabilities::default()
            }
        });
        Ok(Self::new(plugin_id, tier, runtime_caps, backend))
    }

    /// Sets tie-breaker priority.
    #[must_use]
    pub const fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }

    /// Sets recognized file extensions (without leading dot).
    #[must_use]
    pub fn with_extensions<I, S>(mut self, extensions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extensions = extensions.into_iter().map(Into::into).collect();
        self
    }

    /// Sets recognized MIME types.
    #[must_use]
    pub fn with_mime_types<I, S>(mut self, mime_types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.mime_types = mime_types.into_iter().map(Into::into).collect();
        self
    }

    /// Sets whether this extractor supports OCR, updating both `runtime_capabilities()`
    /// and `FormatExtractor::capabilities()`.
    #[must_use]
    pub const fn with_supports_ocr(mut self, supports_ocr: bool) -> Self {
        self.runtime_caps.supports_ocr = supports_ocr;
        self
    }

    /// Returns the runtime capabilities cached from the plugin.
    #[must_use]
    pub const fn runtime_capabilities(&self) -> &RuntimeExtractorCapabilities {
        &self.runtime_caps
    }

    fn matches_probe_hint(&self, info: &ProbeInfo<'_>) -> bool {
        if let Some(ext) = info.effective_extension()
            && (self.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext))
                || self.runtime_caps.format_name.eq_ignore_ascii_case(ext)
                || self
                    .runtime_caps
                    .supported_formats
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(ext)))
        {
            return true;
        }
        if let Some(mime) = info.mime_hint
            && self.mime_types.iter().any(|m| m.eq_ignore_ascii_case(mime))
        {
            return true;
        }
        false
    }
}

impl FormatExtractor for PluginExtractorAdapter {
    fn capabilities(&self) -> ExtractorCapabilities {
        let additional: Vec<String> = self
            .runtime_caps
            .supported_formats
            .iter()
            .filter(|f| !f.eq_ignore_ascii_case(&self.runtime_caps.format_name))
            .cloned()
            .collect();
        ExtractorCapabilities::new(&self.plugin_id, &self.runtime_caps.format_name, self.tier)
            .with_priority(self.priority)
            .with_container(self.runtime_caps.is_container)
            .with_fast_scan(self.runtime_caps.supports_fast_scan)
            .with_structured_records(self.runtime_caps.supports_structured_records)
            .with_random_access_striping(self.runtime_caps.supports_random_access_striping)
            .with_requires_random_access(self.runtime_caps.requires_random_access)
            .with_supports_ocr(self.runtime_caps.supports_ocr)
            .with_additional_formats(additional)
            .with_extensions(self.extensions.iter().cloned())
            .with_mime_types(self.mime_types.iter().cloned())
    }

    fn is_available(&self) -> bool {
        !self.backend.is_disabled_faulted()
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if self.backend.uses_host_side_probe() {
            let rt_info = probe_info_to_runtime(info);
            return match self.backend.probe(&rt_info, None) {
                Ok(score) if score.supported => map_probe_match(score.probe_match),
                _ => ProbeMatch::None,
            };
        }
        if self.backend.is_disabled_faulted() {
            // Keep matching formats in the routing chain above `TextExtractor::ExtensionOnly` so
            // a faulted plugin never lets a 4th file silently fall through to `Clean`.
            return if self.matches_probe_hint(info) {
                ProbeMatch::Magic
            } else {
                ProbeMatch::None
            };
        }
        let rt_info = probe_info_to_runtime(info);
        match self.backend.probe(&rt_info, None) {
            Ok(score) if score.supported => map_probe_match(score.probe_match),
            Err(_) if self.backend.is_disabled_faulted() && self.matches_probe_hint(info) => {
                ProbeMatch::Magic
            }
            _ => ProbeMatch::None,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        ctx.check_cancelled()?;

        let _admission_permit = if self.runtime_caps.is_container {
            acquire_root_admission_if_needed(ctx)?
        } else {
            None
        };
        let quota = if self.runtime_caps.is_container {
            Some(Arc::new(ContainerQuotaState::from_context(ctx)?))
        } else {
            None
        };

        let rt_ctx = build_runtime_extract_context(ctx);
        let cancel_bridge = Arc::new(AtomicBool::new(ctx.is_cancelled()));
        let unreported_compressed = Arc::new(AtomicU64::new(0));
        let mut source = AdapterExtractSource {
            input,
            ctx,
            cancel_bridge: Arc::clone(&cancel_bridge),
            unreported_compressed: Arc::clone(&unreported_compressed),
            total_compressed_credited: 0,
            last_error: None,
        };
        let mut sink = AdapterExtractorSink {
            ctx,
            emitter,
            cancel_bridge: Arc::clone(&cancel_bridge),
            unreported_compressed,
            quota,
            locator_stack: Vec::new(),
            finished_children: Arc::new(Mutex::new(VecDeque::new())),
            child_error: Arc::new(Mutex::new(None)),
            sink_error: None,
            pending_escalate: None,
            pending_skip: None,
        };

        let result = match ctx.cancel {
            None => self
                .backend
                .extract_stream(&mut source, &rt_ctx, &mut sink, None),
            Some(CancelToken::Flag(flag)) => {
                self.backend
                    .extract_stream(&mut source, &rt_ctx, &mut sink, Some(flag))
            }
            Some(CancelToken::Callback(cb)) => self.backend.extract_stream_with_cancel_fn(
                &mut source,
                &rt_ctx,
                &mut sink,
                Some(cb),
            ),
        };

        let recorded_child_err = sink.take_child_error();
        let recorded_sink_err = sink.sink_error.take();
        let recorded_source_err = source.last_error.take();
        let pending_escalate = sink.pending_escalate.take();
        let pending_skip = sink.pending_skip.take();

        if ctx.is_cancelled() || cancel_bridge.load(Ordering::Relaxed) {
            sink.discard_finished_children();
            return Err(ExtractError::Cancelled);
        }
        if let Some(err) = recorded_sink_err
            .or(recorded_child_err)
            .or(recorded_source_err)
        {
            sink.discard_finished_children();
            return Err(err);
        }

        match result {
            Ok(outcome) => {
                if let Some((code, detail)) = pending_escalate {
                    sink.discard_finished_children();
                    return Ok(ExtractOutcome::Escalate(map_escalate_reason(code, detail)));
                }
                if let Some(code) = pending_skip {
                    sink.discard_finished_children();
                    return Ok(ExtractOutcome::Skipped(map_skip_reason(code)));
                }
                match outcome {
                    RuntimeExtractOutcome::Completed {
                        estimated,
                        encoding,
                        detected_format,
                    } => {
                        sink.drain_finished_children()?;
                        Ok(ExtractOutcome::Completed {
                            estimated,
                            encoding,
                            detected_format,
                        })
                    }
                    RuntimeExtractOutcome::Skipped { reason_code } => {
                        sink.discard_finished_children();
                        Ok(ExtractOutcome::Skipped(map_skip_reason(reason_code)))
                    }
                    RuntimeExtractOutcome::Escalate {
                        reason_code,
                        detail,
                    } => {
                        sink.discard_finished_children();
                        Ok(ExtractOutcome::Escalate(map_escalate_reason(
                            reason_code,
                            detail,
                        )))
                    }
                }
            }
            Err(err) => {
                sink.discard_finished_children();
                if matches!(
                    err,
                    PluginError::PluginInvocationFailed { status, .. }
                        if status != ADS_ERR_CANCELLED_STATUS
                ) {
                    self.backend.record_application_fault(&err.to_string());
                }
                Err(map_plugin_error_to_extract_error(err, ctx))
            }
        }
    }
}

struct AdapterExtractSource<'a, 'b, 'c> {
    input: &'a mut ExtractInput<'b>,
    ctx: &'a ExtractContext<'c>,
    cancel_bridge: Arc<AtomicBool>,
    unreported_compressed: Arc<AtomicU64>,
    total_compressed_credited: u64,
    last_error: Option<ExtractError>,
}

impl AdapterExtractSource<'_, '_, '_> {
    fn check_cancel(&self) -> Result<(), PluginError> {
        if self.ctx.is_cancelled() {
            self.cancel_bridge.store(true, Ordering::Relaxed);
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_CANCELLED_STATUS,
                message: String::from("extraction cancelled"),
            });
        }
        Ok(())
    }

    fn credit_compressed(&mut self, bytes_read: usize) {
        let delta = u64::try_from(bytes_read).unwrap_or(u64::MAX);
        if delta == 0 {
            return;
        }
        let credit = if let Some(max_len) = self.total_len() {
            let remaining = max_len.saturating_sub(self.total_compressed_credited);
            delta.min(remaining)
        } else {
            delta
        };
        if credit > 0 {
            self.total_compressed_credited = self.total_compressed_credited.saturating_add(credit);
            self.unreported_compressed
                .fetch_add(credit, Ordering::Relaxed);
        }
    }
}

impl RuntimeExtractorSource for AdapterExtractSource<'_, '_, '_> {
    fn total_len(&self) -> Option<u64> {
        self.input.known_len()
    }

    fn is_random_access(&self) -> bool {
        self.input.is_random_access()
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PluginError> {
        self.check_cancel()?;
        match self.input.read(buf) {
            Ok(n) => {
                self.credit_compressed(n);
                Ok(n)
            }
            Err(err) => {
                let msg = err.to_string();
                self.last_error = Some(ExtractError::from(err));
                Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: msg,
                })
            }
        }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, PluginError> {
        self.check_cancel()?;
        match self.input.read_at(offset, buf) {
            Ok(n) => {
                self.credit_compressed(n);
                Ok(n)
            }
            Err(err) => {
                let msg = err.to_string();
                self.last_error = Some(ExtractError::from(err));
                Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: msg,
                })
            }
        }
    }
}

struct FinishedChildEntry {
    entry_path: String,
    data: ChildStreamData,
    known_len: Option<u64>,
    locator_segment: LocatorSegment,
}

struct AdapterExtractorSink<'a, 'b, 'c> {
    ctx: &'a ExtractContext<'b>,
    emitter: &'a mut AttemptEmitter<'c>,
    cancel_bridge: Arc<AtomicBool>,
    unreported_compressed: Arc<AtomicU64>,
    quota: Option<Arc<ContainerQuotaState>>,
    locator_stack: Vec<LocatorSegment>,
    finished_children: Arc<Mutex<VecDeque<FinishedChildEntry>>>,
    child_error: Arc<Mutex<Option<ExtractError>>>,
    sink_error: Option<ExtractError>,
    pending_escalate: Option<(u32, String)>,
    pending_skip: Option<u32>,
}

impl AdapterExtractorSink<'_, '_, '_> {
    fn sync_cancel(&self) -> bool {
        if self.ctx.is_cancelled() {
            self.cancel_bridge.store(true, Ordering::Relaxed);
            true
        } else {
            self.cancel_bridge.load(Ordering::Relaxed)
        }
    }

    fn record_sink_error(&mut self, err: ExtractError) -> PluginError {
        let status = match &err {
            ExtractError::Cancelled => ADS_ERR_CANCELLED_STATUS,
            ExtractError::Quota(_) | ExtractError::Pool(_) => ADS_ERR_RESOURCE_LIMIT,
            _ => ADS_ERR_INVALID_ARGUMENT,
        };
        let msg = err.to_string();
        if self.sink_error.is_none() {
            self.sink_error = Some(err);
        }
        PluginError::PluginInvocationFailed {
            status,
            message: msg,
        }
    }

    fn take_child_error(&self) -> Option<ExtractError> {
        self.child_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn discard_finished_children(&self) {
        self.finished_children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn drain_finished_children(&mut self) -> Result<(), ExtractError> {
        loop {
            let next = self
                .finished_children
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front();
            let Some(child) = next else {
                break;
            };
            self.emitter.mark_committed()?;
            self.emitter.emit(ExtractEvent::ChildStream {
                entry_path: child.entry_path,
                data: child.data,
                known_len: child.known_len,
                locator_segment: child.locator_segment,
            })?;
        }
        Ok(())
    }

    fn ensure_quota(&mut self) -> Result<Arc<ContainerQuotaState>, ExtractError> {
        if let Some(q) = &self.quota {
            return Ok(Arc::clone(q));
        }
        let q = Arc::new(ContainerQuotaState::from_context(self.ctx)?);
        self.quota = Some(Arc::clone(&q));
        Ok(q)
    }
}

impl<'b> RuntimeExtractorSink<'b> for AdapterExtractorSink<'_, 'b, '_> {
    fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        if self.sync_cancel() {
            return Err(self.record_sink_error(ExtractError::Cancelled));
        }
        if let Err(err) = self.drain_finished_children() {
            return Err(self.record_sink_error(err));
        }
        if let Err(err) = self.emitter.mark_committed() {
            return Err(self.record_sink_error(err));
        }
        let event = ExtractEvent::TextChunk {
            text: Cow::Borrowed(text),
            locator_segments: self.locator_stack.clone(),
            base_offset,
            encoding: encoding.map(str::to_owned),
            offset_map: offset_map.map(convert_offset_map),
        };
        if let Err(err) = self.emitter.emit(event) {
            return Err(self.record_sink_error(err));
        }
        Ok(())
    }

    fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError> {
        if self.sync_cancel() {
            return Err(self.record_sink_error(ExtractError::Cancelled));
        }
        self.locator_stack.push(segment);
        Ok(())
    }

    fn pop_locator(&mut self) {
        self.locator_stack.pop();
    }

    fn open_child_stream(
        &mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment>,
        _mime_hint: Option<&str>,
    ) -> Result<Box<dyn RuntimeChildStream + 'b>, PluginError> {
        if self.sync_cancel() {
            return Err(self.record_sink_error(ExtractError::Cancelled));
        }
        if let Err(err) = self.drain_finished_children() {
            return Err(self.record_sink_error(err));
        }
        if let Err(msg) = validate_safe_archive_entry_path(entry_path) {
            return Err(
                self.record_sink_error(ExtractError::Corrupt(format!("UnsafeArchivePath: {msg}")))
            );
        }
        let quota = match self.ensure_quota() {
            Ok(q) => q,
            Err(err) => return Err(self.record_sink_error(err)),
        };
        let writer = match BoundedChildSpillWriter::new(
            Arc::clone(&self.ctx.governor),
            self.ctx.depth,
            known_len,
        ) {
            Ok(w) => w,
            Err(err) => return Err(self.record_sink_error(err)),
        };
        let entry_path_owned = entry_path.to_owned();
        let locator_segment = locator.unwrap_or_else(|| LocatorSegment::ArchiveEntry {
            path: entry_path_owned.clone(),
        });
        let finished_children = Arc::clone(&self.finished_children);
        Ok(Box::new(MeteredChildStream {
            depth: self.ctx.depth,
            quota,
            unreported_compressed: Arc::clone(&self.unreported_compressed),
            writer,
            child_error: Arc::clone(&self.child_error),
            cancel_signal: self.ctx.cancel.map(CancelSignal::from),
            cancel_bridge: Arc::clone(&self.cancel_bridge),
            on_finish: move |writer: BoundedChildSpillWriter| {
                let data = writer.finish_to_child_data()?;
                finished_children
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_back(FinishedChildEntry {
                        entry_path: entry_path_owned,
                        data,
                        known_len,
                        locator_segment,
                    });
                Ok(())
            },
        }))
    }

    fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        if self.sync_cancel() {
            return Err(self.record_sink_error(ExtractError::Cancelled));
        }
        if let Err(err) = self.drain_finished_children() {
            return Err(self.record_sink_error(err));
        }
        if let Err(err) = self.emitter.mark_committed() {
            return Err(self.record_sink_error(err));
        }
        let owned: Vec<OwnedRecordField> = fields
            .iter()
            .map(|f| {
                let mut segs = self.locator_stack.clone();
                segs.extend(f.locator_segments.iter().cloned());
                OwnedRecordField::new(&f.name, &f.value, segs)
                    .with_offset_map(f.offset_map.as_ref().map(convert_offset_map))
            })
            .collect();
        if let Err(err) = self
            .emitter
            .emit(ExtractEvent::RecordBatch { fields: owned })
        {
            return Err(self.record_sink_error(err));
        }
        Ok(())
    }

    fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
        if self.sync_cancel() {
            return Err(self.record_sink_error(ExtractError::Cancelled));
        }
        if let Err(err) = self.drain_finished_children() {
            return Err(self.record_sink_error(err));
        }
        if let Err(err) = self.emitter.mark_committed() {
            return Err(self.record_sink_error(err));
        }
        let structural = progress.structural_unit.as_deref().map(|unit| {
            (
                parse_structural_unit(unit),
                progress.current,
                progress.total,
            )
        });
        if let Err(err) = self.emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: progress.scanned_bytes_delta,
            structural,
        }) {
            return Err(self.record_sink_error(err));
        }
        Ok(())
    }

    fn escalate(&mut self, reason_code: u32, detail: &str) -> Result<(), PluginError> {
        self.pending_escalate = Some((reason_code, detail.to_owned()));
        Ok(())
    }

    fn skip(&mut self, reason_code: u32) -> Result<(), PluginError> {
        self.pending_skip = Some(reason_code);
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.sync_cancel()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        RuntimeExtractContext, RuntimeExtractorTierScore, RuntimeProbeInfo, RuntimeProbeMatch,
        RuntimeResolvedLocatorText,
    };

    struct ToggleFaultedBackend {
        faulted: AtomicBool,
    }

    impl ExtractorRuntimeBackend for ToggleFaultedBackend {
        fn is_disabled_faulted(&self) -> bool {
            self.faulted.load(Ordering::SeqCst)
        }

        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(Some(RuntimeExtractorCapabilities {
                format_name: String::from("pdf"),
                supported_formats: vec![String::from("pdf")],
                supports_ocr: true,
                ..RuntimeExtractorCapabilities::default()
            }))
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Ok(RuntimeExtractorTierScore {
                supported: true,
                probe_match: RuntimeProbeMatch::Magic,
                confidence: 100,
                tier: 150,
                priority: 100,
            })
        }

        fn extract_stream(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            _sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            Ok(RuntimeExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: None,
            })
        }

        fn resolve_locator_text(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _segments: &[LocatorSegment],
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
            Ok(None)
        }

        fn resolve_archive_entry<'a>(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _entry_path: &str,
            _child_stream: Box<dyn RuntimeChildStream + 'a>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<(), PluginError> {
            Ok(())
        }
    }

    #[test]
    fn adapter_is_available_reflects_backend_disabled_faulted() {
        let backend = Arc::new(ToggleFaultedBackend {
            faulted: AtomicBool::new(false),
        });
        let adapter = PluginExtractorAdapter::from_backend(
            "ads-extractor-ocr",
            ExtractorTier::PluginNative,
            "pdf",
            Arc::clone(&backend) as Arc<dyn ExtractorRuntimeBackend>,
        )
        .expect("adapter created");

        assert!(adapter.is_available());
        backend.faulted.store(true, Ordering::SeqCst);
        assert!(!adapter.is_available());
    }
}

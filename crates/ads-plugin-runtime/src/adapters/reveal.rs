//! `PluginLocatorDelegate`: bridges live plugin extractor runtimes into `ads_extract_reveal::LocatorResolverDelegate`.

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_extract::{
    BoundedChildSpillWriter, CancelToken, ContainerQuotaState, ExtractContext, ExtractError,
    PROBE_HEAD_MAX_BYTES, RandomAccessSource, validate_safe_archive_entry_path,
};
use ads_extract_reveal::{LocatorResolverDelegate, ResolvedPluginLeafText};
use ads_plugin::{ADS_ERR_INVALID_ARGUMENT, PluginError};
use ads_reveal::ResolvedContextMeta;
use ads_types::{Locator, LocatorSegment};

use crate::types::{
    CancelSignal, RuntimeExtractorCapabilities, RuntimeExtractorSource, RuntimeProbeInfo,
    RuntimeProbeMatch,
};

use super::{
    ADS_ERR_CANCELLED_STATUS, ExtractorRuntimeBackend, MeteredChildStream, extract_ext_from_name,
    map_plugin_error_to_extract_error,
};

/// Adapts a live extractor plugin runtime into [`ads_extract_reveal::LocatorResolverDelegate`] for
/// host-verified On-Demand Reveal (`resolve_locator_text_leaf` + streaming `resolve_archive_entry`).
///
/// Never transmits `LedgerMasterKey` or `DetectionPlan` to the plugin.
pub struct PluginLocatorDelegate {
    plugin_id: String,
    runtime_caps: RuntimeExtractorCapabilities,
    extensions: Vec<String>,
    backend: Arc<dyn ExtractorRuntimeBackend>,
}

impl fmt::Debug for PluginLocatorDelegate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginLocatorDelegate")
            .field("plugin_id", &self.plugin_id)
            .field("runtime_caps", &self.runtime_caps)
            .field("extensions", &self.extensions)
            .finish_non_exhaustive()
    }
}

impl PluginLocatorDelegate {
    /// Creates a [`PluginLocatorDelegate`] wrapping `backend`.
    #[must_use]
    pub fn new(
        plugin_id: impl Into<String>,
        runtime_caps: RuntimeExtractorCapabilities,
        backend: Arc<dyn ExtractorRuntimeBackend>,
    ) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            runtime_caps,
            extensions: Vec::new(),
            backend,
        }
    }

    /// Sets recognized file extensions (without leading dot) for fast `supports()` checks.
    #[must_use]
    pub fn with_extensions<I, S>(mut self, extensions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extensions = extensions.into_iter().map(Into::into).collect();
        self
    }

    fn matches_extension(&self, ext: &str) -> bool {
        self.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext))
            || self
                .runtime_caps
                .supported_formats
                .iter()
                .any(|f| f.eq_ignore_ascii_case(ext))
            || self.runtime_caps.format_name.eq_ignore_ascii_case(ext)
    }

    fn probe_random_access(
        &self,
        source: &dyn RandomAccessSource,
        name_hint: Option<&str>,
    ) -> Result<bool, ExtractError> {
        let total_len = source.len();
        let head_len = usize::try_from(total_len.min(PROBE_HEAD_MAX_BYTES as u64))
            .unwrap_or(PROBE_HEAD_MAX_BYTES);
        let mut head = vec![0u8; head_len];
        if head_len > 0 {
            source.read_exact_at(0, &mut head)?;
        }
        let tail = if total_len > PROBE_HEAD_MAX_BYTES as u64 {
            let tail_start = total_len.saturating_sub(PROBE_HEAD_MAX_BYTES as u64);
            let tail_len = usize::try_from(total_len - tail_start).unwrap_or(PROBE_HEAD_MAX_BYTES);
            let mut t = vec![0u8; tail_len];
            source.read_exact_at(tail_start, &mut t)?;
            Some(t)
        } else {
            None
        };
        let ext = name_hint.and_then(extract_ext_from_name).map(str::to_owned);
        let info = RuntimeProbeInfo {
            head,
            tail,
            file_name: name_hint.map(str::to_owned),
            extension: ext,
            mime_hint: None,
            total_len: Some(total_len),
        };
        Ok(self
            .backend
            .probe(&info, None)
            .is_ok_and(|score| score.supported && score.probe_match != RuntimeProbeMatch::None))
    }
}

impl LocatorResolverDelegate for PluginLocatorDelegate {
    fn delegate_name(&self) -> &str {
        &self.plugin_id
    }

    fn supports(&self, file_path: &Path, locator: &Locator) -> bool {
        if !self.runtime_caps.supports_reveal_resolve {
            return false;
        }
        let top_ext = file_path.extension().and_then(|e| e.to_str());
        let mut archive_depth = 0usize;
        for seg in &locator.segments {
            if matches!(seg, LocatorSegment::ArchiveEntry { .. }) {
                archive_depth += 1;
            } else {
                break;
            }
        }
        let has_archive_entry = archive_depth > 0;

        if self.runtime_caps.is_container
            && has_archive_entry
            && top_ext.is_some_and(|e| self.matches_extension(e))
        {
            return true;
        }

        let target_ext = if has_archive_entry {
            match &locator.segments[archive_depth - 1] {
                LocatorSegment::ArchiveEntry { path } => extract_ext_from_name(path),
                _ => None,
            }
        } else {
            top_ext
        };
        let raw_tail = &locator.segments[archive_depth..];
        let (tail, _) = ads_reveal::strip_trailing_utf8_span(raw_tail);
        let matches_db_target = || match target_ext {
            Some(ext) => self.matches_extension(ext),
            None => !file_path.as_os_str().is_empty() && file_path.is_file(),
        };
        match tail {
            [LocatorSegment::DbRecord { schema, table, .. }] => {
                if schema.as_deref() == Some("eml") && table == "headers" {
                    return false;
                }
                self.runtime_caps.supports_structured_records && matches_db_target()
            }
            [LocatorSegment::DbCell { .. }] => {
                self.runtime_caps.supports_structured_records && matches_db_target()
            }
            [LocatorSegment::DocumentPage { .. }]
            | [
                LocatorSegment::DocumentPage { .. },
                LocatorSegment::FileByteRange { .. },
            ] => {
                self.runtime_caps.supports_ocr
                    || target_ext.is_some_and(|e| self.matches_extension(e))
            }
            [LocatorSegment::SpreadsheetCell { .. }]
            | [
                LocatorSegment::SpreadsheetCell { .. },
                LocatorSegment::FileByteRange { .. },
            ] => target_ext.is_some_and(|e| self.matches_extension(e)),
            _ => false,
        }
    }

    fn resolve_locator_text_leaf(
        &self,
        source: &mut dyn RandomAccessSource,
        name_hint: &str,
        segments: &[LocatorSegment],
        ctx: &ExtractContext<'_>,
    ) -> Result<Option<ResolvedPluginLeafText>, ExtractError> {
        if !self.runtime_caps.supports_reveal_resolve {
            return Ok(None);
        }
        ctx.check_cancelled()?;
        let hint_opt = (!name_hint.is_empty()).then_some(name_hint);
        if !self.probe_random_access(source, hint_opt)? {
            return Ok(None);
        }

        let cancel_bridge = Arc::new(AtomicBool::new(ctx.is_cancelled()));
        let mut ra_source = RandomAccessPluginSource {
            source,
            cursor: 0,
            unreported_compressed: Arc::new(AtomicU64::new(0)),
            total_compressed_credited: 0,
            ctx,
            cancel_bridge: Arc::clone(&cancel_bridge),
            last_error: None,
        };
        let (parent_segments, _) = ads_reveal::strip_trailing_utf8_span(segments);
        let result =
            match ctx.cancel {
                None => self
                    .backend
                    .resolve_locator_text(&mut ra_source, parent_segments, None),
                Some(CancelToken::Flag(flag)) => {
                    self.backend
                        .resolve_locator_text(&mut ra_source, parent_segments, Some(flag))
                }
                Some(CancelToken::Callback(cb)) => self
                    .backend
                    .resolve_locator_text_with_cancel_fn(&mut ra_source, parent_segments, Some(cb)),
            };

        let recorded_source_err = ra_source.last_error.take();
        if ctx.is_cancelled() || cancel_bridge.load(Ordering::Relaxed) {
            return Err(ExtractError::Cancelled);
        }
        if let Some(err) = recorded_source_err {
            return Err(err);
        }
        let resolved = match result {
            Ok(val) => val,
            Err(err) => {
                if matches!(
                    err,
                    PluginError::PluginInvocationFailed { status, .. }
                        if status != ADS_ERR_CANCELLED_STATUS
                ) {
                    self.backend.record_application_fault(&err.to_string());
                }
                return Err(map_plugin_error_to_extract_error(err, ctx));
            }
        };

        Ok(resolved.map(|r| ResolvedPluginLeafText {
            text: r.text,
            metadata: ResolvedContextMeta {
                format: r.format,
                schema: r.schema,
                table: r.table,
                row_locator: r.row_locator,
                column_name: r.column_name,
                header_line: r.header_line,
                ..ResolvedContextMeta::default()
            },
        }))
    }

    fn resolve_archive_entry(
        &self,
        source: &Arc<dyn RandomAccessSource>,
        name_hint: Option<&str>,
        entry_path: &str,
        ctx: &ExtractContext<'_>,
    ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
        if !self.runtime_caps.supports_reveal_resolve || !self.runtime_caps.is_container {
            return Ok(None);
        }
        ctx.check_cancelled()?;
        if let Err(msg) = validate_safe_archive_entry_path(entry_path) {
            return Err(ExtractError::Corrupt(format!("UnsafeArchivePath: {msg}")));
        }
        if !self.probe_random_access(&**source, name_hint)? {
            return Ok(None);
        }

        let quota = Arc::new(ContainerQuotaState::from_context(ctx)?);
        let cancel_bridge = Arc::new(AtomicBool::new(ctx.is_cancelled()));
        let unreported_compressed = Arc::new(AtomicU64::new(0));
        let writer = BoundedChildSpillWriter::new(Arc::clone(&ctx.governor), ctx.depth, None)?;
        let out_slot: Arc<Mutex<Option<Arc<dyn RandomAccessSource>>>> = Arc::new(Mutex::new(None));
        let child_err: Arc<Mutex<Option<ExtractError>>> = Arc::new(Mutex::new(None));

        let out_slot_finish = Arc::clone(&out_slot);
        let child_stream = Box::new(MeteredChildStream {
            depth: ctx.depth,
            quota,
            unreported_compressed: Arc::clone(&unreported_compressed),
            writer,
            child_error: Arc::clone(&child_err),
            cancel_signal: ctx.cancel.map(CancelSignal::from),
            cancel_bridge: Arc::clone(&cancel_bridge),
            on_finish: move |writer: BoundedChildSpillWriter| {
                let ra = writer.finish_to_random_access()?;
                *out_slot_finish
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(ra);
                Ok(())
            },
        });

        let mut ra_source = RandomAccessPluginSource {
            source: &**source,
            cursor: 0,
            unreported_compressed,
            total_compressed_credited: 0,
            ctx,
            cancel_bridge: Arc::clone(&cancel_bridge),
            last_error: None,
        };

        let res = match ctx.cancel {
            None => {
                self.backend
                    .resolve_archive_entry(&mut ra_source, entry_path, child_stream, None)
            }
            Some(CancelToken::Flag(flag)) => self.backend.resolve_archive_entry(
                &mut ra_source,
                entry_path,
                child_stream,
                Some(flag),
            ),
            Some(CancelToken::Callback(cb)) => self.backend.resolve_archive_entry_with_cancel_fn(
                &mut ra_source,
                entry_path,
                child_stream,
                Some(cb),
            ),
        };

        let recorded_source_err = ra_source.last_error.take();
        if ctx.is_cancelled() || cancel_bridge.load(Ordering::Relaxed) {
            return Err(ExtractError::Cancelled);
        }
        if let Some(err) = child_err
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .or(recorded_source_err)
        {
            return Err(err);
        }
        if let Err(err) = res {
            if matches!(
                err,
                PluginError::PluginInvocationFailed { status, .. }
                    if status != ADS_ERR_CANCELLED_STATUS
            ) {
                self.backend.record_application_fault(&err.to_string());
            }
            return Err(map_plugin_error_to_extract_error(err, ctx));
        }

        let extracted = out_slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        Ok(extracted)
    }
}

struct RandomAccessPluginSource<'a, 'b> {
    source: &'a dyn RandomAccessSource,
    cursor: u64,
    unreported_compressed: Arc<AtomicU64>,
    total_compressed_credited: u64,
    ctx: &'a ExtractContext<'b>,
    cancel_bridge: Arc<AtomicBool>,
    last_error: Option<ExtractError>,
}

impl RandomAccessPluginSource<'_, '_> {
    fn credit_compressed(&mut self, bytes_read: usize) {
        let delta = u64::try_from(bytes_read).unwrap_or(u64::MAX);
        if delta == 0 {
            return;
        }
        let max_len = self.source.len();
        let remaining = max_len.saturating_sub(self.total_compressed_credited);
        let credit = delta.min(remaining);
        if credit > 0 {
            self.total_compressed_credited = self.total_compressed_credited.saturating_add(credit);
            self.unreported_compressed
                .fetch_add(credit, Ordering::Relaxed);
        }
    }
}

impl RuntimeExtractorSource for RandomAccessPluginSource<'_, '_> {
    fn total_len(&self) -> Option<u64> {
        Some(self.source.len())
    }

    fn is_random_access(&self) -> bool {
        true
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PluginError> {
        if self.ctx.is_cancelled() {
            self.cancel_bridge.store(true, Ordering::Relaxed);
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_CANCELLED_STATUS,
                message: String::from("reveal cancelled"),
            });
        }
        let n = match self.source.read_at(self.cursor, buf) {
            Ok(n) => n,
            Err(err) => {
                let msg = err.to_string();
                self.last_error = Some(ExtractError::from(err));
                return Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: msg,
                });
            }
        };
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        self.cursor = self.cursor.saturating_add(n_u64);
        self.credit_compressed(n);
        Ok(n)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, PluginError> {
        if self.ctx.is_cancelled() {
            self.cancel_bridge.store(true, Ordering::Relaxed);
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_CANCELLED_STATUS,
                message: String::from("reveal cancelled"),
            });
        }
        let n = match self.source.read_at(offset, buf) {
            Ok(n) => n,
            Err(err) => {
                let msg = err.to_string();
                self.last_error = Some(ExtractError::from(err));
                return Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: msg,
                });
            }
        };
        self.credit_compressed(n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use ads_extract_reveal::LocatorResolverDelegate;
    use ads_plugin::PluginError;
    use ads_types::{Locator, LocatorSegment};

    use crate::adapters::ExtractorRuntimeBackend;
    use crate::types::{
        RuntimeChildStream, RuntimeExtractContext, RuntimeExtractOutcome,
        RuntimeExtractorCapabilities, RuntimeExtractorSink, RuntimeExtractorSource,
        RuntimeExtractorTierScore, RuntimeProbeInfo, RuntimeProbeMatch, RuntimeResolvedLocatorText,
    };

    use super::PluginLocatorDelegate;

    struct DummyBackend;

    impl ExtractorRuntimeBackend for DummyBackend {
        fn extractor_capabilities(
            &self,
            _cancel: Option<&AtomicBool>,
        ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
            Ok(None)
        }

        fn probe(
            &self,
            _info: &RuntimeProbeInfo,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractorTierScore, PluginError> {
            Ok(RuntimeExtractorTierScore {
                supported: false,
                probe_match: RuntimeProbeMatch::None,
                confidence: 0,
                tier: 0,
                priority: 0,
            })
        }

        fn extract_stream(
            &self,
            _source: &mut dyn RuntimeExtractorSource,
            _ctx: &RuntimeExtractContext,
            _sink: &mut dyn RuntimeExtractorSink<'_>,
            _cancel: Option<&AtomicBool>,
        ) -> Result<RuntimeExtractOutcome, PluginError> {
            unreachable!()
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
    fn supports_extracts_target_ext_strictly_from_last_archive_entry() {
        let outer_zip = tempfile::Builder::new()
            .suffix(".zip")
            .tempfile()
            .expect("create outer.zip");

        let sqlite_caps = RuntimeExtractorCapabilities {
            format_name: String::from("sqlite"),
            supported_formats: vec![String::from("sqlite"), String::from("db")],
            supports_structured_records: true,
            supports_reveal_resolve: true,
            is_container: false,
            ..RuntimeExtractorCapabilities::default()
        };
        let sqlite_delegate =
            PluginLocatorDelegate::new("ads-extractor-sqlite", sqlite_caps, Arc::new(DummyBackend))
                .with_extensions(["sqlite", "db"]);

        let zip_doc_caps = RuntimeExtractorCapabilities {
            format_name: String::from("zip"),
            supported_formats: vec![String::from("zip"), String::from("tar")],
            supports_structured_records: false,
            supports_reveal_resolve: true,
            is_container: false,
            ..RuntimeExtractorCapabilities::default()
        };
        let zip_doc_delegate = PluginLocatorDelegate::new(
            "ads-extractor-zipdoc",
            zip_doc_caps,
            Arc::new(DummyBackend),
        )
        .with_extensions(["zip", "tar"]);

        // 1. Extensionless DB inside outer.zip must NOT inherit top_ext ("zip").
        let loc_in_zip = Locator::new(
            "file:///tmp/outer.zip",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("my_sqlite_db"),
                },
                LocatorSegment::DbRecord {
                    schema: Some(String::from("main")),
                    table: String::from("users"),
                    row_locator: String::from("rowid=1"),
                    column: String::from("email"),
                    byte_range: None,
                },
            ],
        );
        assert!(
            sqlite_delegate.supports(outer_zip.path(), &loc_in_zip),
            "sqlite delegate must support extensionless ArchiveEntry DbRecord via probe fallback"
        );

        // 2. Extensionless DB inside nested inner.tar inside outer.zip must NOT inherit "tar" or "zip".
        let loc_in_nested = Locator::new(
            "file:///tmp/outer.zip",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("inner.tar"),
                },
                LocatorSegment::ArchiveEntry {
                    path: String::from("my_sqlite_db"),
                },
                LocatorSegment::DbRecord {
                    schema: Some(String::from("main")),
                    table: String::from("users"),
                    row_locator: String::from("rowid=1"),
                    column: String::from("email"),
                    byte_range: None,
                },
            ],
        );
        assert!(
            sqlite_delegate.supports(outer_zip.path(), &loc_in_nested),
            "sqlite delegate must support extensionless nested ArchiveEntry DbRecord"
        );

        // 3. Extensionless DocumentPage inside outer.zip / inner.tar must NOT match zip/tar delegate.
        let doc_in_nested = Locator::new(
            "file:///tmp/outer.zip",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("inner.tar"),
                },
                LocatorSegment::ArchiveEntry {
                    path: String::from("no_ext_doc"),
                },
                LocatorSegment::DocumentPage { page: 1 },
            ],
        );
        assert!(
            !zip_doc_delegate.supports(outer_zip.path(), &doc_in_nested),
            "non-container delegate must not fall back to earlier archive segment or top_ext"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    fn plugin_locator_delegate_strips_trailing_utf8_span_before_v1_2_c_abi_and_verifies_400b_ml() {
        use std::collections::BTreeMap;
        use std::sync::Mutex;

        use ads_extract_reveal::FormatLocatorResolver;
        use ads_mask::MaskConfig;
        use ads_pack::{Detector, ExternalPolicy, RecognizerSpec, ScoringConfig};
        use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
        use ads_reveal::{
            InMemoryDetectorCatalog, LedgerMasterKey, LocatorResolver, ResolveLocatorRequest,
            ResolveOutcome, SpanVerifyStatus,
        };
        use ads_types::{FindingFlags, NORMALIZER_VERSION_V1, Normalizer, Severity};

        let long_entity = format!("Dr. {}", "A".repeat(396));
        assert_eq!(long_entity.len(), 400);
        let page_text = format!("Header: {long_entity} end.");
        let span_start = page_text.find(&long_entity).unwrap() as u64;
        let span_end = span_start + long_entity.len() as u64;

        let observed_segments: Arc<Mutex<Vec<Vec<LocatorSegment>>>> =
            Arc::new(Mutex::new(Vec::new()));

        struct RecordingPdfBackend {
            page_text: String,
            observed_segments: Arc<Mutex<Vec<Vec<LocatorSegment>>>>,
        }

        impl ExtractorRuntimeBackend for RecordingPdfBackend {
            fn extractor_capabilities(
                &self,
                _cancel: Option<&AtomicBool>,
            ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
                Ok(None)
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
                    tier: 1,
                    priority: 10,
                })
            }

            fn extract_stream(
                &self,
                _source: &mut dyn RuntimeExtractorSource,
                _ctx: &RuntimeExtractContext,
                _sink: &mut dyn RuntimeExtractorSink<'_>,
                _cancel: Option<&AtomicBool>,
            ) -> Result<RuntimeExtractOutcome, PluginError> {
                unreachable!()
            }

            fn resolve_locator_text(
                &self,
                _source: &mut dyn RuntimeExtractorSource,
                segments: &[LocatorSegment],
                _cancel: Option<&AtomicBool>,
            ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
                self.observed_segments
                    .lock()
                    .unwrap()
                    .push(segments.to_vec());
                Ok(Some(RuntimeResolvedLocatorText {
                    text: self.page_text.clone(),
                    format: Some(String::from("pdf")),
                    schema: None,
                    table: None,
                    row_locator: None,
                    column_name: None,
                    header_line: None,
                }))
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

        let pdf_caps = RuntimeExtractorCapabilities {
            format_name: String::from("pdf"),
            supported_formats: vec![String::from("pdf")],
            supports_structured_records: false,
            supports_reveal_resolve: true,
            is_container: false,
            ..RuntimeExtractorCapabilities::default()
        };
        let backend = Arc::new(RecordingPdfBackend {
            page_text: page_text.clone(),
            observed_segments: Arc::clone(&observed_segments),
        });
        let delegate = Arc::new(
            PluginLocatorDelegate::new("ads-extractor-pdfium", pdf_caps, backend)
                .with_extensions(["pdf"]),
        );

        let pdf_file = tempfile::Builder::new()
            .suffix(".pdf")
            .tempfile()
            .expect("create stub pdf");
        std::fs::write(pdf_file.path(), b"%PDF-1.7\n%%stub-delegated-only\n").unwrap();

        let loc = Locator::new(
            format!("file://{}", pdf_file.path().display()),
            vec![
                LocatorSegment::DocumentPage { page: 1 },
                LocatorSegment::Utf8Span {
                    start: span_start,
                    end: span_end,
                },
            ],
        );
        assert!(
            delegate.supports(pdf_file.path(), &loc),
            "PluginLocatorDelegate::supports must accept trailing Utf8Span"
        );

        let detector = Detector {
            id: ads_types::DetectorId(1),
            key: String::from("ml.person.name"),
            version: "1.0.0".parse().unwrap(),
            severity: Severity::High,
            category: String::from("pii"),
            jurisdiction: String::from("global"),
            tags: Vec::new(),
            pattern: PatternSpec::Linear(LinearPattern::parse(r"SHORT[0-9]{2}").unwrap()),
            capabilities_required: Vec::new(),
            boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            validators: Vec::new(),
            recognizer: RecognizerSpec::Regex,
            scoring: ScoringConfig {
                prior: 0.0,
                report_threshold: 0.5,
                pattern_llr: 1.0,
                field_weights: BTreeMap::new(),
                context_weights: BTreeMap::new(),
                left_ctx: 0,
                right_ctx: 0,
                full_cell_llr: 0.0,
                field_token_weights: BTreeMap::new(),
                peer_detector_weights: BTreeMap::new(),
                high_recall_threshold: None,
                external_llr_weight: 1.0,
            },
            mask_default: MaskConfig::redact_label(),
            external: Some(ExternalPolicy {
                allow_standalone: true,
                ..ExternalPolicy::default()
            }),
        };
        let mut catalog = InMemoryDetectorCatalog::new();
        catalog.insert(detector);
        let key = LedgerMasterKey::from_bytes([0x21u8; 32]);
        let hmac = key.compute_value_hmac(
            "ml.person.name",
            NORMALIZER_VERSION_V1,
            long_entity.as_bytes(),
        );

        let resolver = FormatLocatorResolver::new().with_delegate(delegate);
        let mut req = ResolveLocatorRequest::new(
            pdf_file.path(),
            &loc,
            "ml.person.name",
            *key.key_id(),
            hmac,
        );
        req.finding_flags = FindingFlags::EXTERNAL_ANALYZER;

        match resolver.resolve(&req, &catalog, &key) {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), long_entity);
            }
            other => panic!("expected Verified via PluginLocatorDelegate, got {other:?}"),
        }

        let recorded = observed_segments.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0],
            vec![LocatorSegment::DocumentPage { page: 1 }],
            "C-ABI v1.2 backend must NEVER receive trailing Utf8Span"
        );
    }

    #[test]
    fn supports_document_page_extensionless_and_bin_for_ocr_without_is_file() {
        use std::path::Path;

        let ocr_caps = RuntimeExtractorCapabilities {
            format_name: String::from("ocr"),
            supported_formats: vec![String::from("png"), String::from("pdf")],
            supports_ocr: true,
            supports_reveal_resolve: true,
            is_container: false,
            ..RuntimeExtractorCapabilities::default()
        };
        let ocr_delegate =
            PluginLocatorDelegate::new("ads-extractor-ocr", ocr_caps, Arc::new(DummyBackend))
                .with_extensions(["png", "pdf"]);

        let non_ocr_caps = RuntimeExtractorCapabilities {
            format_name: String::from("pdf"),
            supported_formats: vec![String::from("pdf")],
            supports_ocr: false,
            supports_reveal_resolve: true,
            is_container: false,
            ..RuntimeExtractorCapabilities::default()
        };
        let non_ocr_delegate = PluginLocatorDelegate::new(
            "ads-extractor-pdfium",
            non_ocr_caps,
            Arc::new(DummyBackend),
        )
        .with_extensions(["pdf"]);

        // 1. Local .bin file and truly extensionless file (non-existent paths: must NOT rely on file_path.is_file()).
        for (path, uri) in [
            (
                Path::new("/nonexistent/dir/attachment.bin"),
                "file:///nonexistent/dir/attachment.bin",
            ),
            (
                Path::new("/nonexistent/dir/attachment"),
                "file:///nonexistent/dir/attachment",
            ),
        ] {
            let local_doc_loc = Locator::new(uri, vec![LocatorSegment::DocumentPage { page: 1 }]);
            assert!(
                ocr_delegate.supports(path, &local_doc_loc),
                "OCR delegate must support DocumentPage on {} without is_file()",
                path.display()
            );
            assert!(
                !non_ocr_delegate.supports(path, &local_doc_loc),
                "non-OCR delegate must reject DocumentPage on {}",
                path.display()
            );
        }
        let local_bin_path = Path::new("/nonexistent/dir/attachment.bin");

        // 2. Remote s3://bucket/attachment.bin (empty/non-existent local path).
        let remote_path = Path::new("");
        let remote_doc_loc = Locator::new(
            "s3://bucket/attachment.bin",
            vec![
                LocatorSegment::DocumentPage { page: 1 },
                LocatorSegment::FileByteRange { start: 0, end: 10 },
            ],
        );
        assert!(
            ocr_delegate.supports(remote_path, &remote_doc_loc),
            "OCR delegate must support remote DocumentPage without local file_path"
        );
        assert!(
            !non_ocr_delegate.supports(remote_path, &remote_doc_loc),
            "non-OCR delegate must reject remote extensionless DocumentPage"
        );

        // 3. attachment.bin inside .zip / .eml archive.
        let zip_path = Path::new("/nonexistent/archive.zip");
        let zip_doc_loc = Locator::new(
            "file:///nonexistent/archive.zip",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("mail.eml"),
                },
                LocatorSegment::ArchiveEntry {
                    path: String::from("attachment.bin"),
                },
                LocatorSegment::DocumentPage { page: 2 },
            ],
        );
        assert!(
            ocr_delegate.supports(zip_path, &zip_doc_loc),
            "OCR delegate must support DocumentPage on .bin inside .zip/.eml"
        );
        assert!(
            !non_ocr_delegate.supports(zip_path, &zip_doc_loc),
            "non-OCR delegate must reject DocumentPage on .bin inside .zip/.eml"
        );

        // 4. SpreadsheetCell must remain strict extension-matched even when supports_ocr == true.
        let cell_loc = Locator::new(
            "file:///nonexistent/dir/attachment.bin",
            vec![LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 1,
                col: 1,
            }],
        );
        assert!(
            !ocr_delegate.supports(local_bin_path, &cell_loc),
            "SpreadsheetCell must still require matching extension even if supports_ocr == true"
        );
    }
}

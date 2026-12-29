//! Extraction-to-detection bridge (`PipelineExtractSink`), object scan orchestration, and summary emission.

use std::collections::BTreeSet;
use std::sync::Arc;

use ads_detect::{
    DetectError, DetectionScratch, scan_record_with_analyzers, scan_text_with_analyzers,
};
use ads_extract::{
    CandidateMatch, ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractRouteOutcome,
    ExtractSink, NoopAttemptObserver, OffsetMap, OwnedRecordField, PROBE_HEAD_MAX_BYTES, ProbeInfo,
};
use ads_sink::{
    ActiveObjectHandle, ErrorKind, FindingRecord, ObjectScanSummary, ObjectStatus, SinkError,
    SourceCheckpoint, TelemetryTracker, WorkerResultWriter,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, LocatorSegment, ObjectFlags, PluginFaultSummary,
    RecordField, Severity,
};

use crate::distinct::BoundedDistinctCounter;
use crate::source::{DataSource, DiscoveredObject, SequentialReader};
use crate::watchdog::ObjectStallWatchdog;

use super::child_spill::{ChildSpillFile, SpilledChildItem};
use super::config::{PipelineError, PipelineShared};
use super::emitter::{
    BatchEmitter, estimate_finding_record_bytes, estimate_plugin_fault_bytes, max_batch_target,
};
use super::finding_builder::{
    STACK_RECORD_FIELDS_CAP, record_scan_output_for_fields, record_scan_output_for_text,
};
pub(crate) use super::finding_builder::{
    build_finding_record, build_finding_record_with_buf, is_utf8_span_leaf,
    is_xml_element_range_locator, update_accum,
};
use super::record_stream::process_record_stream_object;
use super::text_overlap::{
    PendingFlushError, PendingTailState, StreamLocatorMeta, classify_chunk_meta,
    compute_text_overlap_bytes,
};
use super::workers::{CpuTask, PreparedInput};

pub(crate) fn process_cpu_task(
    task: CpuTask,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
) -> Result<(u64, u64), PipelineError> {
    match task {
        CpuTask::Errored {
            object_id,
            uri,
            source_id,
            total_bytes,
            source_fingerprint,
            error_kind,
            message,
        } => {
            let guard = ActiveObjectFinishGuard::new(&shared.telemetry, object_id, total_bytes);
            let mut summary = ObjectScanSummary::new(object_id, uri, ObjectStatus::Errored);
            summary.total_bytes = total_bytes;
            summary.source_id = Some(source_id);
            summary.source_fingerprint = source_fingerprint;
            summary.error_kind = Some(error_kind);
            summary.error_message = Some(message);

            let max_batch = max_batch_target(&shared.governor);
            let emitter = BatchEmitter::new(writer, max_batch);
            let sent_count = emitter.emit_summary(summary, shared.object_telemetry_ref())?;
            guard.finish(ObjectStatus::Errored);
            Ok((1, sent_count))
        }
        CpuTask::Scan {
            object_id,
            object,
            input,
            resume_source,
            cursor_invalid_retried,
        } => process_scan_object(
            object_id,
            object,
            input,
            resume_source.map(|cp| *cp),
            cursor_invalid_retried,
            source,
            shared,
            scratch,
            writer,
        ),
        CpuTask::Stripe(_) => {
            debug_assert!(false, "CpuTask::Stripe must be dispatched by run_cpu_task");
            Ok((0, 0))
        }
    }
}

pub(super) struct ActiveObjectFinishGuard<'a> {
    telemetry: &'a TelemetryTracker,
    object_id: u64,
    total_bytes: u64,
    finished: bool,
}

impl<'a> ActiveObjectFinishGuard<'a> {
    pub(super) const fn new(
        telemetry: &'a TelemetryTracker,
        object_id: u64,
        total_bytes: u64,
    ) -> Self {
        Self {
            telemetry,
            object_id,
            total_bytes,
            finished: false,
        }
    }

    pub(super) fn finish(mut self, status: ObjectStatus) {
        self.finished = true;
        self.telemetry
            .finish_object(self.object_id, status, self.total_bytes);
    }

    pub(super) fn disarm_for_pause(mut self) {
        self.finished = true;
    }
}

impl Drop for ActiveObjectFinishGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.telemetry
                .finish_object(self.object_id, ObjectStatus::Errored, self.total_bytes);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_and_finalize_extract(
    object_id: u64,
    object: DiscoveredObject,
    head: &[u8],
    tail: Option<&[u8]>,
    precomputed_chain: Option<Vec<CandidateMatch>>,
    extract_input: &mut ExtractInput<'_>,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    max_batch: u64,
    allow_midstream_flush: bool,
) -> Result<(u64, u64), PipelineError> {
    let guard = ActiveObjectFinishGuard::new(&shared.telemetry, object_id, object.total_bytes);
    let probe = object.probe_info(head, tail);
    let chain = precomputed_chain.unwrap_or_else(|| shared.registry.escalation_chain(&probe));
    let active_handle = register_active_if_needed(&object, object_id, &chain, shared);
    let watchdog = shared.make_object_watchdog();

    let (route_res, mut state) = run_extract_phase(
        object_id,
        &object,
        &probe,
        &chain,
        extract_input,
        active_handle,
        watchdog.as_ref(),
        shared,
        scratch,
        writer,
        max_batch,
        allow_midstream_flush,
    );

    finalize_extract_object(
        object_id,
        object,
        route_res,
        &mut state,
        watchdog.as_ref(),
        shared,
        writer,
        max_batch,
        guard,
    )
}

#[allow(clippy::too_many_arguments)]
fn process_scan_object(
    object_id: u64,
    object: DiscoveredObject,
    input: PreparedInput,
    resume_source: Option<SourceCheckpoint>,
    cursor_invalid_retried: bool,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
) -> Result<(u64, u64), PipelineError> {
    let max_batch = max_batch_target(&shared.governor);
    match input {
        PreparedInput::Slab {
            buffer,
            len,
            io_lease,
            chain,
        } => {
            let bytes = &buffer.as_slice()[..len];
            let head = &bytes[..bytes.len().min(PROBE_HEAD_MAX_BYTES)];
            let tail = (bytes.len() > PROBE_HEAD_MAX_BYTES).then(|| {
                let start = bytes.len().saturating_sub(PROBE_HEAD_MAX_BYTES);
                &bytes[start..]
            });
            let probe = object.probe_info(head, tail);
            let active_handle = register_active_if_needed(&object, object_id, &chain, shared);
            let watchdog = shared.make_object_watchdog();
            let mut extract_input = ExtractInput::from_slice(bytes);
            let guard =
                ActiveObjectFinishGuard::new(&shared.telemetry, object_id, object.total_bytes);

            let (route_res, mut state) = run_extract_phase(
                object_id,
                &object,
                &probe,
                &chain,
                &mut extract_input,
                active_handle,
                watchdog.as_ref(),
                shared,
                scratch,
                writer,
                max_batch,
                false, // CRITICAL: never acquire Pool D while SlabBuffer (Pool B) is alive!
            );

            // CRITICAL DEADLOCK RULE: drop Pool B SlabBuffer BEFORE any Pool D emit_batch!
            drop(buffer);
            drop(io_lease);

            finalize_extract_object(
                object_id,
                object,
                route_res,
                &mut state,
                watchdog.as_ref(),
                shared,
                writer,
                max_batch,
                guard,
            )
        }
        PreparedInput::RandomAccess {
            source,
            head,
            tail,
            chain,
        } => {
            let mut extract_input = ExtractInput::from_random_access(source);
            run_and_finalize_extract(
                object_id,
                object,
                &head,
                tail.as_deref(),
                Some(chain),
                &mut extract_input,
                shared,
                scratch,
                writer,
                max_batch,
                true,
            )
        }
        PreparedInput::Sequential { mut reader } => {
            let head = reader.head().to_vec();
            let known_len = reader.known_len();
            let mut extract_input = ExtractInput::from_sequential(&mut reader, known_len);
            run_and_finalize_extract(
                object_id,
                object,
                &head,
                None,
                None,
                &mut extract_input,
                shared,
                scratch,
                writer,
                max_batch,
                true,
            )
        }
        PreparedInput::RecordStream { reader } => process_record_stream_object(
            object_id,
            object,
            reader,
            resume_source,
            cursor_invalid_retried,
            source,
            shared,
            scratch,
            writer,
            max_batch,
        ),
    }
}

fn register_active_if_needed(
    object: &DiscoveredObject,
    object_id: u64,
    chain: &[CandidateMatch],
    shared: &PipelineShared<'_>,
) -> Option<ActiveObjectHandle> {
    let is_container = chain.first().is_some_and(|c| c.capabilities.is_container);

    if object.total_bytes == 0
        || object.total_bytes >= shared.config.active_telemetry_threshold_bytes
        || is_container
    {
        Some(shared.telemetry.start_active_object_handle(
            object_id,
            &object.uri,
            object.total_bytes,
            0,
        ))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn run_extract_phase(
    object_id: u64,
    object: &DiscoveredObject,
    probe: &ProbeInfo<'_>,
    chain: &[CandidateMatch],
    extract_input: &mut ExtractInput<'_>,
    active_handle: Option<ActiveObjectHandle>,
    watchdog: Option<&ObjectStallWatchdog>,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    max_batch: u64,
    allow_midstream_flush: bool,
) -> (
    Result<ExtractRouteOutcome, ExtractError>,
    ObjectExtractState,
) {
    let stop_cb = || {
        shared.is_cancelling()
            || shared.is_pausing()
            || watchdog.is_some_and(ObjectStallWatchdog::is_stalled)
    };
    let mut ctx = ExtractContext::new(Arc::clone(&shared.governor))
        .with_read_plan(shared.config.read_plan)
        .with_container_limits(shared.config.anti_bomb_limits)
        .with_cpu_thread_limiter(Arc::clone(&shared.cpu_thread_limiter))
        .with_max_cpu_threads(shared.extractor_cpu_threads)
        .with_cancel_callback(&stop_cb);
    if let Some(ext) = probe.effective_extension().or(object.extension.as_deref()) {
        ctx = ctx.with_extension(ext);
    }
    if let Some(mime) = probe.mime_hint.or(object.mime_hint.as_deref()) {
        ctx = ctx.with_mime_hint(mime);
    }
    if let Some(handle) = active_handle.clone() {
        ctx = ctx.with_active_handle(handle);
    }

    let mut sink = PipelineExtractSink {
        object_id,
        source_uri: &object.uri,
        shared,
        scratch,
        active_handle,
        watchdog,
        emitter: BatchEmitter::new(writer, max_batch),
        allow_midstream_flush,
        stats: ObjectScanAccum::default(),
        root_pending_tail: PendingTailState::default(),
        child_frames: Vec::new(),
        norm_buf: String::new(),
        fatal_sink_error: None,
        fatal_detect_error: None,
        deferred_object_error: None,
    };

    let noop = NoopAttemptObserver;
    let observer = shared.config.attempt_observer_ref().unwrap_or(&noop);
    let mut route_res = shared.registry.extract_recursive_with_chain(
        probe,
        chain,
        extract_input,
        &ctx,
        &mut sink,
        observer,
    );
    if let Some(kind) = sink.deferred_object_error {
        sink.clear_all_pending_tails();
        if matches!(route_res, Ok(ExtractRouteOutcome::Completed { .. })) {
            route_res = Err(ExtractError::Aborted(kind));
        }
    } else if matches!(route_res, Ok(ExtractRouteOutcome::Completed { .. }))
        && sink.fatal_sink_error.is_none()
        && sink.fatal_detect_error.is_none()
    {
        if let Err(err) = sink.flush_root_pending_tail() {
            route_res = Err(err);
        }
    } else {
        sink.clear_all_pending_tails();
    }

    let state = ObjectExtractState {
        pending_findings: std::mem::take(&mut sink.emitter.pending_findings),
        pending_faults: std::mem::take(&mut sink.emitter.pending_faults),
        findings_emitted: sink.emitter.findings_emitted,
        stats: sink.stats,
        fatal_sink_error: sink.fatal_sink_error,
        fatal_detect_error: sink.fatal_detect_error,
    };

    (route_res, state)
}

pub(crate) fn build_errored_summary(
    object_id: u64,
    object: DiscoveredObject,
    accum: &ObjectScanAccum,
    error_kind: ErrorKind,
    error_message: String,
) -> ObjectScanSummary {
    let mut summary = ObjectScanSummary::new(object_id, object.uri, ObjectStatus::Errored);
    summary.total_bytes = object.total_bytes;
    summary.scanned_bytes = accum.scanned_bytes;
    summary.detector_ids = accum.detector_ids.iter().copied().collect();
    summary.distinct_value_count = accum.distinct_hmacs.count().min(accum.occurrence_count);
    summary.occurrence_count = accum.occurrence_count;
    summary.source_id = Some(object.source_id);
    summary.max_severity = accum.max_severity;
    summary.object_flags = accum.object_flags(false);
    summary.source_fingerprint = object.source_fingerprint;
    summary.error_kind = Some(error_kind);
    summary.error_message = Some(error_message);
    summary
}

pub(crate) fn build_completed_summary(
    object_id: u64,
    object: DiscoveredObject,
    accum: &ObjectScanAccum,
    format: String,
    estimated: bool,
    encoding: Option<String>,
) -> (ObjectStatus, ObjectScanSummary) {
    let final_status = if accum.occurrence_count > 0 {
        ObjectStatus::Affected
    } else {
        ObjectStatus::Clean
    };
    let mut summary = ObjectScanSummary::new(object_id, object.uri, final_status);
    summary.total_bytes = object.total_bytes;
    summary.scanned_bytes = accum.scanned_bytes;
    summary.detector_ids = accum.detector_ids.iter().copied().collect();
    summary.distinct_value_count = accum.distinct_hmacs.count().min(accum.occurrence_count);
    summary.occurrence_count = accum.occurrence_count;
    summary.format = Some(format);
    summary.source_id = Some(object.source_id);
    summary.max_severity = accum.max_severity;
    summary.object_flags = accum.object_flags(estimated);
    summary.source_fingerprint = object.source_fingerprint;
    summary.encoding = encoding;
    summary.estimated = estimated;
    (final_status, summary)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_errored_object(
    object_id: u64,
    object: DiscoveredObject,
    accum: &ObjectScanAccum,
    error_kind: ErrorKind,
    error_message: String,
    emitter: BatchEmitter<'_>,
    guard: ActiveObjectFinishGuard<'_>,
    shared: &PipelineShared<'_>,
) -> Result<(u64, u64), PipelineError> {
    let summary = build_errored_summary(object_id, object, accum, error_kind, error_message);
    let sent_count = emitter.emit_summary(summary, shared.object_telemetry_ref())?;
    guard.finish(ObjectStatus::Errored);
    Ok((1, sent_count))
}

pub(super) fn emit_stall_errored_object(
    object_id: u64,
    object: DiscoveredObject,
    accum: &ObjectScanAccum,
    emitter: BatchEmitter<'_>,
    guard: ActiveObjectFinishGuard<'_>,
    shared: &PipelineShared<'_>,
) -> Result<(u64, u64), PipelineError> {
    let msg = format!("object {} stalled without progress", object.uri);
    emit_errored_object(
        object_id,
        object,
        accum,
        ErrorKind::StallTimeout,
        msg,
        emitter,
        guard,
        shared,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_extract_object(
    object_id: u64,
    object: DiscoveredObject,
    route_res: Result<ExtractRouteOutcome, ExtractError>,
    state: &mut ObjectExtractState,
    watchdog: Option<&ObjectStallWatchdog>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
    max_batch: u64,
    guard: ActiveObjectFinishGuard<'_>,
) -> Result<(u64, u64), PipelineError> {
    if let Some(sink_err) = state.fatal_sink_error.take() {
        return Err(PipelineError::Sink(sink_err));
    }
    if let Some(detect_err) = state.fatal_detect_error.take() {
        return Err(PipelineError::Detect(detect_err));
    }

    let mut emitter = BatchEmitter {
        writer,
        max_batch_bytes: max_batch,
        pending_findings: std::mem::take(&mut state.pending_findings),
        pending_bytes: 0,
        pending_faults: std::mem::take(&mut state.pending_faults),
        findings_emitted: state.findings_emitted,
    };
    emitter.recompute_pending_bytes();

    match route_res {
        Ok(ExtractRouteOutcome::Completed {
            format,
            estimated,
            encoding,
            ..
        }) => {
            let (final_status, summary) = build_completed_summary(
                object_id,
                object,
                &state.stats,
                format,
                estimated,
                encoding,
            );
            let sent_count = emitter.emit_summary(summary, shared.object_telemetry_ref())?;
            guard.finish(final_status);
            Ok((1, sent_count))
        }
        Ok(ExtractRouteOutcome::Skipped(skip_reason)) => {
            emitter.clear_pending();

            let mut summary = ObjectScanSummary::new(object_id, object.uri, ObjectStatus::Skipped);
            summary.total_bytes = object.total_bytes;
            summary.scanned_bytes = state.stats.scanned_bytes;
            summary.source_id = Some(object.source_id);
            summary.source_fingerprint = object.source_fingerprint;
            summary.skip_reason = Some(skip_reason);

            let sent_count = emitter.emit_summary(summary, shared.object_telemetry_ref())?;
            guard.finish(ObjectStatus::Skipped);
            Ok((1, sent_count))
        }
        Err(ExtractError::Cancelled) if shared.is_pausing() && !shared.is_cancelling() => {
            emitter.clear_pending();
            shared.sink.discard_staged_object(object_id)?;
            guard.disarm_for_pause();
            Ok((0, 0))
        }
        Err(ExtractError::Cancelled)
            if !shared.is_cancelling() && watchdog.is_some_and(ObjectStallWatchdog::is_stalled) =>
        {
            emit_stall_errored_object(object_id, object, &state.stats, emitter, guard, shared)
        }
        Err(ExtractError::Cancelled) => Err(PipelineError::Cancelled),
        Err(ExtractError::Sink(sink_err)) => Err(PipelineError::Sink(sink_err)),
        Err(err) => {
            let error_kind = err.to_error_kind().unwrap_or(ErrorKind::Io);
            emit_errored_object(
                object_id,
                object,
                &state.stats,
                error_kind,
                err.to_string(),
                emitter,
                guard,
                shared,
            )
        }
    }
}

#[derive(Default)]
pub(crate) struct ObjectScanAccum {
    pub(crate) scanned_bytes: u64,
    pub(crate) occurrence_count: u64,
    pub(crate) detector_ids: BTreeSet<DetectorId>,
    pub(crate) distinct_hmacs: BoundedDistinctCounter,
    pub(crate) max_severity: Option<Severity>,
    pub(crate) has_unverified_findings: bool,
    pub(crate) extracted_flags: ObjectFlags,
}

impl ObjectScanAccum {
    pub(super) fn reset(&mut self) {
        self.scanned_bytes = 0;
        self.occurrence_count = 0;
        self.detector_ids.clear();
        self.distinct_hmacs.clear();
        self.max_severity = None;
        self.has_unverified_findings = false;
        self.extracted_flags = ObjectFlags::EMPTY;
    }

    pub(crate) fn record_finding(
        &mut self,
        detector_id: DetectorId,
        value_hmac: Hmac256,
        severity: Severity,
        flags: FindingFlags,
    ) {
        self.occurrence_count = self.occurrence_count.saturating_add(1);
        self.detector_ids.insert(detector_id);
        self.distinct_hmacs.insert(value_hmac);
        self.max_severity = Some(
            self.max_severity
                .map_or(severity, |prev| prev.max(severity)),
        );
        if flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR) {
            self.has_unverified_findings = true;
        }
    }

    pub(crate) fn object_flags(&self, estimated: bool) -> ObjectFlags {
        let mut flags = self.extracted_flags;
        if estimated {
            flags.insert(ObjectFlags::FAST_SCANNED);
        }
        if self.has_unverified_findings {
            flags.insert(ObjectFlags::HAS_UNVERIFIED_FINDINGS);
        }
        flags
    }
}

struct ObjectExtractState {
    pending_findings: Vec<FindingRecord>,
    pending_faults: Vec<PluginFaultSummary>,
    findings_emitted: u64,
    stats: ObjectScanAccum,
    fatal_sink_error: Option<SinkError>,
    fatal_detect_error: Option<DetectError>,
}

pub(crate) struct ChildAttemptStorage {
    max_in_memory_bytes: u64,
    pub(super) pending_findings: Vec<FindingRecord>,
    pending_faults: Vec<PluginFaultSummary>,
    pub(super) pending_bytes: u64,
    pub(super) spill: Option<ChildSpillFile>,
    scanned_bytes: u64,
    preliminary_hits: u64,
}

impl ChildAttemptStorage {
    fn new(max_in_memory_bytes: u64) -> Self {
        Self {
            max_in_memory_bytes: max_in_memory_bytes.max(1),
            pending_findings: Vec::new(),
            pending_faults: Vec::new(),
            pending_bytes: 0,
            spill: None,
            scanned_bytes: 0,
            preliminary_hits: 0,
        }
    }

    fn ensure_spill(&mut self) -> Result<&mut ChildSpillFile, SinkError> {
        if self.spill.is_none() {
            let file = ChildSpillFile::create().map_err(|err| SinkError::Io(err.to_string()))?;
            self.spill = Some(file);
        }
        Ok(self.spill.as_mut().expect("spill file created above"))
    }

    fn spill_in_memory(&mut self) -> Result<(), SinkError> {
        if self.pending_faults.is_empty() && self.pending_findings.is_empty() {
            self.pending_bytes = 0;
            return Ok(());
        }
        let faults = std::mem::take(&mut self.pending_faults);
        let findings = std::mem::take(&mut self.pending_findings);
        self.pending_bytes = 0;

        let spill = self.ensure_spill()?;
        for fault in &faults {
            spill
                .write_fault(fault)
                .map_err(|err| SinkError::Io(err.to_string()))?;
        }
        for record in &findings {
            spill
                .write_finding(record)
                .map_err(|err| SinkError::Io(err.to_string()))?;
        }
        Ok(())
    }

    fn push_fault(&mut self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        let item_bytes = estimate_plugin_fault_bytes(&fault);
        if (!self.pending_findings.is_empty() || !self.pending_faults.is_empty())
            && self.pending_bytes.saturating_add(item_bytes) > self.max_in_memory_bytes
        {
            self.spill_in_memory()?;
        }
        if item_bytes > self.max_in_memory_bytes {
            self.ensure_spill()?
                .write_fault(&fault)
                .map_err(|err| SinkError::Io(err.to_string()))?;
        } else {
            self.pending_bytes = self.pending_bytes.saturating_add(item_bytes);
            self.pending_faults.push(fault);
        }
        Ok(())
    }

    fn push_finding(&mut self, record: FindingRecord) -> Result<(), SinkError> {
        let item_bytes = estimate_finding_record_bytes(&record);
        if (!self.pending_findings.is_empty() || !self.pending_faults.is_empty())
            && self.pending_bytes.saturating_add(item_bytes) > self.max_in_memory_bytes
        {
            self.spill_in_memory()?;
        }
        if item_bytes > self.max_in_memory_bytes {
            self.ensure_spill()?
                .write_finding(&record)
                .map_err(|err| SinkError::Io(err.to_string()))?;
        } else {
            self.pending_bytes = self.pending_bytes.saturating_add(item_bytes);
            self.pending_findings.push(record);
        }
        Ok(())
    }

    pub(super) fn drain_into<F>(mut self, mut on_item: F) -> Result<(), SinkError>
    where
        F: FnMut(SpilledChildItem) -> Result<(), SinkError>,
    {
        if let Some(spill) = self.spill.take() {
            enum DrainErr {
                Io(std::io::Error),
                Sink(SinkError),
            }
            impl From<std::io::Error> for DrainErr {
                fn from(err: std::io::Error) -> Self {
                    Self::Io(err)
                }
            }
            spill
                .drain(|item| on_item(item).map_err(DrainErr::Sink))
                .map_err(|err| match err {
                    DrainErr::Io(io_err) => SinkError::Io(io_err.to_string()),
                    DrainErr::Sink(sink_err) => sink_err,
                })?;
        }
        self.pending_bytes = 0;
        for fault in self.pending_faults {
            on_item(SpilledChildItem::Fault(fault))?;
        }
        for record in self.pending_findings {
            on_item(SpilledChildItem::Finding(record))?;
        }
        Ok(())
    }
}

pub(super) struct ChildAttemptFrame {
    pub(super) storage: ChildAttemptStorage,
    pub(super) pending_tail: PendingTailState,
}

impl ChildAttemptFrame {
    pub(super) fn new(max_in_memory_bytes: u64) -> Self {
        Self {
            storage: ChildAttemptStorage::new(max_in_memory_bytes),
            pending_tail: PendingTailState::default(),
        }
    }

    pub(super) fn push_fault(&mut self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        self.storage.push_fault(fault)
    }

    pub(super) fn push_finding(&mut self, record: FindingRecord) -> Result<(), SinkError> {
        self.storage.push_finding(record)
    }
}

pub(crate) enum FindingsStageTarget<'a, 'b> {
    Root {
        active_handle: Option<&'a ActiveObjectHandle>,
        stats: &'a mut ObjectScanAccum,
        emitter: &'a mut BatchEmitter<'b>,
        flush_when_full: bool,
    },
    Child(&'a mut ChildAttemptStorage),
}

impl FindingsStageTarget<'_, '_> {
    pub(crate) fn push_faults(&mut self, faults: Vec<PluginFaultSummary>) -> Result<(), SinkError> {
        match self {
            Self::Root { emitter, .. } => {
                emitter.push_faults(faults);
                Ok(())
            }
            Self::Child(storage) => {
                for fault in faults {
                    storage.push_fault(fault)?;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn add_preliminary_hits(&mut self, hits: u64) {
        if hits == 0 {
            return;
        }
        match self {
            Self::Root {
                active_handle: Some(handle),
                ..
            } => handle.add_preliminary_hits(hits),
            Self::Root {
                active_handle: None,
                ..
            } => {}
            Self::Child(storage) => {
                storage.preliminary_hits = storage.preliminary_hits.saturating_add(hits);
            }
        }
    }

    pub(crate) fn push_finding(&mut self, record: FindingRecord) -> Result<(), SinkError> {
        match self {
            Self::Root {
                stats,
                emitter,
                flush_when_full,
                ..
            } => {
                let (detector_id, value_hmac, severity, flags) = (
                    record.detector_id,
                    record.value_hmac,
                    record.severity,
                    record.flags,
                );
                emitter.push_finding(record, *flush_when_full)?;
                stats.record_finding(detector_id, value_hmac, severity, flags);
                Ok(())
            }
            Self::Child(storage) => storage.push_finding(record),
        }
    }
}

pub(super) struct PipelineExtractSink<'a, 'b> {
    pub(super) object_id: u64,
    pub(super) source_uri: &'a str,
    pub(super) shared: &'a PipelineShared<'a>,
    pub(super) scratch: &'a mut DetectionScratch,
    pub(super) active_handle: Option<ActiveObjectHandle>,
    pub(super) watchdog: Option<&'a ObjectStallWatchdog>,
    pub(super) emitter: BatchEmitter<'b>,
    pub(super) allow_midstream_flush: bool,
    pub(super) stats: ObjectScanAccum,
    pub(super) root_pending_tail: PendingTailState,
    pub(super) child_frames: Vec<ChildAttemptFrame>,
    pub(super) norm_buf: String,
    pub(super) fatal_sink_error: Option<SinkError>,
    pub(super) fatal_detect_error: Option<DetectError>,
    pub(super) deferred_object_error: Option<ErrorKind>,
}

impl<'b> PipelineExtractSink<'_, 'b> {
    fn check_ready_for_event(&self) -> Result<(), ExtractError> {
        if let Some(err) = &self.fatal_sink_error {
            return Err(ExtractError::Sink(err.clone()));
        }
        if let Some(kind) = self.deferred_object_error {
            return Err(ExtractError::Aborted(kind));
        }
        if let Some(err) = &self.fatal_detect_error {
            let kind = match err {
                DetectError::PlanMismatch { .. } => ErrorKind::PluginError,
                _ => ErrorKind::QuotaExceeded,
            };
            return Err(ExtractError::Aborted(kind));
        }
        if self.shared.is_cancelling() || self.shared.is_pausing() {
            return Err(ExtractError::Cancelled);
        }
        if self.watchdog.is_some_and(ObjectStallWatchdog::is_stalled) {
            return Err(ExtractError::Aborted(ErrorKind::StallTimeout));
        }
        Ok(())
    }

    fn stage_target<'s>(&'s mut self) -> FindingsStageTarget<'s, 'b> {
        if let Some(frame) = self.child_frames.last_mut() {
            FindingsStageTarget::Child(&mut frame.storage)
        } else {
            FindingsStageTarget::Root {
                active_handle: self.active_handle.as_ref(),
                stats: &mut self.stats,
                emitter: &mut self.emitter,
                flush_when_full: self.allow_midstream_flush,
            }
        }
    }

    fn clear_all_pending_tails(&mut self) {
        self.root_pending_tail.clear();
        for frame in &mut self.child_frames {
            frame.pending_tail.clear();
        }
    }

    fn map_pending_flush_error(&mut self, err: PendingFlushError) -> ExtractError {
        match err {
            PendingFlushError::FatalDetect(detect_err) => {
                self.fatal_detect_error = Some(detect_err);
                ExtractError::Aborted(ErrorKind::PluginError)
            }
            PendingFlushError::QuotaDetect => ExtractError::Aborted(ErrorKind::QuotaExceeded),
            PendingFlushError::Sink(sink_err) => {
                self.fatal_sink_error = Some(sink_err.clone());
                ExtractError::Sink(sink_err)
            }
        }
    }

    fn flush_active_pending_tail(&mut self) -> Result<(), ExtractError> {
        let object_id = self.object_id;
        let source_uri = self.source_uri;
        let shared = self.shared;
        let scratch = &mut *self.scratch;
        let res = if let Some(frame) = self.child_frames.last_mut() {
            let mut target = FindingsStageTarget::Child(&mut frame.storage);
            frame
                .pending_tail
                .flush(object_id, source_uri, shared, scratch, &mut target)
        } else {
            let mut target = FindingsStageTarget::Root {
                active_handle: self.active_handle.as_ref(),
                stats: &mut self.stats,
                emitter: &mut self.emitter,
                flush_when_full: self.allow_midstream_flush,
            };
            self.root_pending_tail
                .flush(object_id, source_uri, shared, scratch, &mut target)
        };
        res.map_err(|err| self.map_pending_flush_error(err))
    }

    fn flush_root_pending_tail(&mut self) -> Result<(), ExtractError> {
        if self.shared.is_cancelling() || self.shared.is_pausing() {
            self.root_pending_tail.clear();
            return Err(ExtractError::Cancelled);
        }
        if self.watchdog.is_some_and(ObjectStallWatchdog::is_stalled) {
            self.root_pending_tail.clear();
            return Err(ExtractError::Aborted(ErrorKind::StallTimeout));
        }
        let object_id = self.object_id;
        let source_uri = self.source_uri;
        let shared = self.shared;
        let scratch = &mut *self.scratch;
        let mut target = FindingsStageTarget::Root {
            active_handle: self.active_handle.as_ref(),
            stats: &mut self.stats,
            emitter: &mut self.emitter,
            flush_when_full: self.allow_midstream_flush,
        };
        self.root_pending_tail
            .flush(object_id, source_uri, shared, scratch, &mut target)
            .map_err(|err| self.map_pending_flush_error(err))
    }

    fn handle_text_chunk(
        &mut self,
        text: &str,
        locator_segments: &[LocatorSegment],
        base_offset: Option<u64>,
        offset_map: Option<&OffsetMap>,
    ) -> Result<(), ExtractError> {
        if text.is_empty() {
            return Ok(());
        }
        if let Some(wd) = self.watchdog {
            wd.touch();
        }
        let curr_meta = classify_chunk_meta(text.len(), locator_segments, base_offset, offset_map);
        if matches!(curr_meta, StreamLocatorMeta::Isolated) {
            self.flush_active_pending_tail()?;
            let output = match scan_text_with_analyzers(
                &self.shared.plan,
                self.scratch,
                text,
                self.shared.config.scan_profile,
                self.shared.config.custom_validator_ref(),
                &self.shared.config.analyzer_backends,
            ) {
                Ok(out) => out,
                Err(err @ DetectError::PlanMismatch { .. }) => {
                    self.fatal_detect_error = Some(err);
                    return Err(ExtractError::Aborted(ErrorKind::PluginError));
                }
                Err(_err) => {
                    return Err(ExtractError::Aborted(ErrorKind::QuotaExceeded));
                }
            };
            let object_id = self.object_id;
            let source_uri = self.source_uri;
            let shared = self.shared;
            let mut norm_buf = std::mem::take(&mut self.norm_buf);
            let res = {
                let mut target = self.stage_target();
                record_scan_output_for_text(
                    object_id,
                    source_uri,
                    text,
                    locator_segments,
                    base_offset,
                    offset_map,
                    output,
                    shared,
                    &mut target,
                    &mut norm_buf,
                )
            };
            self.norm_buf = norm_buf;
            if let Err(err) = res {
                self.fatal_sink_error = Some(err.clone());
                return Err(ExtractError::Sink(err));
            }
            return Ok(());
        }

        let overlap_bytes = compute_text_overlap_bytes(self.shared);
        let object_id = self.object_id;
        let source_uri = self.source_uri;
        let shared = self.shared;
        let scratch = &mut *self.scratch;
        let res = if let Some(frame) = self.child_frames.last_mut() {
            let mut target = FindingsStageTarget::Child(&mut frame.storage);
            frame.pending_tail.push_and_maybe_scan(
                object_id,
                source_uri,
                text,
                curr_meta,
                base_offset,
                overlap_bytes,
                shared,
                scratch,
                &mut target,
            )
        } else {
            let mut target = FindingsStageTarget::Root {
                active_handle: self.active_handle.as_ref(),
                stats: &mut self.stats,
                emitter: &mut self.emitter,
                flush_when_full: self.allow_midstream_flush,
            };
            self.root_pending_tail.push_and_maybe_scan(
                object_id,
                source_uri,
                text,
                curr_meta,
                base_offset,
                overlap_bytes,
                shared,
                scratch,
                &mut target,
            )
        };
        res.map_err(|err| self.map_pending_flush_error(err))
    }

    fn handle_record_batch(&mut self, fields: &[OwnedRecordField]) -> Result<(), ExtractError> {
        self.flush_active_pending_tail()?;
        if fields.is_empty() {
            return Ok(());
        }
        if let Some(wd) = self.watchdog {
            wd.touch();
        }
        let mut stack_fields = [RecordField::new("", ""); STACK_RECORD_FIELDS_CAP];
        let heap_fields: Vec<RecordField<'_>>;
        let detect_fields: &[RecordField<'_>] = if fields.len() <= STACK_RECORD_FIELDS_CAP {
            for (dst, src) in stack_fields.iter_mut().zip(fields.iter()) {
                *dst = src.as_detect_field();
            }
            &stack_fields[..fields.len()]
        } else {
            heap_fields = fields
                .iter()
                .map(OwnedRecordField::as_detect_field)
                .collect();
            &heap_fields
        };
        let output = match scan_record_with_analyzers(
            &self.shared.plan,
            self.scratch,
            detect_fields,
            self.shared.config.scan_profile,
            self.shared.config.custom_validator_ref(),
            &self.shared.config.analyzer_backends,
        ) {
            Ok(out) => out,
            Err(err @ DetectError::PlanMismatch { .. }) => {
                self.fatal_detect_error = Some(err);
                return Err(ExtractError::Aborted(ErrorKind::PluginError));
            }
            Err(_) => {
                return Err(ExtractError::Aborted(ErrorKind::QuotaExceeded));
            }
        };
        let object_id = self.object_id;
        let source_uri = self.source_uri;
        let shared = self.shared;
        let mut norm_buf = std::mem::take(&mut self.norm_buf);
        let res = {
            let mut target = self.stage_target();
            record_scan_output_for_fields(
                object_id,
                source_uri,
                fields,
                output,
                shared,
                &mut target,
                &mut norm_buf,
            )
        };
        self.norm_buf = norm_buf;
        if let Err(err) = res {
            self.fatal_sink_error = Some(err.clone());
            return Err(ExtractError::Sink(err));
        }
        Ok(())
    }
}

impl ExtractSink for PipelineExtractSink<'_, '_> {
    fn on_record_batch_slice(&mut self, fields: &[OwnedRecordField]) -> Result<(), ExtractError> {
        self.check_ready_for_event()?;
        self.handle_record_batch(fields)
    }

    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        self.check_ready_for_event()?;
        match event {
            ExtractEvent::Progress {
                scanned_bytes_delta,
                ..
            } => {
                if let Some(frame) = self.child_frames.last_mut() {
                    frame.storage.scanned_bytes = frame
                        .storage
                        .scanned_bytes
                        .saturating_add(scanned_bytes_delta);
                } else {
                    self.stats.scanned_bytes =
                        self.stats.scanned_bytes.saturating_add(scanned_bytes_delta);
                }
                if let Some(wd) = self.watchdog {
                    wd.touch();
                }
                Ok(())
            }
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                offset_map,
                ..
            } => self.handle_text_chunk(
                text.as_ref(),
                &locator_segments,
                base_offset,
                offset_map.as_ref(),
            ),
            ExtractEvent::RecordBatch { fields } => self.handle_record_batch(&fields),
            ExtractEvent::ChildStream { .. } => self.flush_active_pending_tail(),
        }
    }

    fn on_object_flags(&mut self, flags: ObjectFlags) -> Result<(), ExtractError> {
        self.check_ready_for_event()?;
        if self.child_frames.is_empty() {
            self.stats.extracted_flags.insert(flags);
        }
        Ok(())
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.root_pending_tail.clear();
        self.child_frames.clear();
        self.deferred_object_error = None;
        self.emitter.clear_pending();
        self.emitter.findings_emitted = 0;
        self.stats.reset();
        if let Err(err) = self.shared.sink.discard_staged_object(self.object_id) {
            self.fatal_sink_error = Some(err.clone());
            return Err(ExtractError::Sink(err));
        }
        Ok(())
    }

    fn begin_child_attempt(&mut self) {
        if self.fatal_sink_error.is_none()
            && self.fatal_detect_error.is_none()
            && self.deferred_object_error.is_none()
            && !self.shared.is_cancelling()
            && !self.shared.is_pausing()
            && let Err(err) = self.flush_active_pending_tail()
            && self.fatal_sink_error.is_none()
            && self.fatal_detect_error.is_none()
        {
            let kind = err.to_error_kind().unwrap_or(ErrorKind::QuotaExceeded);
            self.deferred_object_error = Some(kind);
        }
        self.child_frames
            .push(ChildAttemptFrame::new(self.emitter.max_batch_bytes));
    }

    fn rollback_child_attempt(&mut self) {
        self.child_frames.pop();
    }

    fn commit_child_attempt(&mut self) {
        let Some(mut frame) = self.child_frames.pop() else {
            return;
        };
        if self.fatal_sink_error.is_some()
            || self.fatal_detect_error.is_some()
            || self.deferred_object_error.is_some()
        {
            return;
        }
        let mut target = FindingsStageTarget::Child(&mut frame.storage);
        if let Err(err) = frame.pending_tail.flush(
            self.object_id,
            self.source_uri,
            self.shared,
            self.scratch,
            &mut target,
        ) {
            match err {
                PendingFlushError::FatalDetect(detect_err) => {
                    self.fatal_detect_error = Some(detect_err);
                }
                PendingFlushError::QuotaDetect => {
                    self.deferred_object_error = Some(ErrorKind::QuotaExceeded);
                }
                PendingFlushError::Sink(sink_err) => {
                    self.fatal_sink_error = Some(sink_err);
                }
            }
            return;
        }
        let storage = frame.storage;
        if let Some(parent) = self.child_frames.last_mut() {
            parent.storage.scanned_bytes = parent
                .storage
                .scanned_bytes
                .saturating_add(storage.scanned_bytes);
            parent.storage.preliminary_hits = parent
                .storage
                .preliminary_hits
                .saturating_add(storage.preliminary_hits);
            if let Err(err) = storage.drain_into(|item| match item {
                SpilledChildItem::Fault(fault) => parent.push_fault(fault),
                SpilledChildItem::Finding(record) => parent.push_finding(record),
            }) {
                self.fatal_sink_error = Some(err);
            }
            return;
        }
        self.stats.scanned_bytes = self
            .stats
            .scanned_bytes
            .saturating_add(storage.scanned_bytes);
        if storage.preliminary_hits > 0
            && let Some(handle) = &self.active_handle
        {
            handle.add_preliminary_hits(storage.preliminary_hits);
        }
        let allow_midstream = self.allow_midstream_flush;
        let stats = &mut self.stats;
        let emitter = &mut self.emitter;
        if let Err(err) = storage.drain_into(|item| match item {
            SpilledChildItem::Fault(fault) => {
                emitter.push_faults(vec![fault]);
                Ok(())
            }
            SpilledChildItem::Finding(record) => {
                let (detector_id, value_hmac, severity, flags) = (
                    record.detector_id,
                    record.value_hmac,
                    record.severity,
                    record.flags,
                );
                emitter.push_finding(record, allow_midstream)?;
                stats.record_finding(detector_id, value_hmac, severity, flags);
                Ok(())
            }
        }) {
            self.fatal_sink_error = Some(err);
        }
    }
}

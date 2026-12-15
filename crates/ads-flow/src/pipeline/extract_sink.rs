//! Extraction-to-detection bridge (`PipelineExtractSink`), `RecordStream` scanner, and `FindingRecord` builder.

use std::collections::BTreeSet;
use std::sync::Arc;

use ads_detect::{
    DetectError, DetectionScratch, Finding, RecordField, ScanOutput, scan_record_with_analyzers,
    scan_text_with_analyzers,
};
use ads_extract::{
    ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractRouteOutcome, ExtractSink,
    NoopAttemptObserver, OffsetMap, OwnedRecordField, PROBE_HEAD_MAX_BYTES, ProbeInfo,
};
use ads_mask::mask_str_with_label;
use ads_sink::{
    ActiveObjectHandle, ErrorKind, FindingRecord, ObjectScanSummary, ObjectStatus, SinkError,
    TelemetryTracker, WorkerResultWriter,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment, MaskedPreview,
    NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, PluginFaultSummary, ReadPlan, Severity,
    compute_value_hmac,
};

use crate::distinct::BoundedDistinctCounter;
use crate::source::{DataSourceError, DiscoveredObject, RecordBatchReader, SequentialReader};
use crate::watchdog::ObjectStallWatchdog;

use super::child_spill::{ChildSpillFile, SpilledChildItem};
use super::config::{ContextStorePolicy, PipelineError, PipelineShared};
use super::context::{
    ContextSpan, ContextSpanIndex, FieldsContextBuffer, build_sanitized_context_with_index,
    mask_config_for_detector,
};
use super::emitter::{
    BatchEmitter, estimate_finding_record_bytes, estimate_plugin_fault_bytes, max_batch_target,
};
use super::workers::{CpuTask, PreparedInput};

pub(crate) fn process_cpu_task(
    task: CpuTask,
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
            let sent_count = emitter.emit_summary(summary)?;
            guard.finish(ObjectStatus::Errored);
            Ok((1, sent_count))
        }
        CpuTask::Scan {
            object_id,
            object,
            input,
        } => process_scan_object(object_id, object, input, shared, scratch, writer),
        CpuTask::Stripe(_) => {
            debug_assert!(false, "CpuTask::Stripe must be dispatched by run_cpu_task");
            Ok((0, 0))
        }
    }
}

struct ActiveObjectFinishGuard<'a> {
    telemetry: &'a TelemetryTracker,
    object_id: u64,
    total_bytes: u64,
    finished: bool,
}

impl<'a> ActiveObjectFinishGuard<'a> {
    const fn new(telemetry: &'a TelemetryTracker, object_id: u64, total_bytes: u64) -> Self {
        Self {
            telemetry,
            object_id,
            total_bytes,
            finished: false,
        }
    }

    fn finish(mut self, status: ObjectStatus) {
        self.finished = true;
        self.telemetry
            .finish_object(self.object_id, status, self.total_bytes);
    }

    fn disarm_for_pause(mut self) {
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
fn run_and_finalize_extract(
    object_id: u64,
    object: DiscoveredObject,
    head: &[u8],
    tail: Option<&[u8]>,
    extract_input: &mut ExtractInput<'_>,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    max_batch: u64,
    allow_midstream_flush: bool,
) -> Result<(u64, u64), PipelineError> {
    let guard = ActiveObjectFinishGuard::new(&shared.telemetry, object_id, object.total_bytes);
    let probe = object.probe_info(head, tail);
    let active_handle = register_active_if_needed(&object, object_id, &probe, shared);
    let watchdog = shared.make_object_watchdog();

    let (route_res, mut state) = run_extract_phase(
        object_id,
        &object,
        &probe,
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

fn process_scan_object(
    object_id: u64,
    object: DiscoveredObject,
    input: PreparedInput,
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
        } => {
            let bytes = &buffer.as_slice()[..len];
            let head = &bytes[..bytes.len().min(PROBE_HEAD_MAX_BYTES)];
            let tail = (bytes.len() > PROBE_HEAD_MAX_BYTES).then(|| {
                let start = bytes.len().saturating_sub(PROBE_HEAD_MAX_BYTES);
                &bytes[start..]
            });
            let probe = object.probe_info(head, tail);
            let active_handle = register_active_if_needed(&object, object_id, &probe, shared);
            let watchdog = shared.make_object_watchdog();
            let mut extract_input = ExtractInput::from_slice(bytes);
            let guard =
                ActiveObjectFinishGuard::new(&shared.telemetry, object_id, object.total_bytes);

            let (route_res, mut state) = run_extract_phase(
                object_id,
                &object,
                &probe,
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
        PreparedInput::RandomAccess { source, head, tail } => {
            let mut extract_input = ExtractInput::from_random_access(source);
            run_and_finalize_extract(
                object_id,
                object,
                &head,
                tail.as_deref(),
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
                &mut extract_input,
                shared,
                scratch,
                writer,
                max_batch,
                true,
            )
        }
        PreparedInput::RecordStream { reader } => process_record_stream_object(
            object_id, object, reader, shared, scratch, writer, max_batch,
        ),
    }
}

fn register_active_if_needed(
    object: &DiscoveredObject,
    object_id: u64,
    probe: &ProbeInfo<'_>,
    shared: &PipelineShared<'_>,
) -> Option<ActiveObjectHandle> {
    let is_container = shared
        .registry
        .escalation_chain(probe)
        .first()
        .is_some_and(|c| c.capabilities.is_container);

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
        child_frames: Vec::new(),
        fatal_sink_error: None,
        fatal_detect_error: None,
    };

    let noop = NoopAttemptObserver;
    let observer = shared.config.attempt_observer_ref().unwrap_or(&noop);
    let route_res = shared.registry.extract_recursive_with_observer(
        probe,
        extract_input,
        &ctx,
        &mut sink,
        observer,
    );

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
    summary.object_flags = if estimated {
        ObjectFlags::FAST_SCANNED
    } else {
        ObjectFlags::EMPTY
    };
    summary.source_fingerprint = object.source_fingerprint;
    summary.encoding = encoding;
    summary.estimated = estimated;
    (final_status, summary)
}

fn emit_errored_object(
    object_id: u64,
    object: DiscoveredObject,
    accum: &ObjectScanAccum,
    error_kind: ErrorKind,
    error_message: String,
    emitter: BatchEmitter<'_>,
    guard: ActiveObjectFinishGuard<'_>,
) -> Result<(u64, u64), PipelineError> {
    let summary = build_errored_summary(object_id, object, accum, error_kind, error_message);
    let sent_count = emitter.emit_summary(summary)?;
    guard.finish(ObjectStatus::Errored);
    Ok((1, sent_count))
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
            let sent_count = emitter.emit_summary(summary)?;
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

            let sent_count = emitter.emit_summary(summary)?;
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
            emit_stall_errored_object(object_id, object, &state.stats, emitter, guard)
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
            )
        }
    }
}

struct RecordStreamState<'a, 'b> {
    object_id: u64,
    shared: &'a PipelineShared<'a>,
    scratch: &'a mut DetectionScratch,
    active_handle: Option<ActiveObjectHandle>,
    emitter: BatchEmitter<'b>,
    accum: ObjectScanAccum,
}

impl RecordStreamState<'_, '_> {
    fn scan_batch(
        &mut self,
        uri: &str,
        batch: &[OwnedRecordField],
        row_count: u64,
    ) -> Result<(), Result<ErrorKind, PipelineError>> {
        let batch_bytes: u64 = batch
            .iter()
            .map(|f| u64::try_from(f.value.len()).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        self.accum.scanned_bytes = self.accum.scanned_bytes.saturating_add(batch_bytes);
        if let Some(handle) = &self.active_handle {
            handle.add_scanned_bytes(batch_bytes);
            handle.set_structural(ads_sink::StructuralUnit::Rows, row_count, None);
        }

        let detect_fields: Vec<RecordField<'_>> = batch
            .iter()
            .map(OwnedRecordField::as_detect_field)
            .collect();
        let output = match scan_record_with_analyzers(
            &self.shared.plan,
            self.scratch,
            &detect_fields,
            self.shared.config.scan_profile,
            self.shared.config.custom_validator_ref(),
            &self.shared.config.analyzer_backends,
        ) {
            Ok(out) => out,
            Err(err @ DetectError::PlanMismatch { .. }) => {
                return Err(Err(PipelineError::Detect(err)));
            }
            Err(_) => return Err(Ok(ErrorKind::QuotaExceeded)),
        };

        let mut target = FindingsStageTarget::Root {
            active_handle: self.active_handle.as_ref(),
            stats: &mut self.accum,
            emitter: &mut self.emitter,
            flush_when_full: true,
        };
        record_scan_output_for_fields(self.object_id, uri, batch, output, self.shared, &mut target)
            .map_err(|err| Err(PipelineError::Sink(err)))
    }
}

fn emit_stall_errored_object(
    object_id: u64,
    object: DiscoveredObject,
    accum: &ObjectScanAccum,
    emitter: BatchEmitter<'_>,
    guard: ActiveObjectFinishGuard<'_>,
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
    )
}

fn fast_scan_byte_cap(read_plan: ReadPlan) -> Option<u64> {
    match read_plan {
        ReadPlan::Full => None,
        ReadPlan::FastScan {
            num_windows,
            window_size,
            ..
        } => Some(
            u64::try_from(num_windows)
                .unwrap_or(u64::MAX)
                .saturating_mul(window_size),
        ),
    }
}

fn record_stream_format(object: &DiscoveredObject) -> String {
    if let Some(mime) = object
        .mime_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return String::from(mime);
    }
    if let Some((scheme, _)) = object.uri.split_once("://") {
        let trimmed = scheme.trim();
        if !trimmed.is_empty() && !trimmed.contains('/') {
            return String::from(trimmed);
        }
    }
    String::from("record_stream")
}

fn finalize_record_stream_completed(
    object_id: u64,
    object: DiscoveredObject,
    state: RecordStreamState<'_, '_>,
    estimated: bool,
    guard: ActiveObjectFinishGuard<'_>,
) -> Result<(u64, u64), PipelineError> {
    let format = record_stream_format(&object);
    let (final_status, summary) =
        build_completed_summary(object_id, object, &state.accum, format, estimated, None);
    let sent_count = state.emitter.emit_summary(summary)?;
    guard.finish(final_status);
    Ok((1, sent_count))
}

#[allow(clippy::too_many_lines)]
fn process_record_stream_object(
    object_id: u64,
    object: DiscoveredObject,
    mut reader: Box<dyn RecordBatchReader>,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    max_batch: u64,
) -> Result<(u64, u64), PipelineError> {
    let guard = ActiveObjectFinishGuard::new(&shared.telemetry, object_id, object.total_bytes);
    let active_handle = (object.total_bytes == 0
        || object.total_bytes >= shared.config.active_telemetry_threshold_bytes)
        .then(|| {
            shared.telemetry.start_active_object_handle(
                object_id,
                &object.uri,
                object.total_bytes,
                0,
            )
        });
    let watchdog = shared.make_object_watchdog();
    let fast_scan_cap = fast_scan_byte_cap(shared.config.read_plan);

    let mut state = RecordStreamState {
        object_id,
        shared,
        scratch,
        active_handle,
        emitter: BatchEmitter::new(writer, max_batch),
        accum: ObjectScanAccum::default(),
    };
    let mut row_count = 0u64;
    let mut estimated = false;

    'outer: loop {
        if shared.is_cancelling() {
            return Err(PipelineError::Cancelled);
        }
        if shared.is_pausing() {
            state.emitter.clear_pending();
            shared.sink.discard_staged_object(object_id)?;
            guard.disarm_for_pause();
            return Ok((0, 0));
        }
        if watchdog
            .as_ref()
            .is_some_and(ObjectStallWatchdog::is_stalled)
        {
            return emit_stall_errored_object(
                object_id,
                object,
                &state.accum,
                state.emitter,
                guard,
            );
        }

        let rows = match reader.next_row_batch() {
            Ok(Some(rows)) => rows,
            Ok(None) => break,
            Err(DataSourceError::Cancelled) if shared.is_pausing() && !shared.is_cancelling() => {
                state.emitter.clear_pending();
                shared.sink.discard_staged_object(object_id)?;
                guard.disarm_for_pause();
                return Ok((0, 0));
            }
            Err(DataSourceError::Cancelled) => return Err(PipelineError::Cancelled),
            Err(err) => {
                let kind = err.to_error_kind().unwrap_or(ErrorKind::Io);
                return emit_errored_object(
                    object_id,
                    object,
                    &state.accum,
                    kind,
                    err.to_string(),
                    state.emitter,
                    guard,
                );
            }
        };

        if watchdog
            .as_ref()
            .is_some_and(ObjectStallWatchdog::is_stalled)
        {
            return emit_stall_errored_object(
                object_id,
                object,
                &state.accum,
                state.emitter,
                guard,
            );
        }

        for row in rows {
            if shared.is_cancelling() {
                return Err(PipelineError::Cancelled);
            }
            if shared.is_pausing() {
                state.emitter.clear_pending();
                shared.sink.discard_staged_object(object_id)?;
                guard.disarm_for_pause();
                return Ok((0, 0));
            }
            if row.is_empty() {
                continue;
            }
            if fast_scan_cap.is_some_and(|cap| state.accum.scanned_bytes >= cap) {
                estimated = true;
                break 'outer;
            }
            if let Some(wd) = &watchdog {
                wd.touch();
            }
            row_count = row_count.saturating_add(1);
            if let Err(err_res) = state.scan_batch(&object.uri, &row, row_count) {
                return match err_res {
                    Ok(kind) => emit_errored_object(
                        object_id,
                        object,
                        &state.accum,
                        kind,
                        String::from("record scan scratch limit exceeded"),
                        state.emitter,
                        guard,
                    ),
                    Err(fatal) => Err(fatal),
                };
            }
            if let Some(wd) = &watchdog {
                if wd.is_stalled() {
                    return emit_stall_errored_object(
                        object_id,
                        object,
                        &state.accum,
                        state.emitter,
                        guard,
                    );
                }
                wd.touch();
            }
        }
    }

    finalize_record_stream_completed(object_id, object, state, estimated, guard)
}

#[derive(Default)]
pub(crate) struct ObjectScanAccum {
    pub(crate) scanned_bytes: u64,
    pub(crate) occurrence_count: u64,
    pub(crate) detector_ids: BTreeSet<DetectorId>,
    pub(crate) distinct_hmacs: BoundedDistinctCounter,
    pub(crate) max_severity: Option<Severity>,
}

impl ObjectScanAccum {
    fn reset(&mut self) {
        self.scanned_bytes = 0;
        self.occurrence_count = 0;
        self.detector_ids.clear();
        self.distinct_hmacs.clear();
        self.max_severity = None;
    }

    pub(crate) fn record_finding(
        &mut self,
        detector_id: DetectorId,
        value_hmac: Hmac256,
        severity: Severity,
    ) {
        self.occurrence_count = self.occurrence_count.saturating_add(1);
        self.detector_ids.insert(detector_id);
        self.distinct_hmacs.insert(value_hmac);
        self.max_severity = Some(
            self.max_severity
                .map_or(severity, |prev| prev.max(severity)),
        );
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

struct ChildAttemptFrame {
    max_in_memory_bytes: u64,
    pending_findings: Vec<FindingRecord>,
    pending_faults: Vec<PluginFaultSummary>,
    pending_bytes: u64,
    spill: Option<ChildSpillFile>,
    scanned_bytes: u64,
    preliminary_hits: u64,
}

impl ChildAttemptFrame {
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

    fn drain_into<F>(mut self, mut on_item: F) -> Result<(), SinkError>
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

enum FindingsStageTarget<'a, 'b> {
    Root {
        active_handle: Option<&'a ActiveObjectHandle>,
        stats: &'a mut ObjectScanAccum,
        emitter: &'a mut BatchEmitter<'b>,
        flush_when_full: bool,
    },
    Child(&'a mut ChildAttemptFrame),
}

impl FindingsStageTarget<'_, '_> {
    fn push_faults(&mut self, faults: Vec<PluginFaultSummary>) -> Result<(), SinkError> {
        match self {
            Self::Root { emitter, .. } => {
                emitter.push_faults(faults);
                Ok(())
            }
            Self::Child(frame) => {
                for fault in faults {
                    frame.push_fault(fault)?;
                }
                Ok(())
            }
        }
    }

    fn add_preliminary_hits(&mut self, hits: u64) {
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
            Self::Child(frame) => {
                frame.preliminary_hits = frame.preliminary_hits.saturating_add(hits);
            }
        }
    }

    fn push_finding(&mut self, record: FindingRecord) -> Result<(), SinkError> {
        match self {
            Self::Root {
                stats,
                emitter,
                flush_when_full,
                ..
            } => {
                let (detector_id, value_hmac, severity) =
                    (record.detector_id, record.value_hmac, record.severity);
                emitter.push_finding(record, *flush_when_full)?;
                stats.record_finding(detector_id, value_hmac, severity);
                Ok(())
            }
            Self::Child(frame) => frame.push_finding(record),
        }
    }
}

struct PipelineExtractSink<'a, 'b> {
    object_id: u64,
    source_uri: &'a str,
    shared: &'a PipelineShared<'a>,
    scratch: &'a mut DetectionScratch,
    active_handle: Option<ActiveObjectHandle>,
    watchdog: Option<&'a ObjectStallWatchdog>,
    emitter: BatchEmitter<'b>,
    allow_midstream_flush: bool,
    stats: ObjectScanAccum,
    child_frames: Vec<ChildAttemptFrame>,
    fatal_sink_error: Option<SinkError>,
    fatal_detect_error: Option<DetectError>,
}

impl<'b> PipelineExtractSink<'_, 'b> {
    fn stage_target<'s>(&'s mut self) -> FindingsStageTarget<'s, 'b> {
        if let Some(frame) = self.child_frames.last_mut() {
            FindingsStageTarget::Child(frame)
        } else {
            FindingsStageTarget::Root {
                active_handle: self.active_handle.as_ref(),
                stats: &mut self.stats,
                emitter: &mut self.emitter,
                flush_when_full: self.allow_midstream_flush,
            }
        }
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
        let mut target = self.stage_target();
        if let Err(err) = record_scan_output_for_text(
            object_id,
            source_uri,
            text,
            locator_segments,
            base_offset,
            offset_map,
            output,
            shared,
            &mut target,
        ) {
            self.fatal_sink_error = Some(err.clone());
            return Err(ExtractError::Sink(err));
        }
        Ok(())
    }

    fn handle_record_batch(&mut self, fields: &[OwnedRecordField]) -> Result<(), ExtractError> {
        if fields.is_empty() {
            return Ok(());
        }
        if let Some(wd) = self.watchdog {
            wd.touch();
        }
        let detect_fields: Vec<RecordField<'_>> = fields
            .iter()
            .map(OwnedRecordField::as_detect_field)
            .collect();
        let output = match scan_record_with_analyzers(
            &self.shared.plan,
            self.scratch,
            &detect_fields,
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
        let mut target = self.stage_target();
        if let Err(err) = record_scan_output_for_fields(
            object_id,
            source_uri,
            fields,
            output,
            shared,
            &mut target,
        ) {
            self.fatal_sink_error = Some(err.clone());
            return Err(ExtractError::Sink(err));
        }
        Ok(())
    }
}

impl ExtractSink for PipelineExtractSink<'_, '_> {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        if let Some(err) = &self.fatal_sink_error {
            return Err(ExtractError::Sink(err.clone()));
        }
        if self.shared.is_cancelling() || self.shared.is_pausing() {
            return Err(ExtractError::Cancelled);
        }
        if self.watchdog.is_some_and(ObjectStallWatchdog::is_stalled) {
            return Err(ExtractError::Aborted(ErrorKind::StallTimeout));
        }
        match event {
            ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            } => {
                if let Some(frame) = self.child_frames.last_mut() {
                    frame.scanned_bytes = frame.scanned_bytes.saturating_add(scanned_bytes_delta);
                } else {
                    self.stats.scanned_bytes =
                        self.stats.scanned_bytes.saturating_add(scanned_bytes_delta);
                }
                if (scanned_bytes_delta > 0 || structural.is_some())
                    && let Some(wd) = self.watchdog
                {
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
            ExtractEvent::ChildStream { .. } => Ok(()),
        }
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.child_frames.clear();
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
        self.child_frames
            .push(ChildAttemptFrame::new(self.emitter.max_batch_bytes));
    }

    fn rollback_child_attempt(&mut self) {
        self.child_frames.pop();
    }

    fn commit_child_attempt(&mut self) {
        let Some(frame) = self.child_frames.pop() else {
            return;
        };
        if self.fatal_sink_error.is_some() {
            return;
        }
        if let Some(parent) = self.child_frames.last_mut() {
            parent.scanned_bytes = parent.scanned_bytes.saturating_add(frame.scanned_bytes);
            parent.preliminary_hits = parent
                .preliminary_hits
                .saturating_add(frame.preliminary_hits);
            if let Err(err) = frame.drain_into(|item| match item {
                SpilledChildItem::Fault(fault) => parent.push_fault(fault),
                SpilledChildItem::Finding(record) => parent.push_finding(record),
            }) {
                self.fatal_sink_error = Some(err);
            }
            return;
        }
        self.stats.scanned_bytes = self.stats.scanned_bytes.saturating_add(frame.scanned_bytes);
        if frame.preliminary_hits > 0
            && let Some(handle) = &self.active_handle
        {
            handle.add_preliminary_hits(frame.preliminary_hits);
        }
        let allow_midstream = self.allow_midstream_flush;
        let stats = &mut self.stats;
        let emitter = &mut self.emitter;
        if let Err(err) = frame.drain_into(|item| match item {
            SpilledChildItem::Fault(fault) => {
                emitter.push_faults(vec![fault]);
                Ok(())
            }
            SpilledChildItem::Finding(record) => {
                let (detector_id, value_hmac, severity) =
                    (record.detector_id, record.value_hmac, record.severity);
                emitter.push_finding(record, allow_midstream)?;
                stats.record_finding(detector_id, value_hmac, severity);
                Ok(())
            }
        }) {
            self.fatal_sink_error = Some(err);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_scan_output_for_text(
    object_id: u64,
    source_uri: &str,
    text: &str,
    base_segments: &[LocatorSegment],
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    output: ScanOutput,
    shared: &PipelineShared<'_>,
    target: &mut FindingsStageTarget<'_, '_>,
) -> Result<(), SinkError> {
    target.push_faults(output.plugin_faults)?;
    let hits = u64::try_from(output.findings.len()).unwrap_or(u64::MAX);
    target.add_preliminary_hits(hits);

    let span_index = match shared.config.context_store_policy {
        ContextStorePolicy::Off => None,
        ContextStorePolicy::SanitizedAllFindings { .. } => Some(ContextSpanIndex::new(
            output
                .findings
                .iter()
                .map(|f| ContextSpan {
                    start: f.start,
                    end: f.end,
                    detector_id: f.detector_id,
                })
                .collect(),
        )),
    };

    for finding in output.findings {
        let matched_raw = &text[finding.start..finding.end];
        let sanitized_context = match (shared.config.context_store_policy, &span_index) {
            (ContextStorePolicy::SanitizedAllFindings { radius_chars }, Some(index)) => {
                Some(build_sanitized_context_with_index(
                    text,
                    finding.start,
                    finding.end,
                    finding.detector_id,
                    index,
                    radius_chars,
                    &shared.plan,
                ))
            }
            _ => None,
        };
        let segments = build_text_finding_segments(
            text.len(),
            base_segments,
            base_offset,
            offset_map,
            &finding,
        );
        let record = build_finding_record(
            object_id,
            source_uri,
            segments,
            matched_raw,
            finding.detector_id,
            &finding.detector_key,
            finding.severity,
            finding.flags,
            finding.confidence_bp,
            sanitized_context,
            shared,
        );
        target.push_finding(record)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_scan_output_for_fields(
    object_id: u64,
    source_uri: &str,
    fields: &[OwnedRecordField],
    output: ScanOutput,
    shared: &PipelineShared<'_>,
    target: &mut FindingsStageTarget<'_, '_>,
) -> Result<(), SinkError> {
    target.push_faults(output.plugin_faults)?;
    let hits = u64::try_from(output.findings.len()).unwrap_or(u64::MAX);
    target.add_preliminary_hits(hits);

    let fields_ctx = match shared.config.context_store_policy {
        ContextStorePolicy::SanitizedAllFindings { .. } if !output.findings.is_empty() => {
            Some(FieldsContextBuffer::new(fields, &output.findings))
        }
        ContextStorePolicy::Off | ContextStorePolicy::SanitizedAllFindings { .. } => None,
    };

    for finding in output.findings {
        let field_idx = usize::try_from(finding.field_index.unwrap_or(0)).unwrap_or(0);
        let Some(field) = fields.get(field_idx) else {
            continue;
        };
        let matched_raw = &field.value[finding.start..finding.end];
        let sanitized_context = match (shared.config.context_store_policy, &fields_ctx) {
            (ContextStorePolicy::SanitizedAllFindings { radius_chars }, Some(ctx)) => {
                Some(ctx.sanitize_for_finding(&finding, field_idx, radius_chars, &shared.plan))
            }
            _ => None,
        };
        let segments = build_field_finding_segments(field, &finding);
        let record = build_finding_record(
            object_id,
            source_uri,
            segments,
            matched_raw,
            finding.detector_id,
            &finding.detector_key,
            finding.severity,
            finding.flags,
            finding.confidence_bp,
            sanitized_context,
            shared,
        );
        target.push_finding(record)?;
    }
    Ok(())
}

pub(crate) fn update_accum(stats: &mut ObjectScanAccum, record: &FindingRecord) {
    stats.record_finding(record.detector_id, record.value_hmac, record.severity);
}

fn is_csv_escaped_cell_locator(segs: &[LocatorSegment]) -> bool {
    matches!(
        segs.iter().rev().nth(1),
        Some(LocatorSegment::SpreadsheetCell { sheet, .. }) if sheet == "csv"
    )
}

fn narrow_trailing_file_byte_range(
    segs: &mut [LocatorSegment],
    utf8_len: usize,
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    finding: &Finding,
) {
    let Some(LocatorSegment::FileByteRange { start, end }) = segs.last_mut() else {
        return;
    };
    if let Some(map) = offset_map {
        if let Some((raw_start, raw_end)) = map.try_map_utf8_span_to_raw(finding.start, finding.end)
        {
            *start = raw_start;
            *end = raw_end;
        }
        return;
    }
    let utf8_len_u64 = u64::try_from(utf8_len).unwrap_or(u64::MAX);
    if end.saturating_sub(*start) == utf8_len_u64 {
        let abs_base = base_offset.unwrap_or(*start);
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        *start = abs_base.saturating_add(f_start);
        *end = abs_base.saturating_add(f_end);
    }
}

fn build_text_finding_segments(
    chunk_len: usize,
    base_segments: &[LocatorSegment],
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
    finding: &Finding,
) -> Vec<LocatorSegment> {
    let mut segs = base_segments.to_vec();
    narrow_trailing_file_byte_range(&mut segs, chunk_len, base_offset, offset_map, finding);
    segs
}

fn build_field_finding_segments(
    field: &OwnedRecordField,
    finding: &Finding,
) -> Vec<LocatorSegment> {
    let mut segs = field.locator_segments.clone();
    if is_csv_escaped_cell_locator(&segs) {
        return segs;
    }
    if let Some(LocatorSegment::DbRecord { byte_range, .. }) = segs.last_mut() {
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        let utf8_len_u64 = u64::try_from(field.value.len()).unwrap_or(u64::MAX);
        *byte_range = match *byte_range {
            Some((base_start, base_end)) if base_end.saturating_sub(base_start) == utf8_len_u64 => {
                Some((
                    base_start.saturating_add(f_start),
                    base_start.saturating_add(f_end),
                ))
            }
            _ => Some((f_start, f_end)),
        };
        return segs;
    }
    narrow_trailing_file_byte_range(
        &mut segs,
        field.value.len(),
        None,
        field.offset_map.as_ref(),
        finding,
    );
    segs
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_finding_record(
    object_id: u64,
    source_uri: &str,
    segments: Vec<LocatorSegment>,
    matched_raw: &str,
    detector_id: DetectorId,
    detector_key: &str,
    severity: Severity,
    flags: FindingFlags,
    confidence_bp: u16,
    sanitized_context: Option<String>,
    shared: &PipelineShared<'_>,
) -> FindingRecord {
    let (normalizer, normalizer_version): (Normalizer, u16) =
        if let Some(resolved) = shared.plan.detector(detector_id) {
            (
                resolved.detector.normalizer,
                resolved.detector.normalizer_version,
            )
        } else if let Some(sig) = shared.plan.user_signature(detector_id) {
            let normalizer = if sig.case_insensitive {
                Normalizer::UnicodeLowerCollapseWs
            } else {
                Normalizer::Raw
            };
            (normalizer, NORMALIZER_VERSION_V1)
        } else if let Some(regex) = shared.plan.user_regex(detector_id) {
            (regex.normalizer(), NORMALIZER_VERSION_V1)
        } else {
            (Normalizer::Raw, NORMALIZER_VERSION_V1)
        };
    let mask_cfg = mask_config_for_detector(&shared.plan, detector_id);

    let norm_val = normalizer.normalize(matched_raw);
    let value_hmac = compute_value_hmac(
        &shared.config.master_key,
        &shared.key_id,
        detector_key,
        normalizer_version,
        norm_val.as_bytes(),
    );
    let masked_preview = MaskedPreview::new(mask_str_with_label(
        matched_raw,
        mask_cfg.as_ref(),
        detector_key,
    ));
    let raw_value = match shared.config.include_raw_values {
        IncludeRawValues::Disabled => None,
        IncludeRawValues::Enabled => Some(String::from(matched_raw)),
    };

    FindingRecord {
        object_id,
        detector_id,
        severity,
        flags,
        value_hmac,
        masked_preview,
        locator: Locator::new(source_uri, segments),
        confidence_bp,
        detector_key: String::from(detector_key),
        normalizer,
        normalizer_version,
        raw_value,
        sanitized_context,
    }
}

#[cfg(test)]
mod tests {
    use ads_types::Hmac256;

    use super::*;

    fn synth_hmac(i: u64) -> Hmac256 {
        let mut out = [0u8; 32];
        let mut x = i.wrapping_add(0x9E37_79B9_7F4A_7C15);
        for chunk in out.chunks_exact_mut(8) {
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            chunk.copy_from_slice(&x.to_le_bytes());
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        }
        Hmac256(out)
    }

    #[test]
    fn summaries_clamp_distinct_value_count_to_occurrence_count() {
        let mut accum = ObjectScanAccum {
            occurrence_count: 9_000,
            ..Default::default()
        };
        for i in 0..12_000u64 {
            accum.distinct_hmacs.insert(synth_hmac(i));
        }
        assert!(accum.distinct_hmacs.count() > accum.occurrence_count);

        let obj1 = DiscoveredObject {
            uri: String::from("mem://test.txt"),
            source_id: String::from("mem"),
            file_name: Some(String::from("test.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: 1024,
            source_fingerprint: None,
            opaque_key: String::from("k1"),
        };
        let obj2 = obj1.clone();

        let err_sum =
            build_errored_summary(1, obj1, &accum, ErrorKind::Io, String::from("simulated"));
        assert_eq!(err_sum.distinct_value_count, 9_000);
        assert!(err_sum.distinct_value_count <= err_sum.occurrence_count);

        let (_, ok_sum) =
            build_completed_summary(2, obj2, &accum, String::from("text"), false, None);
        assert_eq!(ok_sum.distinct_value_count, 9_000);
        assert!(ok_sum.distinct_value_count <= ok_sum.occurrence_count);
    }

    fn dummy_child_finding(i: u64, raw: &str) -> FindingRecord {
        FindingRecord {
            object_id: 1,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: synth_hmac(i),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::new(
                "file:///bundle.tgz",
                vec![
                    LocatorSegment::ArchiveEntry {
                        path: String::from("inner.txt"),
                    },
                    LocatorSegment::FileByteRange {
                        start: i * 10,
                        end: i * 10 + 5,
                    },
                ],
            ),
            confidence_bp: 9500,
            detector_key: String::from("pii.email"),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: Some(String::from(raw)),
            sanitized_context: Some(String::from("ctx")),
        }
    }

    #[test]
    fn child_attempt_frame_bounds_in_memory_bytes_and_spills_on_depth1_and_depth2() {
        let max_batch_bytes = 1024u64;
        let mut depth1 = ChildAttemptFrame::new(max_batch_bytes);
        let mut depth2_keep = ChildAttemptFrame::new(max_batch_bytes);

        for i in 0..20u64 {
            depth2_keep
                .push_finding(dummy_child_finding(i, &format!("keep_{i:02}@example.com")))
                .unwrap();
            assert!(
                depth2_keep.pending_bytes <= max_batch_bytes,
                "depth2_keep pending_bytes {} exceeded {}",
                depth2_keep.pending_bytes,
                max_batch_bytes
            );
        }
        assert!(
            depth2_keep.spill.is_some(),
            "depth2_keep must spill beyond max_batch_bytes"
        );
        depth2_keep
            .push_fault(PluginFaultSummary {
                plugin_id: String::from("plugin.keep"),
                fault_count: 1,
                disabled_faulted: false,
                last_error: Some(String::from("warn")),
            })
            .unwrap();

        depth2_keep
            .drain_into(|item| match item {
                SpilledChildItem::Fault(fault) => depth1.push_fault(fault),
                SpilledChildItem::Finding(record) => {
                    assert!(
                        depth1.pending_bytes <= max_batch_bytes,
                        "depth1 pending_bytes {} exceeded {}",
                        depth1.pending_bytes,
                        max_batch_bytes
                    );
                    depth1.push_finding(record)
                }
            })
            .unwrap();
        assert!(depth1.pending_bytes <= max_batch_bytes);
        assert!(
            depth1.spill.is_some(),
            "depth1 parent must also spill rather than accumulating unbounded Vec"
        );

        let mut depth2_rollback = ChildAttemptFrame::new(max_batch_bytes);
        for i in 100..120u64 {
            depth2_rollback
                .push_finding(dummy_child_finding(i, &format!("stale_{i}@example.com")))
                .unwrap();
            assert!(depth2_rollback.pending_bytes <= max_batch_bytes);
        }
        assert!(depth2_rollback.spill.is_some());
        drop(depth2_rollback);

        let mut drained_raws = Vec::new();
        let mut drained_faults = Vec::new();
        depth1
            .drain_into(|item| {
                match item {
                    SpilledChildItem::Fault(fault) => drained_faults.push(fault),
                    SpilledChildItem::Finding(record) => {
                        if let Some(raw) = record.raw_value {
                            drained_raws.push(raw);
                        }
                    }
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(drained_raws.len(), 20);
        assert!(drained_raws.iter().all(|r| r.starts_with("keep_")));
        assert_eq!(drained_faults.len(), 1);
        assert_eq!(drained_faults[0].plugin_id, "plugin.keep");
    }

    #[test]
    fn commit_child_attempt_noops_after_fatal_sink_error_preserving_first_error() {
        use std::sync::atomic::AtomicBool;

        use ads_detect::{DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget};
        use ads_extract::ExtractorRegistry;
        use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
        use ads_sink::{FindingBatch, TelemetryTracker, WorkerResultWriter};

        struct FailSecondEmitWriter {
            fail: bool,
            emitted_batches: usize,
        }

        impl WorkerResultWriter for FailSecondEmitWriter {
            fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.emit_batch(batch)
            }

            fn emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
                self.emitted_batches += 1;
                if self.fail {
                    return Err(SinkError::Io(String::from("second failure")));
                }
                Ok(())
            }

            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let caps = PoolCapacities {
            compute_scratch: 1024 * 1024,
            chunk_slab_arena: 1024 * 1024,
            container_state: 1024 * 1024,
            findings_stream: 4 * 1024,
        };
        let mem_plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 16 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 16 * 1024 * 1024,
            total_budget_bytes: 4 * 1024 * 1024 + 4 * 1024,
            pools: caps,
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 2,
        };
        let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
        let plan = Arc::new(
            DetectionPlan::from_sources_with_options(
                Vec::new(),
                &BTreeSet::new(),
                &PlanOptions::default(),
            )
            .unwrap(),
        );
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let cfg = super::super::config::PipelineConfig::default();
        let telemetry = Arc::new(TelemetryTracker::new());
        let mem_sink = Arc::new(ads_sink::MemoryBackedResultSink::with_telemetry(
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        ));
        let shared = PipelineShared::new(
            &cfg,
            plan,
            Arc::new(ExtractorRegistry::new()),
            governor,
            mem_sink,
            telemetry,
            Arc::new(AtomicBool::new(false)),
            true,
        );
        let mut writer = FailSecondEmitWriter {
            fail: true,
            emitted_batches: 0,
        };
        let mut sink = PipelineExtractSink {
            object_id: 1,
            source_uri: "file:///a.zip",
            shared: &shared,
            scratch: &mut scratch,
            active_handle: None,
            watchdog: None,
            emitter: BatchEmitter::new(&mut writer, 256),
            allow_midstream_flush: true,
            stats: ObjectScanAccum::default(),
            child_frames: Vec::new(),
            fatal_sink_error: Some(SinkError::Closed),
            fatal_detect_error: None,
        };

        sink.begin_child_attempt();
        sink.child_frames
            .last_mut()
            .unwrap()
            .push_finding(dummy_child_finding(1, "ignored@example.com"))
            .unwrap();
        sink.commit_child_attempt();

        assert!(sink.child_frames.is_empty());
        assert_eq!(sink.fatal_sink_error, Some(SinkError::Closed));
        assert_eq!(sink.stats.occurrence_count, 0);
        assert_eq!(writer.emitted_batches, 0);
    }
}

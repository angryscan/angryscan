//! Extraction-to-detection bridge (`PipelineExtractSink`), `RecordStream` scanner, and `FindingRecord` builder.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    SourceCheckpoint, TelemetryTracker, WorkerResultWriter,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment, MaskedPreview,
    NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, PluginFaultSummary, ReadPlan, Severity,
    compute_value_hmac,
};

use crate::distinct::BoundedDistinctCounter;
use crate::source::{
    DataSource, DataSourceError, DiscoveredObject, OpenObjectOptions, OpenedObject,
    RecordBatchReader, SequentialReader,
};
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
        fatal_sink_error: None,
        fatal_detect_error: None,
        deferred_object_error: None,
    };

    let noop = NoopAttemptObserver;
    let observer = shared.config.attempt_observer_ref().unwrap_or(&noop);
    let mut route_res = shared.registry.extract_recursive_with_observer(
        probe,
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

#[allow(clippy::too_many_arguments)]
fn emit_errored_object(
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
    let sent_count = state
        .emitter
        .emit_summary(summary, state.shared.object_telemetry_ref())?;
    guard.finish(final_status);
    Ok((1, sent_count))
}

const SOURCE_CHECKPOINT_ROW_INTERVAL: u64 = 10_000;
const SOURCE_CHECKPOINT_TIME_INTERVAL: Duration = Duration::from_secs(30);

fn build_source_checkpoint(
    object_id: u64,
    uri: &str,
    epoch: u32,
    cursor: String,
    accum: &ObjectScanAccum,
    row_count: u64,
) -> SourceCheckpoint {
    SourceCheckpoint {
        object_id,
        source_uri: uri.to_owned(),
        epoch,
        cursor,
        scanned_bytes: accum.scanned_bytes,
        row_count,
        occurrence_count: accum.occurrence_count,
        detector_ids: accum.detector_ids.iter().copied().collect(),
        max_severity: accum.max_severity,
    }
}

fn flush_and_record_source_checkpoint(
    object_id: u64,
    uri: &str,
    cursor: String,
    state: &mut RecordStreamState<'_, '_>,
    row_count: u64,
    shared: &PipelineShared<'_>,
) -> Result<(), PipelineError> {
    state.emitter.flush_pending_batches()?;
    state.emitter.writer.flush()?;
    let cp = build_source_checkpoint(
        object_id,
        uri,
        shared.active_epoch,
        cursor,
        &state.accum,
        row_count,
    );
    shared.sink.record_source_checkpoint(&cp)?;
    Ok(())
}

fn handle_record_stream_pause(
    object_id: u64,
    uri: &str,
    last_cursor: Option<String>,
    state: &mut RecordStreamState<'_, '_>,
    row_count: u64,
    guard: ActiveObjectFinishGuard<'_>,
    shared: &PipelineShared<'_>,
) -> Result<(u64, u64), PipelineError> {
    if let Some(cursor) = last_cursor {
        flush_and_record_source_checkpoint(object_id, uri, cursor, state, row_count, shared)?;
        guard.disarm_for_pause();
        Ok((0, 0))
    } else {
        state.emitter.clear_pending();
        shared.sink.discard_staged_object(object_id)?;
        guard.disarm_for_pause();
        Ok((0, 0))
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_record_stream_object(
    object_id: u64,
    object: DiscoveredObject,
    mut reader: Box<dyn RecordBatchReader>,
    resume_source: Option<SourceCheckpoint>,
    mut cursor_invalid_retried: bool,
    source: &dyn DataSource,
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

    let mut accum = ObjectScanAccum::default();
    let mut row_count = 0u64;
    let mut last_cursor: Option<String> = None;
    let had_resume_source = resume_source.is_some();

    if let Some(cp) = resume_source {
        accum.scanned_bytes = cp.scanned_bytes;
        accum.occurrence_count = cp.occurrence_count;
        accum.detector_ids = cp.detector_ids.into_iter().collect();
        accum.max_severity = cp.max_severity;
        row_count = cp.row_count;
        last_cursor = Some(cp.cursor);
        if let Some(handle) = &active_handle {
            handle.set_scanned_bytes(accum.scanned_bytes);
            if accum.occurrence_count > 0 {
                handle.add_preliminary_hits(accum.occurrence_count);
            }
            if row_count > 0 {
                handle.set_structural(ads_sink::StructuralUnit::Rows, row_count, None);
            }
        }
    }

    let mut state = RecordStreamState {
        object_id,
        shared,
        scratch,
        active_handle,
        emitter: BatchEmitter::new(writer, max_batch),
        accum,
    };
    let mut estimated = false;
    let mut last_checkpoint_rows = row_count;
    let mut last_checkpoint_time = Instant::now();

    'outer: loop {
        if shared.is_cancelling() {
            return Err(PipelineError::Cancelled);
        }
        if shared.is_pausing() {
            return handle_record_stream_pause(
                object_id,
                &object.uri,
                last_cursor,
                &mut state,
                row_count,
                guard,
                shared,
            );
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
                shared,
            );
        }

        let rows = match reader.next_row_batch() {
            Ok(Some(rows)) => rows,
            Ok(None) => break,
            Err(DataSourceError::Cancelled) if shared.is_pausing() && !shared.is_cancelling() => {
                return handle_record_stream_pause(
                    object_id,
                    &object.uri,
                    last_cursor,
                    &mut state,
                    row_count,
                    guard,
                    shared,
                );
            }
            Err(DataSourceError::Cancelled) => return Err(PipelineError::Cancelled),
            Err(DataSourceError::CursorInvalid(_))
                if !cursor_invalid_retried && (had_resume_source || last_cursor.is_some()) =>
            {
                cursor_invalid_retried = true;
                state.emitter.clear_pending();
                state.emitter.findings_emitted = 0;
                shared.sink.discard_staged_object(object_id)?;
                state.accum.reset();
                row_count = 0;
                last_cursor = None;
                last_checkpoint_rows = 0;
                last_checkpoint_time = Instant::now();
                if let Some(handle) = &state.active_handle {
                    handle.reset_progress();
                }
                let reopen_opts = OpenObjectOptions {
                    resume_cursor: None,
                    read_plan: shared.config.read_plan,
                    cancel: Some(shared.make_stop_predicate()),
                };
                match source.open_with_options(&object, &reopen_opts) {
                    Ok(OpenedObject::RecordStream(new_reader)) => {
                        reader = new_reader;
                        continue 'outer;
                    }
                    Ok(_) => {
                        return emit_errored_object(
                            object_id,
                            object,
                            &state.accum,
                            ErrorKind::Io,
                            String::from("data source reopened non-record stream on cursor reset"),
                            state.emitter,
                            guard,
                            shared,
                        );
                    }
                    Err(DataSourceError::Cancelled)
                        if shared.is_pausing() && !shared.is_cancelling() =>
                    {
                        guard.disarm_for_pause();
                        return Ok((0, 0));
                    }
                    Err(DataSourceError::Cancelled) => return Err(PipelineError::Cancelled),
                    Err(reopen_err) => {
                        let kind = reopen_err.to_error_kind().unwrap_or(ErrorKind::Io);
                        return emit_errored_object(
                            object_id,
                            object,
                            &state.accum,
                            kind,
                            reopen_err.to_string(),
                            state.emitter,
                            guard,
                            shared,
                        );
                    }
                }
            }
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
                    shared,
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
                shared,
            );
        }

        for row in rows {
            if shared.is_cancelling() {
                return Err(PipelineError::Cancelled);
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
                        shared,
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
                        shared,
                    );
                }
                wd.touch();
            }
        }

        last_cursor = reader.checkpoint_cursor();

        if shared.is_pausing() && !shared.is_cancelling() {
            return handle_record_stream_pause(
                object_id,
                &object.uri,
                last_cursor,
                &mut state,
                row_count,
                guard,
                shared,
            );
        }

        if !shared.is_cancelling()
            && let Some(cursor) = last_cursor.as_ref()
            && (row_count.saturating_sub(last_checkpoint_rows) >= SOURCE_CHECKPOINT_ROW_INTERVAL
                || last_checkpoint_time.elapsed() >= SOURCE_CHECKPOINT_TIME_INTERVAL)
        {
            flush_and_record_source_checkpoint(
                object_id,
                &object.uri,
                cursor.clone(),
                &mut state,
                row_count,
                shared,
            )?;
            last_checkpoint_rows = row_count;
            last_checkpoint_time = Instant::now();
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

pub(crate) struct ChildAttemptStorage {
    max_in_memory_bytes: u64,
    pending_findings: Vec<FindingRecord>,
    pending_faults: Vec<PluginFaultSummary>,
    pending_bytes: u64,
    spill: Option<ChildSpillFile>,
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

struct ChildAttemptFrame {
    storage: ChildAttemptStorage,
    pending_tail: PendingTailState,
}

impl ChildAttemptFrame {
    fn new(max_in_memory_bytes: u64) -> Self {
        Self {
            storage: ChildAttemptStorage::new(max_in_memory_bytes),
            pending_tail: PendingTailState::default(),
        }
    }

    fn push_fault(&mut self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        self.storage.push_fault(fault)
    }

    fn push_finding(&mut self, record: FindingRecord) -> Result<(), SinkError> {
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
                let (detector_id, value_hmac, severity) =
                    (record.detector_id, record.value_hmac, record.severity);
                emitter.push_finding(record, *flush_when_full)?;
                stats.record_finding(detector_id, value_hmac, severity);
                Ok(())
            }
            Self::Child(storage) => storage.push_finding(record),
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
    root_pending_tail: PendingTailState,
    child_frames: Vec<ChildAttemptFrame>,
    fatal_sink_error: Option<SinkError>,
    fatal_detect_error: Option<DetectError>,
    deferred_object_error: Option<ErrorKind>,
}

impl<'b> PipelineExtractSink<'_, 'b> {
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

pub(crate) fn is_utf8_span_leaf(seg: Option<&LocatorSegment>) -> bool {
    matches!(
        seg,
        Some(
            LocatorSegment::SpreadsheetCell { .. }
                | LocatorSegment::JsonPath { .. }
                | LocatorSegment::DocumentPage { .. }
                | LocatorSegment::ArchiveEntry { .. }
        )
    )
}

fn is_csv_escaped_cell_locator(segs: &[LocatorSegment]) -> bool {
    matches!(
        segs.iter().rev().nth(1),
        Some(LocatorSegment::SpreadsheetCell { sheet, .. }) if sheet == "csv"
    )
}

pub(crate) fn is_xml_element_range_locator(segs: &[LocatorSegment]) -> bool {
    matches!(segs.last(), Some(LocatorSegment::FileByteRange { .. }))
        && matches!(
            segs.iter().rev().nth(1),
            Some(LocatorSegment::JsonPath { .. })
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
    let is_external = finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER);
    if is_csv_escaped_cell_locator(&segs) || is_xml_element_range_locator(&segs) {
        if is_external {
            let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
            let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
            segs.push(LocatorSegment::Utf8Span {
                start: f_start,
                end: f_end,
            });
        }
        return segs;
    }
    narrow_trailing_file_byte_range(&mut segs, chunk_len, base_offset, offset_map, finding);
    if is_external && is_utf8_span_leaf(segs.last()) {
        let leaf_base = if offset_map.is_none() {
            base_offset.unwrap_or(0)
        } else {
            0
        };
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        segs.push(LocatorSegment::Utf8Span {
            start: leaf_base.saturating_add(f_start),
            end: leaf_base.saturating_add(f_end),
        });
    }
    segs
}

fn build_field_finding_segments(
    field: &OwnedRecordField,
    finding: &Finding,
) -> Vec<LocatorSegment> {
    let mut segs = field.locator_segments.clone();
    let is_external = finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER);
    if is_csv_escaped_cell_locator(&segs) || is_xml_element_range_locator(&segs) {
        if is_external {
            let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
            let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
            segs.push(LocatorSegment::Utf8Span {
                start: f_start,
                end: f_end,
            });
        }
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
    if is_external && is_utf8_span_leaf(segs.last()) {
        let f_start = u64::try_from(finding.start).unwrap_or(u64::MAX);
        let f_end = u64::try_from(finding.end).unwrap_or(u64::MAX);
        segs.push(LocatorSegment::Utf8Span {
            start: f_start,
            end: f_end,
        });
    }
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
        } else if let Some(dict) = shared.plan.user_dictionary(detector_id) {
            let normalizer = if dict.case_insensitive {
                Normalizer::UnicodeLowerCollapseWs
            } else {
                Normalizer::Raw
            };
            (normalizer, NORMALIZER_VERSION_V1)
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
                depth2_keep.storage.pending_bytes <= max_batch_bytes,
                "depth2_keep pending_bytes {} exceeded {}",
                depth2_keep.storage.pending_bytes,
                max_batch_bytes
            );
        }
        assert!(
            depth2_keep.storage.spill.is_some(),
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
            .storage
            .drain_into(|item| match item {
                SpilledChildItem::Fault(fault) => depth1.push_fault(fault),
                SpilledChildItem::Finding(record) => {
                    assert!(
                        depth1.storage.pending_bytes <= max_batch_bytes,
                        "depth1 pending_bytes {} exceeded {}",
                        depth1.storage.pending_bytes,
                        max_batch_bytes
                    );
                    depth1.push_finding(record)
                }
            })
            .unwrap();
        assert!(depth1.storage.pending_bytes <= max_batch_bytes);
        assert!(
            depth1.storage.spill.is_some(),
            "depth1 parent must also spill rather than accumulating unbounded Vec"
        );

        let mut depth2_rollback = ChildAttemptFrame::new(max_batch_bytes);
        for i in 100..120u64 {
            depth2_rollback
                .push_finding(dummy_child_finding(i, &format!("stale_{i}@example.com")))
                .unwrap();
            assert!(depth2_rollback.storage.pending_bytes <= max_batch_bytes);
        }
        assert!(depth2_rollback.storage.spill.is_some());
        drop(depth2_rollback);

        let mut drained_raws = Vec::new();
        let mut drained_faults = Vec::new();
        depth1
            .storage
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
            root_pending_tail: PendingTailState::default(),
            child_frames: Vec::new(),
            fatal_sink_error: Some(SinkError::Closed),
            fatal_detect_error: None,
            deferred_object_error: None,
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

    fn make_test_email_plan(sig_literal: &str) -> Arc<ads_detect::DetectionPlan> {
        use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
        use ads_mask::MaskConfig;

        let mut opts = PlanOptions::default();
        opts.user_signatures.push(UserSignature {
            key: String::from("test.sig"),
            literal: String::from(sig_literal),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        });
        Arc::new(
            DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
        )
    }

    fn make_test_shared(
        cfg: &super::super::config::PipelineConfig,
        plan: Arc<ads_detect::DetectionPlan>,
    ) -> PipelineShared<'_> {
        use ads_extract::ExtractorRegistry;
        use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
        use ads_sink::TelemetryTracker;
        use std::sync::atomic::AtomicBool;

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
        let telemetry = Arc::new(TelemetryTracker::new());
        let mem_sink = Arc::new(ads_sink::MemoryBackedResultSink::with_telemetry(
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        ));
        PipelineShared::new(
            cfg,
            plan,
            Arc::new(ExtractorRegistry::new()),
            governor,
            mem_sink,
            telemetry,
            Arc::new(AtomicBool::new(false)),
            true,
        )
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn commit_child_attempt_flushes_pending_tail_before_drain_and_propagates_errors() {
        use ads_detect::{DetectionScratch, ScratchBudget};
        use ads_sink::{FindingBatch, WorkerResultWriter};

        struct RecordingWriter {
            fail_on_emit: bool,
            emitted: Vec<FindingRecord>,
        }

        impl WorkerResultWriter for RecordingWriter {
            fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.emit_batch(batch)
            }
            fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                if self.fail_on_emit {
                    return Err(SinkError::Io(String::from("child emit failure")));
                }
                self.emitted.extend(batch.findings);
                Ok(())
            }
            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let plan = make_test_email_plan("SECRET-CHILD-TAIL");
        let cfg = super::super::config::PipelineConfig::default();
        let shared = make_test_shared(&cfg, Arc::clone(&plan));

        // 1. Normal commit flushes child pending_tail strictly before drain_into.
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer = RecordingWriter {
            fail_on_emit: false,
            emitted: Vec::new(),
        };
        let mut sink = PipelineExtractSink {
            object_id: 1,
            source_uri: "file:///a.zip",
            shared: &shared,
            scratch: &mut scratch,
            active_handle: None,
            watchdog: None,
            emitter: BatchEmitter::new(&mut writer, 64 * 1024),
            allow_midstream_flush: true,
            stats: ObjectScanAccum::default(),
            root_pending_tail: PendingTailState::default(),
            child_frames: Vec::new(),
            fatal_sink_error: None,
            fatal_detect_error: None,
            deferred_object_error: None,
        };
        sink.begin_child_attempt();
        sink.on_event(ExtractEvent::TextChunk {
            text: "prefix SECRET-CHILD-TAIL suffix".into(),
            locator_segments: vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("inner.txt"),
                },
                LocatorSegment::FileByteRange { start: 0, end: 31 },
            ],
            base_offset: Some(0),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
        .unwrap();
        assert!(
            !sink.child_frames[0].pending_tail.is_empty(),
            "small child chunk must stay buffered in child pending_tail until commit"
        );
        assert!(
            sink.child_frames[0].storage.pending_findings.is_empty(),
            "no findings should be staged before commit_child_attempt"
        );
        sink.commit_child_attempt();
        assert!(sink.fatal_detect_error.is_none());
        assert!(sink.fatal_sink_error.is_none());
        assert_eq!(sink.stats.occurrence_count, 1);

        // 2. DetectError::PlanMismatch during commit_child_attempt propagates to fatal_detect_error.
        let other_plan = make_test_email_plan("OTHER-SIG");
        let mut bad_scratch = DetectionScratch::new(&other_plan, ScratchBudget::default()).unwrap();
        let mut writer2 = RecordingWriter {
            fail_on_emit: false,
            emitted: Vec::new(),
        };
        let mut sink2 = PipelineExtractSink {
            object_id: 2,
            source_uri: "file:///b.zip",
            shared: &shared,
            scratch: &mut bad_scratch,
            active_handle: None,
            watchdog: None,
            emitter: BatchEmitter::new(&mut writer2, 64 * 1024),
            allow_midstream_flush: true,
            stats: ObjectScanAccum::default(),
            root_pending_tail: PendingTailState::default(),
            child_frames: Vec::new(),
            fatal_sink_error: None,
            fatal_detect_error: None,
            deferred_object_error: None,
        };
        sink2.begin_child_attempt();
        sink2
            .on_event(ExtractEvent::TextChunk {
                text: "SECRET-CHILD-TAIL".into(),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 17 }],
                base_offset: Some(0),
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })
            .unwrap();
        sink2.commit_child_attempt();
        assert!(matches!(
            sink2.fatal_detect_error,
            Some(DetectError::PlanMismatch { .. })
        ));
        assert_eq!(sink2.stats.occurrence_count, 0);

        // 3. SinkError during drain_into after flushing child pending_tail propagates to fatal_sink_error.
        let mut scratch3 = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer3 = RecordingWriter {
            fail_on_emit: true,
            emitted: Vec::new(),
        };
        let mut sink3 = PipelineExtractSink {
            object_id: 3,
            source_uri: "file:///c.zip",
            shared: &shared,
            scratch: &mut scratch3,
            active_handle: None,
            watchdog: None,
            emitter: BatchEmitter::new(&mut writer3, 1),
            allow_midstream_flush: true,
            stats: ObjectScanAccum::default(),
            root_pending_tail: PendingTailState::default(),
            child_frames: Vec::new(),
            fatal_sink_error: None,
            fatal_detect_error: None,
            deferred_object_error: None,
        };
        sink3.begin_child_attempt();
        // Push two findings (one immediate via RecordBatch or two chunks) so push_finding triggers flush_pending_batches.
        sink3
            .on_event(ExtractEvent::TextChunk {
                text: "SECRET-CHILD-TAIL and SECRET-CHILD-TAIL".into(),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 39 }],
                base_offset: Some(0),
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })
            .unwrap();
        sink3.commit_child_attempt();
        assert_eq!(
            sink3.fatal_sink_error,
            Some(SinkError::Io(String::from("child emit failure")))
        );
    }

    #[test]
    fn rollback_child_attempt_drops_child_tail_without_scanning_or_touching_root() {
        use ads_detect::{DetectionScratch, ScratchBudget};
        use ads_sink::{FindingBatch, WorkerResultWriter};

        struct NoopWriter;
        impl WorkerResultWriter for NoopWriter {
            fn try_emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
                Ok(())
            }
            fn emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
                Ok(())
            }
            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let plan = make_test_email_plan("ROOT-SECRET-TOKEN");
        let cfg = super::super::config::PipelineConfig::default();
        let shared = make_test_shared(&cfg, Arc::clone(&plan));
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer = NoopWriter;
        let mut sink = PipelineExtractSink {
            object_id: 1,
            source_uri: "file:///a.zip",
            shared: &shared,
            scratch: &mut scratch,
            active_handle: None,
            watchdog: None,
            emitter: BatchEmitter::new(&mut writer, 64 * 1024),
            allow_midstream_flush: true,
            stats: ObjectScanAccum::default(),
            root_pending_tail: PendingTailState::default(),
            child_frames: Vec::new(),
            fatal_sink_error: None,
            fatal_detect_error: None,
            deferred_object_error: None,
        };

        // Child attempt buffers a match in its pending_tail, then rolls back.
        sink.begin_child_attempt();
        sink.on_event(ExtractEvent::TextChunk {
            text: "ROOT-SECRET-TOKEN".into(),
            locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 17 }],
            base_offset: Some(0),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
        .unwrap();
        assert!(!sink.child_frames[0].pending_tail.is_empty());
        sink.rollback_child_attempt();
        assert!(sink.child_frames.is_empty());
        assert_eq!(sink.stats.occurrence_count, 0);
        assert_eq!(sink.emitter.pending_findings.len(), 0);
    }

    #[test]
    fn pending_tail_overlap_clamps_512_to_8192_and_mode_b_continuity_enforces_bounds() {
        let small_plan = make_test_email_plan("A");
        let huge_lit = "X".repeat(12_000);
        let huge_plan = make_test_email_plan(&huge_lit);

        let cfg = super::super::config::PipelineConfig::default();
        let small_shared = make_test_shared(&cfg, small_plan);
        let huge_shared = make_test_shared(&cfg, huge_plan);

        assert_eq!(compute_text_overlap_bytes(&small_shared), 512);
        assert_eq!(compute_text_overlap_bytes(&huge_shared), 8192);

        // Mode B HTML continuity: merges within 256 KiB, rejects > 256 KiB gap, rejects SpreadsheetCell/DocumentPage.
        let h1 = classify_chunk_meta(
            100,
            &[LocatorSegment::FileByteRange {
                start: 0,
                end: 66_000,
            }],
            None,
            None,
        );
        let h2 = classify_chunk_meta(
            100,
            &[LocatorSegment::FileByteRange {
                start: 66_000,
                end: 132_000,
            }],
            None,
            None,
        );
        let h_far = classify_chunk_meta(
            100,
            &[LocatorSegment::FileByteRange {
                start: 262_145,
                end: 300_000,
            }],
            None,
            None,
        );
        assert!(h1.is_continuous_with(&h2, None));
        assert!(!h1.is_continuous_with(&h_far, None));

        let cell_meta = classify_chunk_meta(
            10,
            &[
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("s"),
                    row: 0,
                    col: 0,
                },
                LocatorSegment::FileByteRange { start: 0, end: 10 },
            ],
            None,
            None,
        );
        assert!(matches!(cell_meta, StreamLocatorMeta::Isolated));

        // F5: Mode A without OffsetMap where trailing FileByteRange length != text_len falls back to Isolated.
        let mismatched_mode_a = classify_chunk_meta(
            10,
            &[LocatorSegment::FileByteRange { start: 0, end: 25 }],
            Some(0),
            None,
        );
        assert!(matches!(mismatched_mode_a, StreamLocatorMeta::Isolated));

        // F2: LogicalFileRange preserves exact 1:1 raw span narrowing when end - start == text_len.
        let exact_html = classify_chunk_meta(
            20,
            &[LocatorSegment::FileByteRange {
                start: 100,
                end: 120,
            }],
            None,
            None,
        );
        assert_eq!(
            super::super::text_overlap::build_test_segments(&exact_html, 4, 12),
            vec![LocatorSegment::FileByteRange {
                start: 104,
                end: 112,
            }]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn commit_child_attempt_quota_exceeded_marks_only_object_errored_not_fatal_detect() {
        use ads_detect::{
            DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, UserSigBoundary,
            UserSignature,
        };
        use ads_extract::{
            AttemptEmitter, ExtractContext, ExtractEvent, ExtractInput, ExtractOutcome,
            ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, ProbeInfo,
            ProbeMatch,
        };
        use ads_mask::MaskConfig;
        use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
        use ads_sink::{FindingBatch, TelemetryTracker, WorkerResultWriter};
        use std::sync::atomic::AtomicBool;

        struct ChildQuotaZipExtractor;
        impl FormatExtractor for ChildQuotaZipExtractor {
            fn capabilities(&self) -> ExtractorCapabilities {
                ExtractorCapabilities::new(
                    "test.quota_arc",
                    "test_quota",
                    ExtractorTier::BuiltinStandard,
                )
                .with_container(true)
            }
            fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
                if info.head.starts_with(b"QARC") {
                    ProbeMatch::Magic
                } else {
                    ProbeMatch::None
                }
            }
            fn extract(
                &self,
                _input: &mut ExtractInput<'_>,
                _ctx: &ExtractContext<'_>,
                emitter: &mut AttemptEmitter<'_>,
            ) -> Result<ExtractOutcome, ExtractError> {
                emitter.mark_committed()?;
                emitter.emit(ExtractEvent::ChildStream {
                    entry_path: String::from("inner.qchild"),
                    data: ads_extract::ChildStreamData::Bytes(b"QCHILDpayload".to_vec()),
                    known_len: Some(13),
                    locator_segment: LocatorSegment::ArchiveEntry {
                        path: String::from("inner.qchild"),
                    },
                })?;
                Ok(ExtractOutcome::Completed {
                    estimated: false,
                    encoding: None,
                    detected_format: None,
                })
            }
        }

        struct InnerChildExtractor;
        impl FormatExtractor for InnerChildExtractor {
            fn capabilities(&self) -> ExtractorCapabilities {
                ExtractorCapabilities::new(
                    "test.quota_child",
                    "test_qchild",
                    ExtractorTier::BuiltinStandard,
                )
            }
            fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
                if info.head.starts_with(b"QCHILD") {
                    ProbeMatch::Magic
                } else {
                    ProbeMatch::None
                }
            }
            fn extract(
                &self,
                _input: &mut ExtractInput<'_>,
                _ctx: &ExtractContext<'_>,
                emitter: &mut AttemptEmitter<'_>,
            ) -> Result<ExtractOutcome, ExtractError> {
                emitter.mark_committed()?;
                let big = "Q".repeat(500);
                emitter.emit(ExtractEvent::TextChunk {
                    text: big.into(),
                    locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 500 }],
                    base_offset: Some(0),
                    encoding: Some(String::from("UTF-8")),
                    offset_map: None,
                })?;
                Ok(ExtractOutcome::Completed {
                    estimated: false,
                    encoding: Some(String::from("UTF-8")),
                    detected_format: None,
                })
            }
        }

        struct SummaryWriter(Vec<ObjectScanSummary>);
        impl WorkerResultWriter for SummaryWriter {
            fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.emit_batch(batch)
            }
            fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.0.extend(batch.object_summaries);
                Ok(())
            }
            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let mut opts = PlanOptions::default();
        opts.user_signatures.push(UserSignature {
            key: String::from("q.sig"),
            literal: String::from("Q"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        });
        let plan = Arc::new(
            DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
        );
        // Very tight ScratchBudget triggers ScratchLimitExceeded inside commit_child_attempt.
        let mut scratch = DetectionScratch::new(
            &plan,
            ScratchBudget::new(ads_detect::ADS_SCRATCH_MIN_BYTES).unwrap(),
        )
        .unwrap();

        let mut reg = ExtractorRegistry::new();
        reg.register(Arc::new(ChildQuotaZipExtractor));
        reg.register(Arc::new(InnerChildExtractor));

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
        let telemetry = Arc::new(TelemetryTracker::new());
        let mem_sink = Arc::new(ads_sink::MemoryBackedResultSink::with_telemetry(
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        ));
        let cfg = super::super::config::PipelineConfig::default();
        let shared = PipelineShared::new(
            &cfg,
            plan,
            Arc::new(reg),
            governor,
            mem_sink,
            telemetry,
            Arc::new(AtomicBool::new(false)),
            true,
        );
        let obj = DiscoveredObject {
            uri: String::from("file:///q.qarc"),
            source_id: String::from("fs"),
            file_name: Some(String::from("q.qarc")),
            extension: Some(String::from("qarc")),
            mime_hint: None,
            total_bytes: 4,
            source_fingerprint: None,
            opaque_key: String::from("q"),
        };
        let raw = b"QARC";
        let head = &raw[..];
        let mut input = ExtractInput::from_slice(raw);
        let mut writer = SummaryWriter(Vec::new());
        let res = run_and_finalize_extract(
            1,
            obj,
            head,
            None,
            &mut input,
            &shared,
            &mut scratch,
            &mut writer,
            64 * 1024,
            true,
        );
        assert!(
            res.is_ok(),
            "QuotaExceeded in child commit must not abort pipeline: {res:?}"
        );
        assert_eq!(writer.0.len(), 1);
        assert_eq!(writer.0[0].status, ObjectStatus::Errored);
        assert_eq!(writer.0[0].error_kind, Some(ErrorKind::QuotaExceeded));
    }

    #[test]
    fn pending_meta_preserves_distinct_detectors_with_identical_span_across_core_end() {
        use ads_detect::{
            DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, UserSigBoundary,
            UserSignature,
        };
        use ads_mask::{MaskConfig, MaskStrategy};
        use ads_sink::{FindingBatch, WorkerResultWriter};

        struct CollectFindingsWriter(Vec<FindingRecord>);
        impl WorkerResultWriter for CollectFindingsWriter {
            fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.emit_batch(batch)
            }
            fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.0.extend(batch.findings);
                Ok(())
            }
            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        // Two zero-length or same-span detectors? Two UserSignatures with identical literal?
        // Actually UserSignatures with identical literal have identical span (start, end) and different DetectorId!
        // Note: resolve_conflicts normally picks one winner for non-zero-length overlapping spans,
        // EXCEPT two zero-length spans or when testing retain_pending_candidate_meta directly!
        let mut opts = PlanOptions::default();
        opts.user_signatures.push(UserSignature {
            key: String::from("sig.alpha"),
            literal: String::from("SHARED-TOKEN"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig {
                strategy: MaskStrategy::KeepFirst,
                keep_first: 2,
                keep_last: 0,
                mask_char: '*',
            },
        });
        opts.user_signatures.push(UserSignature {
            key: String::from("sig.beta"),
            literal: String::from("SHARED-TOKEN"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('#'),
        });
        let plan = Arc::new(
            DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
        );
        let cfg = super::super::config::PipelineConfig {
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 16 },
            ..Default::default()
        };
        let shared = make_test_shared(&cfg, Arc::clone(&plan));
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer = CollectFindingsWriter(Vec::new());
        let mut stats = ObjectScanAccum::default();
        let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
        let mut target = FindingsStageTarget::Root {
            active_handle: None,
            stats: &mut stats,
            emitter: &mut emitter,
            flush_when_full: true,
        };

        // Simulate two zero-length surviving candidates from different detectors at the same (start, end)
        // crossing a window shift so both are resolved from `pending_meta` on flush!
        let mut tail = PendingTailState::default();
        let d0 = plan.find_detector("sig.alpha").unwrap();
        let d1 = plan.find_detector("sig.beta").unwrap();
        tail.insert_test_pending_zero_len_pair(10, d0, d1);
        tail.flush(1, "file:///z.txt", &shared, &mut scratch, &mut target)
            .unwrap();
        emitter.flush_pending_batches().unwrap();
        assert_eq!(writer.0.len(), 2, "both zero-length findings must survive");
        let keys: BTreeSet<&str> = writer.0.iter().map(|r| r.detector_key.as_str()).collect();
        assert!(keys.contains("sig.alpha") && keys.contains("sig.beta"));
    }

    fn make_dummy_finding(start: usize, end: usize, flags: FindingFlags) -> Finding {
        Finding {
            detector_id: DetectorId(0),
            detector_key: String::from("ru.full_name"),
            severity: Severity::High,
            field_index: Some(0),
            flags,
            validator_strength: ads_validate::ValidatorStrength::None,
            start,
            end,
            confidence: 0.9,
            confidence_bp: 9000,
        }
    }

    #[test]
    fn external_analyzer_appends_utf8_span_for_csv_escaped_cell_and_leaves_non_ml_unchanged() {
        let field = OwnedRecordField {
            name: String::from("name"),
            value: String::from("He said \"Иван Иванов\""),
            locator_segments: vec![
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("csv"),
                    row: 1,
                    col: 2,
                },
                LocatorSegment::FileByteRange { start: 10, end: 60 },
            ],
            offset_map: None,
        };
        let ml_finding = make_dummy_finding(9, 30, FindingFlags::EXTERNAL_ANALYZER);
        let ml_segs = build_field_finding_segments(&field, &ml_finding);
        assert_eq!(
            ml_segs,
            vec![
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("csv"),
                    row: 1,
                    col: 2,
                },
                LocatorSegment::FileByteRange { start: 10, end: 60 },
                LocatorSegment::Utf8Span { start: 9, end: 30 },
            ]
        );

        let regex_finding = make_dummy_finding(9, 30, FindingFlags::EMPTY);
        let regex_segs = build_field_finding_segments(&field, &regex_finding);
        assert_eq!(regex_segs, field.locator_segments);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn external_analyzer_appends_utf8_span_for_structured_leaves_and_skips_exact_ranges() {
        let ml_finding = make_dummy_finding(5, 17, FindingFlags::EXTERNAL_ANALYZER);
        let regex_finding = make_dummy_finding(5, 17, FindingFlags::EMPTY);

        // SpreadsheetCell (XLSX)
        let xlsx_field = OwnedRecordField {
            name: String::from("B2"),
            value: String::from("Name: Ivan Petrov"),
            locator_segments: vec![LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 2,
                col: 1,
            }],
            offset_map: None,
        };
        assert_eq!(
            build_field_finding_segments(&xlsx_field, &ml_finding),
            vec![
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Sheet1"),
                    row: 2,
                    col: 1,
                },
                LocatorSegment::Utf8Span { start: 5, end: 17 },
            ]
        );
        assert_eq!(
            build_field_finding_segments(&xlsx_field, &regex_finding),
            xlsx_field.locator_segments
        );

        // JsonPath (field)
        let json_field = OwnedRecordField {
            name: String::from("user"),
            value: String::from("Name: Ivan Petrov"),
            locator_segments: vec![LocatorSegment::JsonPath {
                path: String::from("$.user.name"),
            }],
            offset_map: None,
        };
        assert_eq!(
            build_field_finding_segments(&json_field, &ml_finding),
            vec![
                LocatorSegment::JsonPath {
                    path: String::from("$.user.name"),
                },
                LocatorSegment::Utf8Span { start: 5, end: 17 },
            ]
        );
        assert_eq!(
            build_field_finding_segments(&json_field, &regex_finding),
            json_field.locator_segments
        );

        // DocumentPage with chunk base_offset
        let page_base = vec![LocatorSegment::DocumentPage { page: 3 }];
        assert_eq!(
            build_text_finding_segments(40, &page_base, Some(100), None, &ml_finding),
            vec![
                LocatorSegment::DocumentPage { page: 3 },
                LocatorSegment::Utf8Span {
                    start: 105,
                    end: 117,
                },
            ]
        );
        assert_eq!(
            build_text_finding_segments(40, &page_base, Some(100), None, &regex_finding),
            page_base
        );

        // ArchiveEntry without FileByteRange, with chunk base_offset
        let archive_base = vec![LocatorSegment::ArchiveEntry {
            path: String::from("notes.txt"),
        }];
        assert_eq!(
            build_text_finding_segments(40, &archive_base, Some(200), None, &ml_finding),
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("notes.txt"),
                },
                LocatorSegment::Utf8Span {
                    start: 205,
                    end: 217,
                },
            ]
        );
        assert_eq!(
            build_text_finding_segments(40, &archive_base, Some(200), None, &regex_finding),
            archive_base
        );

        // DbRecord uses its own byte_range without extra Utf8Span
        let db_field = OwnedRecordField {
            name: String::from("notes"),
            value: String::from("Name: Ivan Petrov"),
            locator_segments: vec![LocatorSegment::DbRecord {
                schema: None,
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("notes"),
                byte_range: None,
            }],
            offset_map: None,
        };
        assert_eq!(
            build_field_finding_segments(&db_field, &ml_finding),
            vec![LocatorSegment::DbRecord {
                schema: None,
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("notes"),
                byte_range: Some((5, 17)),
            }]
        );

        // Flat FileByteRange narrows in place without extra Utf8Span
        let flat_base = vec![LocatorSegment::FileByteRange { start: 50, end: 90 }];
        assert_eq!(
            build_text_finding_segments(40, &flat_base, Some(50), None, &ml_finding),
            vec![LocatorSegment::FileByteRange { start: 55, end: 67 }]
        );

        // When offset_map is Some and base_offset is non-zero, Utf8Span must NOT add raw base_offset
        let offset_map = OffsetMap::Identity {
            raw_start: 200,
            len: 40,
        };
        assert_eq!(
            build_text_finding_segments(40, &page_base, Some(200), Some(&offset_map), &ml_finding),
            vec![
                LocatorSegment::DocumentPage { page: 3 },
                LocatorSegment::Utf8Span { start: 5, end: 17 },
            ]
        );

        // XML [JsonPath, FileByteRange]: EXTERNAL_ANALYZER appends Utf8Span; non-ML stays unchanged
        let xml_base = vec![
            LocatorSegment::JsonPath {
                path: String::from("$.root.note[0]"),
            },
            LocatorSegment::FileByteRange { start: 20, end: 80 },
        ];
        let xml_field = OwnedRecordField {
            name: String::from("note"),
            value: String::from("Name: Ivan Petrov"),
            locator_segments: xml_base.clone(),
            offset_map: None,
        };
        assert_eq!(
            build_field_finding_segments(&xml_field, &ml_finding),
            vec![
                LocatorSegment::JsonPath {
                    path: String::from("$.root.note[0]"),
                },
                LocatorSegment::FileByteRange { start: 20, end: 80 },
                LocatorSegment::Utf8Span { start: 5, end: 17 },
            ]
        );
        assert_eq!(
            build_field_finding_segments(&xml_field, &regex_finding),
            xml_base
        );
        assert_eq!(
            build_text_finding_segments(17, &xml_base, None, None, &ml_finding),
            vec![
                LocatorSegment::JsonPath {
                    path: String::from("$.root.note[0]"),
                },
                LocatorSegment::FileByteRange { start: 20, end: 80 },
                LocatorSegment::Utf8Span { start: 5, end: 17 },
            ]
        );
        assert_eq!(
            build_text_finding_segments(17, &xml_base, None, None, &regex_finding),
            xml_base
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pending_tail_state_long_entity_right_lookahead_bounded_left_pad_and_mask_all_findings() {
        use ads_detect::{
            AnalyzerBackend, AnalyzerOutput, DetectionPlan, DetectionScratch, ExternalSpanSignal,
            ScratchBudget,
        };
        use ads_mask::{MaskConfig, MaskStrategy};
        use ads_pack::{
            ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
            compute_pack_key_id,
        };
        use ads_pattern::{BoundaryRule, BoundarySpec};
        use ads_sink::{FindingBatch, WorkerResultWriter};
        use ads_types::Normalizer;
        use ads_validate::InMemoryDictionaryProvider;
        use ciborium::cbor;
        use ed25519_dalek::{Signer, SigningKey};
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        use std::collections::BTreeMap;
        use std::sync::Mutex;

        struct RecordingOrgAnalyzer {
            entity: String,
            seen_slices: Arc<Mutex<Vec<String>>>,
        }
        impl AnalyzerBackend for RecordingOrgAnalyzer {
            fn backend_id(&self) -> &'static str {
                "recording-org"
            }
            fn analyze_text(&self, text: &str) -> AnalyzerOutput {
                self.seen_slices.lock().unwrap().push(text.to_owned());
                let signals = text
                    .find(&self.entity)
                    .map(|pos| ExternalSpanSignal {
                        detector_key: String::from("ru.legal_entity_name"),
                        start: pos,
                        end: pos + self.entity.len(),
                        field_index: None,
                        confidence_bp: 9500,
                        external_llr: 4.0,
                        boost_only: false,
                    })
                    .into_iter()
                    .collect();
                AnalyzerOutput {
                    signals,
                    fault: None,
                }
            }
        }

        struct CollectFindingsWriter(Vec<FindingRecord>);
        impl WorkerResultWriter for CollectFindingsWriter {
            fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.emit_batch(batch)
            }
            fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.0.extend(batch.findings);
                Ok(())
            }
            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        fn make_det(
            key: &str,
            pattern: &str,
            prior: f64,
            pattern_llr: f64,
            external: Option<&ExternalPolicy>,
        ) -> ciborium::Value {
            let mut map = vec![
                (
                    ciborium::Value::Text(String::from("key")),
                    ciborium::Value::Text(key.to_owned()),
                ),
                (
                    ciborium::Value::Text(String::from("version")),
                    ciborium::Value::Text(String::from("1.0.0")),
                ),
                (
                    ciborium::Value::Text(String::from("severity")),
                    ciborium::Value::serialized(&Severity::High).unwrap(),
                ),
                (
                    ciborium::Value::Text(String::from("category")),
                    ciborium::Value::Text(String::from("pii")),
                ),
                (
                    ciborium::Value::Text(String::from("tags")),
                    ciborium::Value::Array(Vec::new()),
                ),
                (
                    ciborium::Value::Text(String::from("pattern")),
                    ciborium::Value::Text(pattern.to_owned()),
                ),
                (
                    ciborium::Value::Text(String::from("capabilities_required")),
                    ciborium::Value::Array(Vec::new()),
                ),
                (
                    ciborium::Value::Text(String::from("boundary")),
                    ciborium::Value::serialized(&BoundaryRule::symmetric(
                        BoundarySpec::WordUnicode,
                    ))
                    .unwrap(),
                ),
                (
                    ciborium::Value::Text(String::from("normalizer")),
                    ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
                ),
                (
                    ciborium::Value::Text(String::from("normalizer_version")),
                    ciborium::Value::Integer(1u16.into()),
                ),
                (
                    ciborium::Value::Text(String::from("validators")),
                    ciborium::Value::Array(Vec::new()),
                ),
                (
                    ciborium::Value::Text(String::from("recognizer")),
                    ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
                ),
                (
                    ciborium::Value::Text(String::from("scoring")),
                    cbor!({
                        "prior" => prior,
                        "report_threshold" => 0.5f64,
                        "pattern_llr" => pattern_llr,
                        "left_ctx" => 0usize,
                        "right_ctx" => 0usize,
                        "context_weights" => BTreeMap::<String, f64>::new(),
                        "field_weights" => BTreeMap::<String, f64>::new(),
                        "external_llr_weight" => 1.0f64,
                    })
                    .unwrap(),
                ),
                (
                    ciborium::Value::Text(String::from("mask_default")),
                    ciborium::Value::serialized(&MaskConfig {
                        strategy: MaskStrategy::PreserveFormat,
                        keep_first: 2,
                        keep_last: 2,
                        mask_char: '*',
                    })
                    .unwrap(),
                ),
            ];
            if let Some(ext) = external {
                map.push((
                    ciborium::Value::Text(String::from("external")),
                    ciborium::Value::serialized(ext).unwrap(),
                ));
            }
            ciborium::Value::Map(map)
        }

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        // Standalone detector with linear max_match_bytes = 16 + 620 = 636 B (> 512 B)
        let d_org = make_det(
            "ru.legal_entity_name",
            r"NEVER_MATCH_ORG_[A-Za-z]{1,620}",
            -5.0,
            0.0,
            Some(&ExternalPolicy {
                allow_standalone: true,
                standalone_prior: Some(-1.0),
                standalone_llr_weight: Some(1.0),
                ..ExternalPolicy::default()
            }),
        );
        let d_secret = make_det("test.secret_marker", r"SECRET-\d{4}", 1.0, 1.0, None);
        let d_long_secret = make_det(
            "test.long_secret_marker",
            r"LONGSECRET-[A-Za-z0-9]{169}",
            1.0,
            1.0,
            None,
        );

        let payload = cbor!({
            "pack_version" => "1.0.0",
            "min_engine_abi" => 2u16,
            "detectors" => [d_org, d_secret, d_long_secret],
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);
        let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
        container.extend_from_slice(&header);
        container.extend_from_slice(&sig.to_bytes());
        container.extend_from_slice(&compressed);
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
        let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());
        assert_eq!(plan.max_standalone_match_bytes(), 636);

        // 190 B organization entity (> 128 B)
        let entity = format!("{}OrgEnd1234", "LongOrgToken1234567 ".repeat(9));
        assert_eq!(entity.len(), 190);

        let seen_slices = Arc::new(Mutex::new(Vec::new()));
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(RecordingOrgAnalyzer {
            entity: entity.clone(),
            seen_slices: Arc::clone(&seen_slices),
        });

        // 1. Check compute_text_overlap_bytes with ContextStorePolicy::Off + active analyzer:
        //    must be >= max(128, plan.max_standalone_match_bytes()) == 636.
        let cfg_off = super::super::config::PipelineConfig {
            context_store_policy: ContextStorePolicy::Off,
            analyzer_backends: vec![Arc::clone(&analyzer)],
            ..Default::default()
        };
        let shared_off = make_test_shared(&cfg_off, Arc::clone(&plan));
        assert!(
            compute_text_overlap_bytes(&shared_off) >= 636,
            "overlap_bytes with active analyzer must be >= max_standalone_match_bytes (636), got {}",
            compute_text_overlap_bytes(&shared_off)
        );

        // 2. Full PendingTailState streaming test with SanitizedAllFindings (8 KiB context window):
        let cfg = super::super::config::PipelineConfig {
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 1500 },
            analyzer_backends: vec![Arc::clone(&analyzer)],
            ..Default::default()
        };
        let shared = make_test_shared(&cfg, Arc::clone(&plan));
        let overlap_bytes = compute_text_overlap_bytes(&shared);
        assert!(
            overlap_bytes >= 1500,
            "unexpected overlap_bytes={overlap_bytes}"
        );

        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer = CollectFindingsWriter(Vec::new());
        let mut stats = ObjectScanAccum::default();
        let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
        let mut target = FindingsStageTarget::Root {
            active_handle: None,
            stats: &mut stats,
            emitter: &mut emitter,
            flush_when_full: true,
        };

        // Construct a continuous stream where:
        // - chunk1 has length `overlap_bytes + 4000`, so window 1 has core [0..4000) and
        //   window 2 has core [4000..7000) with tail_prefix [4000 - overlap_bytes .. 4000).
        // - flush (window 3) has core [7000..7000+overlap_bytes) with tail_prefix [7000 - overlap_bytes .. 7000).
        // - "SECRET-1111" sits at offset 2600 (1400 B left of window 2's core_start=4000, > 128 B).
        // - "SECRET-2222" sits at offset 3955 (15 B left of entity_start=3970, inside org_findings[0]'s 33 B left context).
        // - `entity` (190 B) starts at offset 3970 (30 B before window 1's `core_end` = 4000!).
        // - `long_secret` (180 B: "LONGSECRET-" + 169 'X's) sits at 6810..6990: its start (6810) is 190 B left of
        //   window 3's core_start=7000 (beyond the 128 B analyzer left_pad!), while its tail (6883..6990) overlaps
        //   the 256 B sanitized_context of "SECRET-4444" at 7005..7016!
        let mut full_stream = String::new();
        while full_stream.len() < 2600 {
            full_stream.push_str("aa ");
        }
        full_stream.push_str("SECRET-1111 ");
        while full_stream.len() < 3955 {
            full_stream.push_str("bb ");
        }
        full_stream.push_str("SECRET-2222 ");
        while full_stream.len() < 3970 {
            full_stream.push_str("dd ");
        }
        let entity_start = full_stream.len();
        full_stream.push_str(&entity);
        let entity_end = full_stream.len();
        full_stream.push(' ');
        // Add enough bytes so chunk 1 has length `overlap_bytes + 4000`, then chunk 2 has another 3000 B
        // (placing window 3's core_start at 7000).
        let chunk1_len = overlap_bytes + 4000;
        let window3_core_start = 7000usize;
        assert!(chunk1_len < window3_core_start);
        while full_stream.len() < window3_core_start - 190 {
            full_stream.push_str("cc ");
        }
        let long_secret = format!("LONGSECRET-{}", "X".repeat(169));
        assert_eq!(long_secret.len(), 180);
        full_stream.push_str(&long_secret);
        while full_stream.len() < window3_core_start + 5 {
            full_stream.push(' ');
        }
        full_stream.push_str("SECRET-4444 ");
        while full_stream.len() < chunk1_len + 3000 {
            full_stream.push_str("ee ");
        }

        let chunk1 = &full_stream[..chunk1_len];
        let chunk2 = &full_stream[chunk1_len..];

        let mut tail = PendingTailState::default();
        let loc1 = vec![LocatorSegment::FileByteRange {
            start: 0,
            end: chunk1.len() as u64,
        }];
        let meta1 = classify_chunk_meta(chunk1.len(), &loc1, Some(0), None);
        tail.push_and_maybe_scan(
            1,
            "file:///stream.txt",
            chunk1,
            meta1,
            Some(0),
            overlap_bytes,
            &shared,
            &mut scratch,
            &mut target,
        )
        .unwrap();

        let loc2 = vec![LocatorSegment::FileByteRange {
            start: chunk1.len() as u64,
            end: full_stream.len() as u64,
        }];
        let meta2 = classify_chunk_meta(chunk2.len(), &loc2, Some(chunk1.len() as u64), None);
        tail.push_and_maybe_scan(
            1,
            "file:///stream.txt",
            chunk2,
            meta2,
            Some(chunk1.len() as u64),
            overlap_bytes,
            &shared,
            &mut scratch,
            &mut target,
        )
        .unwrap();

        tail.flush(1, "file:///stream.txt", &shared, &mut scratch, &mut target)
            .unwrap();
        emitter.flush_pending_batches().unwrap();

        // A. Entity (190 B > 128 B starting 30 B before core_end) emitted EXACTLY ONCE with EXTERNAL_ANALYZER!
        let org_findings: Vec<_> = writer
            .0
            .iter()
            .filter(|r| r.detector_key == "ru.legal_entity_name")
            .collect();
        assert_eq!(
            org_findings.len(),
            1,
            "190 B entity across core_end must be emitted exactly once, got {}",
            org_findings.len()
        );
        assert!(
            org_findings[0]
                .flags
                .contains(FindingFlags::EXTERNAL_ANALYZER)
        );
        assert_eq!(
            org_findings[0].locator.segments,
            vec![LocatorSegment::FileByteRange {
                start: entity_start as u64,
                end: entity_end as u64,
            }]
        );

        // B. SanitizedAllFindings (MaskAllFindings):
        //    1) masks nearby SECRET-2222 inside org_findings[0]'s sanitized_context;
        //    2) masks `long_secret` (starting 190 B left of window 3's core_start=7000, beyond 128 B
        //       analyzer left_pad!) inside SECRET-4444's sanitized_context, proving full_window keeps >128 B!
        let ctx = org_findings[0]
            .sanitized_context
            .as_deref()
            .expect("sanitized_context must be present");
        assert!(
            ctx.contains("SE****-**22"),
            "MaskAllFindings must include masked neighbor SECRET-2222 in sanitized_context: {ctx}"
        );
        assert!(
            !ctx.contains("SECRET-2222"),
            "MaskAllFindings must not leak raw SECRET-2222 in sanitized_context: {ctx}"
        );

        let secret4444_finding = writer
            .0
            .iter()
            .find(|r| {
                r.detector_key == "test.secret_marker"
                    && matches!(
                        r.locator.segments.as_slice(),
                        [LocatorSegment::FileByteRange { start, .. }] if *start == (window3_core_start + 5) as u64
                    )
            })
            .expect("SECRET-4444 finding in window 3 must be emitted");
        let ctx4 = secret4444_finding
            .sanitized_context
            .as_deref()
            .expect("SECRET-4444 sanitized_context must be present");
        assert!(
            ctx4.contains("****XX"),
            "MaskAllFindings must mask tail of long_secret (starting 190 B left of core_start, >128 B) in SECRET-4444 context: {ctx4}"
        );
        assert!(
            !ctx4.contains("XXXXXX"),
            "MaskAllFindings must not leak raw XXXXXX from long_secret in SECRET-4444 context: {ctx4}"
        );

        // C. Analyzer was NOT called on the distant left prefix (>128 B: SECRET-1111 in window 2+
        //    and LONGSECRET- starting 190 B left of core_start in window 3)!
        let slices = seen_slices.lock().unwrap();
        assert!(
            slices.len() >= 3,
            "expected at least 3 analyzer window calls, got {}",
            slices.len()
        );
        for (idx, s) in slices.iter().enumerate().skip(1) {
            assert!(
                !s.contains("SECRET-1111"),
                "window {idx} analyzer slice must NOT re-scan distant left context (SECRET-1111)"
            );
        }
        assert!(
            !slices[2].contains("LONGSECRET-"),
            "window 3 analyzer slice must NOT re-scan LONGSECRET- starting 190 B left of core_start (>128 B)"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pending_tail_sanitized_all_findings_masks_standalone_ml_neighbors_across_core_boundaries() {
        use ads_detect::{
            AnalyzerBackend, AnalyzerOutput, DetectionPlan, DetectionScratch, ExternalSpanSignal,
            ScratchBudget,
        };
        use ads_mask::{MaskConfig, MaskStrategy};
        use ads_pack::{
            ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
            compute_pack_key_id,
        };
        use ads_pattern::{BoundaryRule, BoundarySpec};
        use ads_sink::{FindingBatch, WorkerResultWriter};
        use ads_types::Normalizer;
        use ads_validate::InMemoryDictionaryProvider;
        use ciborium::cbor;
        use ed25519_dalek::{Signer, SigningKey};
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        use std::collections::{BTreeMap, BTreeSet};

        struct MultiTermAnalyzer {
            terms: Vec<String>,
        }

        impl AnalyzerBackend for MultiTermAnalyzer {
            fn backend_id(&self) -> &'static str {
                "test.multi_term_ml"
            }

            fn analyze_text(&self, text: &str) -> AnalyzerOutput {
                let mut signals = Vec::new();
                for term in &self.terms {
                    let mut search_from = 0;
                    while let Some(rel) = text[search_from..].find(term.as_str()) {
                        let start = search_from + rel;
                        let end = start + term.len();
                        signals.push(ExternalSpanSignal {
                            detector_key: String::from("ru.person_name"),
                            start,
                            end,
                            field_index: None,
                            confidence_bp: 9200,
                            external_llr: 4.0,
                            boost_only: false,
                        });
                        search_from = end;
                    }
                }
                AnalyzerOutput {
                    signals,
                    fault: None,
                }
            }
        }

        struct CollectFindingsWriter(Vec<FindingRecord>);
        impl WorkerResultWriter for CollectFindingsWriter {
            fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.emit_batch(batch)
            }
            fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
                self.0.extend(batch.findings);
                Ok(())
            }
            fn flush(&mut self) -> Result<(), SinkError> {
                Ok(())
            }
        }

        let sk = SigningKey::from_bytes(&[43u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        let d_person = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text(String::from("key")),
                ciborium::Value::Text(String::from("ru.person_name")),
            ),
            (
                ciborium::Value::Text(String::from("version")),
                ciborium::Value::Text(String::from("1.0.0")),
            ),
            (
                ciborium::Value::Text(String::from("severity")),
                ciborium::Value::serialized(&Severity::High).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("category")),
                ciborium::Value::Text(String::from("pii")),
            ),
            (
                ciborium::Value::Text(String::from("tags")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("pattern")),
                ciborium::Value::Text(String::from(r"NEVER_MATCH_PERSON_[A-Za-z]{1,64}")),
            ),
            (
                ciborium::Value::Text(String::from("capabilities_required")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("boundary")),
                ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode))
                    .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer")),
                ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer_version")),
                ciborium::Value::Integer(1u16.into()),
            ),
            (
                ciborium::Value::Text(String::from("validators")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("recognizer")),
                ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("scoring")),
                cbor!({
                    "prior" => -5.0f64,
                    "report_threshold" => 0.5f64,
                    "pattern_llr" => 0.0f64,
                    "left_ctx" => 0usize,
                    "right_ctx" => 0usize,
                    "context_weights" => BTreeMap::<String, f64>::new(),
                    "field_weights" => BTreeMap::<String, f64>::new(),
                    "external_llr_weight" => 1.0f64,
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("mask_default")),
                ciborium::Value::serialized(&MaskConfig {
                    strategy: MaskStrategy::PreserveFormat,
                    keep_first: 2,
                    keep_last: 2,
                    mask_char: '*',
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("external")),
                ciborium::Value::serialized(&ExternalPolicy {
                    allow_standalone: true,
                    standalone_prior: Some(-1.0),
                    standalone_llr_weight: Some(1.0),
                    ..ExternalPolicy::default()
                })
                .unwrap(),
            ),
        ]);

        let payload = cbor!({
            "pack_version" => "1.0.0",
            "min_engine_abi" => 2u16,
            "detectors" => [d_person],
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);
        let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
        container.extend_from_slice(&header);
        container.extend_from_slice(&sig.to_bytes());
        container.extend_from_slice(&compressed);
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
        let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());

        let left_person = "AliceLeftNeighbor";
        let right_person = "BobRightNeighbor";
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(MultiTermAnalyzer {
            terms: vec![left_person.to_owned(), right_person.to_owned()],
        });

        let cfg = super::super::config::PipelineConfig {
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 120 },
            analyzer_backends: vec![analyzer],
            ..Default::default()
        };
        let shared = make_test_shared(&cfg, Arc::clone(&plan));
        let overlap_bytes = compute_text_overlap_bytes(&shared);

        // Place `left_person` just before window 1's `core_end` (4000) and `right_person`
        // just after window 1's `core_end` (within the 128 B analyzer right/left pad):
        // - In window 1 (`core = 0..4000`): `left_person` is in core, `right_person` is in right pad.
        // - In window 2 (`core = 4000..end`): `left_person` is in left pad, `right_person` is in core.
        let boundary = 4000usize;
        let mut full_stream = String::new();
        while full_stream.len() < boundary - 30 {
            full_stream.push_str("aa ");
        }
        let left_start = full_stream.len();
        full_stream.push_str(left_person);
        let left_end = full_stream.len();
        assert!(left_end < boundary);
        while full_stream.len() < boundary + 10 {
            full_stream.push(' ');
        }
        let right_start = full_stream.len();
        full_stream.push_str(right_person);
        let right_end = full_stream.len();
        full_stream.push(' ');
        assert!(right_start > boundary && right_end < boundary + 128);
        let chunk1_len = boundary + overlap_bytes;
        while full_stream.len() < chunk1_len + 300 {
            full_stream.push_str("bb ");
        }

        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer = CollectFindingsWriter(Vec::new());
        let mut stats = ObjectScanAccum::default();
        let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
        let mut target = FindingsStageTarget::Root {
            active_handle: None,
            stats: &mut stats,
            emitter: &mut emitter,
            flush_when_full: true,
        };

        let chunk1 = &full_stream[..chunk1_len];
        let chunk2 = &full_stream[chunk1_len..];
        let mut tail = PendingTailState::default();
        let loc1 = vec![LocatorSegment::FileByteRange {
            start: 0,
            end: chunk1.len() as u64,
        }];
        let meta1 = classify_chunk_meta(chunk1.len(), &loc1, Some(0), None);
        tail.push_and_maybe_scan(
            1,
            "file:///ml_neighbors.txt",
            chunk1,
            meta1,
            Some(0),
            overlap_bytes,
            &shared,
            &mut scratch,
            &mut target,
        )
        .unwrap();

        let loc2 = vec![LocatorSegment::FileByteRange {
            start: chunk1.len() as u64,
            end: full_stream.len() as u64,
        }];
        let meta2 = classify_chunk_meta(chunk2.len(), &loc2, Some(chunk1.len() as u64), None);
        tail.push_and_maybe_scan(
            1,
            "file:///ml_neighbors.txt",
            chunk2,
            meta2,
            Some(chunk1.len() as u64),
            overlap_bytes,
            &shared,
            &mut scratch,
            &mut target,
        )
        .unwrap();
        tail.flush(
            1,
            "file:///ml_neighbors.txt",
            &shared,
            &mut scratch,
            &mut target,
        )
        .unwrap();
        emitter.flush_pending_batches().unwrap();

        // Both standalone ML entities must be emitted exactly once (no duplicates!).
        assert_eq!(
            writer.0.len(),
            2,
            "expected exactly 2 standalone ML findings without duplication, got {}",
            writer.0.len()
        );

        let left_finding = writer
            .0
            .iter()
            .find(|r| {
                r.locator.segments
                    == vec![LocatorSegment::FileByteRange {
                        start: left_start as u64,
                        end: left_end as u64,
                    }]
            })
            .expect("left standalone ML finding must be emitted");
        let right_finding = writer
            .0
            .iter()
            .find(|r| {
                r.locator.segments
                    == vec![LocatorSegment::FileByteRange {
                        start: right_start as u64,
                        end: right_end as u64,
                    }]
            })
            .expect("right standalone ML finding must be emitted");

        let left_ctx = left_finding
            .sanitized_context
            .as_deref()
            .expect("left finding sanitized_context must be present");
        assert!(
            !left_ctx.contains(right_person),
            "left finding sanitized_context must mask right-padding standalone ML neighbor: {left_ctx}"
        );
        assert!(
            left_ctx.contains("Bo************or"),
            "left finding sanitized_context must contain masked right neighbor: {left_ctx}"
        );

        let right_ctx = right_finding
            .sanitized_context
            .as_deref()
            .expect("right finding sanitized_context must be present");
        assert!(
            !right_ctx.contains(left_person),
            "right finding sanitized_context must mask left-padding standalone ML neighbor: {right_ctx}"
        );
        assert!(
            right_ctx.contains("Al*************or"),
            "right finding sanitized_context must contain masked left neighbor: {right_ctx}"
        );
    }
}

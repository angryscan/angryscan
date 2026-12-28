//! Streaming `RecordBatchReader` object scanner, checkpointing, and cursor resume/retry.

use std::time::{Duration, Instant};

use ads_detect::{DetectError, DetectionScratch, scan_record_with_analyzers};
use ads_extract::OwnedRecordField;
use ads_sink::{ActiveObjectHandle, ErrorKind, SourceCheckpoint, WorkerResultWriter};
use ads_types::{ReadPlan, RecordField};

use crate::source::{
    DataSource, DataSourceError, DiscoveredObject, OpenObjectOptions, OpenedObject,
    RecordBatchReader,
};
use crate::watchdog::ObjectStallWatchdog;

use super::config::{PipelineError, PipelineShared};
use super::emitter::BatchEmitter;
use super::extract_sink::{
    ActiveObjectFinishGuard, FindingsStageTarget, ObjectScanAccum, build_completed_summary,
    emit_errored_object, emit_stall_errored_object,
};
use super::finding_builder::{STACK_RECORD_FIELDS_CAP, record_scan_output_for_fields};

const SOURCE_CHECKPOINT_ROW_INTERVAL: u64 = 10_000;
const SOURCE_CHECKPOINT_TIME_INTERVAL: Duration = Duration::from_secs(30);

struct RecordStreamState<'a, 'b> {
    object_id: u64,
    shared: &'a PipelineShared<'a>,
    scratch: &'a mut DetectionScratch,
    active_handle: Option<ActiveObjectHandle>,
    emitter: BatchEmitter<'b>,
    accum: ObjectScanAccum,
    norm_buf: String,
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

        let mut stack_fields = [RecordField::new("", ""); STACK_RECORD_FIELDS_CAP];
        let heap_fields: Vec<RecordField<'_>>;
        let detect_fields: &[RecordField<'_>] = if batch.len() <= STACK_RECORD_FIELDS_CAP {
            for (dst, src) in stack_fields.iter_mut().zip(batch.iter()) {
                *dst = src.as_detect_field();
            }
            &stack_fields[..batch.len()]
        } else {
            heap_fields = batch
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
        record_scan_output_for_fields(
            self.object_id,
            uri,
            batch,
            output,
            self.shared,
            &mut target,
            &mut self.norm_buf,
        )
        .map_err(|err| Err(PipelineError::Sink(err)))
    }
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
        has_unverified_findings: accum.has_unverified_findings,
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
pub(super) fn process_record_stream_object(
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
        accum.has_unverified_findings = cp.has_unverified_findings;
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
        norm_buf: String::new(),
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use ads_detect::{
        DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, UserSigBoundary, UserSignature,
    };
    use ads_extract::{ExtractorRegistry, OwnedRecordField};
    use ads_mask::MaskConfig;
    use ads_mem::{MemoryGovernor, MemoryProfile};
    use ads_sink::{FindingBatch, MemoryBackedResultSink, SinkError, TelemetryTracker};
    use ads_types::Severity;

    use super::*;
    use crate::pipeline::config::PipelineConfig;

    struct VecBatchWriter(Vec<FindingBatch>);

    impl WorkerResultWriter for VecBatchWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.0.push(batch);
            Ok(())
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.0.push(batch);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    #[test]
    fn scan_batch_handles_both_stack_fast_path_and_wide_row_heap_fallback() {
        let mut opts = PlanOptions::default();
        opts.user_signatures.push(UserSignature {
            key: String::from("sig.tok"),
            literal: String::from("TOK-WIDE-HIT"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        });
        let plan = Arc::new(
            DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
        );
        let cfg = PipelineConfig::default();
        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            1,
        ));
        let tel = Arc::new(TelemetryTracker::new());
        let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov),
            Arc::clone(&tel),
        ));
        let shared = PipelineShared::new(
            &cfg,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::new()),
            gov,
            mem_sink,
            tel,
            Arc::new(AtomicBool::new(false)),
            true,
        );
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let mut writer = VecBatchWriter(Vec::new());
        let mut state = RecordStreamState {
            object_id: 7,
            shared: &shared,
            scratch: &mut scratch,
            active_handle: None,
            emitter: BatchEmitter::new(&mut writer, 64 * 1024),
            accum: ObjectScanAccum::default(),
            norm_buf: String::new(),
        };

        // 1. Stack fast-path (`<= 32` columns).
        let narrow: Vec<OwnedRecordField> = (0..8)
            .map(|c| {
                let val = if c == 5 { "TOK-WIDE-HIT" } else { "clean" };
                OwnedRecordField::new(format!("col_{c}"), val, Vec::new())
            })
            .collect();
        state.scan_batch("db://t", &narrow, 1).unwrap();

        // 2. Heap fallback (`> 32` columns).
        let wide: Vec<OwnedRecordField> = (0..40)
            .map(|c| {
                let val = if c == 37 { "TOK-WIDE-HIT" } else { "clean" };
                OwnedRecordField::new(format!("col_{c}"), val, Vec::new())
            })
            .collect();
        state.scan_batch("db://t", &wide, 2).unwrap();

        assert_eq!(state.accum.occurrence_count, 2);
        assert_eq!(state.emitter.pending_findings.len(), 2);
    }
}

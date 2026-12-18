//! Two-pool deadlock-free streaming execution pipeline (`io_threads` + fixed CPU workers).

mod child_spill;
pub mod config;
pub mod context;
pub mod emitter;
pub mod extract_sink;
pub mod striping;
mod text_overlap;
pub mod workers;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_detect::{DetectionPlan, DetectionScratch};
use ads_extract::{CpuThreadLimiter, ExtractorRegistry};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{
    ErrorKind, GiantFileCheckpoint, IncrementalBaseline, ObjectStatus, ResultSink,
    ScanLifecycleState, TelemetryTracker, WorkerResultWriter,
};
use ads_types::{ObjectFlags, ReadPlan};
use crossbeam_channel::bounded;

pub use config::{
    ContextStorePolicy, DEFAULT_ACTIVE_TELEMETRY_THRESHOLD_BYTES, DEFAULT_IO_THREADS,
    DEFAULT_QUEUE_CAPACITY, DEFAULT_STRIPE_SIZE_BYTES, DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES,
    MAX_STORED_CONTEXT_BYTES, PipelineConfig, PipelineError, PipelineRunReport,
};
use config::{ObjectTelemetryWriter, PipelineShared};
use extract_sink::process_cpu_task;
use striping::finalize_paused_from_drain;
use workers::{
    CpuTask, DiscoveredItem, PreparedTaskBatch, cpu_worker_loop, io_worker_loop,
    open_worker_scratch, prepare_object, send_with_stop,
};

use crate::source::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent};
use crate::stdin::{STDIN_SOURCE_ID, STDIN_SOURCE_URI};

const RACY_CLEAN_WINDOW_NS: u64 = 2_000_000_000;

/// Two-pool streaming scan executor (`Discovery + I/O` -> bounded channel -> fixed `CPU` workers).
#[derive(Debug, Clone)]
pub struct ScanPipeline {
    config: PipelineConfig,
    cpu_thread_limiter: Option<Arc<CpuThreadLimiter>>,
}

impl ScanPipeline {
    /// Creates a new [`ScanPipeline`] with the provided [`PipelineConfig`].
    #[must_use]
    pub const fn new(config: PipelineConfig) -> Self {
        Self {
            config,
            cpu_thread_limiter: None,
        }
    }

    /// Attaches a shared [`CpuThreadLimiter`] for nested extractor worker threads.
    #[must_use]
    pub fn with_cpu_thread_limiter(mut self, limiter: Arc<CpuThreadLimiter>) -> Self {
        self.cpu_thread_limiter = Some(limiter);
        self
    }

    /// Returns the active [`PipelineConfig`].
    #[must_use]
    pub const fn config(&self) -> &PipelineConfig {
        &self.config
    }

    /// Executes a complete scan across `source`, emitting findings and summaries into `sink`.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        &self,
        source: &dyn DataSource,
        plan: Arc<DetectionPlan>,
        registry: Arc<ExtractorRegistry>,
        governor: Arc<MemoryGovernor>,
        sink: Arc<dyn ResultSink>,
        telemetry: Arc<TelemetryTracker>,
        cancel: Arc<AtomicBool>,
    ) -> Result<PipelineRunReport, PipelineError> {
        self.validate_config()?;

        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PipelineError::Cancelled);
        }

        // Preflight active external analyzers (verifying > 4 MiB companions and running init())
        // before traversing objects so digest mismatches or init failures abort immediately.
        for analyzer in &self.config.analyzer_backends {
            if let Err(reason) = analyzer.ensure_initialized() {
                return Err(PipelineError::AnalyzerPreflightFailed {
                    plugin_id: analyzer.backend_id().to_owned(),
                    reason,
                });
            }
        }

        let is_synchronous = matches!(
            self.config.memory_profile,
            MemoryProfile::EmbeddedUdf { .. }
        ) || self.config.cpu_threads == 0;

        let append_telemetry = self.config.resume_state.is_some();
        let object_telemetry = match &self.config.object_telemetry_path {
            Some(path) => Some(Arc::new(ObjectTelemetryWriter::open(
                path,
                append_telemetry,
            )?)),
            None => None,
        };

        let shared = PipelineShared::new(
            &self.config,
            plan,
            registry,
            governor,
            sink,
            telemetry,
            cancel,
            is_synchronous,
        )
        .with_cpu_thread_limiter(self.cpu_thread_limiter.clone())
        .with_object_telemetry(object_telemetry);

        let result = if is_synchronous {
            run_synchronous(source, &shared)
        } else {
            run_multithreaded(source, &shared)
        };
        if let Err(err) = shared.flush_object_telemetry()
            && result.is_ok()
        {
            return Err(err.into());
        }
        result
    }

    fn validate_config(&self) -> Result<(), PipelineError> {
        if self.config.stripe_size_bytes == 0 {
            return Err(PipelineError::InvalidConfig(String::from(
                "stripe_size_bytes must be > 0",
            )));
        }
        if let ReadPlan::FastScan {
            num_windows,
            window_size,
            ..
        } = self.config.read_plan
            && (num_windows == 0 || window_size == 0)
        {
            return Err(PipelineError::InvalidConfig(String::from(
                "FastScan requires num_windows > 0 and window_size > 0",
            )));
        }
        Ok(())
    }
}

enum DiscoveryDisposition {
    SkipPreScan,
    Scan {
        object_id: u64,
        resume_giant: Option<GiantFileCheckpoint>,
    },
}

fn giant_checkpoint_matches(cp: &GiantFileCheckpoint, object: &DiscoveredObject) -> bool {
    if cp.watermark_byte == 0
        || cp.total_bytes != object.total_bytes
        || cp.watermark_byte >= object.total_bytes
    {
        return false;
    }
    match (&cp.source_fingerprint, &object.source_fingerprint) {
        (Some(a), Some(b)) => a == b,
        (None, None) => true,
        _ => false,
    }
}

fn should_skip_incremental(
    object: &DiscoveredObject,
    config: &PipelineConfig,
    baseline: &IncrementalBaseline,
) -> bool {
    if baseline.plan_fingerprint != config.plan_fingerprint {
        return false;
    }
    let Some(entry) = baseline.entries.get(&object.uri) else {
        return false;
    };
    if entry.status == ObjectStatus::Errored {
        return false;
    }
    let Some(current_fp) = &object.source_fingerprint else {
        return false;
    };
    let fp_matches = current_fp.size_bytes == entry.source_fingerprint.size_bytes
        && current_fp.mtime_ns == entry.source_fingerprint.mtime_ns
        && current_fp.etag_or_inode == entry.source_fingerprint.etag_or_inode
        && match (
            &current_fp.content_sha256,
            &entry.source_fingerprint.content_sha256,
        ) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
    if !fp_matches {
        return false;
    }
    match current_fp.mtime_ns {
        None | Some(0) => {
            let is_local_fs =
                object.source_id == crate::fs::FS_SOURCE_ID || object.uri.starts_with("file://");
            // Local filesystems store `dev:ino` in `etag_or_inode`, which stays constant across
            // in-place overwrites of the same size; trust `etag_or_inode` without mtime only for
            // non-FS sources, while `content_sha256` remains valid for all sources.
            let has_nonempty_etag = !is_local_fs
                && current_fp
                    .etag_or_inode
                    .as_deref()
                    .is_some_and(|s| !s.is_empty());
            let has_matching_sha256 = matches!(
                (
                    &current_fp.content_sha256,
                    &entry.source_fingerprint.content_sha256,
                ),
                (Some(a), Some(b)) if a == b
            );
            if !has_nonempty_etag && !has_matching_sha256 {
                return false;
            }
        }
        Some(mtime_ns) => {
            let cutoff_ns = baseline
                .baseline_started_at_ns
                .saturating_sub(RACY_CLEAN_WINDOW_NS);
            if i128::from(mtime_ns) >= i128::from(cutoff_ns) {
                return false;
            }
        }
    }
    !(matches!(config.read_plan, ReadPlan::Full)
        && entry.object_flags.contains(ObjectFlags::FAST_SCANNED))
}

fn classify_discovered_object(
    object: &DiscoveredObject,
    shared: &PipelineShared<'_>,
) -> DiscoveryDisposition {
    if object.source_id == STDIN_SOURCE_ID || object.uri == STDIN_SOURCE_URI {
        return DiscoveryDisposition::Scan {
            object_id: shared.alloc_object_id(),
            resume_giant: None,
        };
    }

    if let Some(rs) = &shared.config.resume_state {
        match rs.completed_uris.get(&object.uri) {
            Some(ObjectStatus::Clean | ObjectStatus::Affected | ObjectStatus::Skipped) => {
                return DiscoveryDisposition::SkipPreScan;
            }
            Some(ObjectStatus::Errored) => {
                if shared.config.retry_errors {
                    return DiscoveryDisposition::Scan {
                        object_id: shared.alloc_object_id(),
                        resume_giant: None,
                    };
                }
                return DiscoveryDisposition::SkipPreScan;
            }
            None => {}
        }
        if let Some(cp) = rs.giant_checkpoints.get(&object.uri)
            && giant_checkpoint_matches(cp, object)
        {
            return DiscoveryDisposition::Scan {
                object_id: cp.object_id,
                resume_giant: Some(cp.clone()),
            };
        }
    }

    if let Some(baseline) = &shared.config.incremental_baseline
        && should_skip_incremental(object, shared.config, baseline)
    {
        return DiscoveryDisposition::SkipPreScan;
    }

    DiscoveryDisposition::Scan {
        object_id: shared.alloc_object_id(),
        resume_giant: None,
    }
}

fn should_skip_discovery_error(uri: &str, source_id: &str, shared: &PipelineShared<'_>) -> bool {
    if source_id == STDIN_SOURCE_ID || uri == STDIN_SOURCE_URI {
        return false;
    }
    let Some(rs) = &shared.config.resume_state else {
        return false;
    };
    match rs.completed_uris.get(uri) {
        Some(ObjectStatus::Clean | ObjectStatus::Affected | ObjectStatus::Skipped) => true,
        Some(ObjectStatus::Errored) => !shared.config.retry_errors,
        None => false,
    }
}

fn discovery_error_task(
    uri: String,
    source_id: String,
    bytes: u64,
    error_kind: ErrorKind,
    message: String,
    shared: &PipelineShared<'_>,
) -> CpuTask {
    shared.telemetry.record_discovered(bytes);
    shared.telemetry.record_selected(bytes);
    let object_id = shared.alloc_object_id();
    CpuTask::Errored {
        object_id,
        uri,
        source_id,
        total_bytes: bytes,
        source_fingerprint: None,
        error_kind,
        message,
    }
}

fn run_sync_task(
    task: CpuTask,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    objects_processed: &mut u64,
    findings_emitted: &mut u64,
) -> bool {
    match process_cpu_task(task, shared, scratch, writer) {
        Ok((objs, sent_count)) => {
            *objects_processed = objects_processed.saturating_add(objs);
            *findings_emitted = findings_emitted.saturating_add(sent_count);
            true
        }
        Err(err) => {
            shared.record_fatal_error(err);
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_sync_discovery_event(
    event: DiscoveryEvent,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    objects_processed: &mut u64,
    findings_emitted: &mut u64,
) -> bool {
    if shared.is_stopping() {
        return false;
    }
    match event {
        DiscoveryEvent::SkippedPreScan { bytes, .. } => {
            shared.telemetry.record_discovered(bytes);
            shared.telemetry.record_skipped_pre_scan(bytes);
            true
        }
        DiscoveryEvent::Error {
            uri,
            source_id,
            bytes,
            error_kind,
            message,
        } => {
            if should_skip_discovery_error(&uri, &source_id, shared) {
                shared.telemetry.record_discovered(bytes);
                shared.telemetry.record_skipped_pre_scan(bytes);
                return true;
            }
            let task = discovery_error_task(uri, source_id, bytes, error_kind, message, shared);
            run_sync_task(
                task,
                shared,
                scratch,
                writer,
                objects_processed,
                findings_emitted,
            )
        }
        DiscoveryEvent::Object(object) => {
            shared.telemetry.record_discovered(object.total_bytes);
            let (object_id, resume_giant) = match classify_discovered_object(&object, shared) {
                DiscoveryDisposition::SkipPreScan => {
                    shared.telemetry.record_skipped_pre_scan(object.total_bytes);
                    return true;
                }
                DiscoveryDisposition::Scan {
                    object_id,
                    resume_giant,
                } => (object_id, resume_giant),
            };
            shared.telemetry.record_selected(object.total_bytes);
            let task =
                match prepare_object(object_id, object, resume_giant, source, shared, false, 0) {
                    Ok(Some(PreparedTaskBatch::Single(task))) => *task,
                    Ok(Some(PreparedTaskBatch::Striped { .. })) => unreachable!(),
                    Ok(None) => return false,
                    Err(err) => {
                        shared.record_fatal_error(err);
                        return false;
                    }
                };
            run_sync_task(
                task,
                shared,
                scratch,
                writer,
                objects_processed,
                findings_emitted,
            )
        }
    }
}

fn run_synchronous(
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
) -> Result<PipelineRunReport, PipelineError> {
    let (mut scratch, _scratch_lease) = open_worker_scratch(&shared.plan, &shared.governor, 1)?;
    let mut writer = shared.sink.open_worker_writer(0)?;

    let mut objects_processed = 0u64;
    let mut findings_emitted = 0u64;

    let cancel_cb = || shared.is_stopping();
    let discover_res = source.discover(&cancel_cb, &mut |event| {
        handle_sync_discovery_event(
            event,
            source,
            shared,
            &mut scratch,
            writer.as_mut(),
            &mut objects_processed,
            &mut findings_emitted,
        )
    });

    if let Some(fatal) = shared.take_fatal_error() {
        return Err(fatal);
    }
    if shared.is_cancelling() {
        return Err(PipelineError::Cancelled);
    }
    let paused = shared.is_pausing();
    match discover_res {
        Ok(()) => {}
        Err(DataSourceError::Cancelled) if paused => {}
        Err(err) => return Err(err.into()),
    }
    writer.flush()?;

    let lifecycle_state = if paused {
        let state = ScanLifecycleState::Paused {
            epoch: shared.active_epoch,
        };
        shared.sink.record_state_transition(state)?;
        state
    } else {
        shared.telemetry.mark_discovery_finished();
        ScanLifecycleState::Completed
    };

    Ok(PipelineRunReport {
        worker_threads_spawned: 0,
        io_threads_spawned: 0,
        cpu_threads_spawned: 0,
        objects_processed,
        findings_emitted,
        lifecycle_state,
    })
}

fn dispatch_multithreaded_discovery(
    event: DiscoveryEvent,
    disc_tx: &crossbeam_channel::Sender<DiscoveredItem>,
    shared: &PipelineShared<'_>,
) -> bool {
    if shared.is_stopping() {
        return false;
    }
    match event {
        DiscoveryEvent::SkippedPreScan { bytes, .. } => {
            shared.telemetry.record_discovered(bytes);
            shared.telemetry.record_skipped_pre_scan(bytes);
            true
        }
        DiscoveryEvent::Error {
            uri,
            source_id,
            bytes,
            error_kind,
            message,
        } => {
            shared.telemetry.record_discovered(bytes);
            if should_skip_discovery_error(&uri, &source_id, shared) {
                shared.telemetry.record_skipped_pre_scan(bytes);
                return true;
            }
            shared.telemetry.record_selected(bytes);
            let object_id = shared.alloc_object_id();
            send_with_stop(
                disc_tx,
                DiscoveredItem::DiscoveryError {
                    object_id,
                    uri,
                    source_id,
                    bytes,
                    error_kind,
                    message,
                },
                shared,
            )
        }
        DiscoveryEvent::Object(object) => {
            shared.telemetry.record_discovered(object.total_bytes);
            let (object_id, resume_giant) = match classify_discovered_object(&object, shared) {
                DiscoveryDisposition::SkipPreScan => {
                    shared.telemetry.record_skipped_pre_scan(object.total_bytes);
                    return true;
                }
                DiscoveryDisposition::Scan {
                    object_id,
                    resume_giant,
                } => (object_id, resume_giant),
            };
            shared.telemetry.record_selected(object.total_bytes);
            send_with_stop(
                disc_tx,
                DiscoveredItem::Object {
                    object_id,
                    object: Box::new(object),
                    resume_giant,
                },
                shared,
            )
        }
    }
}

fn run_multithreaded(
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
) -> Result<PipelineRunReport, PipelineError> {
    let io_threads = shared.config.io_threads.max(1);
    let cpu_threads = shared.config.cpu_threads.max(1);
    let queue_cap = shared.config.queue_capacity.max(1);

    let (disc_tx, disc_rx) = bounded::<DiscoveredItem>(queue_cap);
    let (cpu_tx, cpu_rx) = bounded::<CpuTask>(queue_cap);

    let mut total_objects = 0u64;
    let mut total_findings = 0u64;

    let discover_res = std::thread::scope(|scope| {
        let mut cpu_handles = Vec::with_capacity(cpu_threads);
        for tid in 0..cpu_threads {
            let rx = cpu_rx.clone();
            cpu_handles.push(scope.spawn(move || cpu_worker_loop(tid, rx, shared, cpu_threads)));
        }
        drop(cpu_rx);

        let mut io_handles = Vec::with_capacity(io_threads);
        for _ in 0..io_threads {
            let rx = disc_rx.clone();
            let tx = cpu_tx.clone();
            io_handles.push(scope.spawn(move || {
                io_worker_loop(rx, tx, source, shared, cpu_threads);
            }));
        }
        drop(disc_rx);
        drop(cpu_tx);

        let cancel_cb = || shared.is_stopping();
        let disc_result = source.discover(&cancel_cb, &mut |event| {
            dispatch_multithreaded_discovery(event, &disc_tx, shared)
        });

        match &disc_result {
            Ok(()) if !shared.is_stopping() => {
                shared.telemetry.mark_discovery_finished();
            }
            Ok(()) => {}
            Err(DataSourceError::Cancelled) if shared.is_pausing() && !shared.is_cancelling() => {}
            Err(err) => {
                shared.record_fatal_error(err.clone().into());
            }
        }
        drop(disc_tx);

        for handle in io_handles {
            if handle.join().is_err() {
                shared.record_fatal_error(PipelineError::WorkerPanicked(String::from(
                    "I/O worker thread panicked",
                )));
            }
        }

        for handle in cpu_handles {
            match handle.join() {
                Ok((objs, finds)) => {
                    total_objects = total_objects.saturating_add(objs);
                    total_findings = total_findings.saturating_add(finds);
                }
                Err(_) => {
                    shared.record_fatal_error(PipelineError::WorkerPanicked(String::from(
                        "CPU worker thread panicked",
                    )));
                }
            }
        }

        disc_result
    });

    if let Some(fatal) = shared.take_fatal_error() {
        return Err(fatal);
    }
    if shared.is_cancelling() {
        return Err(PipelineError::Cancelled);
    }
    let paused = shared.is_pausing();
    match discover_res {
        Ok(()) => {}
        Err(DataSourceError::Cancelled) if paused => {}
        Err(err) => return Err(err.into()),
    }

    let lifecycle_state = if paused {
        finalize_paused_multithreaded(shared, &mut total_objects, &mut total_findings)?
    } else {
        ScanLifecycleState::Completed
    };

    Ok(PipelineRunReport {
        worker_threads_spawned: io_threads.saturating_add(cpu_threads),
        io_threads_spawned: io_threads,
        cpu_threads_spawned: cpu_threads,
        objects_processed: total_objects,
        findings_emitted: total_findings,
        lifecycle_state,
    })
}

fn finalize_paused_multithreaded(
    shared: &PipelineShared<'_>,
    total_objects: &mut u64,
    total_findings: &mut u64,
) -> Result<ScanLifecycleState, PipelineError> {
    let unfinished = shared.active_stripes.drain_unfinished();
    if !unfinished.is_empty() {
        let mut drain_scratch = match shared.config.context_store_policy {
            ContextStorePolicy::Off => None,
            ContextStorePolicy::SanitizedAllFindings { .. } => {
                Some(open_worker_scratch(&shared.plan, &shared.governor, 1)?)
            }
        };
        let mut drain_writer = shared.sink.open_worker_writer(0)?;
        for state in unfinished {
            let scratch_opt = drain_scratch.as_mut().map(|(sc, _)| sc);
            let (objs, finds) =
                finalize_paused_from_drain(&state, shared, scratch_opt, drain_writer.as_mut())?;
            *total_objects = total_objects.saturating_add(objs);
            *total_findings = total_findings.saturating_add(finds);
        }
        drain_writer.flush()?;
    }
    let lifecycle_state = ScanLifecycleState::Paused {
        epoch: shared.active_epoch,
    };
    shared.sink.record_state_transition(lifecycle_state)?;
    Ok(lifecycle_state)
}

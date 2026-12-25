//! Two-pool deadlock-free streaming execution pipeline (`io_threads` + fixed CPU workers).

mod child_spill;
pub mod config;
pub mod context;
pub mod emitter;
pub mod extract_sink;
#[cfg(test)]
mod extract_sink_tests;
mod finding_builder;
mod record_stream;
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
    ScanLifecycleState, SourceCheckpoint, TelemetryTracker, WorkerResultWriter,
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
        resume_giant: Option<Box<GiantFileCheckpoint>>,
        resume_source: Option<Box<SourceCheckpoint>>,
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
    let lookup_uri = ads_types::sanitize_uri(&object.uri);
    let Some(entry) = baseline.entries.get(lookup_uri.as_ref()) else {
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
            resume_source: None,
        };
    }

    if let Some(rs) = &shared.config.resume_state {
        let lookup_uri = ads_types::sanitize_uri(&object.uri);
        match rs.completed_uris.get(lookup_uri.as_ref()) {
            Some(ObjectStatus::Clean | ObjectStatus::Affected | ObjectStatus::Skipped) => {
                return DiscoveryDisposition::SkipPreScan;
            }
            Some(ObjectStatus::Errored) => {
                if shared.config.retry_errors {
                    return DiscoveryDisposition::Scan {
                        object_id: shared.alloc_object_id(),
                        resume_giant: None,
                        resume_source: None,
                    };
                }
                return DiscoveryDisposition::SkipPreScan;
            }
            None => {}
        }
        if let Some(cp) = rs.giant_checkpoints.get(lookup_uri.as_ref())
            && giant_checkpoint_matches(cp, object)
        {
            return DiscoveryDisposition::Scan {
                object_id: cp.object_id,
                resume_giant: Some(Box::new(cp.clone())),
                resume_source: None,
            };
        }
        if let Some(cp) = rs.source_checkpoints.get(lookup_uri.as_ref()) {
            return DiscoveryDisposition::Scan {
                object_id: cp.object_id,
                resume_giant: None,
                resume_source: Some(Box::new(cp.clone())),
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
        resume_source: None,
    }
}

fn should_skip_discovery_error(uri: &str, source_id: &str, shared: &PipelineShared<'_>) -> bool {
    if source_id == STDIN_SOURCE_ID || uri == STDIN_SOURCE_URI {
        return false;
    }
    let Some(rs) = &shared.config.resume_state else {
        return false;
    };
    let lookup_uri = ads_types::sanitize_uri(uri);
    match rs.completed_uris.get(lookup_uri.as_ref()) {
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
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    objects_processed: &mut u64,
    findings_emitted: &mut u64,
) -> bool {
    match process_cpu_task(task, source, shared, scratch, writer) {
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
    io_scratch: &mut Vec<u8>,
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
                source,
                shared,
                scratch,
                writer,
                objects_processed,
                findings_emitted,
            )
        }
        DiscoveryEvent::Object(object) => {
            shared.telemetry.record_discovered(object.total_bytes);
            let (object_id, resume_giant, resume_source) =
                match classify_discovered_object(&object, shared) {
                    DiscoveryDisposition::SkipPreScan => {
                        shared.telemetry.record_skipped_pre_scan(object.total_bytes);
                        return true;
                    }
                    DiscoveryDisposition::Scan {
                        object_id,
                        resume_giant,
                        resume_source,
                    } => (object_id, resume_giant, resume_source),
                };
            shared.telemetry.record_selected(object.total_bytes);
            let task = match prepare_object(
                object_id,
                object,
                resume_giant.map(|cp| *cp),
                resume_source.map(|cp| *cp),
                source,
                shared,
                false,
                0,
                io_scratch,
            ) {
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
                source,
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
    let (mut scratch, _scratch_lease) = open_worker_scratch(
        &shared.plan,
        &shared.governor,
        1,
        shared.config.custom_validator.is_some(),
    )?;
    let mut writer = shared.sink.open_worker_writer(0)?;

    let mut objects_processed = 0u64;
    let mut findings_emitted = 0u64;
    let mut io_scratch = Vec::new();

    let cancel_cb = || shared.is_stopping();
    let discover_res = source.discover(&cancel_cb, &mut |event| {
        handle_sync_discovery_event(
            event,
            source,
            shared,
            &mut scratch,
            writer.as_mut(),
            &mut io_scratch,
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
    let hybrid_gave_up_count = scratch.hybrid_gave_up_count();
    if hybrid_gave_up_count > 0 {
        shared.sink.report_hybrid_gave_up(hybrid_gave_up_count)?;
    }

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
        hybrid_gave_up_count,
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
            let (object_id, resume_giant, resume_source) =
                match classify_discovered_object(&object, shared) {
                    DiscoveryDisposition::SkipPreScan => {
                        shared.telemetry.record_skipped_pre_scan(object.total_bytes);
                        return true;
                    }
                    DiscoveryDisposition::Scan {
                        object_id,
                        resume_giant,
                        resume_source,
                    } => (object_id, resume_giant, resume_source),
                };
            shared.telemetry.record_selected(object.total_bytes);
            send_with_stop(
                disc_tx,
                DiscoveredItem::Object {
                    object_id,
                    object: Box::new(object),
                    resume_giant: resume_giant.map(|cp| *cp),
                    resume_source,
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
    let mut total_hybrid_gave_up = 0u64;

    let discover_res = std::thread::scope(|scope| {
        let mut cpu_handles = Vec::with_capacity(cpu_threads);
        for tid in 0..cpu_threads {
            let rx = cpu_rx.clone();
            cpu_handles
                .push(scope.spawn(move || cpu_worker_loop(tid, rx, source, shared, cpu_threads)));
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
                Ok((objs, finds, gave_up)) => {
                    total_objects = total_objects.saturating_add(objs);
                    total_findings = total_findings.saturating_add(finds);
                    total_hybrid_gave_up = total_hybrid_gave_up.saturating_add(gave_up);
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
        finalize_paused_multithreaded(
            shared,
            &mut total_objects,
            &mut total_findings,
            &mut total_hybrid_gave_up,
        )?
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
        hybrid_gave_up_count: total_hybrid_gave_up,
    })
}

fn finalize_paused_multithreaded(
    shared: &PipelineShared<'_>,
    total_objects: &mut u64,
    total_findings: &mut u64,
    total_hybrid_gave_up: &mut u64,
) -> Result<ScanLifecycleState, PipelineError> {
    let unfinished = shared.active_stripes.drain_unfinished();
    if !unfinished.is_empty() {
        let mut drain_scratch = match shared.config.context_store_policy {
            ContextStorePolicy::Off => None,
            ContextStorePolicy::SanitizedAllFindings { .. } => Some(open_worker_scratch(
                &shared.plan,
                &shared.governor,
                1,
                shared.config.custom_validator.is_some(),
            )?),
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
        if let Some((ref sc, _)) = drain_scratch {
            let gave_up = sc.hybrid_gave_up_count();
            if gave_up > 0 {
                shared.sink.report_hybrid_gave_up(gave_up)?;
                *total_hybrid_gave_up = total_hybrid_gave_up.saturating_add(gave_up);
            }
        }
    }
    let lifecycle_state = ScanLifecycleState::Paused {
        epoch: shared.active_epoch,
    };
    shared.sink.record_state_transition(lifecycle_state)?;
    Ok(lifecycle_state)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use ads_detect::StreamCandidate;
    use ads_extract::RandomAccessSource;
    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_mem::{MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_pack::{
        ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
        compute_pack_key_id,
    };
    use ads_pattern::{BoundaryRule, BoundarySpec};
    use ads_sink::{
        FindingBatch, ScanProgressSnapshot, ScanSummary, SinkError, WorkerResultWriter,
    };
    use ads_types::{DetectorId, Normalizer, PluginFaultSummary, Severity};
    use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, ValidatorStrength};
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;
    use crate::pipeline::striping::StripedObjectState;
    use crate::source::DiscoveredObject;

    struct MemRandomAccess(Vec<u8>);

    impl RandomAccessSource for MemRandomAccess {
        fn len(&self) -> u64 {
            u64::try_from(self.0.len()).unwrap_or(u64::MAX)
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = usize::try_from(offset)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset"))?;
            if start >= self.0.len() {
                return Ok(0);
            }
            let avail = self.0.len() - start;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum DrainSinkEvent {
        HybridGaveUp(u64),
        StateTransition(ScanLifecycleState),
    }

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

    struct RecordingDrainSink {
        telemetry: Arc<TelemetryTracker>,
        events: Mutex<Vec<DrainSinkEvent>>,
    }

    impl ResultSink for RecordingDrainSink {
        fn open_worker_writer(
            &self,
            _worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            Ok(Box::new(NoopWriter))
        }
        fn report_plugin_fault(&self, _fault: PluginFaultSummary) -> Result<(), SinkError> {
            Ok(())
        }
        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.telemetry.snapshot()
        }
        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            Ok(ScanSummary::default())
        }
        fn close(&self) {}
        fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
            self.events
                .lock()
                .unwrap()
                .push(DrainSinkEvent::StateTransition(state));
            Ok(())
        }
        fn report_hybrid_gave_up(&self, delta: u64) -> Result<(), SinkError> {
            self.events
                .lock()
                .unwrap()
                .push(DrainSinkEvent::HybridGaveUp(delta));
            Ok(())
        }
    }

    #[allow(clippy::too_many_lines)]
    fn build_drain_stress_plan() -> Arc<DetectionPlan> {
        let sk = SigningKey::from_bytes(&[14u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        let scoring = ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 2.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        };
        let mask_val = ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::PreserveFormat,
            keep_first: 2,
            keep_last: 2,
            mask_char: '*',
        })
        .unwrap();
        let normalizer = ciborium::Value::serialized(&Normalizer::Raw).unwrap();
        let validators = ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap();
        let recognizer = ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap();
        let scoring_val = ciborium::Value::serialized(&scoring).unwrap();

        let mut owned_keys = Vec::with_capacity(66);
        let mut owned_pats = Vec::with_capacity(66);
        for i in 0..64 {
            owned_keys.push(format!("stress.rule.{i:02}"));
            if i == 0 {
                owned_pats.push(String::from(r"[ab]{1,18}a[ab]{1,18}Z"));
            } else {
                owned_pats.push(format!(r"R{i:02}[A-Z]{{4}}[0-9]{{4}}"));
            }
        }
        owned_keys.push(String::from("stress.dense.overlap"));
        owned_pats.push(String::from(r"\d{2,4}"));
        owned_keys.push(String::from("stress.card"));
        owned_pats.push(String::from(r"\d{4} \d{4} \d{4} \d{4}"));

        let mut detectors = Vec::with_capacity(66);
        for i in 0..owned_keys.len() {
            let boundary = if i == 65 {
                BoundaryRule::symmetric(BoundarySpec::Digit)
            } else {
                BoundaryRule::default()
            };
            detectors.push(
                cbor!({
                    "key" => owned_keys[i].as_str(),
                    "version" => "1.0.0",
                    "severity" => "medium",
                    "category" => "stress",
                    "jurisdiction" => "global",
                    "pattern" => owned_pats[i].as_str(),
                    "capabilities_required" => [],
                    "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
                    "normalizer" => normalizer.clone(),
                    "normalizer_version" => 1u64,
                    "validators" => validators.clone(),
                    "recognizer" => recognizer.clone(),
                    "scoring" => scoring_val.clone(),
                    "mask_default" => mask_val.clone(),
                })
                .unwrap(),
            );
        }

        let payload = cbor!({
            "pack_id" => "ads.stress.drain",
            "pack_version" => "1.0.0",
            "min_engine_abi" => 1u64,
            "detectors" => detectors,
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

        let mut sign_input = Vec::with_capacity(header.len() + compressed.len());
        sign_input.extend_from_slice(&header);
        sign_input.extend_from_slice(&compressed);
        let sig = sk.sign(&sign_input);

        let mut pack_bytes = Vec::with_capacity(sign_input.len() + 64);
        pack_bytes.extend_from_slice(&header);
        pack_bytes.extend_from_slice(&sig.to_bytes());
        pack_bytes.extend_from_slice(&compressed);

        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn finalize_paused_multithreaded_reports_drain_scratch_hybrid_gave_up_before_paused() {
        let plan = build_drain_stress_plan();
        let caps = PoolCapacities {
            compute_scratch: 4 * 1024 * 1024,
            chunk_slab_arena: 8 * 1024 * 1024,
            container_state: 4 * 1024 * 1024,
            findings_stream: 8 * 1024 * 1024,
        };
        let total = caps.compute_scratch
            + caps.chunk_slab_arena
            + caps.container_state
            + caps.findings_stream;
        let governor = Arc::new(MemoryGovernor::from_plan(MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: total.max(64 * 1024 * 1024),
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: total.max(64 * 1024 * 1024),
            total_budget_bytes: total,
            pools: caps,
            container_admission_slots: 2,
            io_threads: 1,
            cpu_threads: 2,
        }));
        let telemetry = Arc::new(TelemetryTracker::new());
        let sink = Arc::new(RecordingDrainSink {
            telemetry: Arc::clone(&telemetry),
            events: Mutex::new(Vec::new()),
        });
        let config = PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            stripe_size_bytes: 256 * 1024,
            stripe_split_threshold_bytes: 256 * 1024,
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 256 },
            ..PipelineConfig::default()
        };
        let shared = PipelineShared::new(
            &config,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            Arc::clone(&governor),
            Arc::clone(&sink) as Arc<dyn ResultSink>,
            Arc::clone(&telemetry),
            Arc::new(AtomicBool::new(false)),
            false,
        );

        // Build 512 KiB of binary thrash so 80 boundary candidates span ~160 KiB of context scans
        // in `drain_scratch`, reliably triggering `HybridDfa GaveUp`.
        let mut thrash = String::with_capacity(512 * 1024);
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        for idx in 0..500_000 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            thrash.push(if (rng >> 63) == 1 { 'a' } else { 'b' });
            if idx > 0 && idx % 1_000 == 0 {
                thrash.push('Z');
            }
        }
        let raw_bytes = thrash.into_bytes();
        let total_len = u64::try_from(raw_bytes.len()).unwrap();
        let source: Arc<dyn RandomAccessSource> = Arc::new(MemRandomAccess(raw_bytes.clone()));
        let obj = DiscoveredObject {
            uri: String::from("file:///drain_thrash.txt"),
            source_id: String::from("test"),
            file_name: Some(String::from("drain_thrash.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: total_len,
            source_fingerprint: None,
            opaque_key: String::from("drain_thrash.txt"),
        };
        let slot_guard = shared
            .active_stripes
            .acquire_slot(&shared)
            .expect("acquire slot");
        let state = StripedObjectState::new(
            1,
            obj,
            source,
            total_len,
            0,
            256 * 1024,
            Arc::clone(&telemetry),
            slot_guard,
            None,
            None,
        );

        let mut candidates = Vec::new();
        for idx in 0..80u64 {
            let start = 2_000 + idx * 2_000;
            let end = start + 10;
            let raw = String::from_utf8(
                raw_bytes[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()].to_vec(),
            )
            .unwrap();
            candidates.push((
                StreamCandidate {
                    detector_id: DetectorId(0),
                    severity: Severity::Medium,
                    field_index: None,
                    flags: ads_types::FindingFlags::EMPTY,
                    validator_strength: ValidatorStrength::None,
                    start,
                    end,
                    confidence: 1.0,
                    confidence_bp: 10_000,
                },
                raw,
            ));
        }
        state.seed_paused_boundary_for_test(256 * 1024, candidates);
        shared.active_stripes.register(state);

        let mut total_objects = 0u64;
        let mut total_findings = 0u64;
        let mut total_hybrid_gave_up = 0u64;
        let lifecycle = finalize_paused_multithreaded(
            &shared,
            &mut total_objects,
            &mut total_findings,
            &mut total_hybrid_gave_up,
        )
        .expect("finalize_paused_multithreaded");

        assert_eq!(lifecycle, ScanLifecycleState::Paused { epoch: 0 });
        assert!(
            total_hybrid_gave_up > 0,
            "expected drain_scratch in finalize_paused_multithreaded to trigger HybridDfa GaveUp"
        );
        assert!(total_findings > 0);

        let events = sink.events.lock().unwrap().clone();
        let paused_idx = events
            .iter()
            .position(|e| {
                *e == DrainSinkEvent::StateTransition(ScanLifecycleState::Paused { epoch: 0 })
            })
            .expect("must record Paused transition");
        let mut recorded_sum = 0u64;
        for (idx, event) in events.iter().enumerate() {
            if let DrainSinkEvent::HybridGaveUp(delta) = *event {
                assert!(
                    idx < paused_idx,
                    "drain_scratch report_hybrid_gave_up({delta}) at idx {idx} must precede Paused at idx {paused_idx}"
                );
                recorded_sum = recorded_sum.saturating_add(delta);
            }
        }
        assert_eq!(recorded_sum, total_hybrid_gave_up);
    }
}

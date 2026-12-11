//! Two-pool deadlock-free streaming execution pipeline (`io_threads` + fixed CPU workers).

pub mod config;
pub mod emitter;
pub mod extract_sink;
pub mod striping;
pub mod workers;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_detect::{DetectionPlan, DetectionScratch};
use ads_extract::ExtractorRegistry;
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{ErrorKind, ResultSink, TelemetryTracker, WorkerResultWriter};
use ads_types::ReadPlan;
use crossbeam_channel::bounded;

pub use config::{
    DEFAULT_ACTIVE_TELEMETRY_THRESHOLD_BYTES, DEFAULT_IO_THREADS, DEFAULT_QUEUE_CAPACITY,
    DEFAULT_STRIPE_SIZE_BYTES, DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES, PipelineConfig, PipelineError,
    PipelineRunReport,
};
use config::PipelineShared;
use extract_sink::process_cpu_task;
use workers::{
    CpuTask, DiscoveredItem, PreparedTaskBatch, cpu_worker_loop, io_worker_loop,
    open_worker_scratch, prepare_object, send_with_stop,
};

use crate::source::{DataSource, DiscoveryEvent};

/// Two-pool streaming scan executor (`Discovery + I/O` -> bounded channel -> fixed `CPU` workers).
#[derive(Debug, Clone)]
pub struct ScanPipeline {
    config: PipelineConfig,
}

impl ScanPipeline {
    /// Creates a new [`ScanPipeline`] with the provided [`PipelineConfig`].
    #[must_use]
    pub const fn new(config: PipelineConfig) -> Self {
        Self { config }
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

        let shared = PipelineShared::new(
            &self.config,
            plan,
            registry,
            governor,
            sink,
            telemetry,
            cancel,
        );

        let is_synchronous = matches!(
            self.config.memory_profile,
            MemoryProfile::EmbeddedUdf { .. }
        ) || self.config.cpu_threads == 0;

        if is_synchronous {
            run_synchronous(source, &shared)
        } else {
            run_multithreaded(source, &shared)
        }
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
        Ok(sent_count) => {
            *objects_processed = objects_processed.saturating_add(1);
            *findings_emitted = findings_emitted.saturating_add(sent_count);
            true
        }
        Err(err) => {
            shared.record_fatal_error(err);
            false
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
                let task = discovery_error_task(uri, source_id, bytes, error_kind, message, shared);
                run_sync_task(
                    task,
                    shared,
                    &mut scratch,
                    writer.as_mut(),
                    &mut objects_processed,
                    &mut findings_emitted,
                )
            }
            DiscoveryEvent::Object(object) => {
                shared.telemetry.record_discovered(object.total_bytes);
                shared.telemetry.record_selected(object.total_bytes);
                let object_id = shared.alloc_object_id();
                let task = match prepare_object(
                    object_id,
                    object,
                    source,
                    shared,
                    false,
                    0,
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
                    shared,
                    &mut scratch,
                    writer.as_mut(),
                    &mut objects_processed,
                    &mut findings_emitted,
                )
            }
        }
    });

    if let Some(fatal) = shared.take_fatal_error() {
        return Err(fatal);
    }
    if shared.cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(PipelineError::Cancelled);
    }
    discover_res?;
    writer.flush()?;
    shared.telemetry.mark_discovery_finished();

    Ok(PipelineRunReport {
        worker_threads_spawned: 0,
        io_threads_spawned: 0,
        cpu_threads_spawned: 0,
        objects_processed,
        findings_emitted,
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
            shared.telemetry.record_selected(object.total_bytes);
            let object_id = shared.alloc_object_id();
            send_with_stop(disc_tx, DiscoveredItem::Object { object_id, object }, shared)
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
    if shared.cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(PipelineError::Cancelled);
    }
    discover_res?;

    Ok(PipelineRunReport {
        worker_threads_spawned: io_threads.saturating_add(cpu_threads),
        io_threads_spawned: io_threads,
        cpu_threads_spawned: cpu_threads,
        objects_processed: total_objects,
        findings_emitted: total_findings,
    })
}

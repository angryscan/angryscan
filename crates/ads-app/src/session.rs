//! Reactive scan session coordinator (`ScanSession`) with `pause`/`resume`/`cancel`/`wait`
//! and pull + push telemetry (`ScanProgressSnapshot` + `ScanEvent` without busy-loop).

use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ads_config::ScanIndexEntry;
use ads_export::{StreamExportFormat, StreamingExportConfig, StreamingExportSink};
use ads_extract::ExtractorRegistry;
use ads_flow::{
    ContextStorePolicy, DataSource, FsDataSource, FsDiscoveryConfig, PipelineConfig, PipelineError,
    PipelineRunReport, ScanPipeline, StdinDataSource, STDIN_SOURCE_URI,
};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryProfile};
use ads_reveal::KeyLookup;
use ads_sink::{
    DiscoveryStats, FindingBatch, GiantFileCheckpoint, IncrementalBaseline, ObjectStatus,
    ResultSink, ScanLifecycleState, ScanProgressSnapshot, ScanSummary, SinkError,
    TelemetryTracker, WorkerResultWriter,
};
use ads_types::{IncludeRawValues, PluginFaultSummary, ReadPlan, Severity};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};

use crate::error::AppError;
use crate::fingerprint::detector_manifest_from_plan;
use crate::workspace::Workspace;

const DEFAULT_EVENT_TICK_INTERVAL: Duration = Duration::from_millis(150);
const EVENT_CHANNEL_CAPACITY: usize = 64;

/// Input data source specification for starting a new scan.
pub enum ScanSource {
    /// Local filesystem discovery via [`FsDataSource`].
    Fs(FsDiscoveryConfig),
    /// Standard input stream via [`StdinDataSource::from_stdin`].
    Stdin,
    /// Arbitrary [`std::io::Read + Send`] stream via [`StdinDataSource::from_boxed_reader`].
    Reader(Box<dyn std::io::Read + Send>),
    /// Custom [`DataSource`] implementation with explicit target labels for `scans/index.json`.
    Custom {
        /// Custom data source.
        source: Box<dyn DataSource + Send>,
        /// Target labels recorded in `scans/index.json`.
        targets: Vec<String>,
    },
}

impl fmt::Debug for ScanSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fs(cfg) => f.debug_tuple("Fs").field(cfg).finish(),
            Self::Stdin => f.write_str("Stdin"),
            Self::Reader(_) => f.write_str("Reader(..)"),
            Self::Custom { targets, .. } => {
                f.debug_struct("Custom").field("targets", targets).finish_non_exhaustive()
            }
        }
    }
}

impl ScanSource {
    /// Creates a filesystem [`ScanSource`] from root paths with default discovery options.
    #[must_use]
    pub fn fs_paths(roots: Vec<PathBuf>) -> Self {
        Self::Fs(FsDiscoveryConfig::new(roots))
    }
}

/// Output target mode for a scan run.
pub enum ScanOutputTarget {
    /// Persist results into `<workspace>/scans/<scan_ulid>/` (`ScanStore`) and `scans/index.json`.
    Store,
    /// Stream findings directly to `writer` via [`StreamingExportSink`] without creating a `ScanStore`.
    Streaming {
        /// Streaming export format (`jsonl`, `csv`, `sarif`).
        format: StreamExportFormat,
        /// Output writer.
        writer: Box<dyn Write + Send>,
        /// Prepend UTF-8 BOM for CSV output.
        excel_bom: bool,
        /// Tool version string for SARIF output.
        tool_version: Option<String>,
    },
    /// Persist into `ScanStore` AND simultaneously stream findings via [`StreamingExportSink`].
    StoreAndStreaming {
        /// Streaming export format (`jsonl`, `csv`, `sarif`).
        format: StreamExportFormat,
        /// Output writer.
        writer: Box<dyn Write + Send>,
        /// Prepend UTF-8 BOM for CSV output.
        excel_bom: bool,
        /// Tool version string for SARIF output.
        tool_version: Option<String>,
    },
}

impl fmt::Debug for ScanOutputTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store => f.write_str("Store"),
            Self::Streaming {
                format,
                excel_bom,
                tool_version,
                ..
            } => f
                .debug_struct("Streaming")
                .field("format", format)
                .field("excel_bom", excel_bom)
                .field("tool_version", tool_version)
                .finish_non_exhaustive(),
            Self::StoreAndStreaming {
                format,
                excel_bom,
                tool_version,
                ..
            } => f
                .debug_struct("StoreAndStreaming")
                .field("format", format)
                .field("excel_bom", excel_bom)
                .field("tool_version", tool_version)
                .finish_non_exhaustive(),
        }
    }
}

/// Incremental baseline selection for [`StartScanOptions`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IncrementalMode {
    /// Full scan without incremental skipping.
    #[default]
    Off,
    /// Automatically reuse the newest `Completed` scan matching `plan_fingerprint` and `key_id`.
    LatestCompleted,
    /// Reuse the specified `scan_ulid` as the incremental baseline.
    FromScan(String),
    /// Reuse an explicit pre-exported [`IncrementalBaseline`].
    Baseline(IncrementalBaseline),
}

/// Options for starting a new scan via [`start_scan`].
pub struct StartScanOptions {
    /// Optional explicit scan ULID (generated automatically when `None`).
    pub scan_ulid: Option<String>,
    /// Output destination (`Store`, `Streaming`, or `StoreAndStreaming`).
    pub output: ScanOutputTarget,
    /// Optional `ReadPlan` override (`None` uses the active `ScanProfileConfig`).
    pub read_plan: Option<ReadPlan>,
    /// Optional `MemoryProfile` override (`None` uses `WorkspaceConfig.memory_profile`).
    pub memory_profile: Option<MemoryProfile>,
    /// Optional override for retaining raw matched values (`None` uses profile setting).
    pub include_raw_values: Option<bool>,
    /// Optional override for sanitized context storage radius (`None` uses profile setting).
    pub store_context_radius: Option<usize>,
    /// Optional per-object stall watchdog timeout (`None` uses profile setting).
    pub object_stall_timeout: Option<Duration>,
    /// Incremental baseline strategy (`Off` by default).
    pub incremental: IncrementalMode,
    /// Optional I/O worker thread count override (`None` uses `MemoryGovernor` plan).
    pub io_threads: Option<usize>,
    /// Optional CPU worker thread count override (`None` uses `MemoryGovernor` plan).
    pub cpu_threads: Option<usize>,
    /// Optional per-worker distinct-value spill threshold in bytes (`0` = store default `1 MiB`).
    pub distinct_spill_threshold_bytes: usize,
    /// Optional container anti-bomb limits override.
    pub anti_bomb_limits: Option<AntiBombLimits>,
    /// Observer wake interval for `ProgressTick` / `IndexUpdated` push events (default `150 ms`).
    pub event_tick_interval: Duration,
}

impl Default for StartScanOptions {
    fn default() -> Self {
        Self {
            scan_ulid: None,
            output: ScanOutputTarget::Store,
            read_plan: None,
            memory_profile: None,
            include_raw_values: None,
            store_context_radius: None,
            object_stall_timeout: None,
            incremental: IncrementalMode::Off,
            io_threads: None,
            cpu_threads: None,
            distinct_spill_threshold_bytes: 0,
            anti_bomb_limits: None,
            event_tick_interval: DEFAULT_EVENT_TICK_INTERVAL,
        }
    }
}

impl fmt::Debug for StartScanOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartScanOptions")
            .field("scan_ulid", &self.scan_ulid)
            .field("output", &self.output)
            .field("read_plan", &self.read_plan)
            .field("memory_profile", &self.memory_profile)
            .field("include_raw_values", &self.include_raw_values)
            .field("store_context_radius", &self.store_context_radius)
            .field("object_stall_timeout", &self.object_stall_timeout)
            .field("incremental", &self.incremental)
            .field("io_threads", &self.io_threads)
            .field("cpu_threads", &self.cpu_threads)
            .field(
                "distinct_spill_threshold_bytes",
                &self.distinct_spill_threshold_bytes,
            )
            .field("anti_bomb_limits", &self.anti_bomb_limits)
            .field("event_tick_interval", &self.event_tick_interval)
            .finish()
    }
}

/// Options for resuming an existing `Paused` / interrupted scan via [`resume_scan`].
pub struct ResumeScanOptions {
    /// Whether previously `Errored` URIs should be retried (`false` skips them).
    pub retry_errors: bool,
    /// Optional explicit filesystem roots overriding `ScanIndexEntry.targets`.
    pub targets_override: Option<Vec<PathBuf>>,
    /// Optional full [`FsDiscoveryConfig`] overriding `targets_override` and `ScanIndexEntry.targets`.
    pub fs_discovery_override: Option<FsDiscoveryConfig>,
    /// Optional custom [`DataSource`] override.
    pub custom_source: Option<Box<dyn DataSource + Send>>,
    /// Optional `MemoryProfile` override (`None` uses `WorkspaceConfig.memory_profile`).
    pub memory_profile: Option<MemoryProfile>,
    /// Optional per-object stall watchdog timeout (`None` uses profile setting).
    pub object_stall_timeout: Option<Duration>,
    /// Optional sanitized context radius override (`None` uses profile setting).
    pub store_context_radius: Option<usize>,
    /// Optional I/O worker thread count override (`None` uses `MemoryGovernor` plan).
    pub io_threads: Option<usize>,
    /// Optional CPU worker thread count override (`None` uses `MemoryGovernor` plan).
    pub cpu_threads: Option<usize>,
    /// Optional container anti-bomb limits override.
    pub anti_bomb_limits: Option<AntiBombLimits>,
    /// Observer wake interval for `ProgressTick` / `IndexUpdated` push events (default `150 ms`).
    pub event_tick_interval: Duration,
}

impl Default for ResumeScanOptions {
    fn default() -> Self {
        Self {
            retry_errors: false,
            targets_override: None,
            fs_discovery_override: None,
            custom_source: None,
            memory_profile: None,
            object_stall_timeout: None,
            store_context_radius: None,
            io_threads: None,
            cpu_threads: None,
            anti_bomb_limits: None,
            event_tick_interval: DEFAULT_EVENT_TICK_INTERVAL,
        }
    }
}

impl fmt::Debug for ResumeScanOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeScanOptions")
            .field("retry_errors", &self.retry_errors)
            .field("targets_override", &self.targets_override)
            .field("fs_discovery_override", &self.fs_discovery_override)
            .field("has_custom_source", &self.custom_source.is_some())
            .field("memory_profile", &self.memory_profile)
            .field("object_stall_timeout", &self.object_stall_timeout)
            .field("store_context_radius", &self.store_context_radius)
            .field("io_threads", &self.io_threads)
            .field("cpu_threads", &self.cpu_threads)
            .field("anti_bomb_limits", &self.anti_bomb_limits)
            .field("event_tick_interval", &self.event_tick_interval)
            .finish()
    }
}

/// Push telemetry events emitted by [`ScanSession::subscribe_events`].
#[derive(Debug, Clone, PartialEq)]
pub enum ScanEvent {
    /// Scan session coordinator started.
    Started {
        /// Scan ULID when backed by `ScanStore`, or `None` for streaming-only scans.
        scan_ulid: Option<String>,
        /// Active store epoch (`0` on initial scan, incremented on resume).
        epoch: u32,
    },
    /// Periodic live telemetry tick emitted without busy-looping.
    ProgressTick(ScanProgressSnapshot),
    /// Emitted when `ScanStore::live_index_snapshot().generation` advances.
    IndexUpdated {
        /// New snapshot generation.
        generation: u64,
        /// Total indexed rows (`Affected | Skipped | Errored`).
        objects_indexed: u64,
        /// Total finding occurrences observed so far.
        findings_indexed: u64,
    },
    /// Scan cleanly reached a cooperative pause checkpoint and synced WAL.
    Paused {
        /// Scan ULID.
        scan_ulid: Option<String>,
        /// Paused store epoch.
        epoch: u32,
    },
    /// Scan completed normally.
    Completed {
        /// Scan ULID when backed by `ScanStore`.
        scan_ulid: Option<String>,
        /// Final scan summary.
        summary: ScanSummary,
    },
    /// Scan was cancelled cooperatively via [`ScanSession::cancel`].
    Cancelled {
        /// Scan ULID when backed by `ScanStore`.
        scan_ulid: Option<String>,
    },
    /// Scan terminated with a fatal error.
    Failed {
        /// Scan ULID when backed by `ScanStore`.
        scan_ulid: Option<String>,
        /// Error message.
        error: String,
    },
}

/// Final result returned by [`ScanSession::wait`].
#[derive(Debug, Clone, PartialEq)]
pub struct ScanRunOutcome {
    /// Scan ULID when persisted in `ScanStore`.
    pub scan_ulid: Option<String>,
    /// Path to `scans/<scan_ulid>/` when persisted in `ScanStore`.
    pub scan_dir: Option<PathBuf>,
    /// Pipeline execution counters and terminal lifecycle state.
    pub report: PipelineRunReport,
    /// Final scan summary.
    pub summary: ScanSummary,
    /// Final discovery and lifecycle counters.
    pub discovery_stats: DiscoveryStats,
    /// Terminal lifecycle state (`Completed` or `Paused { epoch }`).
    pub final_state: ScanLifecycleState,
    /// Maximum finding severity observed across all scanned objects, if any.
    pub max_severity: Option<Severity>,
    /// Total count of `Errored` objects observed during the scan.
    pub errored_objects: u64,
}

#[derive(Default)]
struct EventSubscribers {
    started_event: Option<ScanEvent>,
    terminal_event: Option<ScanEvent>,
    senders: Vec<Sender<ScanEvent>>,
}

impl EventSubscribers {
    fn send_non_terminal(&mut self, event: &ScanEvent) {
        self.senders.retain(|tx| {
            let cap = tx.capacity().unwrap_or(EVENT_CHANNEL_CAPACITY);
            // Always reserve 1 slot so terminal event delivery is guaranteed without blocking.
            if tx.len().saturating_add(1) >= cap {
                return true;
            }
            match tx.try_send(event.clone()) {
                Ok(()) | Err(crossbeam_channel::TrySendError::Full(_)) => true,
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => false,
            }
        });
    }

    fn finish(&mut self, terminal: &ScanEvent) {
        self.terminal_event = Some(terminal.clone());
        for tx in self.senders.drain(..) {
            let _ = tx.try_send(terminal.clone());
        }
    }
}

/// Active reactive scan session running [`ScanPipeline`] on a dedicated coordinator OS thread.
pub struct ScanSession {
    scan_ulid: Option<String>,
    scan_dir: Option<PathBuf>,
    telemetry: Arc<TelemetryTracker>,
    cancel_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    events: Arc<Mutex<EventSubscribers>>,
    coordinator: Option<JoinHandle<Result<ScanRunOutcome, AppError>>>,
    observer: Option<JoinHandle<()>>,
}

impl fmt::Debug for ScanSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanSession")
            .field("scan_ulid", &self.scan_ulid)
            .field("scan_dir", &self.scan_dir)
            .field("cancel_requested", &self.cancel_flag.load(Ordering::Relaxed))
            .field("pause_requested", &self.pause_flag.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ScanSession {
    /// Returns the scan ULID when persisted in `ScanStore`, or `None` for streaming-only scans.
    #[must_use]
    pub fn scan_ulid(&self) -> Option<&str> {
        self.scan_ulid.as_deref()
    }

    /// Returns the scan directory (`<workspace>/scans/<scan_ulid>/`) when backed by `ScanStore`.
    #[must_use]
    pub fn scan_dir(&self) -> Option<&PathBuf> {
        self.scan_dir.as_ref()
    }

    /// Pull API returning an up-to-date [`ScanProgressSnapshot`] directly from [`TelemetryTracker`].
    #[must_use]
    pub fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.telemetry.snapshot()
    }

    /// Push API subscribing to bounded [`ScanEvent`] notifications without busy-looping.
    ///
    /// Immediately replays `Started` (and the terminal event if the session has already finished).
    #[must_use]
    pub fn subscribe_events(&self) -> Receiver<ScanEvent> {
        let (tx, rx) = bounded(EVENT_CHANNEL_CAPACITY);
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(started) = &guard.started_event {
            let _ = tx.try_send(started.clone());
        }
        if let Some(terminal) = &guard.terminal_event {
            let _ = tx.try_send(terminal.clone());
        } else {
            guard.senders.push(tx);
        }
        rx
    }

    /// Requests cooperative graceful pause (`pause_signal = true`).
    ///
    /// Call [`Self::wait`] to await the pipeline reaching [`ScanLifecycleState::Paused`],
    /// syncing the WAL, and updating `scans/index.json`.
    pub fn pause(&self) {
        self.pause_flag.store(true, Ordering::Release);
    }

    /// Requests cooperative cancellation (`cancel = true`).
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Release);
    }

    /// Returns `true` if the coordinator thread has finished execution.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.coordinator
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    /// Waits for the coordinator thread (and event observer) to complete and returns [`ScanRunOutcome`].
    pub fn wait(mut self) -> Result<ScanRunOutcome, AppError> {
        let coord_res = match self.coordinator.take() {
            Some(handle) => handle.join().map_err(|_| AppError::CoordinatorPanicked)?,
            None => {
                return Err(AppError::InvalidInput(String::from(
                    "ScanSession::wait called more than once",
                )));
            }
        };
        if let Some(observer) = self.observer.take() {
            let _ = observer.join();
        }
        coord_res
    }
}

fn build_governor(
    workspace: &Workspace,
    memory_override: Option<MemoryProfile>,
    anti_bomb_override: Option<AntiBombLimits>,
) -> (MemoryProfile, Arc<MemoryGovernor>) {
    let memory_profile =
        memory_override.unwrap_or_else(|| workspace.config().memory_profile.to_memory_profile());
    let base = MemoryGovernor::from_system(memory_profile);
    let governor = match anti_bomb_override {
        Some(limits) => Arc::new(base.with_anti_bomb_limits(limits)),
        None => Arc::new(base),
    };
    (memory_profile, governor)
}

fn resolve_scan_source(source: ScanSource) -> Result<(Box<dyn DataSource + Send>, Vec<String>), AppError> {
    match source {
        ScanSource::Fs(fs_cfg) => {
            let labels = canonical_target_labels(&fs_cfg.roots);
            Ok((Box::new(FsDataSource::new(fs_cfg)?), labels))
        }
        ScanSource::Stdin => Ok((
            Box::new(StdinDataSource::from_stdin()),
            vec![String::from(STDIN_SOURCE_URI)],
        )),
        ScanSource::Reader(reader) => Ok((
            Box::new(StdinDataSource::from_boxed_reader(reader)),
            vec![String::from(STDIN_SOURCE_URI)],
        )),
        ScanSource::Custom { source, targets } => Ok((source, targets)),
    }
}

fn resolve_resume_source(
    scan_ulid: &str,
    options: &mut ResumeScanOptions,
    stored_labels: Vec<String>,
) -> Result<(Box<dyn DataSource + Send>, Vec<String>), AppError> {
    if let Some(custom) = options.custom_source.take() {
        return Ok((custom, stored_labels));
    }
    if let Some(fs_cfg) = options.fs_discovery_override.take() {
        let labels = canonical_target_labels(&fs_cfg.roots);
        return Ok((Box::new(FsDataSource::new(fs_cfg)?), labels));
    }
    if let Some(roots) = options.targets_override.take() {
        let labels = canonical_target_labels(&roots);
        return Ok((Box::new(FsDataSource::new(FsDiscoveryConfig::new(roots))?), labels));
    }
    if stored_labels.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' has no recorded targets to resume; supply targets_override"
        )));
    }
    if stored_labels.iter().any(|t| t == STDIN_SOURCE_URI) {
        return Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' originated from stdin and cannot be resumed"
        )));
    }
    let roots: Vec<PathBuf> = stored_labels.iter().map(PathBuf::from).collect();
    Ok((
        Box::new(FsDataSource::new(FsDiscoveryConfig::new(roots))?),
        stored_labels,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_pipeline_config(
    memory_profile: MemoryProfile,
    governor: &MemoryGovernor,
    scan_profile: ads_detect::ScanProfile,
    read_plan: ReadPlan,
    include_raw_bool: bool,
    context_radius: Option<usize>,
    object_stall_timeout: Option<Duration>,
    master_key: [u8; 32],
    pause_flag: &Arc<AtomicBool>,
    epoch: u32,
    resume_state: Option<ads_sink::ResumeState>,
    retry_errors: bool,
    plan_fingerprint: [u8; 32],
    incremental_baseline: Option<IncrementalBaseline>,
    io_threads_override: Option<usize>,
    cpu_threads_override: Option<usize>,
) -> PipelineConfig {
    let include_raw_values = if include_raw_bool {
        IncludeRawValues::Enabled
    } else {
        IncludeRawValues::Disabled
    };
    let context_store_policy = match context_radius {
        Some(radius_chars) => ContextStorePolicy::SanitizedAllFindings { radius_chars },
        None => ContextStorePolicy::Off,
    };
    PipelineConfig {
        io_threads: io_threads_override.unwrap_or_else(|| governor.plan().io_threads),
        cpu_threads: cpu_threads_override.unwrap_or_else(|| governor.plan().cpu_threads),
        memory_profile,
        scan_profile,
        read_plan,
        include_raw_values,
        context_store_policy,
        master_key,
        anti_bomb_limits: governor.quota_guard().limits(),
        object_stall_timeout,
        pause_signal: Some(Arc::clone(pause_flag)),
        epoch,
        resume_state,
        retry_errors,
        plan_fingerprint,
        incremental_baseline,
        ..PipelineConfig::default()
    }
}

/// Starts a new scan session in a background coordinator thread using the active [`Workspace`] state.
pub fn start_scan(
    workspace: &Workspace,
    source: ScanSource,
    options: StartScanOptions,
) -> Result<ScanSession, AppError> {
    let plan_state = workspace.plan_state();
    let plan = Arc::clone(&plan_state.plan);
    let profile = &plan_state.profile;
    let plan_fingerprint = plan_state.plan_fingerprint;

    let (memory_profile, governor) =
        build_governor(workspace, options.memory_profile, options.anti_bomb_limits);

    let read_plan = options.read_plan.unwrap_or_else(|| {
        let window_size = profile
            .fast_scan_sample_bytes
            .map_or(65_536, |total| (total / 8).max(4096));
        profile.read_plan.to_read_plan(1, 8, window_size)
    });
    let include_raw_bool = options
        .include_raw_values
        .unwrap_or(profile.include_raw_values);
    let context_radius = options
        .store_context_radius
        .or(profile.store_context_radius);
    let object_stall_timeout = options
        .object_stall_timeout
        .or_else(|| profile.stall_timeout_secs.map(Duration::from_secs));

    let incremental_baseline =
        resolve_incremental_baseline(workspace, &options.incremental, plan_fingerprint)?;
    let (boxed_source, target_labels) = resolve_scan_source(source)?;

    let telemetry = Arc::new(TelemetryTracker::new());
    let master_key = workspace.active_key();
    let (store, streaming_sink) = build_sinks(
        workspace,
        options.output,
        &plan,
        &plan_state.packs,
        &governor,
        &telemetry,
        StoreCreateParams {
            scan_ulid: options.scan_ulid,
            started_at_ns: now_unix_ns(),
            key_id: *master_key.key_id(),
            plan_fingerprint,
            read_plan,
            scan_profile_id: profile.id.clone(),
            include_raw_bool,
            distinct_spill_threshold_bytes: options.distinct_spill_threshold_bytes,
            detector_manifest: detector_manifest_from_plan(&plan),
            untrusted_packs_allowed: plan_state.untrusted_packs_allowed,
            untrusted_pack_ids: plan_state.untrusted_pack_ids.clone(),
        },
    )?;

    if let Some(ref s) = store {
        workspace
            .store()
            .register_scan(index_entry_from_meta(&s.meta(), target_labels.clone()))?;
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let pause_flag = Arc::new(AtomicBool::new(false));
    let pipeline_config = build_pipeline_config(
        memory_profile,
        &governor,
        plan_state.scan_profile,
        read_plan,
        include_raw_bool,
        context_radius,
        object_stall_timeout,
        *master_key.as_bytes(),
        &pause_flag,
        0,
        None,
        false,
        plan_fingerprint,
        incremental_baseline,
        options.io_threads,
        options.cpu_threads,
    );

    Ok(spawn_session(SpawnSessionArgs {
        workspace_store: workspace.store().clone(),
        source: boxed_source,
        target_labels,
        plan,
        governor,
        telemetry,
        store,
        streaming_sink,
        pipeline_config,
        cancel_flag,
        pause_flag,
        tick_interval: normalize_tick_interval(options.event_tick_interval),
    }))
}

/// Reopens an existing `Paused` (or interrupted) scan and launches a resumed [`ScanSession`].
pub fn resume_scan(
    workspace: &Workspace,
    scan_ulid: &str,
    mut options: ResumeScanOptions,
) -> Result<ScanSession, AppError> {
    let scan_dir = workspace.scan_dir(scan_ulid)?;
    let plan_state = workspace.plan_state();
    let plan = Arc::clone(&plan_state.plan);
    let profile = &plan_state.profile;

    let pre_meta = ads_store::ScanMeta::read(&scan_dir)?;
    if pre_meta.plan_fingerprint != plan_state.plan_fingerprint {
        return Err(AppError::InvalidInput(format!(
            "cannot resume scan '{scan_ulid}': workspace plan fingerprint changed since pause"
        )));
    }

    let master_key = workspace
        .key_registry()
        .lookup_key(&pre_meta.key_id)
        .ok_or_else(|| {
            AppError::InvalidInput(format!(
                "master key for scan '{scan_ulid}' is not available in workspace KeyStore"
            ))
        })?;

    let stored_labels = workspace
        .store()
        .get_scan(scan_ulid)?
        .map(|e| e.targets)
        .unwrap_or_default();
    let (boxed_source, effective_labels) =
        resolve_resume_source(scan_ulid, &mut options, stored_labels)?;

    let (memory_profile, governor) =
        build_governor(workspace, options.memory_profile, options.anti_bomb_limits);

    let telemetry = Arc::new(TelemetryTracker::new());
    let store = Arc::new(ads_store::ScanStore::open_for_resume_with_telemetry(
        &scan_dir,
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    )?);

    let meta = store.meta();
    workspace
        .store()
        .upsert_scan(index_entry_from_meta(&meta, effective_labels.clone()))?;

    let resume_state = store.export_resume_state();
    let epoch = store.epoch();
    let context_radius = options
        .store_context_radius
        .or(profile.store_context_radius);
    let object_stall_timeout = options
        .object_stall_timeout
        .or_else(|| profile.stall_timeout_secs.map(Duration::from_secs));

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let pause_flag = Arc::new(AtomicBool::new(false));
    let pipeline_config = build_pipeline_config(
        memory_profile,
        &governor,
        plan_state.scan_profile,
        meta.read_plan,
        meta.include_raw_values,
        context_radius,
        object_stall_timeout,
        *master_key.as_bytes(),
        &pause_flag,
        epoch,
        Some(resume_state),
        options.retry_errors,
        meta.plan_fingerprint,
        None,
        options.io_threads,
        options.cpu_threads,
    );

    Ok(spawn_session(SpawnSessionArgs {
        workspace_store: workspace.store().clone(),
        source: boxed_source,
        target_labels: effective_labels,
        plan,
        governor,
        telemetry,
        store: Some(store),
        streaming_sink: None,
        pipeline_config,
        cancel_flag,
        pause_flag,
        tick_interval: normalize_tick_interval(options.event_tick_interval),
    }))
}

struct StoreCreateParams {
    scan_ulid: Option<String>,
    started_at_ns: u64,
    key_id: [u8; 32],
    plan_fingerprint: [u8; 32],
    read_plan: ReadPlan,
    scan_profile_id: String,
    include_raw_bool: bool,
    distinct_spill_threshold_bytes: usize,
    detector_manifest: Vec<ads_store::DetectorManifestEntry>,
    untrusted_packs_allowed: bool,
    untrusted_pack_ids: Vec<String>,
}

type BuiltSinks = (Option<Arc<ads_store::ScanStore>>, Option<Arc<StreamingExportSink>>);

fn build_sinks(
    workspace: &Workspace,
    output: ScanOutputTarget,
    plan: &ads_detect::DetectionPlan,
    packs: &[ads_pack::Pack],
    governor: &Arc<MemoryGovernor>,
    telemetry: &Arc<TelemetryTracker>,
    params: StoreCreateParams,
) -> Result<BuiltSinks, AppError> {
    match output {
        ScanOutputTarget::Store => {
            let store = create_scan_store(workspace, governor, telemetry, params)?;
            Ok((Some(store), None))
        }
        ScanOutputTarget::Streaming {
            format,
            writer,
            excel_bom,
            tool_version,
        } => {
            let cfg = StreamingExportConfig {
                format,
                localizer: workspace.localizer().clone(),
                include_raw_values: params.include_raw_bool,
                excel_bom,
                tool_version: tool_version
                    .unwrap_or_else(|| String::from(env!("CARGO_PKG_VERSION"))),
            };
            let sink = Arc::new(StreamingExportSink::with_telemetry(
                writer,
                plan,
                packs,
                Arc::clone(governor),
                Arc::clone(telemetry),
                cfg,
            )?);
            Ok((None, Some(sink)))
        }
        ScanOutputTarget::StoreAndStreaming {
            format,
            writer,
            excel_bom,
            tool_version,
        } => {
            let store = create_scan_store(workspace, governor, telemetry, params)?;
            let include_raw = store.meta().include_raw_values;
            let cfg = StreamingExportConfig {
                format,
                localizer: workspace.localizer().clone(),
                include_raw_values: include_raw,
                excel_bom,
                tool_version: tool_version
                    .unwrap_or_else(|| String::from(env!("CARGO_PKG_VERSION"))),
            };
            let sink = Arc::new(StreamingExportSink::with_telemetry(
                writer,
                plan,
                packs,
                Arc::clone(governor),
                Arc::clone(telemetry),
                cfg,
            )?);
            Ok((Some(store), Some(sink)))
        }
    }
}

fn create_scan_store(
    workspace: &Workspace,
    governor: &Arc<MemoryGovernor>,
    telemetry: &Arc<TelemetryTracker>,
    params: StoreCreateParams,
) -> Result<Arc<ads_store::ScanStore>, AppError> {
    let cfg = ads_store::ScanStoreConfig {
        scan_ulid: params.scan_ulid,
        started_at_ns: params.started_at_ns,
        key_id: params.key_id,
        plan_fingerprint: params.plan_fingerprint,
        read_plan: params.read_plan,
        scan_profile: params.scan_profile_id,
        include_raw_values: params.include_raw_bool,
        distinct_spill_threshold_bytes: params.distinct_spill_threshold_bytes,
        detector_manifest: params.detector_manifest,
        untrusted_packs_allowed: params.untrusted_packs_allowed,
        untrusted_pack_ids: params.untrusted_pack_ids,
    };
    let store = ads_store::ScanStore::create_with_telemetry(
        workspace.paths().data_dir(),
        cfg,
        Arc::clone(governor),
        Arc::clone(telemetry),
    )?;
    Ok(Arc::new(store))
}

struct SpawnSessionArgs {
    workspace_store: ads_config::WorkspaceStore,
    source: Box<dyn DataSource + Send>,
    target_labels: Vec<String>,
    plan: Arc<ads_detect::DetectionPlan>,
    governor: Arc<MemoryGovernor>,
    telemetry: Arc<TelemetryTracker>,
    store: Option<Arc<ads_store::ScanStore>>,
    streaming_sink: Option<Arc<StreamingExportSink>>,
    pipeline_config: PipelineConfig,
    cancel_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    tick_interval: Duration,
}

fn spawn_session(args: SpawnSessionArgs) -> ScanSession {
    let scan_ulid = args.store.as_ref().map(|s| s.meta().scan_ulid);
    let scan_dir = args.store.as_ref().map(|s| s.scan_dir().to_path_buf());
    let epoch = args.pipeline_config.epoch;

    let started = ScanEvent::Started {
        scan_ulid: scan_ulid.clone(),
        epoch,
    };
    let events = Arc::new(Mutex::new(EventSubscribers {
        started_event: Some(started),
        terminal_event: None,
        senders: Vec::new(),
    }));

    let (done_tx, done_rx) = bounded::<ScanEvent>(1);

    let observer_events = Arc::clone(&events);
    let observer_telemetry = Arc::clone(&args.telemetry);
    let observer_store = args.store.clone();
    let observer_scan_ulid = scan_ulid.clone();
    let initial_generation = observer_store
        .as_deref()
        .map_or(0, |s| s.live_index_snapshot().generation);
    let tick_interval = args.tick_interval;
    let session_telemetry = Arc::clone(&args.telemetry);
    let session_cancel_flag = Arc::clone(&args.cancel_flag);
    let session_pause_flag = Arc::clone(&args.pause_flag);

    let observer = thread::spawn(move || {
        run_event_observer(
            observer_scan_ulid,
            &done_rx,
            initial_generation,
            tick_interval,
            &observer_telemetry,
            observer_store.as_deref(),
            &observer_events,
        );
    });

    let coord_scan_ulid = scan_ulid.clone();

    let coordinator = thread::spawn(move || {
        let outcome = run_coordinator(args);
        let terminal_event = match &outcome {
            Ok(res) => match res.final_state {
                ScanLifecycleState::Paused { epoch } => ScanEvent::Paused {
                    scan_ulid: coord_scan_ulid,
                    epoch,
                },
                _ => ScanEvent::Completed {
                    scan_ulid: coord_scan_ulid,
                    summary: res.summary.clone(),
                },
            },
            Err(AppError::Pipeline(PipelineError::Cancelled)) => ScanEvent::Cancelled {
                scan_ulid: coord_scan_ulid,
            },
            Err(err) => ScanEvent::Failed {
                scan_ulid: coord_scan_ulid,
                error: err.to_string(),
            },
        };
        let _ = done_tx.send(terminal_event);
        outcome
    });

    ScanSession {
        scan_ulid,
        scan_dir,
        telemetry: session_telemetry,
        cancel_flag: session_cancel_flag,
        pause_flag: session_pause_flag,
        events,
        coordinator: Some(coordinator),
        observer: Some(observer),
    }
}

fn run_event_observer(
    scan_ulid: Option<String>,
    done_rx: &Receiver<ScanEvent>,
    initial_generation: u64,
    tick_interval: Duration,
    telemetry: &TelemetryTracker,
    store: Option<&ads_store::ScanStore>,
    events: &Mutex<EventSubscribers>,
) {
    let mut last_generation = initial_generation;

    loop {
        match done_rx.recv_timeout(tick_interval) {
            Err(RecvTimeoutError::Timeout) => {
                emit_tick_and_index(telemetry, store, &mut last_generation, events);
            }
            Ok(terminal_event) => {
                emit_tick_and_index(telemetry, store, &mut last_generation, events);
                let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
                guard.finish(&terminal_event);
                break;
            }
            Err(RecvTimeoutError::Disconnected) => {
                let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
                guard.finish(&ScanEvent::Failed {
                    scan_ulid,
                    error: String::from("scan coordinator thread panicked"),
                });
                break;
            }
        }
    }
}

fn emit_tick_and_index(
    telemetry: &TelemetryTracker,
    store: Option<&ads_store::ScanStore>,
    last_generation: &mut u64,
    events: &Mutex<EventSubscribers>,
) {
    let snap_event = ScanEvent::ProgressTick(telemetry.snapshot());
    let index_event = store.and_then(|s| {
        let index_snap = s.live_index_snapshot();
        if index_snap.generation > *last_generation {
            *last_generation = index_snap.generation;
            let summary = s.scan_summary();
            Some(ScanEvent::IndexUpdated {
                generation: index_snap.generation,
                objects_indexed: u64::from(index_snap.total_rows),
                findings_indexed: summary.total_occurrences,
            })
        } else {
            None
        }
    });

    let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
    guard.send_non_terminal(&snap_event);
    if let Some(idx_ev) = index_event {
        guard.send_non_terminal(&idx_ev);
    }
}

/// [`ResultSink`] wrapper ensuring `DiscoveryCheckpoint` is recorded **before** `finalize()`
/// or terminal `record_state_transition()` (preserving `index/manifest.json` `wal_valid_len`),
/// and tracking `max_severity` / `errored_objects` even for streaming-only sinks.
struct CoordinatedSink {
    store: Option<Arc<ads_store::ScanStore>>,
    streaming: Option<Arc<StreamingExportSink>>,
    telemetry: Arc<TelemetryTracker>,
    checkpoint_written: AtomicBool,
    stream_stats: Arc<Mutex<(Option<Severity>, u64)>>,
}

impl CoordinatedSink {
    fn new(
        store: Option<Arc<ads_store::ScanStore>>,
        streaming: Option<Arc<StreamingExportSink>>,
        telemetry: Arc<TelemetryTracker>,
    ) -> Self {
        Self {
            store,
            streaming,
            telemetry,
            checkpoint_written: AtomicBool::new(false),
            stream_stats: Arc::new(Mutex::new((None, 0))),
        }
    }

    fn ensure_discovery_checkpoint(&self) -> Result<(), SinkError> {
        if let Some(store) = &self.store
            && !self.checkpoint_written.swap(true, Ordering::AcqRel)
        {
            store.record_discovery_checkpoint(self.telemetry.stats())?;
        }
        Ok(())
    }

    fn tracked_max_severity_and_errors(&self) -> (Option<Severity>, u64) {
        *self
            .stream_stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn record_batch_stats_into(
    stream_stats: &Mutex<(Option<Severity>, u64)>,
    batch: &FindingBatch,
) {
    let mut max_sev: Option<Severity> = None;
    for f in &batch.findings {
        max_sev = Some(max_sev.map_or(f.severity, |cur| cur.max(f.severity)));
    }
    let mut errored = 0u64;
    for s in &batch.object_summaries {
        if let Some(sev) = s.max_severity {
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
        }
        if s.status == ObjectStatus::Errored {
            errored = errored.saturating_add(1);
        }
    }
    if max_sev.is_some() || errored > 0 {
        let mut guard = stream_stats.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sev) = max_sev {
            guard.0 = Some(guard.0.map_or(sev, |cur| cur.max(sev)));
        }
        guard.1 = guard.1.saturating_add(errored);
    }
}

struct CoordinatedWorkerWriter {
    stream_stats: Arc<Mutex<(Option<Severity>, u64)>>,
    store_writer: Option<Box<dyn WorkerResultWriter>>,
    stream_writer: Option<Box<dyn WorkerResultWriter>>,
}

impl WorkerResultWriter for CoordinatedWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        record_batch_stats_into(&self.stream_stats, &batch);
        if let Some(w) = &mut self.store_writer {
            if self.stream_writer.is_some() {
                w.try_emit_batch(batch.clone())?;
            } else {
                return w.try_emit_batch(batch);
            }
        }
        if let Some(w) = &mut self.stream_writer {
            w.try_emit_batch(batch)?;
        }
        Ok(())
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        record_batch_stats_into(&self.stream_stats, &batch);
        if let Some(w) = &mut self.store_writer {
            if self.stream_writer.is_some() {
                w.emit_batch(batch.clone())?;
            } else {
                return w.emit_batch(batch);
            }
        }
        if let Some(w) = &mut self.stream_writer {
            w.emit_batch(batch)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        if let Some(w) = &mut self.store_writer {
            w.flush()?;
        }
        if let Some(w) = &mut self.stream_writer {
            w.flush()?;
        }
        Ok(())
    }
}

impl ResultSink for CoordinatedSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let store_writer = match &self.store {
            Some(s) => Some(s.open_worker_writer(worker_id)?),
            None => None,
        };
        let stream_writer = match &self.streaming {
            Some(s) => Some(s.open_worker_writer(worker_id)?),
            None => None,
        };
        Ok(Box::new(CoordinatedWorkerWriter {
            stream_stats: Arc::clone(&self.stream_stats),
            store_writer,
            stream_writer,
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.report_plugin_fault(fault.clone())?;
        }
        if let Some(s) = &self.streaming {
            s.report_plugin_fault(fault)?;
        }
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        self.ensure_discovery_checkpoint()?;
        let store_summary = match &self.store {
            Some(s) => Some(s.finalize()?),
            None => None,
        };
        let stream_summary = match &self.streaming {
            Some(s) => Some(s.finalize()?),
            None => None,
        };
        Ok(store_summary
            .or(stream_summary)
            .unwrap_or_else(|| ScanSummary {
                stats: self.telemetry.stats(),
                ..ScanSummary::default()
            }))
    }

    fn close(&self) {
        if let Some(s) = &self.store {
            s.close();
        }
        if let Some(s) = &self.streaming {
            s.close();
        }
    }

    fn record_giant_file_checkpoint(
        &self,
        checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.record_giant_file_checkpoint(checkpoint)?;
        }
        if let Some(s) = &self.streaming {
            s.record_giant_file_checkpoint(checkpoint)?;
        }
        Ok(())
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        if let Some(s) = &self.store {
            s.discard_staged_object(object_id)?;
        }
        if let Some(s) = &self.streaming {
            s.discard_staged_object(object_id)?;
        }
        Ok(())
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        if matches!(
            state,
            ScanLifecycleState::Paused { .. }
                | ScanLifecycleState::Completed
                | ScanLifecycleState::Cancelled
                | ScanLifecycleState::Failed
        ) {
            self.ensure_discovery_checkpoint()?;
        }
        if let Some(s) = &self.store {
            s.record_state_transition(state)?;
        }
        if let Some(s) = &self.streaming {
            s.record_state_transition(state)?;
        }
        Ok(())
    }
}

fn run_coordinator(args: SpawnSessionArgs) -> Result<ScanRunOutcome, AppError> {
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let coord = Arc::new(CoordinatedSink::new(
        args.store.clone(),
        args.streaming_sink.clone(),
        Arc::clone(&args.telemetry),
    ));
    let sink: Arc<dyn ResultSink> = Arc::clone(&coord) as Arc<dyn ResultSink>;

    let run_res = ScanPipeline::new(args.pipeline_config).run(
        args.source.as_ref(),
        Arc::clone(&args.plan),
        registry,
        Arc::clone(&args.governor),
        sink,
        Arc::clone(&args.telemetry),
        Arc::clone(&args.cancel_flag),
    );

    match run_res {
        Ok(report) => {
            let final_state = report.lifecycle_state;
            let summary = if let ScanLifecycleState::Paused { .. } = final_state {
                // `ScanPipeline` already called `record_state_transition(Paused)` which
                // triggered `DiscoveryCheckpoint` before `index/manifest.json` persistence.
                coord.ensure_discovery_checkpoint()?;
                let stream_summary = match &args.streaming_sink {
                    Some(streaming) => Some(streaming.finalize()?),
                    None => None,
                };
                let sum = args
                    .store
                    .as_ref()
                    .map(|s| s.scan_summary())
                    .or(stream_summary)
                    .unwrap_or_else(|| args.telemetry.snapshot().into_summary());
                coord.close();
                sum
            } else {
                let sum = coord.finalize()?;
                coord.close();
                sum
            };

            if let Some(store) = &args.store {
                let entry = index_entry_from_meta(&store.meta(), args.target_labels);
                args.workspace_store.upsert_scan(entry)?;
            }

            let (max_severity, errored_objects) = if let Some(store) = &args.store {
                compute_store_max_severity_and_errors(store, &summary)
            } else {
                let (sev, errs) = coord.tracked_max_severity_and_errors();
                (sev, errs.max(summary.errored_objects))
            };

            let discovery_stats = args
                .store
                .as_ref()
                .and_then(|s| s.discovery_stats())
                .unwrap_or(summary.stats);

            Ok(ScanRunOutcome {
                scan_ulid: args.store.as_ref().map(|s| s.meta().scan_ulid),
                scan_dir: args.store.as_ref().map(|s| s.scan_dir().to_path_buf()),
                report,
                summary,
                discovery_stats,
                final_state,
                max_severity,
                errored_objects,
            })
        }
        Err(err) => {
            let terminal = if matches!(err, PipelineError::Cancelled) {
                ScanLifecycleState::Cancelled
            } else {
                ScanLifecycleState::Failed
            };
            let _ = coord.record_state_transition(terminal);
            if let Some(store) = &args.store {
                let entry = index_entry_from_meta(&store.meta(), args.target_labels);
                let _ = args.workspace_store.upsert_scan(entry);
            }
            coord.close();
            Err(AppError::Pipeline(err))
        }
    }
}

trait SnapshotIntoSummary {
    fn into_summary(self) -> ScanSummary;
}

impl SnapshotIntoSummary for ScanProgressSnapshot {
    fn into_summary(self) -> ScanSummary {
        ScanSummary {
            stats: self.stats,
            byte_progress_ratio: self.byte_progress_ratio,
            ..ScanSummary::default()
        }
    }
}

fn compute_store_max_severity_and_errors(
    store: &ads_store::ScanStore,
    summary: &ScanSummary,
) -> (Option<Severity>, u64) {
    let snapshot = store.live_index_snapshot();
    let mut max_sev: Option<Severity> = None;
    for (_, seg) in snapshot.iter_segments() {
        for &sev in seg.max_severities.iter().flatten() {
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
        }
    }
    (max_sev, summary.errored_objects)
}

fn resolve_incremental_baseline(
    workspace: &Workspace,
    mode: &IncrementalMode,
    plan_fingerprint: [u8; 32],
) -> Result<Option<IncrementalBaseline>, AppError> {
    match mode {
        IncrementalMode::Off => Ok(None),
        IncrementalMode::Baseline(baseline) => Ok(Some(baseline.clone())),
        IncrementalMode::FromScan(scan_ulid) => {
            let scan_dir = workspace.scan_dir(scan_ulid)?;
            let store = ads_store::ScanStore::open_readonly(&scan_dir)?;
            Ok(Some(store.export_incremental_baseline()))
        }
        IncrementalMode::LatestCompleted => {
            let active_key_id = *workspace.active_key_id();
            for entry in workspace.store().list_scans()? {
                if entry.status != ScanLifecycleState::Completed {
                    continue;
                }
                let Ok(scan_dir) = workspace.scan_dir(&entry.scan_ulid) else {
                    continue;
                };
                let Ok(meta) = ads_store::ScanMeta::read(&scan_dir) else {
                    continue;
                };
                if meta.plan_fingerprint == plan_fingerprint && meta.key_id == active_key_id {
                    let Ok(store) = ads_store::ScanStore::open_readonly(&scan_dir) else {
                        continue;
                    };
                    return Ok(Some(store.export_incremental_baseline()));
                }
            }
            Ok(None)
        }
    }
}

fn index_entry_from_meta(meta: &ads_store::ScanMeta, targets: Vec<String>) -> ScanIndexEntry {
    ScanIndexEntry {
        scan_ulid: meta.scan_ulid.clone(),
        started_at_ns: meta.started_at_ns,
        finished_at_ns: meta.finished_at_ns,
        status: meta.status,
        epoch: meta.epoch,
        scan_profile: meta.scan_profile.clone(),
        read_plan: meta.read_plan,
        untrusted_packs_allowed: meta.untrusted_packs_allowed,
        untrusted_pack_ids: meta.untrusted_pack_ids.clone(),
        include_raw_values: meta.include_raw_values,
        targets,
    }
}

fn canonical_target_labels(roots: &[PathBuf]) -> Vec<String> {
    roots
        .iter()
        .map(|p| {
            std::path::absolute(p)
                .unwrap_or_else(|_| p.clone())
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

fn normalize_tick_interval(d: Duration) -> Duration {
    if d.is_zero() {
        DEFAULT_EVENT_TICK_INTERVAL
    } else {
        d
    }
}

fn now_unix_ns() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observer_emits_failed_event_when_coordinator_channel_disconnects() {
        let events = Arc::new(Mutex::new(EventSubscribers {
            started_event: Some(ScanEvent::Started {
                scan_ulid: Some(String::from("scan-panic-test")),
                epoch: 0,
            }),
            terminal_event: None,
            senders: Vec::new(),
        }));
        let (sub_tx, sub_rx) = crossbeam_channel::bounded(16);
        {
            let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(started) = &guard.started_event {
                let _ = sub_tx.try_send(started.clone());
            }
            guard.senders.push(sub_tx);
        }

        let (done_tx, done_rx) = bounded::<ScanEvent>(1);
        let telemetry = Arc::new(TelemetryTracker::new());
        let events_bg = Arc::clone(&events);
        let observer = thread::spawn(move || {
            run_event_observer(
                Some(String::from("scan-panic-test")),
                &done_rx,
                0,
                Duration::from_millis(20),
                &telemetry,
                None,
                &events_bg,
            );
        });

        drop(done_tx);
        observer.join().expect("observer join");

        let received: Vec<ScanEvent> = sub_rx.try_iter().collect();
        assert!(matches!(received.first(), Some(ScanEvent::Started { .. })));
        assert!(matches!(
            received.last(),
            Some(ScanEvent::Failed { scan_ulid: Some(id), error })
            if id == "scan-panic-test" && error.contains("panicked")
        ));
    }
}

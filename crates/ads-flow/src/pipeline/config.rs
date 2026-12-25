//! Configuration, run report, error types, and shared state for [`crate::ScanPipeline`].

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ads_detect::{AnalyzerBackend, CustomValidator, DetectError, DetectionPlan, ScanProfile};
use ads_extract::{AttemptObserver, CpuThreadLimiter, ExtractorRegistry};
use ads_mem::{AntiBombLimits, ChunkSlabPool, MemoryGovernor, MemoryProfile, PoolError};
use ads_sink::{
    ErrorKind, IncrementalBaseline, ObjectScanSummary, ObjectStatus, ResultSink, ResumeState,
    ScanLifecycleState, SinkError, SkipReason, TelemetryTracker,
};
use ads_types::{IncludeRawValues, ReadPlan, ValueHmacHasher, sanitize_uri};

use crate::watchdog::{CoarseClock, ObjectStallWatchdog};

use super::striping::{ActiveStripeRegistry, striping_slab_size_for_mode};

/// Default number of I/O threads for multi-threaded pipeline runs.
pub const DEFAULT_IO_THREADS: usize = 2;

/// Default bounded queue capacity between discovery, I/O, and CPU worker pools.
pub const DEFAULT_QUEUE_CAPACITY: usize = 64;

/// Default byte-size threshold (`1 MiB`) for registering an object in [`TelemetryTracker`] active tracking.
pub const DEFAULT_ACTIVE_TELEMETRY_THRESHOLD_BYTES: u64 = 1024 * 1024;

/// Default byte-size threshold (`2 MiB`) for adaptive parallel striping of large UTF-8 text files.
pub const DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024;

/// Default stripe core size (`512 KiB`) for adaptive parallel striping.
pub const DEFAULT_STRIPE_SIZE_BYTES: u64 = 512 * 1024;

/// Maximum byte length of a sanitized context snippet stored in [`ads_sink::FindingRecord::sanitized_context`].
pub const MAX_STORED_CONTEXT_BYTES: usize = 256;

/// Policy controlling whether sanitized surrounding context is persisted in [`ads_sink::FindingRecord::sanitized_context`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContextStorePolicy {
    /// Default: 0 bytes of textual context persisted in `FindingRecord.sanitized_context`.
    #[default]
    Off,
    /// Persist sanitized context (`±radius_chars` Unicode characters) with ALL overlapping
    /// findings masked in the window, truncated to `<= MAX_STORED_CONTEXT_BYTES` (256 bytes).
    SanitizedAllFindings {
        /// Number of Unicode scalar values (`char`) included to the left and right of the target finding.
        radius_chars: usize,
    },
}

/// Polling interval used on bounded channels and timed slab acquisitions to honor cancellation promptly.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Configuration for [`crate::ScanPipeline`].
#[derive(Clone)]
pub struct PipelineConfig {
    /// Number of I/O worker threads (`0` in `EmbeddedUdf`, otherwise clamped to `>= 1`).
    pub io_threads: usize,
    /// Number of fixed OS CPU worker threads (`0` runs synchronously on the caller thread).
    pub cpu_threads: usize,
    /// Memory and scheduling profile (`Quiet` applies per-worker thread hints; `EmbeddedUdf` runs 0-threaded).
    pub memory_profile: MemoryProfile,
    /// Detection scoring profile (`Balanced` or `HighRecall`).
    pub scan_profile: ScanProfile,
    /// Stream sampling strategy (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Whether raw matched PII/secret text may be attached to emitted [`ads_sink::FindingRecord`]s.
    pub include_raw_values: IncludeRawValues,
    /// Policy controlling whether sanitized surrounding context is attached to emitted [`ads_sink::FindingRecord`]s.
    pub context_store_policy: ContextStorePolicy,
    /// 32-byte keyed HMAC master key used to compute `value_hmac`.
    pub master_key: [u8; 32],
    /// Anti-bomb limits enforced across nested containers.
    pub anti_bomb_limits: AntiBombLimits,
    /// Capacity of bounded channels connecting discovery, I/O, and CPU workers.
    pub queue_capacity: usize,
    /// Byte-size threshold (`>=` registers [`ads_sink::ActiveObjectHandle`]; containers and `total_bytes == 0` always register).
    pub active_telemetry_threshold_bytes: u64,
    /// Byte-size threshold (`>=`) for adaptive parallel striping of large UTF-8 `RandomAccess` text files.
    pub stripe_split_threshold_bytes: u64,
    /// Core stripe size in bytes for adaptive parallel striping.
    pub stripe_size_bytes: u64,
    /// Optional cooperative per-object stall timeout (`None` disables stall watchdog and background ticker).
    pub object_stall_timeout: Option<Duration>,
    /// Optional injected [`CoarseClock`] (primarily for deterministic stall tests without `sleep`).
    pub clock: Option<Arc<CoarseClock>>,
    /// Optional cooperative graceful-pause signal.
    pub pause_signal: Option<Arc<AtomicBool>>,
    /// Active store epoch (`0` by default, or overridden by `resume_state.epoch` when larger).
    pub epoch: u32,
    /// Optional periodic diagnostic checkpoint interval in bytes for striped giant files.
    pub giant_checkpoint_interval_bytes: Option<u64>,
    /// Optional crash-safe resume state exported from a prior scan epoch.
    pub resume_state: Option<ResumeState>,
    /// Whether previously `Errored` URIs in `resume_state` should be retried (`false` skips them).
    pub retry_errors: bool,
    /// Deterministic 32-byte fingerprint of the active detection plan and profile.
    pub plan_fingerprint: [u8; 32],
    /// Optional incremental scan baseline for skipping unchanged files pre-scan.
    pub incremental_baseline: Option<IncrementalBaseline>,
    /// Optional external [`AnalyzerBackend`]s invoked during window and record scanning.
    pub analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
    /// Optional external [`CustomValidator`] invoked during window and record scanning.
    pub custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    /// Optional external [`AttemptObserver`] observing extractor attempts across all container depths.
    pub attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    /// Optional JSONL path for O(1)-RAM per-object telemetry (no `error_message` or raw PII).
    pub object_telemetry_path: Option<PathBuf>,
}

impl PipelineConfig {
    /// Returns the effective nested worker thread limit for format extractors (`0` for
    /// [`MemoryProfile::Quiet`], [`MemoryProfile::EmbeddedUdf`], or `cpu_threads == 0`).
    #[must_use]
    pub const fn effective_extractor_cpu_threads(&self) -> usize {
        match self.memory_profile {
            MemoryProfile::Quiet | MemoryProfile::EmbeddedUdf { .. } => 0,
            MemoryProfile::Balanced | MemoryProfile::MaxServer => self.cpu_threads,
        }
    }

    pub(crate) fn custom_validator_ref(&self) -> Option<&dyn CustomValidator> {
        self.custom_validator
            .as_deref()
            .map(|cv| cv as &dyn CustomValidator)
    }

    pub(crate) fn attempt_observer_ref(&self) -> Option<&dyn AttemptObserver> {
        self.attempt_observer
            .as_deref()
            .map(|obs| obs as &dyn AttemptObserver)
    }
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            io_threads: DEFAULT_IO_THREADS,
            cpu_threads: ads_mem::detect_cpu_cores().max(1),
            memory_profile: MemoryProfile::default(),
            scan_profile: ScanProfile::default(),
            read_plan: ReadPlan::Full,
            include_raw_values: IncludeRawValues::default(),
            context_store_policy: ContextStorePolicy::default(),
            master_key: [0u8; 32],
            anti_bomb_limits: AntiBombLimits::default(),
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            active_telemetry_threshold_bytes: DEFAULT_ACTIVE_TELEMETRY_THRESHOLD_BYTES,
            stripe_split_threshold_bytes: DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES,
            stripe_size_bytes: DEFAULT_STRIPE_SIZE_BYTES,
            object_stall_timeout: None,
            clock: None,
            pause_signal: None,
            epoch: 0,
            giant_checkpoint_interval_bytes: None,
            resume_state: None,
            retry_errors: false,
            plan_fingerprint: [0u8; 32],
            incremental_baseline: None,
            analyzer_backends: Vec::new(),
            custom_validator: None,
            attempt_observer: None,
            object_telemetry_path: None,
        }
    }
}

impl PartialEq for PipelineConfig {
    fn eq(&self, other: &Self) -> bool {
        let clock_eq = match (&self.clock, &other.clock) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        let pause_eq = match (&self.pause_signal, &other.pause_signal) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        let analyzers_eq = self.analyzer_backends.len() == other.analyzer_backends.len()
            && self
                .analyzer_backends
                .iter()
                .zip(&other.analyzer_backends)
                .all(|(a, b)| std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)));
        let custom_validator_eq = match (&self.custom_validator, &other.custom_validator) {
            (Some(a), Some(b)) => std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            (None, None) => true,
            _ => false,
        };
        let attempt_observer_eq = match (&self.attempt_observer, &other.attempt_observer) {
            (Some(a), Some(b)) => std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            (None, None) => true,
            _ => false,
        };
        self.io_threads == other.io_threads
            && self.cpu_threads == other.cpu_threads
            && self.memory_profile == other.memory_profile
            && self.scan_profile == other.scan_profile
            && self.read_plan == other.read_plan
            && self.include_raw_values == other.include_raw_values
            && self.context_store_policy == other.context_store_policy
            && self.master_key == other.master_key
            && self.anti_bomb_limits == other.anti_bomb_limits
            && self.queue_capacity == other.queue_capacity
            && self.active_telemetry_threshold_bytes == other.active_telemetry_threshold_bytes
            && self.stripe_split_threshold_bytes == other.stripe_split_threshold_bytes
            && self.stripe_size_bytes == other.stripe_size_bytes
            && self.object_stall_timeout == other.object_stall_timeout
            && clock_eq
            && pause_eq
            && self.epoch == other.epoch
            && self.giant_checkpoint_interval_bytes == other.giant_checkpoint_interval_bytes
            && self.resume_state == other.resume_state
            && self.retry_errors == other.retry_errors
            && self.plan_fingerprint == other.plan_fingerprint
            && self.incremental_baseline == other.incremental_baseline
            && analyzers_eq
            && custom_validator_eq
            && attempt_observer_eq
            && self.object_telemetry_path == other.object_telemetry_path
    }
}

impl Eq for PipelineConfig {}

impl fmt::Debug for PipelineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let analyzer_ids: Vec<&str> = self
            .analyzer_backends
            .iter()
            .map(|b| b.backend_id())
            .collect();
        f.debug_struct("PipelineConfig")
            .field("io_threads", &self.io_threads)
            .field("cpu_threads", &self.cpu_threads)
            .field("memory_profile", &self.memory_profile)
            .field("scan_profile", &self.scan_profile)
            .field("read_plan", &self.read_plan)
            .field("include_raw_values", &self.include_raw_values)
            .field("context_store_policy", &self.context_store_policy)
            .field("master_key", &"[REDACTED]")
            .field("anti_bomb_limits", &self.anti_bomb_limits)
            .field("queue_capacity", &self.queue_capacity)
            .field(
                "active_telemetry_threshold_bytes",
                &self.active_telemetry_threshold_bytes,
            )
            .field(
                "stripe_split_threshold_bytes",
                &self.stripe_split_threshold_bytes,
            )
            .field("stripe_size_bytes", &self.stripe_size_bytes)
            .field("object_stall_timeout", &self.object_stall_timeout)
            .field("has_clock", &self.clock.is_some())
            .field("has_pause_signal", &self.pause_signal.is_some())
            .field("epoch", &self.epoch)
            .field(
                "giant_checkpoint_interval_bytes",
                &self.giant_checkpoint_interval_bytes,
            )
            .field("has_resume_state", &self.resume_state.is_some())
            .field("retry_errors", &self.retry_errors)
            .field("plan_fingerprint", &self.plan_fingerprint)
            .field(
                "has_incremental_baseline",
                &self.incremental_baseline.is_some(),
            )
            .field("analyzer_backends", &analyzer_ids)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_attempt_observer", &self.attempt_observer.is_some())
            .field("object_telemetry_path", &self.object_telemetry_path)
            .finish()
    }
}

/// Summary counters returned by [`crate::ScanPipeline::run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineRunReport {
    /// Total background OS worker threads spawned (`0` in `EmbeddedUdf` or `cpu_threads == 0`).
    pub worker_threads_spawned: usize,
    /// Number of I/O threads spawned.
    pub io_threads_spawned: usize,
    /// Number of CPU worker threads spawned.
    pub cpu_threads_spawned: usize,
    /// Total objects (including discovery errors) finalized by CPU workers.
    pub objects_processed: u64,
    /// Total [`ads_sink::FindingRecord`] items emitted to [`ResultSink`].
    pub findings_emitted: u64,
    /// Terminal lifecycle state reached by the pipeline run (`Completed` or `Paused`).
    pub lifecycle_state: ScanLifecycleState,
    /// Total count of pure-Rust `HybridDfa` `GaveUp` fallbacks observed across workers.
    pub hybrid_gave_up_count: u64,
}

impl Default for PipelineRunReport {
    fn default() -> Self {
        Self {
            worker_threads_spawned: 0,
            io_threads_spawned: 0,
            cpu_threads_spawned: 0,
            objects_processed: 0,
            findings_emitted: 0,
            lifecycle_state: ScanLifecycleState::Completed,
            hybrid_gave_up_count: 0,
        }
    }
}

/// Fatal execution error returned by [`crate::ScanPipeline::run`].
#[derive(Debug)]
pub enum PipelineError {
    /// Cooperative cancellation was triggered via the scan's `cancel` flag.
    Cancelled,
    /// Fatal downstream [`ResultSink`] failure (e.g. [`SinkError::Closed`]).
    Sink(SinkError),
    /// Detection plan or scratch initialization/execution error.
    Detect(DetectError),
    /// Memory pool failure (e.g. [`PoolError::Closed`]).
    Pool(PoolError),
    /// Fatal [`crate::DataSource`] failure during discovery.
    Source(crate::source::DataSourceError),
    /// Invalid [`PipelineConfig`] parameter (e.g. zero-sized `FastScan` windows).
    InvalidConfig(String),
    /// One of the spawned I/O or CPU worker threads panicked.
    WorkerPanicked(String),
    /// An active external [`AnalyzerBackend`] failed preflight verification or initialization.
    AnalyzerPreflightFailed {
        /// Identifier of the failing analyzer backend.
        plugin_id: String,
        /// Diagnostic failure reason returned by `ensure_initialized()`.
        reason: String,
    },
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("scan pipeline cancelled"),
            Self::Sink(err) => write!(f, "pipeline sink error: {err}"),
            Self::Detect(err) => write!(f, "pipeline detection error: {err}"),
            Self::Pool(err) => write!(f, "pipeline memory pool error: {err}"),
            Self::Source(err) => write!(f, "pipeline data source error: {err}"),
            Self::InvalidConfig(msg) => write!(f, "invalid pipeline configuration: {msg}"),
            Self::WorkerPanicked(msg) => write!(f, "pipeline worker panicked: {msg}"),
            Self::AnalyzerPreflightFailed { plugin_id, reason } => {
                write!(f, "analyzer '{plugin_id}' preflight failed: {reason}")
            }
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sink(err) => Some(err),
            Self::Detect(err) => Some(err),
            Self::Pool(err) => Some(err),
            Self::Source(err) => Some(err),
            Self::Cancelled
            | Self::InvalidConfig(_)
            | Self::WorkerPanicked(_)
            | Self::AnalyzerPreflightFailed { .. } => None,
        }
    }
}

impl From<SinkError> for PipelineError {
    fn from(err: SinkError) -> Self {
        Self::Sink(err)
    }
}

impl From<DetectError> for PipelineError {
    fn from(err: DetectError) -> Self {
        Self::Detect(err)
    }
}

impl From<PoolError> for PipelineError {
    fn from(err: PoolError) -> Self {
        Self::Pool(err)
    }
}

impl From<crate::source::DataSourceError> for PipelineError {
    fn from(err: crate::source::DataSourceError) -> Self {
        match err {
            crate::source::DataSourceError::Cancelled => Self::Cancelled,
            other => Self::Source(other),
        }
    }
}

pub(crate) struct IoSlabLease {
    inflight: Arc<AtomicU64>,
    bytes: u64,
}

impl Drop for IoSlabLease {
    fn drop(&mut self) {
        self.inflight.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub(crate) struct ObjectTelemetryWriter {
    writer: Mutex<BufWriter<File>>,
}

impl ObjectTelemetryWriter {
    pub(crate) fn open(path: &Path, append: bool) -> Result<Self, PipelineError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(SinkError::from)?;
        }
        let file = if append {
            OpenOptions::new().create(true).append(true).open(path)
        } else {
            File::create(path)
        }
        .map_err(SinkError::from)?;
        Ok(Self {
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    pub(crate) fn record(&self, summary: &ObjectScanSummary) -> Result<(), SinkError> {
        let status_str = match summary.status {
            ObjectStatus::Affected => "Affected",
            ObjectStatus::Clean => "Clean",
            ObjectStatus::Skipped => "Skipped",
            ObjectStatus::Errored => "Errored",
        };
        let sanitized_uri = sanitize_uri(&summary.uri);
        let skip_reason = summary.skip_reason.as_ref().map(SkipReason::reason_code);
        let error_kind_str = summary.error_kind.map(error_kind_json_str);

        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let w = &mut *guard;
        write!(w, "{{\"object_id\":{},\"source_uri\":", summary.object_id)?;
        write_json_str(w, sanitized_uri.as_ref())?;
        w.write_all(b",\"format\":")?;
        write_json_opt_str(w, summary.format.as_deref())?;
        w.write_all(b",\"status\":")?;
        write_json_str(w, status_str)?;
        w.write_all(b",\"skip_reason\":")?;
        write_json_opt_str(w, skip_reason.as_deref())?;
        w.write_all(b",\"error_kind\":")?;
        write_json_opt_str(w, error_kind_str)?;
        writeln!(
            w,
            ",\"total_bytes\":{},\"occurrence_count\":{}}}",
            summary.total_bytes, summary.occurrence_count
        )?;
        Ok(())
    }

    pub(crate) fn flush(&self) -> Result<(), SinkError> {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        guard.flush().map_err(SinkError::from)
    }
}

const fn error_kind_json_str(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::StallTimeout => "StallTimeout",
        ErrorKind::PermissionDenied => "PermissionDenied",
        ErrorKind::Io => "Io",
        ErrorKind::CorruptFormat => "CorruptFormat",
        ErrorKind::QuotaExceeded => "QuotaExceeded",
        ErrorKind::PluginError => "PluginError",
    }
}

fn write_json_opt_str(w: &mut impl Write, value: Option<&str>) -> io::Result<()> {
    match value {
        Some(s) => write_json_str(w, s),
        None => w.write_all(b"null"),
    }
}

fn write_json_str(w: &mut impl Write, s: &str) -> io::Result<()> {
    w.write_all(b"\"")?;
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            b'\x08' => Some(b"\\b"),
            b'\x0c' => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if i > last {
            w.write_all(&bytes[last..i])?;
        }
        if let Some(seq) = esc {
            w.write_all(seq)?;
        } else {
            write!(w, "\\u{b:04x}")?;
        }
        last = i + 1;
    }
    if last < bytes.len() {
        w.write_all(&bytes[last..])?;
    }
    w.write_all(b"\"")
}

pub(crate) struct PipelineShared<'a> {
    pub(crate) config: &'a PipelineConfig,
    pub(crate) value_hmac_hasher: ValueHmacHasher,
    pub(crate) active_epoch: u32,
    pub(crate) plan: Arc<DetectionPlan>,
    pub(crate) registry: Arc<ExtractorRegistry>,
    pub(crate) has_external_extractors: bool,
    pub(crate) governor: Arc<MemoryGovernor>,
    pub(crate) slab_pool: Arc<ChunkSlabPool>,
    pub(crate) sink: Arc<dyn ResultSink>,
    pub(crate) telemetry: Arc<TelemetryTracker>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) clock: Option<Arc<CoarseClock>>,
    pub(crate) active_stripes: ActiveStripeRegistry,
    pub(crate) extractor_cpu_threads: usize,
    pub(crate) cpu_thread_limiter: Arc<CpuThreadLimiter>,
    pub(crate) object_telemetry: Option<Arc<ObjectTelemetryWriter>>,
    io_slab_inflight_bytes: Arc<AtomicU64>,
    next_object_id: AtomicU64,
    fatal_abort: Arc<AtomicBool>,
    first_fatal_error: Mutex<Option<PipelineError>>,
}

impl<'a> PipelineShared<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &'a PipelineConfig,
        plan: Arc<DetectionPlan>,
        registry: Arc<ExtractorRegistry>,
        governor: Arc<MemoryGovernor>,
        sink: Arc<dyn ResultSink>,
        telemetry: Arc<TelemetryTracker>,
        cancel: Arc<AtomicBool>,
        is_synchronous: bool,
    ) -> Self {
        let slab_pool = Arc::new(ChunkSlabPool::new(Arc::clone(&governor)));
        let clock = if let Some(timeout) = config.object_stall_timeout {
            if let Some(injected) = &config.clock {
                Some(Arc::clone(injected))
            } else if is_synchronous {
                Some(Arc::new(CoarseClock::instant_fallback()))
            } else {
                let tick_interval =
                    (timeout / 4).clamp(Duration::from_millis(5), Duration::from_millis(50));
                Some(Arc::new(CoarseClock::spawn_ticker(tick_interval)))
            }
        } else {
            config.clock.clone()
        };
        let active_epoch = config
            .resume_state
            .as_ref()
            .map_or(config.epoch, |rs| config.epoch.max(rs.epoch));
        let initial_object_id = config.resume_state.as_ref().map_or(1, |rs| {
            let max_giant_cp = rs
                .giant_checkpoints
                .values()
                .map(|cp| cp.object_id.saturating_add(1))
                .max()
                .unwrap_or(1);
            let max_source_cp = rs
                .source_checkpoints
                .values()
                .map(|cp| cp.object_id.saturating_add(1))
                .max()
                .unwrap_or(1);
            rs.next_object_id
                .max(max_giant_cp)
                .max(max_source_cp)
                .max(1)
        });
        let extractor_cpu_threads = config.effective_extractor_cpu_threads();
        let cpu_thread_limiter = Arc::new(CpuThreadLimiter::new(extractor_cpu_threads));
        let has_external_extractors = registry.has_external_extractors();
        let value_hmac_hasher = ValueHmacHasher::new(&config.master_key);
        Self {
            config,
            value_hmac_hasher,
            active_epoch,
            plan,
            registry,
            has_external_extractors,
            governor,
            slab_pool,
            sink,
            telemetry,
            cancel,
            clock,
            active_stripes: ActiveStripeRegistry::new(config.cpu_threads.max(2)),
            extractor_cpu_threads,
            cpu_thread_limiter,
            object_telemetry: None,
            io_slab_inflight_bytes: Arc::new(AtomicU64::new(0)),
            next_object_id: AtomicU64::new(initial_object_id),
            fatal_abort: Arc::new(AtomicBool::new(false)),
            first_fatal_error: Mutex::new(None),
        }
    }

    pub(crate) fn with_cpu_thread_limiter(
        mut self,
        limiter: Option<Arc<CpuThreadLimiter>>,
    ) -> Self {
        if let Some(limiter) = limiter {
            self.cpu_thread_limiter = limiter;
        }
        self
    }

    pub(crate) fn with_object_telemetry(
        mut self,
        writer: Option<Arc<ObjectTelemetryWriter>>,
    ) -> Self {
        self.object_telemetry = writer;
        self
    }

    pub(crate) fn object_telemetry_ref(&self) -> Option<&ObjectTelemetryWriter> {
        self.object_telemetry.as_deref()
    }

    pub(crate) fn flush_object_telemetry(&self) -> Result<(), SinkError> {
        if let Some(writer) = &self.object_telemetry {
            writer.flush()?;
        }
        Ok(())
    }

    pub(crate) fn try_reserve_io_slab(
        &self,
        slab_bytes: u64,
        arena_cap: u64,
    ) -> Option<IoSlabLease> {
        let allow_single_thread = self
            .config
            .resume_state
            .as_ref()
            .is_some_and(|rs| !rs.giant_checkpoints.is_empty());
        let stripe_reserve =
            striping_slab_size_for_mode(self.config, &self.plan, arena_cap, allow_single_thread)
                .unwrap_or(0);
        let budget = arena_cap.saturating_sub(stripe_reserve);

        let mut cur = self.io_slab_inflight_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(slab_bytes)?;
            if next > budget {
                return None;
            }
            match self.io_slab_inflight_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(IoSlabLease {
                        inflight: Arc::clone(&self.io_slab_inflight_bytes),
                        bytes: slab_bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn is_cancelling(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || self.fatal_abort.load(Ordering::Acquire)
    }

    pub(crate) fn is_pausing(&self) -> bool {
        self.config
            .pause_signal
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.is_cancelling() || self.is_pausing()
    }

    pub(crate) fn make_stop_predicate(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let cancel = Arc::clone(&self.cancel);
        let fatal_abort = Arc::clone(&self.fatal_abort);
        let pause = self.config.pause_signal.clone();
        Arc::new(move || {
            cancel.load(Ordering::Relaxed)
                || fatal_abort.load(Ordering::Acquire)
                || pause
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
        })
    }

    pub(crate) fn make_object_watchdog(&self) -> Option<ObjectStallWatchdog> {
        let timeout = self.config.object_stall_timeout?;
        let clock = self.clock.as_ref()?;
        Some(ObjectStallWatchdog::new(Arc::clone(clock), timeout))
    }

    pub(crate) fn alloc_object_id(&self) -> u64 {
        self.next_object_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn record_fatal_error(&self, err: PipelineError) {
        let mut guard = self
            .first_fatal_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(err);
        }
        drop(guard);
        self.fatal_abort.store(true, Ordering::Release);
    }

    pub(crate) fn take_fatal_error(&self) -> Option<PipelineError> {
        self.first_fatal_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

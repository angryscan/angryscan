//! Public option, target, event, and outcome types for [`super::ScanSession`].

use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ads_detect::AnalyzerBackend;
use ads_export::StreamExportFormat;
use ads_extract::{AttemptObserver, ExtractorRegistry};
use ads_flow::{DataSource, FsDiscoveryConfig, PipelineRunReport};
use ads_mem::{AntiBombLimits, MemoryProfile};
use ads_sink::{
    DiscoveryStats, IncrementalBaseline, ScanLifecycleState, ScanProgressSnapshot, ScanSummary,
};
use ads_types::{ReadPlan, Severity};
use ads_validate::CustomValidator;
use serde::{Deserialize, Serialize};

pub(super) const DEFAULT_EVENT_TICK_INTERVAL: Duration = Duration::from_millis(150);

/// Exponential moving average smoothing factor (`alpha = 0.25`) for live throughput telemetry.
pub const EMA_ALPHA: f64 = 0.25;

/// Input data source specification for starting a new scan.
pub enum ScanSource {
    /// Local filesystem discovery via [`FsDataSource`](ads_flow::FsDataSource).
    Fs(FsDiscoveryConfig),
    /// Standard input stream via [`StdinDataSource::from_stdin`](ads_flow::StdinDataSource::from_stdin).
    Stdin,
    /// Arbitrary [`std::io::Read + Send`] stream via [`StdinDataSource::from_boxed_reader`](ads_flow::StdinDataSource::from_boxed_reader).
    Reader(Box<dyn std::io::Read + Send>),
    /// Custom [`DataSource`] implementation with explicit target labels for `scans/index.json`.
    Custom {
        /// Custom data source.
        source: Box<dyn DataSource + Send>,
        /// Target labels recorded in `scans/index.json`.
        targets: Vec<String>,
    },
    /// Installed connector plugin opened from a workspace connection profile (`connections/<id>.toml`).
    Connector {
        /// Connection profile identifier or explicit `.toml` file path.
        connection_id: String,
        /// Optional per-scan narrowing scope override (`selected_roots`).
        scope_override: Option<ads_config::ConnectorScopeOverride>,
    },
    /// Retry strictly the `ObjectStatus::Errored` objects from a previous scan
    /// (requires [`StartScanOptions::retry_errored_from_scan`]).
    RetryErrored,
}

impl fmt::Debug for ScanSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fs(cfg) => f.debug_tuple("Fs").field(cfg).finish(),
            Self::Stdin => f.write_str("Stdin"),
            Self::Reader(_) => f.write_str("Reader(..)"),
            Self::Custom { targets, .. } => f
                .debug_struct("Custom")
                .field("targets", targets)
                .finish_non_exhaustive(),
            Self::Connector {
                connection_id,
                scope_override,
            } => f
                .debug_struct("Connector")
                .field("connection_id", connection_id)
                .field("scope_override", scope_override)
                .finish(),
            Self::RetryErrored => f.write_str("RetryErrored"),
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
    /// Stream findings directly to `writer` via [`StreamingExportSink`](ads_export::StreamingExportSink)
    /// without creating a `ScanStore`.
    Streaming {
        /// Streaming export format (`jsonl`, `csv`, `sarif`).
        format: StreamExportFormat,
        /// Output writer.
        writer: Box<dyn Write + Send>,
        /// Prepend UTF-8 BOM for CSV output.
        excel_bom: bool,
        /// Tool version string for SARIF output.
        tool_version: Option<String>,
        /// Include 64-character hex `value_hmac` in streaming output (`false` by default).
        include_value_hmac: bool,
    },
    /// Persist into `ScanStore` AND simultaneously stream findings via [`StreamingExportSink`](ads_export::StreamingExportSink).
    StoreAndStreaming {
        /// Streaming export format (`jsonl`, `csv`, `sarif`).
        format: StreamExportFormat,
        /// Output writer.
        writer: Box<dyn Write + Send>,
        /// Prepend UTF-8 BOM for CSV output.
        excel_bom: bool,
        /// Tool version string for SARIF output.
        tool_version: Option<String>,
        /// Include 64-character hex `value_hmac` in streaming output (`false` by default).
        include_value_hmac: bool,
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
                include_value_hmac,
                ..
            } => f
                .debug_struct("Streaming")
                .field("format", format)
                .field("excel_bom", excel_bom)
                .field("tool_version", tool_version)
                .field("include_value_hmac", include_value_hmac)
                .finish_non_exhaustive(),
            Self::StoreAndStreaming {
                format,
                excel_bom,
                tool_version,
                include_value_hmac,
                ..
            } => f
                .debug_struct("StoreAndStreaming")
                .field("format", format)
                .field("excel_bom", excel_bom)
                .field("tool_version", tool_version)
                .field("include_value_hmac", include_value_hmac)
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

/// Override policy for the per-object progress stall watchdog timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StallTimeoutOverride {
    /// Inherit from `scan_spec.json` (on resume) or the active `ScanProfileConfig`.
    #[default]
    Inherit,
    /// Explicitly disable the stall watchdog (`None` at runtime; persisted as `Some(0)` in `scan_spec.json`).
    Disable,
    /// Explicitly enforce a stall watchdog timeout of `N` seconds (`0` behaves as [`Self::Disable`]).
    Seconds(u64),
}

/// Options for starting a new scan via [`super::start_scan`].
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
    /// Per-object stall watchdog timeout override (`Inherit` uses profile setting).
    pub object_stall_timeout: StallTimeoutOverride,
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
    /// Optional job identifier if launched from a configured job.
    pub job_id: Option<String>,
    /// Origin trigger that initiated this scan run.
    pub trigger: ads_config::ScanTrigger,
    /// Observer wake interval for `ProgressTick` / `IndexUpdated` push events (default `150 ms`).
    pub event_tick_interval: Duration,
    /// Optional per-scan override for external [`AnalyzerBackend`]s (`None` inherits from workspace).
    pub analyzer_backends: Option<Vec<Arc<dyn AnalyzerBackend>>>,
    /// Optional per-scan override for external [`CustomValidator`] (`None` inherits from workspace).
    pub custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    /// Optional per-scan override for [`ExtractorRegistry`] (`None` inherits from workspace or built-ins).
    pub extractor_registry: Option<Arc<ExtractorRegistry>>,
    /// Optional per-scan override for [`AttemptObserver`] (`None` inherits from workspace).
    pub attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    /// Optional JSONL path for O(1)-RAM per-object telemetry (no `error_message` or raw PII).
    pub object_telemetry_path: Option<PathBuf>,
    /// Optional post-scan export format executed automatically upon `ScanLifecycleState::Completed`
    /// when `export_out` is also specified.
    pub export_format: Option<String>,
    /// Optional post-scan export file path executed automatically upon `ScanLifecycleState::Completed`.
    pub export_out: Option<PathBuf>,
    /// Whether automatic post-scan export includes 64-character hex `value_hmac` (default `false`).
    pub export_include_value_hmac: bool,
    /// Optional human-readable display name persisted in `ScanMeta` and `ScanIndexEntry`.
    pub display_name: Option<String>,
    /// Optional per-scan profile selector (`<id>` or `.toml` file path) compiled without mutating
    /// [`crate::Workspace::active_profile`].
    ///
    /// When [`Self::retry_errored_from_scan`] is also set, `parent_spec.profile_snapshot` takes
    /// precedence over `profile_selector`.
    pub profile_selector: Option<String>,
    /// Per-scan list of `.adspack` identifiers disabled for this scan without mutating [`crate::Workspace`].
    pub disabled_packs: Vec<String>,
    /// Optional per-scan OCR toggle (`Some(false)` strips OCR extractors; `Some(true)` requires an active OCR extractor).
    pub ocr_enabled: Option<bool>,
    /// Optional resource/concurrency load profile (`Background`, `Normal`, `Max`); explicit `io_threads`/`cpu_threads`/`memory_profile` take precedence.
    pub load_profile: Option<ads_config::ScanLoadProfile>,
    /// Optional parent scan ULID whose `ObjectStatus::Errored` objects should be retried (requires [`ScanSource::RetryErrored`]).
    pub retry_errored_from_scan: Option<String>,
    /// When `true`, bypasses workspace `allowlist.toml` `ignored_paths` during discovery and
    /// `ignored_values` during automatic post-scan export (`false` by default).
    pub ignore_allowlist: bool,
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
            object_stall_timeout: StallTimeoutOverride::Inherit,
            incremental: IncrementalMode::Off,
            io_threads: None,
            cpu_threads: None,
            distinct_spill_threshold_bytes: 0,
            anti_bomb_limits: None,
            job_id: None,
            trigger: ads_config::ScanTrigger::default(),
            event_tick_interval: DEFAULT_EVENT_TICK_INTERVAL,
            analyzer_backends: None,
            custom_validator: None,
            extractor_registry: None,
            attempt_observer: None,
            object_telemetry_path: None,
            export_format: None,
            export_out: None,
            export_include_value_hmac: false,
            display_name: None,
            profile_selector: None,
            disabled_packs: Vec::new(),
            ocr_enabled: None,
            load_profile: None,
            retry_errored_from_scan: None,
            ignore_allowlist: false,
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
            .field("job_id", &self.job_id)
            .field("trigger", &self.trigger)
            .field("event_tick_interval", &self.event_tick_interval)
            .field(
                "analyzer_backends_count",
                &self.analyzer_backends.as_ref().map(Vec::len),
            )
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_extractor_registry", &self.extractor_registry.is_some())
            .field("has_attempt_observer", &self.attempt_observer.is_some())
            .field("object_telemetry_path", &self.object_telemetry_path)
            .field("export_format", &self.export_format)
            .field("export_out", &self.export_out)
            .field("export_include_value_hmac", &self.export_include_value_hmac)
            .field("display_name", &self.display_name)
            .field("profile_selector", &self.profile_selector)
            .field("disabled_packs", &self.disabled_packs)
            .field("ocr_enabled", &self.ocr_enabled)
            .field("load_profile", &self.load_profile)
            .field("retry_errored_from_scan", &self.retry_errored_from_scan)
            .field("ignore_allowlist", &self.ignore_allowlist)
            .finish()
    }
}

/// Options for resuming an existing `Paused` / interrupted scan via [`super::resume_scan`].
pub struct ResumeScanOptions {
    /// Whether previously `Errored` URIs should be retried (`false` skips them).
    pub retry_errors: bool,
    /// Optional explicit filesystem roots overriding `ScanIndexEntry.targets`.
    pub targets_override: Option<Vec<PathBuf>>,
    /// Optional full [`FsDiscoveryConfig`] overriding `targets_override` and `ScanIndexEntry.targets`.
    pub fs_discovery_override: Option<FsDiscoveryConfig>,
    /// Optional custom [`DataSource`] override.
    pub custom_source: Option<Box<dyn DataSource + Send>>,
    /// Optional `MemoryProfile` override (`None` uses current host's `WorkspaceConfig.memory_profile`).
    pub memory_profile: Option<MemoryProfile>,
    /// Per-object stall watchdog timeout override (`Inherit` uses `scan_spec.json` / profile setting).
    pub object_stall_timeout: StallTimeoutOverride,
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
    /// Optional per-scan override for external [`AnalyzerBackend`]s (`None` inherits from workspace).
    pub analyzer_backends: Option<Vec<Arc<dyn AnalyzerBackend>>>,
    /// Optional per-scan override for external [`CustomValidator`] (`None` inherits from workspace).
    pub custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    /// Optional per-scan override for [`ExtractorRegistry`] (`None` inherits from workspace or built-ins).
    pub extractor_registry: Option<Arc<ExtractorRegistry>>,
    /// Optional per-scan override for [`AttemptObserver`] (`None` inherits from workspace).
    pub attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    /// Optional JSONL path for O(1)-RAM per-object telemetry (no `error_message` or raw PII).
    pub object_telemetry_path: Option<PathBuf>,
    /// Optional post-scan export format executed automatically upon `ScanLifecycleState::Completed`
    /// when `export_out` is also specified.
    pub export_format: Option<String>,
    /// Optional post-scan export file path executed automatically upon `ScanLifecycleState::Completed`.
    pub export_out: Option<PathBuf>,
    /// Whether automatic post-scan export includes 64-character hex `value_hmac` (default `false`).
    pub export_include_value_hmac: bool,
    /// Optional OCR toggle override on resume (`None` inherits `scan_spec.json`; when `None` and
    /// `extractor_registry` is explicitly provided, the supplied registry is used as-is without
    /// applying `spec.ocr_enabled`).
    pub ocr_enabled: Option<bool>,
    /// Optional load profile override on resume (`None` inherits `scan_spec.json`); explicit `io_threads`/`cpu_threads`/`memory_profile` take precedence.
    pub load_profile: Option<ads_config::ScanLoadProfile>,
    /// When `true`, bypasses workspace `allowlist.toml` `ignored_values` during automatic post-scan export (`false` by default).
    pub ignore_allowlist: bool,
}

impl Default for ResumeScanOptions {
    fn default() -> Self {
        Self {
            retry_errors: false,
            targets_override: None,
            fs_discovery_override: None,
            custom_source: None,
            memory_profile: None,
            object_stall_timeout: StallTimeoutOverride::Inherit,
            store_context_radius: None,
            io_threads: None,
            cpu_threads: None,
            anti_bomb_limits: None,
            event_tick_interval: DEFAULT_EVENT_TICK_INTERVAL,
            analyzer_backends: None,
            custom_validator: None,
            extractor_registry: None,
            attempt_observer: None,
            object_telemetry_path: None,
            export_format: None,
            export_out: None,
            export_include_value_hmac: false,
            ocr_enabled: None,
            load_profile: None,
            ignore_allowlist: false,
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
            .field(
                "analyzer_backends_count",
                &self.analyzer_backends.as_ref().map(Vec::len),
            )
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_extractor_registry", &self.extractor_registry.is_some())
            .field("has_attempt_observer", &self.attempt_observer.is_some())
            .field("object_telemetry_path", &self.object_telemetry_path)
            .field("export_format", &self.export_format)
            .field("export_out", &self.export_out)
            .field("export_include_value_hmac", &self.export_include_value_hmac)
            .field("ocr_enabled", &self.ocr_enabled)
            .field("load_profile", &self.load_profile)
            .field("ignore_allowlist", &self.ignore_allowlist)
            .finish()
    }
}

/// Push telemetry events emitted by [`super::ScanSession::subscribe_events`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    /// Scan session coordinator started.
    Started {
        /// Scan ULID when backed by `ScanStore`, or `None` for streaming-only scans.
        scan_ulid: Option<String>,
        /// Active store epoch (`0` on initial scan, incremented on resume).
        epoch: u32,
    },
    /// Periodic live telemetry tick emitted without busy-looping.
    ProgressTick {
        /// Point-in-time discovery counters, active objects, and weighted progress.
        #[serde(flatten)]
        snapshot: ScanProgressSnapshot,
        /// Smoothed EMA scan throughput in bytes/sec (clamped finite `>= 0.0`).
        #[serde(default)]
        bytes_per_sec: f64,
        /// Smoothed EMA scan throughput in files/sec (clamped finite `>= 0.0`).
        #[serde(default)]
        files_per_sec: f64,
        /// Estimated remaining time in seconds (`None` when speed is `<= 0.0`, non-finite, or total bytes unknown).
        #[serde(default)]
        eta_secs: Option<f64>,
    },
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
    /// Scan was cancelled cooperatively via [`super::ScanSession::cancel`].
    Cancelled {
        /// Scan ULID when backed by `ScanStore`.
        scan_ulid: Option<String>,
    },
    /// Scan terminated with a fatal error.
    Failed {
        /// Scan ULID when backed by `ScanStore`.
        scan_ulid: Option<String>,
        /// Sanitized error message.
        error: String,
    },
}

/// Final result returned by [`super::ScanSession::wait`].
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
    /// Total distinct values persisted in `distinct/index.bin`, or `None` when no `ScanStore` is attached.
    pub distinct_values: Option<u64>,
}

/// Privacy-safe aggregated scan summary suitable for system tray tooltips and OS notifications.
///
/// By design this struct NEVER contains filesystem paths, target URIs, active object names,
/// `value_hmac`, or raw PII values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanTraySummary {
    /// Scan ULID when backed by `ScanStore`, or `None` for streaming-only scans.
    pub scan_ulid: Option<String>,
    /// Current lifecycle state of the scan session.
    pub state: ScanLifecycleState,
    /// Clamped byte-weighted completion percentage in `0.0..=100.0` (`0.0` for non-finite inputs).
    pub weighted_progress_pct: f64,
    /// Whether discovery enumeration has finished.
    pub discovery_finished: bool,
    /// Total objects discovered before pre-scan filtering.
    pub discovered_objects: u64,
    /// Objects selected for scanning.
    pub selected_objects: u64,
    /// Selected objects whose scan finished normally (`Affected` or `Clean`).
    pub scanned_objects: u64,
    /// Objects with at least one finding (`0` for streaming-only scans).
    pub affected_objects: u64,
    /// Total objects skipped (pre-scan + during scan).
    pub skipped_objects: u64,
    /// Selected objects that terminated with an error during scanning.
    pub errored_objects: u64,
    /// Number of objects currently in flight across workers (count only, never URIs or names).
    pub active_objects_count: usize,
    /// Total finding occurrences observed so far (`0` for streaming-only scans).
    pub total_findings: u64,
    /// Elapsed wall-clock time in milliseconds (frozen upon terminal event).
    pub elapsed_ms: u64,
    /// Smoothed EMA scan throughput in bytes/sec (`0.0` for non-finite or negative inputs).
    #[serde(default)]
    pub bytes_per_sec: f64,
    /// Smoothed EMA scan throughput in files/sec (`0.0` for non-finite or negative inputs).
    #[serde(default)]
    pub files_per_sec: f64,
    /// Estimated remaining time in seconds (`None` when speed is `<= 0.0`, non-finite, or total bytes unknown).
    #[serde(default)]
    pub eta_secs: Option<f64>,
}

pub(super) fn sanitize_non_negative_rate(value: f64) -> f64 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

fn sanitize_eta_secs(eta: Option<f64>) -> Option<f64> {
    eta.filter(|v| v.is_finite() && *v >= 0.0)
}

impl ScanTraySummary {
    /// Constructs a privacy-safe [`ScanTraySummary`] from a [`ScanProgressSnapshot`] and
    /// aggregated counters without copying any URIs or active object names.
    #[must_use]
    pub fn from_snapshot(
        scan_ulid: Option<String>,
        state: ScanLifecycleState,
        snapshot: &ScanProgressSnapshot,
        affected_objects: u64,
        total_findings: u64,
        elapsed_ms: u64,
    ) -> Self {
        Self::from_snapshot_with_throughput(
            scan_ulid,
            state,
            snapshot,
            affected_objects,
            total_findings,
            elapsed_ms,
            0.0,
            0.0,
            None,
        )
    }

    /// Constructs a privacy-safe [`ScanTraySummary`] with smoothed EMA throughput metrics,
    /// explicitly clamping non-finite (`NaN`/`Inf`) and negative inputs.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_snapshot_with_throughput(
        scan_ulid: Option<String>,
        state: ScanLifecycleState,
        snapshot: &ScanProgressSnapshot,
        affected_objects: u64,
        total_findings: u64,
        elapsed_ms: u64,
        bytes_per_sec: f64,
        files_per_sec: f64,
        eta_secs: Option<f64>,
    ) -> Self {
        let weighted_progress_pct = if snapshot.byte_progress_ratio.is_finite() {
            (snapshot.byte_progress_ratio * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        Self {
            scan_ulid,
            state,
            weighted_progress_pct,
            discovery_finished: snapshot.stats.discovery_finished,
            discovered_objects: snapshot.stats.discovered_total.count,
            selected_objects: snapshot.stats.selected_for_scan.count,
            scanned_objects: snapshot.stats.completed_scanned.count,
            affected_objects,
            skipped_objects: snapshot
                .stats
                .skipped_pre_scan
                .count
                .saturating_add(snapshot.stats.skipped_during_scan.count),
            errored_objects: snapshot.stats.errored_during_scan.count,
            active_objects_count: snapshot.active_objects.len(),
            total_findings,
            elapsed_ms,
            bytes_per_sec: sanitize_non_negative_rate(bytes_per_sec),
            files_per_sec: sanitize_non_negative_rate(files_per_sec),
            eta_secs: sanitize_eta_secs(eta_secs),
        }
    }
}

#[cfg(test)]
mod tests {
    use ads_sink::{ScanProgressSnapshot, ScanSummary};

    use super::ScanEvent;

    #[test]
    fn scan_event_serde_round_trip_uses_snake_case_type_tag() {
        let cases = [
            (
                ScanEvent::Started {
                    scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                    epoch: 2,
                },
                "started",
            ),
            (
                ScanEvent::ProgressTick {
                    snapshot: ScanProgressSnapshot::default(),
                    bytes_per_sec: 1024.5,
                    files_per_sec: 3.25,
                    eta_secs: Some(12.0),
                },
                "progress_tick",
            ),
            (
                ScanEvent::IndexUpdated {
                    generation: 7,
                    objects_indexed: 42,
                    findings_indexed: 99,
                },
                "index_updated",
            ),
            (
                ScanEvent::Paused {
                    scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                    epoch: 3,
                },
                "paused",
            ),
            (
                ScanEvent::Completed {
                    scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                    summary: ScanSummary::default(),
                },
                "completed",
            ),
            (ScanEvent::Cancelled { scan_ulid: None }, "cancelled"),
            (
                ScanEvent::Failed {
                    scan_ulid: Some(String::from("01JTESTEVENT00000000000001")),
                    error: String::from("connection failed"),
                },
                "failed",
            ),
        ];

        for (event, expected_tag) in cases {
            let value = serde_json::to_value(&event).expect("serialize ScanEvent");
            assert_eq!(
                value.get("type").and_then(serde_json::Value::as_str),
                Some(expected_tag),
                "unexpected tag for {event:?}"
            );
            let round_tripped: ScanEvent =
                serde_json::from_value(value).expect("deserialize ScanEvent");
            assert_eq!(round_tripped, event);
        }
    }
}

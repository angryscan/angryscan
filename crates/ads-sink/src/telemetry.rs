//! Byte-weighted scan progress, discovery counters, object summaries, and telemetry tracking.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use ads_types::{DetectorId, ObjectFlags, PluginFaultSummary, Severity, SourceFingerprint};
use serde::{Deserialize, Serialize};

/// Canonical error classification for objects terminating with [`ObjectStatus::Errored`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorKind {
    /// Cooperative progress watchdog expired without forward progress.
    StallTimeout,
    /// Access was denied by OS permissions or security policy.
    PermissionDenied,
    /// Underlying read/write or filesystem I/O failure.
    Io,
    /// Input file/container structure is malformed or truncated.
    CorruptFormat,
    /// Extraction or buffering exceeded a configured safety quota.
    QuotaExceeded,
    /// An external extractor or validator plugin reported a fatal error.
    PluginError,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::StallTimeout => "stall_timeout",
            Self::PermissionDenied => "permission_denied",
            Self::Io => "io",
            Self::CorruptFormat => "corrupt_format",
            Self::QuotaExceeded => "quota_exceeded",
            Self::PluginError => "plugin_error",
        };
        f.write_str(label)
    }
}

/// Canonical skip reason for objects terminating with [`ObjectStatus::Skipped`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SkipReason {
    /// Built-in fast extractor escalated and no higher-tier extractor/plugin was available.
    EscalationUnavailable {
        /// Detected format identifier (e.g. `"pdf"`, `"docx"`).
        format: String,
        /// Human-readable reason escalation was triggered.
        reason: String,
        /// Optional suggested plugin identifier that could handle this object.
        suggested_plugin: Option<String>,
    },
    /// Object is encrypted and cannot be decrypted without credentials.
    Encrypted,
    /// Object is an unsupported binary format.
    BinaryUnsupported,
    /// Object was excluded by pre-scan discovery filters.
    PreScanFiltered,
    /// Object was unchanged compared to an incremental scan baseline.
    UnchangedIncremental,
}

const ALLOWED_ESCALATION_CATEGORIES: &[&str] = &[
    "encrypted",
    "unsupported_filter",
    "unmappable_font",
    "scanned_image_only",
    "xfa_form",
    "complex_layout",
    "corrupt_structure",
    "legacy_office",
    "all_extractors_disabled",
    "other",
];

fn normalize_reason_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_underscore = false;
        } else if !out.is_empty() && !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

impl SkipReason {
    /// Returns a low-cardinality allowlisted reason code free of arbitrary `:detail` payloads.
    #[must_use]
    pub fn reason_code(&self) -> String {
        match self {
            Self::Encrypted => String::from("encrypted"),
            Self::BinaryUnsupported => String::from("binary_unsupported"),
            Self::PreScanFiltered => String::from("pre_scan_filtered"),
            Self::UnchangedIncremental => String::from("unchanged_incremental"),
            Self::EscalationUnavailable { format, reason, .. } => {
                let mut norm_format = normalize_reason_token(format);
                if norm_format.is_empty() {
                    norm_format = String::from("unknown");
                }
                let head = reason.split(':').next().unwrap_or("");
                let norm_head = normalize_reason_token(head);
                let category = ALLOWED_ESCALATION_CATEGORIES
                    .iter()
                    .copied()
                    .find(|&allowed| allowed == norm_head)
                    .unwrap_or("other");
                format!("escalation_unavailable:{norm_format}:{category}")
            }
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason_code())
    }
}

/// Canonical structural progress unit stored compactly in [`ActiveObjectAtomics`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum StructuralUnit {
    /// No structural unit reported.
    #[default]
    None = 0,
    /// Document pages (e.g. PDF).
    Pages = 1,
    /// Tabular rows (e.g. CSV/TSV/database).
    Rows = 2,
    /// Container or archive entries (e.g. ZIP/TAR).
    Entries = 3,
    /// Spreadsheet worksheets (e.g. XLSX/ODS).
    Sheets = 4,
}

impl StructuralUnit {
    /// Converts a raw `u8` tag into [`StructuralUnit`], falling back to [`StructuralUnit::None`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Pages,
            2 => Self::Rows,
            3 => Self::Entries,
            4 => Self::Sheets,
            _ => Self::None,
        }
    }

    /// Returns the raw `u8` discriminant for atomic storage.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the static human-readable label for [`StructuralProgress`], or `None`.
    #[must_use]
    pub const fn as_label(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Pages => Some("pages"),
            Self::Rows => Some("rows"),
            Self::Entries => Some("entries"),
            Self::Sheets => Some("sheets"),
        }
    }
}

impl From<u8> for StructuralUnit {
    fn from(value: u8) -> Self {
        Self::from_u8(value)
    }
}

impl From<StructuralUnit> for u8 {
    fn from(value: StructuralUnit) -> Self {
        value.as_u8()
    }
}

/// Cache-line-aligned atomic `(count, bytes)` pair for contention-free telemetry counters.
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct AtomicCountBytes {
    /// Atomic item count.
    pub count: AtomicU64,
    /// Atomic byte total.
    pub bytes: AtomicU64,
}

impl AtomicCountBytes {
    /// Creates a zeroed [`AtomicCountBytes`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }

    /// Atomically increments `count` by `1` and adds `bytes`.
    pub fn add(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Release);
    }

    /// Atomically applies wrapping `(count_delta, bytes_delta)` without overwriting concurrent increments.
    pub fn add_delta(&self, count_delta: u64, bytes_delta: u64) {
        self.bytes.fetch_add(bytes_delta, Ordering::AcqRel);
        self.count.fetch_add(count_delta, Ordering::AcqRel);
    }

    /// Atomically loads the paired `(count, bytes)` into a [`CountBytes`].
    #[must_use]
    pub fn load(&self) -> CountBytes {
        CountBytes {
            count: self.count.load(Ordering::Acquire),
            bytes: self.bytes.load(Ordering::Acquire),
        }
    }

    /// Stores `value` into the atomic pair.
    pub fn store(&self, value: CountBytes) {
        self.bytes.store(value.bytes, Ordering::Relaxed);
        self.count.store(value.count, Ordering::Release);
    }
}

/// Paired item count and byte total for a discovery or scan lifecycle stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CountBytes {
    /// Number of objects recorded in this bucket.
    pub count: u64,
    /// Total byte size recorded in this bucket.
    pub bytes: u64,
}

impl CountBytes {
    /// Zeroed [`CountBytes`] constant.
    pub const ZERO: Self = Self { count: 0, bytes: 0 };

    /// Constructs a [`CountBytes`] from explicit `count` and `bytes`.
    #[must_use]
    pub const fn new(count: u64, bytes: u64) -> Self {
        Self { count, bytes }
    }

    /// Increments `count` by `1` and adds `bytes` using saturating arithmetic.
    pub const fn add(&mut self, bytes: u64) {
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// Adds `count` objects and `bytes` using saturating arithmetic.
    pub const fn add_count_bytes(&mut self, count: u64, bytes: u64) {
        self.count = self.count.saturating_add(count);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// Returns the saturating component-wise sum of `self` and `other`.
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            count: self.count.saturating_add(other.count),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

/// Separate discovery and scan-lifecycle counters tracked across workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiscoveryStats {
    /// All objects discovered before pre-scan filtering.
    pub discovered_total: CountBytes,
    /// Objects selected for scanning.
    pub selected_for_scan: CountBytes,
    /// Objects excluded during discovery before scanning started.
    pub skipped_pre_scan: CountBytes,
    /// Selected objects whose scan finished normally (`Affected` or `Clean`).
    pub completed_scanned: CountBytes,
    /// Selected objects skipped after selection during scanning.
    pub skipped_during_scan: CountBytes,
    /// Selected objects that terminated with an error during scanning.
    pub errored_during_scan: CountBytes,
    /// Whether discovery enumeration has finished.
    pub discovery_finished: bool,
}

impl DiscoveryStats {
    /// Returns the total bytes of selected objects that have reached a terminal state.
    #[must_use]
    pub const fn terminal_selected_bytes(&self) -> u128 {
        (self.completed_scanned.bytes as u128)
            + (self.skipped_during_scan.bytes as u128)
            + (self.errored_during_scan.bytes as u128)
    }

    /// Returns the total count of selected objects that have reached a terminal state.
    #[must_use]
    pub const fn terminal_selected_count(&self) -> u64 {
        self.completed_scanned
            .count
            .saturating_add(self.skipped_during_scan.count)
            .saturating_add(self.errored_during_scan.count)
    }

    /// Computes the byte-weighted progress ratio in `0.0..=1.0` given `active_objects`.
    #[must_use]
    pub fn byte_progress_ratio(&self, active_objects: &[ActiveObjectProgress]) -> f64 {
        compute_byte_progress_ratio(self, active_objects)
    }
}

/// Format-specific structural progress within an active object (pages, rows, archive entries).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StructuralProgress {
    /// Human-readable unit label (e.g., `"pages"`, `"rows"`, `"entries"`).
    pub unit_label: String,
    /// Units processed so far.
    pub current: u64,
    /// Total units if known up front.
    pub total: Option<u64>,
}

impl StructuralProgress {
    /// Creates a new [`StructuralProgress`].
    #[must_use]
    pub fn new(unit_label: impl Into<String>, current: u64, total: Option<u64>) -> Self {
        Self {
            unit_label: unit_label.into(),
            current,
            total,
        }
    }
}

/// Live per-object progress for an object currently being scanned by a worker.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActiveObjectProgress {
    /// Dense runtime identifier of the object within the scan.
    pub object_id: u64,
    /// Canonical URI of the object.
    pub uri: String,
    /// Bytes scanned so far.
    pub scanned_bytes: u64,
    /// Expected total byte length of the object (`0` if unknown).
    pub total_bytes: u64,
    /// Optional format-level structural progress.
    pub structural_progress: Option<StructuralProgress>,
    /// Preliminary hit count observed while the object is still in progress.
    pub preliminary_hits: u64,
}

/// Point-in-time snapshot of scan discovery counters, active objects, and weighted progress.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ScanProgressSnapshot {
    /// Discovery and terminal lifecycle counters.
    pub stats: DiscoveryStats,
    /// Objects currently in flight across workers.
    pub active_objects: Vec<ActiveObjectProgress>,
    /// Byte-weighted completion ratio in `0.0..=1.0`.
    pub byte_progress_ratio: f64,
}

impl ScanProgressSnapshot {
    /// Builds a [`ScanProgressSnapshot`] from `stats` and `active_objects`, computing `byte_progress_ratio`.
    #[must_use]
    pub fn from_parts(stats: DiscoveryStats, active_objects: Vec<ActiveObjectProgress>) -> Self {
        let byte_progress_ratio = compute_byte_progress_ratio(&stats, &active_objects);
        Self {
            stats,
            active_objects,
            byte_progress_ratio,
        }
    }
}

/// Computes the byte-weighted completion ratio in `0.0..=1.0`.
///
/// - When `stats.selected_for_scan.bytes == 0`:
///   - if `stats.selected_for_scan.count > 0`, returns
///     `(stats.terminal_selected_count() / stats.selected_for_scan.count)` clamped to `0.0..=1.0`;
///   - otherwise returns `1.0` if `stats.discovery_finished` is `true`, else `0.0`.
/// - Otherwise computes `(terminal_selected_bytes + active_contribution) / selected_for_scan.bytes`
///   clamped to `0.0..=1.0`, where each active object contributes `min(scanned_bytes, total_bytes)`
///   when `total_bytes > 0` and `0` when `total_bytes == 0`.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn compute_byte_progress_ratio(
    stats: &DiscoveryStats,
    active_objects: &[ActiveObjectProgress],
) -> f64 {
    if stats.selected_for_scan.bytes == 0 {
        if stats.selected_for_scan.count > 0 {
            return ((stats.terminal_selected_count() as f64)
                / (stats.selected_for_scan.count as f64))
                .clamp(0.0, 1.0);
        }
        return if stats.discovery_finished { 1.0 } else { 0.0 };
    }

    let terminal_selected_bytes = stats.terminal_selected_bytes();
    let active_contribution: u128 = active_objects
        .iter()
        .map(|obj| {
            if obj.total_bytes > 0 {
                u128::from(obj.scanned_bytes.min(obj.total_bytes))
            } else {
                0
            }
        })
        .sum();

    let total_done = terminal_selected_bytes.saturating_add(active_contribution);
    ((total_done as f64) / (stats.selected_for_scan.bytes as f64)).clamp(0.0, 1.0)
}

/// Terminal disposition of a scanned object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ObjectStatus {
    /// At least one finding was detected in the object.
    Affected,
    /// Object was scanned completely with zero findings (excluded from index).
    Clean,
    /// Object was skipped during scan.
    Skipped,
    /// Object failed to scan cleanly due to an error.
    Errored,
}

impl ObjectStatus {
    /// Returns `true` if objects with this status must be retained in the finding/object index.
    #[must_use]
    pub const fn is_indexed(&self) -> bool {
        matches!(self, Self::Affected | Self::Skipped | Self::Errored)
    }
}

/// Per-object completion summary emitted into a [`crate::FindingBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectScanSummary {
    /// Dense runtime identifier of the object within the scan.
    pub object_id: u64,
    /// Canonical URI of the object.
    pub uri: String,
    /// Terminal scan status of the object.
    pub status: ObjectStatus,
    /// Total byte length of the object.
    pub total_bytes: u64,
    /// Bytes actually scanned.
    pub scanned_bytes: u64,
    /// Distinct detector IDs that produced findings in this object.
    pub detector_ids: Vec<DetectorId>,
    /// Number of distinct normalized values found in this object.
    pub distinct_value_count: u64,
    /// Total number of finding occurrences in this object.
    pub occurrence_count: u64,
    /// Optional diagnostic error message when `status == ObjectStatus::Errored`.
    pub error_message: Option<String>,
    /// Detected format identifier (e.g. `"text"`, `"csv"`, `"pdf"`).
    #[serde(default)]
    pub format: Option<String>,
    /// Logical data source identifier.
    #[serde(default)]
    pub source_id: Option<String>,
    /// Highest finding severity observed in this object, if any.
    #[serde(default)]
    pub max_severity: Option<Severity>,
    /// Per-object flags (such as [`ObjectFlags::FAST_SCANNED`] or [`ObjectFlags::LOCATORS_TRUNCATED`]).
    #[serde(default)]
    pub object_flags: ObjectFlags,
    /// Source fingerprint captured when opening/scanning the object.
    #[serde(default)]
    pub source_fingerprint: Option<SourceFingerprint>,
    /// Detected character encoding (e.g. `"utf-8"`, `"windows-1251"`).
    #[serde(default)]
    pub encoding: Option<String>,
    /// Whether findings/metrics were produced under sampled/estimated mode (`FastScan`).
    #[serde(default)]
    pub estimated: bool,
    /// Canonical skip reason when `status == ObjectStatus::Skipped`.
    #[serde(default)]
    pub skip_reason: Option<SkipReason>,
    /// Canonical error kind when `status == ObjectStatus::Errored`.
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
}

impl ObjectScanSummary {
    /// Creates a new [`ObjectScanSummary`] with required identity/status fields and defaults.
    #[must_use]
    pub fn new(object_id: u64, uri: impl Into<String>, status: ObjectStatus) -> Self {
        Self {
            object_id,
            uri: uri.into(),
            status,
            ..Self::default()
        }
    }
}

impl Default for ObjectScanSummary {
    fn default() -> Self {
        Self {
            object_id: 0,
            uri: String::new(),
            status: ObjectStatus::Clean,
            total_bytes: 0,
            scanned_bytes: 0,
            detector_ids: Vec::new(),
            distinct_value_count: 0,
            occurrence_count: 0,
            error_message: None,
            format: None,
            source_id: None,
            max_severity: None,
            object_flags: ObjectFlags::EMPTY,
            source_fingerprint: None,
            encoding: None,
            estimated: false,
            skip_reason: None,
            error_kind: None,
        }
    }
}

/// Final scan summary returned by [`crate::ResultSink::finalize`].
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Discovery and scan lifecycle counters.
    pub stats: DiscoveryStats,
    /// Number of objects with [`ObjectStatus::Affected`].
    pub affected_objects: u64,
    /// Number of objects with [`ObjectStatus::Clean`].
    pub clean_objects: u64,
    /// Number of objects with [`ObjectStatus::Skipped`].
    pub skipped_objects: u64,
    /// Skipped object counts grouped by [`SkipReason::reason_code`] (or `"unknown"` if absent).
    #[serde(default)]
    pub skipped_by_reason: BTreeMap<String, u64>,
    /// Number of objects with [`ObjectStatus::Errored`].
    pub errored_objects: u64,
    /// Total number of finding occurrences observed across the scan.
    pub total_occurrences: u64,
    /// Deterministically aggregated plugin faults sorted by `plugin_id`.
    pub plugin_faults: Vec<PluginFaultSummary>,
    /// Final byte-weighted progress ratio in `0.0..=1.0`.
    pub byte_progress_ratio: f64,
    /// Total count of pure-Rust `HybridDfa` `GaveUp` fallbacks observed across workers.
    #[serde(default)]
    pub hybrid_gave_up_count: u64,
}

/// Merges a [`PluginFaultSummary`] into an ordered map keyed by `plugin_id`.
pub(crate) fn merge_plugin_fault(
    map: &mut BTreeMap<String, PluginFaultSummary>,
    fault: &PluginFaultSummary,
) {
    if let Some(existing) = map.get_mut(&fault.plugin_id) {
        existing.fault_count = existing.fault_count.saturating_add(fault.fault_count);
        existing.disabled_faulted |= fault.disabled_faulted;
        if let Some(err) = &fault.last_error {
            existing.last_error = Some(err.clone());
        }
    } else {
        map.insert(fault.plugin_id.clone(), fault.clone());
    }
}

/// Deterministically aggregates [`PluginFaultSummary`] entries by `plugin_id` (sorted ascending).
#[must_use]
pub fn aggregate_plugin_faults<'a>(
    faults: impl IntoIterator<Item = &'a PluginFaultSummary>,
) -> Vec<PluginFaultSummary> {
    let mut map = BTreeMap::new();
    for fault in faults {
        merge_plugin_fault(&mut map, fault);
    }
    map.into_values().collect()
}

/// Lock-free atomic progress state for an object currently being scanned.
#[derive(Debug)]
pub struct ActiveObjectAtomics {
    /// Dense runtime identifier of the object within the scan.
    pub object_id: u64,
    /// Canonical URI of the object.
    pub uri: String,
    /// Expected total byte length of the object (`0` if unknown).
    pub total_bytes: u64,
    /// Coarse start timestamp in milliseconds.
    pub started_at_ms: u64,
    /// Bytes scanned so far.
    pub scanned_bytes: AtomicU64,
    /// Preliminary hit count observed while the object is still in progress.
    pub preliminary_hits: AtomicU64,
    /// Encoded [`StructuralUnit`] tag (`u8`).
    pub structural_unit: AtomicU8,
    /// Structural units processed so far.
    pub structural_current: AtomicU64,
    /// Total structural units (`0` means unknown/`None`).
    pub structural_total: AtomicU64,
    has_custom_unit_label: AtomicBool,
    custom_unit_label: Mutex<Option<StructuralProgress>>,
}

impl ActiveObjectAtomics {
    /// Creates a new zero-initialized [`ActiveObjectAtomics`] entry.
    #[must_use]
    pub fn new(
        object_id: u64,
        uri: impl Into<String>,
        total_bytes: u64,
        started_at_ms: u64,
    ) -> Self {
        Self {
            object_id,
            uri: uri.into(),
            total_bytes,
            started_at_ms,
            scanned_bytes: AtomicU64::new(0),
            preliminary_hits: AtomicU64::new(0),
            structural_unit: AtomicU8::new(StructuralUnit::None.as_u8()),
            structural_current: AtomicU64::new(0),
            structural_total: AtomicU64::new(0),
            has_custom_unit_label: AtomicBool::new(false),
            custom_unit_label: Mutex::new(None),
        }
    }

    /// Materializes a point-in-time [`ActiveObjectProgress`] snapshot from atomic counters.
    #[must_use]
    pub fn to_progress(&self) -> ActiveObjectProgress {
        let unit = StructuralUnit::from_u8(self.structural_unit.load(Ordering::Acquire));
        let structural_progress = if let Some(label) = unit.as_label() {
            let raw_total = self.structural_total.load(Ordering::Acquire);
            Some(StructuralProgress {
                unit_label: String::from(label),
                current: self.structural_current.load(Ordering::Acquire),
                total: (raw_total != 0).then_some(raw_total),
            })
        } else if self.has_custom_unit_label.load(Ordering::Acquire) {
            self.custom_unit_label
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        } else {
            None
        };

        ActiveObjectProgress {
            object_id: self.object_id,
            uri: self.uri.clone(),
            scanned_bytes: self.scanned_bytes.load(Ordering::Relaxed),
            total_bytes: self.total_bytes,
            structural_progress,
            preliminary_hits: self.preliminary_hits.load(Ordering::Relaxed),
        }
    }

    fn apply_legacy_update(
        &self,
        scanned_bytes: u64,
        structural_progress: Option<StructuralProgress>,
        preliminary_hits: u64,
    ) {
        self.scanned_bytes.store(scanned_bytes, Ordering::Release);
        self.preliminary_hits
            .store(preliminary_hits, Ordering::Release);
        if let Some(sp) = structural_progress {
            let mut custom = self
                .custom_unit_label
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *custom = Some(sp);
            drop(custom);
            self.has_custom_unit_label.store(true, Ordering::Release);
            self.structural_unit
                .store(StructuralUnit::None.as_u8(), Ordering::Release);
        } else {
            self.has_custom_unit_label.store(false, Ordering::Release);
            self.structural_unit
                .store(StructuralUnit::None.as_u8(), Ordering::Release);
            let mut custom = self
                .custom_unit_label
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *custom = None;
        }
    }
}

/// Cheaply cloneable lock-free handle for updating an active object's live progress across stripes.
#[derive(Debug, Clone)]
pub struct ActiveObjectHandle {
    inner: Arc<ActiveObjectAtomics>,
}

impl ActiveObjectHandle {
    /// Returns the runtime `object_id` associated with this handle.
    #[must_use]
    pub fn object_id(&self) -> u64 {
        self.inner.object_id
    }

    /// Returns the canonical URI associated with this handle.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.inner.uri
    }

    /// Returns the expected total byte length (`0` if unknown).
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.inner.total_bytes
    }

    /// Returns the coarse start timestamp in milliseconds.
    #[must_use]
    pub fn started_at_ms(&self) -> u64 {
        self.inner.started_at_ms
    }

    /// Returns a reference to the underlying [`ActiveObjectAtomics`].
    #[must_use]
    pub fn atomics(&self) -> &Arc<ActiveObjectAtomics> {
        &self.inner
    }

    /// Atomically adds `delta` bytes to `scanned_bytes` using relaxed ordering.
    pub fn add_scanned_bytes(&self, delta: u64) {
        self.inner.scanned_bytes.fetch_add(delta, Ordering::Relaxed);
    }

    /// Sets `scanned_bytes` to an explicit `value`.
    pub fn set_scanned_bytes(&self, value: u64) {
        self.inner.scanned_bytes.store(value, Ordering::Relaxed);
    }

    /// Atomically adds `delta` to `preliminary_hits` using relaxed ordering.
    pub fn add_preliminary_hits(&self, delta: u64) {
        self.inner
            .preliminary_hits
            .fetch_add(delta, Ordering::Relaxed);
    }

    /// Updates format-level structural progress lock-free (`total: None` stores `0`).
    pub fn set_structural(&self, unit: StructuralUnit, current: u64, total: Option<u64>) {
        if self.inner.has_custom_unit_label.load(Ordering::Acquire) {
            self.inner
                .has_custom_unit_label
                .store(false, Ordering::Release);
        }
        if unit == StructuralUnit::None {
            self.inner
                .structural_unit
                .store(StructuralUnit::None.as_u8(), Ordering::Release);
            self.inner
                .structural_current
                .store(current, Ordering::Release);
            self.inner
                .structural_total
                .store(total.unwrap_or(0), Ordering::Release);
        } else {
            self.inner
                .structural_current
                .store(current, Ordering::Release);
            self.inner
                .structural_total
                .store(total.unwrap_or(0), Ordering::Release);
            self.inner
                .structural_unit
                .store(unit.as_u8(), Ordering::Release);
        }
    }

    /// Resets live counters back to zero (e.g. before retrying after escalation).
    pub fn reset_progress(&self) {
        self.set_scanned_bytes(0);
        self.inner.preliminary_hits.store(0, Ordering::Relaxed);
        self.set_structural(StructuralUnit::None, 0, None);
    }

    /// Loads the current `scanned_bytes` counter.
    #[must_use]
    pub fn scanned_bytes(&self) -> u64 {
        self.inner.scanned_bytes.load(Ordering::Relaxed)
    }

    /// Loads the current `preliminary_hits` counter.
    #[must_use]
    pub fn preliminary_hits(&self) -> u64 {
        self.inner.preliminary_hits.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
struct TelemetryCounters {
    discovered_total: AtomicCountBytes,
    selected_for_scan: AtomicCountBytes,
    skipped_pre_scan: AtomicCountBytes,
    completed_scanned: AtomicCountBytes,
    skipped_during_scan: AtomicCountBytes,
    errored_during_scan: AtomicCountBytes,
    discovery_finished: AtomicBool,
}

impl TelemetryCounters {
    fn load_stats(&self) -> DiscoveryStats {
        let discovery_finished = self.discovery_finished.load(Ordering::Acquire);
        DiscoveryStats {
            discovered_total: self.discovered_total.load(),
            selected_for_scan: self.selected_for_scan.load(),
            skipped_pre_scan: self.skipped_pre_scan.load(),
            completed_scanned: self.completed_scanned.load(),
            skipped_during_scan: self.skipped_during_scan.load(),
            errored_during_scan: self.errored_during_scan.load(),
            discovery_finished,
        }
    }

    fn apply_count_delta(target: &AtomicCountBytes, before: CountBytes, after: CountBytes) {
        if after != before {
            target.add_delta(
                after.count.wrapping_sub(before.count),
                after.bytes.wrapping_sub(before.bytes),
            );
        }
    }

    fn store_diff(&self, before: &DiscoveryStats, after: &DiscoveryStats) {
        Self::apply_count_delta(
            &self.discovered_total,
            before.discovered_total,
            after.discovered_total,
        );
        Self::apply_count_delta(
            &self.selected_for_scan,
            before.selected_for_scan,
            after.selected_for_scan,
        );
        Self::apply_count_delta(
            &self.skipped_pre_scan,
            before.skipped_pre_scan,
            after.skipped_pre_scan,
        );
        Self::apply_count_delta(
            &self.completed_scanned,
            before.completed_scanned,
            after.completed_scanned,
        );
        Self::apply_count_delta(
            &self.skipped_during_scan,
            before.skipped_during_scan,
            after.skipped_during_scan,
        );
        Self::apply_count_delta(
            &self.errored_during_scan,
            before.errored_during_scan,
            after.errored_during_scan,
        );
        if after.discovery_finished != before.discovery_finished {
            self.discovery_finished
                .store(after.discovery_finished, Ordering::Release);
        }
    }
}

/// Thread-safe live telemetry tracker shared across discovery and scan workers.
#[derive(Debug, Default)]
pub struct TelemetryTracker {
    counters: TelemetryCounters,
    active_objects: RwLock<BTreeMap<u64, Arc<ActiveObjectAtomics>>>,
    prior_epoch_resumed_bytes: AtomicU64,
}

impl TelemetryTracker {
    /// Creates an empty [`TelemetryTracker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a newly discovered object of `bytes` bytes before selection filtering.
    pub fn record_discovered(&self, bytes: u64) {
        self.counters.discovered_total.add(bytes);
    }

    /// Records an object of `bytes` bytes selected for scanning.
    pub fn record_selected(&self, bytes: u64) {
        self.counters.selected_for_scan.add(bytes);
    }

    /// Records an object of `bytes` bytes skipped prior to scanning.
    pub fn record_skipped_pre_scan(&self, bytes: u64) {
        self.counters.skipped_pre_scan.add(bytes);
    }

    /// Marks object discovery as finished.
    pub fn mark_discovery_finished(&self) {
        self.counters
            .discovery_finished
            .store(true, Ordering::Release);
    }

    /// Registers an active object initialized with `initial_scanned_bytes` and records
    /// `prior_epoch_bytes` atomically under the active-objects lock so concurrent snapshots
    /// never observe resumed prior-epoch bytes without their matching offset.
    #[must_use]
    pub fn start_resumed_active_object_handle(
        &self,
        object_id: u64,
        uri: impl Into<String>,
        total_bytes: u64,
        started_at_ms: u64,
        initial_scanned_bytes: u64,
        prior_epoch_bytes: u64,
    ) -> ActiveObjectHandle {
        let atomics = Arc::new(ActiveObjectAtomics::new(
            object_id,
            uri,
            total_bytes,
            started_at_ms,
        ));
        if initial_scanned_bytes > 0 {
            atomics
                .scanned_bytes
                .store(initial_scanned_bytes, Ordering::Release);
        }
        let mut active = self
            .active_objects
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if prior_epoch_bytes > 0 {
            self.prior_epoch_resumed_bytes
                .fetch_add(prior_epoch_bytes, Ordering::AcqRel);
        }
        active.insert(object_id, Arc::clone(&atomics));
        ActiveObjectHandle { inner: atomics }
    }

    /// Registers an active object and returns a lock-free [`ActiveObjectHandle`] for worker stripes.
    #[must_use]
    pub fn start_active_object_handle(
        &self,
        object_id: u64,
        uri: impl Into<String>,
        total_bytes: u64,
        started_at_ms: u64,
    ) -> ActiveObjectHandle {
        self.start_resumed_active_object_handle(object_id, uri, total_bytes, started_at_ms, 0, 0)
    }

    /// Registers an object as actively being scanned.
    pub fn start_active_object(&self, object_id: u64, uri: impl Into<String>, total_bytes: u64) {
        let _ = self.start_active_object_handle(object_id, uri, total_bytes, 0);
    }

    /// Updates byte/structural progress and preliminary hit count for an active object.
    pub fn update_active_object(
        &self,
        object_id: u64,
        scanned_bytes: u64,
        structural_progress: Option<StructuralProgress>,
        preliminary_hits: u64,
    ) {
        let entry = {
            let active = self
                .active_objects
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            active.get(&object_id).cloned()
        };
        if let Some(atomics) = entry {
            atomics.apply_legacy_update(scanned_bytes, structural_progress, preliminary_hits);
        }
    }

    /// Inserts or replaces an [`ActiveObjectProgress`] entry by `object_id`.
    pub fn set_active_object(&self, progress: ActiveObjectProgress) {
        let mut active = self
            .active_objects
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = active.get(&progress.object_id)
            && existing.uri == progress.uri
            && existing.total_bytes == progress.total_bytes
        {
            existing.apply_legacy_update(
                progress.scanned_bytes,
                progress.structural_progress,
                progress.preliminary_hits,
            );
        } else {
            let atomics = Arc::new(ActiveObjectAtomics::new(
                progress.object_id,
                progress.uri,
                progress.total_bytes,
                0,
            ));
            atomics.apply_legacy_update(
                progress.scanned_bytes,
                progress.structural_progress,
                progress.preliminary_hits,
            );
            active.insert(progress.object_id, atomics);
        }
    }

    /// Marks an object as finished, removing it from active objects and updating the
    /// appropriate terminal counter with `selected_bytes` atomically relative to [`Self::snapshot`].
    pub fn finish_object(&self, object_id: u64, status: ObjectStatus, selected_bytes: u64) {
        let mut active = self
            .active_objects
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        active.remove(&object_id);
        match status {
            ObjectStatus::Affected | ObjectStatus::Clean => {
                self.counters.completed_scanned.add(selected_bytes);
            }
            ObjectStatus::Skipped => {
                self.counters.skipped_during_scan.add(selected_bytes);
            }
            ObjectStatus::Errored => {
                self.counters.errored_during_scan.add(selected_bytes);
            }
        }
    }

    /// Applies a custom atomic update to [`DiscoveryStats`].
    pub fn update_stats(&self, f: impl FnOnce(&mut DiscoveryStats)) {
        let _guard = self
            .active_objects
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let before = self.counters.load_stats();
        let mut after = before;
        f(&mut after);
        self.counters.store_diff(&before, &after);
    }

    /// Returns a copy of the current [`DiscoveryStats`].
    #[must_use]
    pub fn stats(&self) -> DiscoveryStats {
        self.counters.load_stats()
    }

    /// Returns a deterministic snapshot of currently active objects ordered by `object_id`.
    #[must_use]
    pub fn active_objects(&self) -> Vec<ActiveObjectProgress> {
        let active = self
            .active_objects
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        active.values().map(|a| a.to_progress()).collect()
    }

    /// Builds a consistent point-in-time [`ScanProgressSnapshot`] together with the cumulative
    /// `prior_epoch_resumed_bytes` already scanned in previous epochs for resumed giant files.
    #[must_use]
    pub fn snapshot_with_prior_epoch_bytes(&self) -> (ScanProgressSnapshot, u64) {
        let active = self
            .active_objects
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let stats = self.counters.load_stats();
        let active_objects: Vec<ActiveObjectProgress> =
            active.values().map(|a| a.to_progress()).collect();
        let prior_epoch_bytes = self.prior_epoch_resumed_bytes.load(Ordering::Acquire);
        drop(active);
        (
            ScanProgressSnapshot::from_parts(stats, active_objects),
            prior_epoch_bytes,
        )
    }

    /// Builds a consistent point-in-time [`ScanProgressSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ScanProgressSnapshot {
        self.snapshot_with_prior_epoch_bytes().0
    }
}

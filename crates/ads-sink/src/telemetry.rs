//! Byte-weighted scan progress, discovery counters, object summaries, and telemetry tracking.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use ads_types::{DetectorId, PluginFaultSummary};
use serde::{Deserialize, Serialize};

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
/// - When `stats.selected_for_scan.bytes == 0`, returns `1.0` if `stats.discovery_finished`
///   is `true`, otherwise `0.0`.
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
    /// Number of objects with [`ObjectStatus::Errored`].
    pub errored_objects: u64,
    /// Total number of finding occurrences observed across the scan.
    pub total_occurrences: u64,
    /// Deterministically aggregated plugin faults sorted by `plugin_id`.
    pub plugin_faults: Vec<PluginFaultSummary>,
    /// Final byte-weighted progress ratio in `0.0..=1.0`.
    pub byte_progress_ratio: f64,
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

#[derive(Debug, Default)]
struct TelemetryState {
    stats: DiscoveryStats,
    active_objects: BTreeMap<u64, ActiveObjectProgress>,
}

/// Thread-safe live telemetry tracker shared across discovery and scan workers.
#[derive(Debug, Default)]
pub struct TelemetryTracker {
    state: Mutex<TelemetryState>,
}

impl TelemetryTracker {
    /// Creates an empty [`TelemetryTracker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a newly discovered object of `bytes` bytes before selection filtering.
    pub fn record_discovered(&self, bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stats.discovered_total.add(bytes);
    }

    /// Records an object of `bytes` bytes selected for scanning.
    pub fn record_selected(&self, bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stats.selected_for_scan.add(bytes);
    }

    /// Records an object of `bytes` bytes skipped prior to scanning.
    pub fn record_skipped_pre_scan(&self, bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stats.skipped_pre_scan.add(bytes);
    }

    /// Marks object discovery as finished.
    pub fn mark_discovery_finished(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stats.discovery_finished = true;
    }

    /// Registers an object as actively being scanned.
    pub fn start_active_object(&self, object_id: u64, uri: impl Into<String>, total_bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_objects.insert(
            object_id,
            ActiveObjectProgress {
                object_id,
                uri: uri.into(),
                scanned_bytes: 0,
                total_bytes,
                structural_progress: None,
                preliminary_hits: 0,
            },
        );
    }

    /// Updates byte/structural progress and preliminary hit count for an active object.
    pub fn update_active_object(
        &self,
        object_id: u64,
        scanned_bytes: u64,
        structural_progress: Option<StructuralProgress>,
        preliminary_hits: u64,
    ) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = state.active_objects.get_mut(&object_id) {
            entry.scanned_bytes = scanned_bytes;
            entry.structural_progress = structural_progress;
            entry.preliminary_hits = preliminary_hits;
        }
    }

    /// Inserts or replaces an [`ActiveObjectProgress`] entry by `object_id`.
    pub fn set_active_object(&self, progress: ActiveObjectProgress) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_objects.insert(progress.object_id, progress);
    }

    /// Marks an object as finished, removing it from active objects and updating the
    /// appropriate terminal counter with `selected_bytes`.
    pub fn finish_object(&self, object_id: u64, status: ObjectStatus, selected_bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_objects.remove(&object_id);
        match status {
            ObjectStatus::Affected | ObjectStatus::Clean => {
                state.stats.completed_scanned.add(selected_bytes);
            }
            ObjectStatus::Skipped => {
                state.stats.skipped_during_scan.add(selected_bytes);
            }
            ObjectStatus::Errored => {
                state.stats.errored_during_scan.add(selected_bytes);
            }
        }
    }

    /// Applies a custom atomic update to [`DiscoveryStats`].
    pub fn update_stats(&self, f: impl FnOnce(&mut DiscoveryStats)) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut state.stats);
    }

    /// Returns a copy of the current [`DiscoveryStats`].
    #[must_use]
    pub fn stats(&self) -> DiscoveryStats {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stats
    }

    /// Returns a deterministic snapshot of currently active objects ordered by `object_id`.
    #[must_use]
    pub fn active_objects(&self) -> Vec<ActiveObjectProgress> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.active_objects.values().cloned().collect()
    }

    /// Builds a consistent point-in-time [`ScanProgressSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ScanProgressSnapshot {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let active_objects: Vec<ActiveObjectProgress> =
            state.active_objects.values().cloned().collect();
        ScanProgressSnapshot::from_parts(state.stats, active_objects)
    }
}

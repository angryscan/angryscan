//! Stage A analytics DTOs, filter/sort requests, facet counts, and cross-scan diff types.

use std::collections::BTreeMap;

use ads_sink::{ErrorKind, ObjectStatus, SkipReason};
use ads_types::{DetectorId, Hmac256, MaskedPreview, ObjectFlags, Severity};
use serde::{Deserialize, Serialize};

use crate::index::DirCounters;

/// Default maximum number of sample object/row IDs returned by [`crate::ScanStore::query_detector_intersection`].
pub const DEFAULT_INTERSECTION_SAMPLE_LIMIT: usize = 100;

/// Sort order for [`ObjectPageRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ObjectSort {
    /// Descending by `finding_count`, breaking ties by `object_id` ascending.
    #[default]
    FindingsDesc,
    /// Ascending by `finding_count`, breaking ties by `object_id` ascending.
    FindingsAsc,
    /// Descending by byte `size`, breaking ties by `object_id` ascending.
    SizeDesc,
    /// Ascending by byte `size`, breaking ties by `object_id` ascending.
    SizeAsc,
    /// Descending by `max_severity` (`Critical > High > Medium > Low > None`), then `finding_count` descending.
    SeverityDesc,
    /// Ascending lexicographically by canonical `uri`.
    UriAsc,
    /// Descending lexicographically by canonical `uri`.
    UriDesc,
    /// Ascending by runtime `object_id`.
    ObjectIdAsc,
}

/// Faceted filter over [`crate::IndexSnapshot`] (`OR` within each group by default, `AND` across groups).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ObjectFilter {
    /// Detector IDs to match (`OR` unless `detector_match_all` is `true`).
    #[serde(default)]
    pub detectors: Vec<DetectorId>,
    /// When `true`, requires all detectors in `detectors` to match (`AND`); otherwise `OR`.
    #[serde(default)]
    pub detector_match_all: bool,
    /// Detector category names (`OR`).
    #[serde(default)]
    pub categories: Vec<String>,
    /// Any finding severities present in the object (`OR`).
    #[serde(default)]
    pub severities: Vec<Severity>,
    /// Maximum severity of the object (`OR`).
    #[serde(default)]
    pub max_severities: Vec<Severity>,
    /// Detected format identifiers (`OR`).
    #[serde(default)]
    pub formats: Vec<String>,
    /// Logical source identifiers (`OR`).
    #[serde(default)]
    pub sources: Vec<String>,
    /// Terminal object statuses (`OR`).
    #[serde(default)]
    pub statuses: Vec<ObjectStatus>,
    /// Subtree filter by `DirRegistry` node identifier (inclusive of all descendants).
    #[serde(default)]
    pub dir_id: Option<u32>,
    /// Subtree filter by normalized directory path (inclusive of all descendants).
    #[serde(default)]
    pub dir_path: Option<String>,
    /// Optional case-sensitive substring filter on canonical object URI.
    #[serde(default)]
    pub uri_substring: Option<String>,
    /// Require all specified [`ObjectFlags`] bits to be set on the object.
    #[serde(default)]
    pub object_flags_all: Option<ObjectFlags>,
    /// Filter objects containing a specific distinct `value_hmac` (resolved on `Completed` scans).
    #[serde(default)]
    pub value_hmac: Option<Hmac256>,
    /// Restrict results to an explicit set of `object_id`s (`Some(empty)` matches nothing).
    #[serde(default)]
    pub object_ids: Option<Vec<u64>>,
    /// Exclude specific `object_id`s from the result set.
    #[serde(default)]
    pub excluded_object_ids: Vec<u64>,
}

impl ObjectFilter {
    /// Returns `true` if no filtering criteria are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.detectors.is_empty()
            && self.categories.is_empty()
            && self.severities.is_empty()
            && self.max_severities.is_empty()
            && self.formats.is_empty()
            && self.sources.is_empty()
            && self.statuses.is_empty()
            && matches!(self.dir_id, None | Some(0))
            && self
                .dir_path
                .as_deref()
                .is_none_or(|p| p.is_empty() || p == "/")
            && self.uri_substring.as_deref().is_none_or(str::is_empty)
            && self.object_flags_all.is_none_or(ObjectFlags::is_empty)
            && self.value_hmac.is_none()
            && self.object_ids.is_none()
            && self.excluded_object_ids.is_empty()
    }
}

/// Paginated Stage A query request against `LiveObjectIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ObjectPageRequest {
    /// Faceted object filter.
    #[serde(default)]
    pub filter: ObjectFilter,
    /// Sort order applied before pagination.
    #[serde(default)]
    pub sort: ObjectSort,
    /// Zero-based starting row offset (used when `anchor_object_id` is absent or not matched).
    #[serde(default)]
    pub offset: usize,
    /// Maximum number of rows to return.
    #[serde(default)]
    pub limit: usize,
    /// Optional scroll anchor `object_id`; when matched, returns its sorted index and window starting from it.
    #[serde(default)]
    pub anchor_object_id: Option<u64>,
    /// Whether to compute disjunctive [`FacetCounts`] alongside the page.
    #[serde(default)]
    pub include_facets: bool,
}

/// Materialized row returned by Stage A object queries and HMAC lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRow {
    /// Dense global `RowId` (`u32`).
    pub row_id: u32,
    /// Runtime `object_id`.
    pub object_id: u64,
    /// Canonical object URI.
    pub uri: String,
    /// Directory node identifier in [`crate::DirRegistry`].
    pub dir_id: u32,
    /// Object size in bytes.
    pub size: u64,
    /// Total finding occurrences in this object.
    pub finding_count: u64,
    /// Terminal object status (`Affected | Skipped | Errored`).
    pub status: ObjectStatus,
    /// Highest severity observed in this object, if any.
    pub max_severity: Option<Severity>,
    /// Resolved format string, if present.
    pub format: Option<String>,
    /// Resolved source identifier, if present.
    pub source_id: Option<String>,
    /// Per-object flags (`FAST_SCANNED`, `LOCATORS_TRUNCATED`, ...).
    pub object_flags: ObjectFlags,
    /// Error kind if `status == ObjectStatus::Errored`.
    pub error_kind: Option<ErrorKind>,
    /// Skip reason if `status == ObjectStatus::Skipped`.
    pub skip_reason: Option<SkipReason>,
    /// Detector IDs that matched this object.
    pub detector_ids: Vec<DetectorId>,
    /// Number of persisted remediation events recorded for this object.
    #[serde(default)]
    pub remediation_count: u64,
}

/// Disjunctive facet counts computed across all other active filters (excluding each facet's own axis).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FacetCounts {
    /// Object counts keyed by [`DetectorId`].
    pub by_detector: BTreeMap<DetectorId, u64>,
    /// Object counts keyed by detector category name.
    pub by_category: BTreeMap<String, u64>,
    /// Object counts keyed by any finding [`Severity`] present in the object.
    pub by_severity: BTreeMap<Severity, u64>,
    /// Object counts keyed by object `max_severity`.
    pub by_max_severity: BTreeMap<Severity, u64>,
    /// Object counts keyed by format string.
    pub by_format: BTreeMap<String, u64>,
    /// Object counts keyed by source identifier.
    pub by_source: BTreeMap<String, u64>,
    /// Object counts keyed by [`ObjectStatus`].
    pub by_status: BTreeMap<ObjectStatus, u64>,
}

/// Response for [`crate::ScanStore::query_objects`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectPageResponse {
    /// Materialized page rows in requested sort order.
    pub rows: Vec<ObjectRow>,
    /// Total number of objects matching `filter`.
    pub total_matches: u64,
    /// Effective zero-based offset of `rows[0]` (equals `anchor_index` when anchored).
    pub offset: usize,
    /// Requested page size limit.
    pub limit: usize,
    /// Position of `anchor_object_id` in the sorted filtered result, if found.
    pub anchor_index: Option<usize>,
    /// Disjunctive facet counts when `include_facets` was `true`.
    pub facets: Option<FacetCounts>,
    /// Snapshot generation from which the response was served.
    pub snapshot_generation: u64,
}

/// Single node in a directory treemap response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapNode {
    /// Directory node identifier (`0` is root).
    pub dir_id: u32,
    /// Parent directory identifier (`None` for root).
    pub parent_id: Option<u32>,
    /// Depth relative to `root_dir_id` (`0` for the treemap root).
    pub depth: usize,
    /// Single segment name of this directory.
    pub name: String,
    /// Normalized full directory path.
    pub full_path: String,
    /// Counters for objects located directly inside this directory.
    pub direct: DirCounters,
    /// Subtree-aggregated counters (this directory plus all descendants).
    pub subtree: DirCounters,
}

/// Result of [`crate::ScanStore::query_treemap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapResult {
    /// Root directory ID of the treemap.
    pub root_dir_id: u32,
    /// Maximum relative depth included.
    pub max_depth: usize,
    /// Treemap nodes ordered deterministically from `root_dir_id` down to `max_depth`.
    pub nodes: Vec<TreemapNode>,
    /// Snapshot generation from which the result was served.
    pub snapshot_generation: u64,
}

/// Single non-zero cell in a `detector x format` heatmap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeatmapCell {
    /// Detector identifier.
    pub detector_id: DetectorId,
    /// Canonical detector key from `detector_manifest`, if available.
    pub detector_key: Option<String>,
    /// Format identifier.
    pub format: String,
    /// Number of distinct matching objects with this `(detector_id, format)` pair.
    pub object_count: u64,
}

/// Result of [`crate::ScanStore::query_detector_format_heatmap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorFormatHeatmap {
    /// Non-zero `(detector, format)` cells ordered by `object_count` descending.
    pub cells: Vec<HeatmapCell>,
    /// Snapshot generation from which the heatmap was served.
    pub snapshot_generation: u64,
}

/// Result of [`crate::ScanStore::query_detector_intersection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntersectionResult {
    /// Detector IDs that were intersected (`AND`).
    pub detectors: Vec<DetectorId>,
    /// Total number of matching indexed objects containing all requested detectors.
    pub object_count: u64,
    /// Sample global `RowId`s (`u32`) of matching objects (bounded by sample limit).
    pub sample_row_ids: Vec<u32>,
    /// Sample runtime `object_id`s (`u64`) of matching objects (bounded by sample limit).
    pub sample_object_ids: Vec<u64>,
    /// Snapshot generation from which the intersection was computed.
    pub snapshot_generation: u64,
}

/// Co-occurrence count for a pair of distinct detectors (`detector_a < detector_b`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooccurrencePair {
    /// Smaller detector identifier in the pair.
    pub detector_a: DetectorId,
    /// Larger detector identifier in the pair.
    pub detector_b: DetectorId,
    /// Canonical key of `detector_a` from `detector_manifest`, if available.
    pub detector_key_a: Option<String>,
    /// Canonical key of `detector_b` from `detector_manifest`, if available.
    pub detector_key_b: Option<String>,
    /// Number of objects containing both `detector_a` and `detector_b`.
    pub object_count: u64,
}

/// Result of [`crate::ScanStore::query_cooccurrence_matrix`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooccurrenceMatrix {
    /// Top-K co-occurring detector pairs ordered by `object_count` descending.
    pub pairs: Vec<CooccurrencePair>,
    /// Snapshot generation from which the matrix was computed.
    pub snapshot_generation: u64,
}

/// Options controlling path-level comparison in [`crate::diff_scans_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiffOptions {
    /// Include [`ObjectStatus::Errored`] objects in path-level diff.
    pub include_errored: bool,
    /// Include [`ObjectStatus::Skipped`] objects in path-level diff.
    pub include_skipped: bool,
}

/// Added or removed path entry in [`PathDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathDiffItem {
    /// Canonical object URI.
    pub uri: String,
    /// Object status in the respective scan (`base` for removed, `target` for added).
    pub status: ObjectStatus,
    /// Total finding occurrences in this object.
    pub finding_count: u64,
    /// Byte size of the object.
    pub size: u64,
    /// Highest finding severity observed in this object, if any.
    pub max_severity: Option<Severity>,
}

/// Persisting path entry present in both `base` and `target` scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistingPathDiff {
    /// Canonical object URI.
    pub uri: String,
    /// Status in `base`.
    pub base_status: ObjectStatus,
    /// Status in `target`.
    pub target_status: ObjectStatus,
    /// Finding count in `base`.
    pub base_findings: u64,
    /// Finding count in `target`.
    pub target_findings: u64,
    /// Signed change `target_findings - base_findings` (saturating to `i64` bounds).
    pub delta_findings: i64,
    /// Byte size in `base`.
    pub base_size: u64,
    /// Byte size in `target`.
    pub target_size: u64,
}

/// Path-level diff between two scans (always available regardless of `key_id`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PathDiff {
    /// Paths newly present in `target` (sorted by `uri`).
    pub added_paths: Vec<PathDiffItem>,
    /// Paths no longer present in `target` (including remediated `Clean` objects; sorted by `uri`).
    pub removed_paths: Vec<PathDiffItem>,
    /// Paths present in both `base` and `target` (sorted by `uri`).
    pub persisting_paths: Vec<PersistingPathDiff>,
}

/// Distinct normalized value present only in `target` (`new_leaks`) or only in `base` (`remediated_leaks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueLeakEntry {
    /// Keyed HMAC-SHA256 digest of the normalized value.
    pub value_hmac: Hmac256,
    /// Detector identifier.
    pub detector_id: DetectorId,
    /// Canonical detector key.
    pub detector_key: String,
    /// Finding severity.
    pub severity: Severity,
    /// Redacted preview suitable for display.
    pub masked_preview: MaskedPreview,
    /// Total occurrences across objects.
    pub total_count: u64,
    /// Number of distinct indexed objects containing this value.
    pub affected_object_count: u64,
}

/// Distinct normalized value present in both `base` and `target` scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistingLeakEntry {
    /// Keyed HMAC-SHA256 digest of the normalized value.
    pub value_hmac: Hmac256,
    /// Detector identifier.
    pub detector_id: DetectorId,
    /// Canonical detector key.
    pub detector_key: String,
    /// Maximum severity across `base` and `target`.
    pub severity: Severity,
    /// Redacted preview suitable for display.
    pub masked_preview: MaskedPreview,
    /// Total occurrences in `base`.
    pub base_count: u64,
    /// Total occurrences in `target`.
    pub target_count: u64,
    /// Signed occurrence change `target_count - base_count`.
    pub delta_count: i64,
    /// Affected object count in `base`.
    pub base_affected_objects: u64,
    /// Affected object count in `target`.
    pub target_affected_objects: u64,
}

/// Value-level diff across all 64 `distinct/p{00..63}.seg` partitions when `key_id` matches.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ValueDiff {
    /// Values present in `target` and absent in `base`.
    pub new_leaks: Vec<ValueLeakEntry>,
    /// Values present in both `base` and `target`.
    pub persisting_leaks: Vec<PersistingLeakEntry>,
    /// Values present in `base` and absent in `target`.
    pub remediated_leaks: Vec<ValueLeakEntry>,
}

/// Availability and payload of value-level (`value_hmac`) comparison between two scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueDiffStatus {
    /// Both scans share the same `key_id` and were compared via streaming partition merge.
    Available(ValueDiff),
    /// Scans used different HMAC `key_id`s; value-level comparison is impossible and skipped.
    UnavailableKeyMismatch {
        /// `key_id` of the `base` scan.
        base_key_id: [u8; 32],
        /// `key_id` of the `target` scan.
        target_key_id: [u8; 32],
    },
}

/// Combined path-level and value-level diff between `base` and `target` scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDiff {
    /// `scan_ulid` of the `base` scan.
    pub base_scan_ulid: String,
    /// `scan_ulid` of the `target` scan.
    pub target_scan_ulid: String,
    /// Always-available path-level comparison.
    pub path_diff: PathDiff,
    /// Value-level comparison status (`Available` only when `key_id`s match).
    pub value_diff: ValueDiffStatus,
}

impl ScanDiff {
    /// Returns `true` if value-level (`value_hmac`) diff was computed.
    #[must_use]
    pub const fn value_diff_available(&self) -> bool {
        matches!(self.value_diff, ValueDiffStatus::Available(_))
    }
}

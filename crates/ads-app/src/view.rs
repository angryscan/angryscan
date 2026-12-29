//! Stage A/B read-only scan inspection and scan lifecycle management (`ScanView`, `ScanRegistry`).

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ads_config::{
    AllowlistConfig, SCAN_SPEC_FILE_NAME, ScanIndex, ScanIndexEntry, ScanSpec, WorkspaceStore,
};
use ads_sink::{DiscoveryStats, FindingRecord, ObjectScanSummary, ScanLifecycleState, ScanSummary};
use ads_store::{
    CooccurrenceMatrix, DetectorFormatHeatmap, DiffOptions, DistinctIndexSummary,
    DistinctStreamError, FacetCounts, IntersectionResult, ObjectFilter, ObjectPageRequest,
    ObjectPageResponse, ObjectRow, ObjectSort, ScanDiff, ScanMeta, ScanStore, ScanTriageStore,
    TreemapResult, diff_scans_with_options, distinct_partition,
};
use ads_types::{DetectorId, Hmac256, MaskedPreview, PluginFaultSummary, Severity};
use serde::{Deserialize, Serialize};

use crate::allowlist_index::CompiledAllowlist;
use crate::error::AppError;
use crate::session::labels_from_spec;
use crate::workspace::Workspace;

/// Dynamic workspace allowlist loader passed into [`OpenedScan`] handles.
pub type AllowlistLoader = Arc<dyn Fn() -> Result<AllowlistConfig, AppError> + Send + Sync>;

pub(crate) fn workspace_store_allowlist_loader(store: WorkspaceStore) -> AllowlistLoader {
    Arc::new(move || Ok(store.load_allowlist()?))
}

/// Narrow persistence port for reading and updating the workspace scan registry
/// (`scans/index.json` and `scans/<scan_ulid>/`) without opening a full [`Workspace`].
pub trait ScanRegistry {
    /// Returns the validated directory path `scans/<scan_ulid>/`.
    fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError>;

    /// Lists all scans registered in `scans/index.json` (auto-rebuilding if missing or corrupt).
    fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError>;

    /// Looks up a single scan entry by `scan_ulid`.
    fn get_scan(&self, scan_ulid: &str) -> Result<Option<ScanIndexEntry>, AppError>;

    /// Inserts or updates a scan entry in `scans/index.json`.
    fn upsert_scan(&self, entry: ScanIndexEntry) -> Result<(), AppError>;

    /// Removes `scan_ulid` from `scans/index.json`.
    fn remove_scan(&self, scan_ulid: &str) -> Result<bool, AppError>;

    /// Rebuilds `scans/index.json` from `scans/*/meta.json`.
    fn rebuild_scan_index(&self) -> Result<ScanIndex, AppError>;

    /// Loads the workspace-level [`AllowlistConfig`] (defaults to an empty allowlist).
    fn load_allowlist(&self) -> Result<AllowlistConfig, AppError> {
        Ok(AllowlistConfig::default())
    }

    /// Returns a dynamic `'static` [`AllowlistLoader`] for [`OpenedScan`] handles created via
    /// [`ScanView::open_scan`]. Custom [`ScanRegistry`] implementations that override
    /// [`Self::load_allowlist`] should also override this method so long-lived [`OpenedScan`]
    /// handles reflect dynamic allowlist updates.
    fn allowlist_loader(&self) -> Option<AllowlistLoader> {
        None
    }
}

impl ScanRegistry for WorkspaceStore {
    fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError> {
        Ok(self.paths().scan_dir(scan_ulid)?)
    }

    fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError> {
        Ok(WorkspaceStore::list_scans(self)?)
    }

    fn get_scan(&self, scan_ulid: &str) -> Result<Option<ScanIndexEntry>, AppError> {
        Ok(WorkspaceStore::get_scan(self, scan_ulid)?)
    }

    fn upsert_scan(&self, entry: ScanIndexEntry) -> Result<(), AppError> {
        Ok(WorkspaceStore::upsert_scan(self, entry)?)
    }

    fn remove_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
        Ok(WorkspaceStore::remove_scan(self, scan_ulid)?)
    }

    fn rebuild_scan_index(&self) -> Result<ScanIndex, AppError> {
        Ok(WorkspaceStore::rebuild_scan_index(self)?)
    }

    fn load_allowlist(&self) -> Result<AllowlistConfig, AppError> {
        Ok(WorkspaceStore::load_allowlist(self)?)
    }

    fn allowlist_loader(&self) -> Option<AllowlistLoader> {
        Some(workspace_store_allowlist_loader(self.clone()))
    }
}

impl ScanRegistry for Workspace {
    fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError> {
        ScanRegistry::scan_dir(self.store(), scan_ulid)
    }

    fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError> {
        ScanRegistry::list_scans(self.store())
    }

    fn get_scan(&self, scan_ulid: &str) -> Result<Option<ScanIndexEntry>, AppError> {
        ScanRegistry::get_scan(self.store(), scan_ulid)
    }

    fn upsert_scan(&self, entry: ScanIndexEntry) -> Result<(), AppError> {
        ScanRegistry::upsert_scan(self.store(), entry)
    }

    fn remove_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
        ScanRegistry::remove_scan(self.store(), scan_ulid)
    }

    fn rebuild_scan_index(&self) -> Result<ScanIndex, AppError> {
        ScanRegistry::rebuild_scan_index(self.store())
    }

    fn load_allowlist(&self) -> Result<AllowlistConfig, AppError> {
        ScanRegistry::load_allowlist(self.store())
    }

    fn allowlist_loader(&self) -> Option<AllowlistLoader> {
        ScanRegistry::allowlist_loader(self.store())
    }
}

/// Maximum number of distinct-value rows returned per page by [`OpenedScan::query_distinct_values`].
pub const MAX_DISTINCT_PAGE_LIMIT: usize = 1_000;

/// Maximum permitted zero-based page offset for [`OpenedScan::query_distinct_values`].
pub const MAX_DISTINCT_PAGE_OFFSET: usize = 100_000;

/// Sort ordering for [`OpenedScan::query_distinct_values`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistinctSort {
    /// Sort by `total_count DESC, affected_object_count DESC, value_hmac ASC, detector_id ASC`.
    #[default]
    OccurrencesDesc,
    /// Sort by `affected_object_count DESC, total_count DESC, value_hmac ASC, detector_id ASC`.
    AffectedObjectsDesc,
    /// Sort by `severity DESC, total_count DESC, value_hmac ASC, detector_id ASC`.
    SeverityDesc,
}

/// Paginated query request for [`OpenedScan::query_distinct_values`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DistinctPageRequest {
    /// Optional detector filter.
    pub detector_id: Option<DetectorId>,
    /// Optional severity filter.
    pub severity: Option<Severity>,
    /// Deterministic sort ordering.
    pub sort: DistinctSort,
    /// Zero-based page offset (`<= MAX_DISTINCT_PAGE_OFFSET`).
    pub offset: usize,
    /// Maximum number of rows to return (clamped to [`MAX_DISTINCT_PAGE_LIMIT`]).
    pub limit: usize,
    /// When `true`, bypasses workspace `allowlist.toml` `ignored_values` suppression (`false` by default).
    pub ignore_allowlist: bool,
}

/// Single aggregated distinct-value row returned by [`OpenedScan::query_distinct_values`].
///
/// # Privacy
///
/// `value_hmac` is an internal domain-scoped digest intended for in-workspace correlation
/// (such as [`OpenedScan::lookup_objects_by_value_hmac`]) and MUST NOT be serialized into
/// default/external user-facing reports without explicit opt-in (analogous to
/// `IncludeRawValues` / `include_value_hmac`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctValueRow {
    /// Keyed HMAC-SHA256 digest of the normalized value.
    pub value_hmac: Hmac256,
    /// Detector identifier that matched this value.
    pub detector_id: DetectorId,
    /// Canonical detector key string.
    pub detector_key: String,
    /// Finding severity.
    pub severity: Severity,
    /// Redacted preview suitable for display.
    pub masked_preview: MaskedPreview,
    /// Total number of occurrences across all committed objects.
    pub total_count: u64,
    /// Number of distinct indexed objects containing this `(value_hmac, detector_id)`.
    pub affected_object_count: u64,
}

/// Paginated response returned by [`OpenedScan::query_distinct_values`].
///
/// # Privacy
///
/// Items carry `value_hmac`, which is an internal domain-scoped digest and MUST NOT be
/// serialized into default/external user-facing reports without explicit opt-in (analogous to
/// `IncludeRawValues` / `include_value_hmac`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctPageResponse {
    /// Exact count of distinct values matching the filter across the scan.
    pub total_matched: u64,
    /// Requested page slice in deterministic sort order.
    pub items: Vec<DistinctValueRow>,
    /// `true` when the distinct store is finalized; `false` while the scan is not yet completed.
    pub finalized: bool,
}

/// Long-lived read-only handle to an opened [`ScanStore`].
///
/// Reuses a single `Arc<ScanStore>` across repeated Stage A/B queries, analytics, and distinct
/// lookups without re-opening `meta.json`, `index/`, or `scans/index.json`.
///
/// # Lifecycle
///
/// Before deleting a scan (especially on Windows), callers must drop all [`OpenedScan`] handles
/// referencing that scan so open file handles do not prevent directory removal.
pub(crate) fn lookup_objects_by_value_hmac_in_store(
    store: &ScanStore,
    value_hmac: &Hmac256,
) -> Result<Vec<ObjectRow>, AppError> {
    if store.meta().status != ScanLifecycleState::Completed {
        return Ok(Vec::new());
    }
    let partition = distinct_partition(value_hmac);
    let partition_path = store
        .scan_dir()
        .join("distinct")
        .join(format!("p{partition:02}.seg"));
    if !partition_path.is_file() {
        return Ok(Vec::new());
    }
    Ok(store.lookup_objects_by_value_hmac(value_hmac)?)
}

#[derive(Clone)]
pub struct OpenedScan {
    scan_ulid: String,
    targets: Vec<String>,
    store: Arc<ScanStore>,
    allowlist_loader: Option<AllowlistLoader>,
}

impl fmt::Debug for OpenedScan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedScan")
            .field("scan_ulid", &self.scan_ulid)
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}

impl OpenedScan {
    pub(crate) fn new(
        scan_ulid: String,
        targets: Vec<String>,
        store: Arc<ScanStore>,
        allowlist_loader: Option<AllowlistLoader>,
    ) -> Self {
        Self {
            scan_ulid,
            targets,
            store,
            allowlist_loader,
        }
    }

    fn load_allowlist(&self) -> Result<AllowlistConfig, AppError> {
        match &self.allowlist_loader {
            Some(loader) => loader(),
            None => Ok(AllowlistConfig::default()),
        }
    }

    /// Returns the scan ULID.
    #[must_use]
    pub fn scan_ulid(&self) -> &str {
        &self.scan_ulid
    }

    /// Returns the resolved scan target paths/URIs.
    #[must_use]
    pub fn targets(&self) -> &[String] {
        &self.targets
    }

    /// Returns a snapshot of the persisted scan metadata (`meta.json`).
    #[must_use]
    pub fn meta(&self) -> ScanMeta {
        self.store.meta()
    }

    /// Returns the current generation of the live segmented index snapshot.
    #[must_use]
    pub fn live_snapshot_generation(&self) -> u64 {
        self.store.live_index_snapshot().generation
    }

    /// Builds a complete Stage A [`ScanOverview`] from this opened scan.
    #[must_use]
    pub fn overview(&self) -> ScanOverview {
        let meta = self.store.meta();
        let summary = self.store.scan_summary();
        let discovery_stats = self.store.discovery_stats();
        let plugin_faults = self.store.plugin_faults();
        let facets = self
            .store
            .query_objects(&ObjectPageRequest {
                filter: ObjectFilter::default(),
                sort: ObjectSort::ObjectIdAsc,
                offset: 0,
                limit: 0,
                anchor_object_id: None,
                include_facets: true,
            })
            .facets
            .unwrap_or_default();

        ScanOverview {
            meta,
            summary,
            discovery_stats,
            plugin_faults,
            facets,
            targets: self.targets.clone(),
        }
    }

    /// Executes a Stage A faceted query against this opened scan.
    #[must_use]
    pub fn query_objects(&self, request: &ObjectPageRequest) -> ObjectPageResponse {
        self.store.query_objects(request)
    }

    /// Returns the committed [`ObjectScanSummary`] for `object_id`, if present.
    #[must_use]
    pub fn object_summary(&self, object_id: u64) -> Option<ObjectScanSummary> {
        self.store.object_summary(object_id)
    }

    /// Reads all Stage B [`FindingRecord`] items for `object_id`, applying workspace
    /// `allowlist.toml` `ignored_values` suppression.
    pub fn object_findings(&self, object_id: u64) -> Result<Vec<FindingRecord>, AppError> {
        self.object_findings_with_allowlist(object_id, false)
    }

    /// Reads Stage B [`FindingRecord`] items for `object_id`, optionally bypassing workspace
    /// `allowlist.toml` `ignored_values` suppression when `ignore_allowlist` is `true`.
    pub fn object_findings_with_allowlist(
        &self,
        object_id: u64,
        ignore_allowlist: bool,
    ) -> Result<Vec<FindingRecord>, AppError> {
        let mut findings = self.store.read_object_findings(object_id)?;
        if !ignore_allowlist {
            let allowlist = self.load_allowlist()?;
            filter_findings_with_allowlist(&mut findings, &self.store.meta(), &allowlist);
        }
        Ok(findings)
    }

    /// Reads Stage B [`FindingRecord`] items for `object_id` paired with their canonical 0-based
    /// `ScanStore` indices in a single pass, optionally applying workspace `allowlist.toml`
    /// `ignored_values` suppression when `ignore_allowlist` is `false`.
    pub fn object_findings_with_canonical_indices(
        &self,
        object_id: u64,
        ignore_allowlist: bool,
    ) -> Result<Vec<(usize, FindingRecord)>, AppError> {
        read_object_findings_with_canonical_indices(
            &self.store,
            object_id,
            ignore_allowlist,
            || self.load_allowlist(),
        )
    }

    /// Returns the number of persisted remediation events recorded for `object_id` in O(1).
    #[must_use]
    pub fn object_remediation_count(&self, object_id: u64) -> u64 {
        self.store.object_remediation_count(object_id)
    }

    /// Returns a [`ScanTriageStore`] handle for this scan's `triage.json`.
    #[must_use]
    pub fn triage_store(&self) -> ScanTriageStore {
        self.store.triage_store()
    }

    /// Computes a directory treemap from `root_dir_id` (default `0`) up to `max_depth`.
    #[must_use]
    pub fn query_treemap(
        &self,
        root_dir_id: Option<u32>,
        max_depth: usize,
        filter: Option<&ObjectFilter>,
    ) -> TreemapResult {
        self.store.query_treemap(root_dir_id, max_depth, filter)
    }

    /// Computes a directory treemap bounded by an optional maximum node `limit`.
    #[must_use]
    pub fn query_treemap_limited(
        &self,
        root_dir_id: Option<u32>,
        max_depth: usize,
        limit: Option<usize>,
        filter: Option<&ObjectFilter>,
    ) -> TreemapResult {
        self.store
            .query_treemap_limited(root_dir_id, max_depth, limit, filter)
    }

    /// Computes a non-zero `detector x format` object count heatmap.
    #[must_use]
    pub fn query_detector_format_heatmap(
        &self,
        filter: Option<&ObjectFilter>,
    ) -> DetectorFormatHeatmap {
        self.store.query_detector_format_heatmap(filter)
    }

    /// Computes the exact `AND` intersection across `detectors` with default sample limit.
    #[must_use]
    pub fn query_detector_intersection(
        &self,
        detectors: &[DetectorId],
        filter: Option<&ObjectFilter>,
    ) -> IntersectionResult {
        self.store.query_detector_intersection(detectors, filter)
    }

    /// Computes the exact `AND` intersection across `detectors` with a custom `sample_limit`.
    #[must_use]
    pub fn query_detector_intersection_with_limit(
        &self,
        detectors: &[DetectorId],
        filter: Option<&ObjectFilter>,
        sample_limit: usize,
    ) -> IntersectionResult {
        self.store
            .query_detector_intersection_with_limit(detectors, filter, sample_limit)
    }

    /// Computes the top-`top_k` co-occurring detector pairs ordered by shared object count descending.
    #[must_use]
    pub fn query_cooccurrence_matrix(
        &self,
        filter: Option<&ObjectFilter>,
        top_k: usize,
    ) -> CooccurrenceMatrix {
        self.store.query_cooccurrence_matrix(filter, top_k)
    }

    /// Returns distinct-value index summary metadata once the scan is finalized, or `None`
    /// while the scan is not completed or `distinct/index.bin` is absent.
    pub fn distinct_stats(&self) -> Result<Option<DistinctIndexSummary>, AppError> {
        if self.store.meta().status != ScanLifecycleState::Completed
            || !self
                .store
                .scan_dir()
                .join("distinct")
                .join("index.bin")
                .is_file()
        {
            return Ok(None);
        }
        Ok(Some(self.store.distinct_stats()?))
    }

    /// Looks up all indexed objects containing `value_hmac` once the scan is finalized.
    ///
    /// Returns an empty vector when the scan is not completed or the target partition file is absent.
    pub fn lookup_objects_by_value_hmac(
        &self,
        value_hmac: &Hmac256,
    ) -> Result<Vec<ObjectRow>, AppError> {
        lookup_objects_by_value_hmac_in_store(&self.store, value_hmac)
    }

    /// Streams `distinct/p{00..63}.seg` in a single bounded-memory pass and returns a sorted page
    /// of [`DistinctValueRow`] items.
    pub fn query_distinct_values(
        &self,
        request: &DistinctPageRequest,
    ) -> Result<DistinctPageResponse, AppError> {
        let allowlist = if request.ignore_allowlist {
            None
        } else {
            let cfg = self.load_allowlist()?;
            (!cfg.ignored_values.is_empty()).then_some(cfg)
        };
        self.query_distinct_values_with_config(request, allowlist.as_ref())
    }

    fn query_distinct_values_with_config(
        &self,
        request: &DistinctPageRequest,
        allowlist: Option<&AllowlistConfig>,
    ) -> Result<DistinctPageResponse, AppError> {
        if request.offset > MAX_DISTINCT_PAGE_OFFSET {
            return Err(AppError::InvalidInput(format!(
                "distinct page offset {} exceeds maximum {}",
                request.offset, MAX_DISTINCT_PAGE_OFFSET
            )));
        }
        let effective_limit = request.limit.min(MAX_DISTINCT_PAGE_LIMIT);
        let Some(window_end) = request.offset.checked_add(effective_limit) else {
            return Err(AppError::InvalidInput(String::from(
                "distinct page offset + limit overflow",
            )));
        };

        let stream = match self.store.iter_distinct_values_streaming() {
            Ok(stream) => stream,
            Err(DistinctStreamError::NotFinalized) => {
                return Ok(DistinctPageResponse {
                    total_matched: 0,
                    items: Vec::new(),
                    finalized: false,
                });
            }
            Err(DistinctStreamError::Sink(err)) => return Err(AppError::Sink(err)),
        };

        let (meta, compiled_allowlist) = if let Some(cfg) = allowlist {
            let meta = self.store.meta();
            let compiled = CompiledAllowlist::for_key_id(cfg, &meta.key_id);
            if compiled.is_empty() {
                (None, None)
            } else {
                (Some(meta), Some(compiled))
            }
        } else {
            (None, None)
        };

        let mut total_matched = 0u64;
        if effective_limit == 0 {
            for item in stream {
                let value = item?;
                if !matches_distinct_filter(&value, request) {
                    continue;
                }
                if is_distinct_suppressed(&value, meta.as_ref(), compiled_allowlist.as_ref()) {
                    continue;
                }
                total_matched = total_matched.saturating_add(1);
            }
            return Ok(DistinctPageResponse {
                total_matched,
                items: Vec::new(),
                finalized: true,
            });
        }

        let mut heap: BinaryHeap<DistinctHeapEntry> = BinaryHeap::new();
        for item in stream {
            let value = item?;
            if !matches_distinct_filter(&value, request) {
                continue;
            }
            if is_distinct_suppressed(&value, meta.as_ref(), compiled_allowlist.as_ref()) {
                continue;
            }
            total_matched = total_matched.saturating_add(1);

            let entry = DistinctHeapEntry {
                sort: request.sort,
                row: DistinctValueRow {
                    value_hmac: value.value_hmac,
                    detector_id: value.detector_id,
                    detector_key: value.detector_key,
                    severity: value.severity,
                    masked_preview: value.masked_preview,
                    total_count: value.total_count,
                    affected_object_count: value.affected_object_count,
                },
            };

            if heap.len() < window_end {
                heap.push(entry);
            } else if let Some(mut worst) = heap.peek_mut()
                && entry < *worst
            {
                *worst = entry;
            }
        }

        let items = heap
            .into_sorted_vec()
            .into_iter()
            .skip(request.offset)
            .take(effective_limit)
            .map(|entry| entry.row)
            .collect();

        Ok(DistinctPageResponse {
            total_matched,
            items,
            finalized: true,
        })
    }
}

fn resolve_manifest_detector_key<'a>(
    raw_key: &'a str,
    detector_id: DetectorId,
    meta: &'a ScanMeta,
) -> Option<&'a str> {
    if !raw_key.is_empty() {
        return Some(raw_key);
    }
    meta.detector_manifest
        .iter()
        .find(|entry| entry.detector_id == detector_id)
        .map(|entry| entry.key.as_str())
        .filter(|key| !key.is_empty())
}

fn filter_findings_with_allowlist(
    findings: &mut Vec<FindingRecord>,
    meta: &ScanMeta,
    allowlist: &AllowlistConfig,
) {
    if allowlist.ignored_values.is_empty() {
        return;
    }
    let compiled = CompiledAllowlist::for_key_id(allowlist, &meta.key_id);
    if compiled.is_empty() {
        return;
    }
    findings.retain(|finding| {
        let det_key =
            resolve_manifest_detector_key(&finding.detector_key, finding.detector_id, meta);
        !compiled.matches(&finding.value_hmac, det_key)
    });
}

fn read_object_findings_with_canonical_indices<F>(
    store: &ScanStore,
    object_id: u64,
    ignore_allowlist: bool,
    load_allowlist: F,
) -> Result<Vec<(usize, FindingRecord)>, AppError>
where
    F: FnOnce() -> Result<AllowlistConfig, AppError>,
{
    let findings = store.read_object_findings(object_id)?;
    let mut indexed: Vec<(usize, FindingRecord)> = findings.into_iter().enumerate().collect();
    if !ignore_allowlist {
        let allowlist = load_allowlist()?;
        if !allowlist.ignored_values.is_empty() {
            let meta = store.meta();
            let compiled = CompiledAllowlist::for_key_id(&allowlist, &meta.key_id);
            if !compiled.is_empty() {
                indexed.retain(|(_, finding)| {
                    let det_key = resolve_manifest_detector_key(
                        &finding.detector_key,
                        finding.detector_id,
                        &meta,
                    );
                    !compiled.matches(&finding.value_hmac, det_key)
                });
            }
        }
    }
    Ok(indexed)
}

fn is_distinct_suppressed(
    value: &ads_store::StoredDistinctValue,
    meta: Option<&ScanMeta>,
    compiled: Option<&CompiledAllowlist>,
) -> bool {
    let (Some(meta), Some(compiled)) = (meta, compiled) else {
        return false;
    };
    let det_key = resolve_manifest_detector_key(&value.detector_key, value.detector_id, meta);
    compiled.matches(&value.value_hmac, det_key)
}

fn matches_distinct_filter(
    value: &ads_store::StoredDistinctValue,
    request: &DistinctPageRequest,
) -> bool {
    if let Some(detector_id) = request.detector_id
        && value.detector_id != detector_id
    {
        return false;
    }
    if let Some(severity) = request.severity
        && value.severity != severity
    {
        return false;
    }
    true
}

fn cmp_distinct_rows(a: &DistinctValueRow, b: &DistinctValueRow, sort: DistinctSort) -> Ordering {
    match sort {
        DistinctSort::OccurrencesDesc => b
            .total_count
            .cmp(&a.total_count)
            .then_with(|| b.affected_object_count.cmp(&a.affected_object_count))
            .then_with(|| a.value_hmac.cmp(&b.value_hmac))
            .then_with(|| a.detector_id.cmp(&b.detector_id)),
        DistinctSort::AffectedObjectsDesc => b
            .affected_object_count
            .cmp(&a.affected_object_count)
            .then_with(|| b.total_count.cmp(&a.total_count))
            .then_with(|| a.value_hmac.cmp(&b.value_hmac))
            .then_with(|| a.detector_id.cmp(&b.detector_id)),
        DistinctSort::SeverityDesc => b
            .severity
            .cmp(&a.severity)
            .then_with(|| b.total_count.cmp(&a.total_count))
            .then_with(|| a.value_hmac.cmp(&b.value_hmac))
            .then_with(|| a.detector_id.cmp(&b.detector_id)),
    }
}

struct DistinctHeapEntry {
    sort: DistinctSort,
    row: DistinctValueRow,
}

impl PartialEq for DistinctHeapEntry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DistinctHeapEntry {}

impl PartialOrd for DistinctHeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DistinctHeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_distinct_rows(&self.row, &other.row, self.sort)
    }
}

/// Complete Stage A overview of a persisted scan returned by [`ScanView::show_scan`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanOverview {
    /// Persisted scan metadata (`meta.json`).
    pub meta: ScanMeta,
    /// Aggregated scan counters and lifecycle summary.
    pub summary: ScanSummary,
    /// Persisted discovery checkpoint counters, if present.
    pub discovery_stats: Option<DiscoveryStats>,
    /// Aggregated plugin faults sorted by `plugin_id`.
    pub plugin_faults: Vec<PluginFaultSummary>,
    /// Stage A disjunctive facet counts across indexed objects.
    pub facets: FacetCounts,
    /// Recorded scan target paths/URIs from `scans/index.json`, if present.
    pub targets: Vec<String>,
}

/// Facade for Stage A/B read-only scan queries, cross-scan diffs, and scan deletion.
#[derive(Clone, Copy)]
pub struct ScanView<'a> {
    registry: &'a dyn ScanRegistry,
}

impl fmt::Debug for ScanView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanView").finish_non_exhaustive()
    }
}

impl<'a> ScanView<'a> {
    /// Creates a [`ScanView`] bound to `registry` (without requiring an opened [`Workspace`]).
    #[must_use]
    pub const fn new(registry: &'a dyn ScanRegistry) -> Self {
        Self { registry }
    }

    /// Creates a [`ScanView`] directly over a [`WorkspaceStore`] without opening [`Workspace`]
    /// or unlocking `KeyStore`.
    #[must_use]
    pub fn from_workspace_store(store: &'a WorkspaceStore) -> Self {
        Self::new(store)
    }

    /// Lists all scans registered in `scans/index.json` (auto-rebuilding if missing or corrupt),
    /// enriching empty `targets` from `scan_spec.json` when present.
    pub fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError> {
        let mut entries = self.registry.list_scans()?;
        for entry in &mut entries {
            if entry.targets.is_empty()
                && let Ok(scan_dir) = self.registry.scan_dir(&entry.scan_ulid)
            {
                enrich_entry_targets_from_spec(&scan_dir, entry);
            }
        }
        Ok(entries)
    }

    /// Opens a long-lived read-only [`OpenedScan`] handle for `scan_ulid`.
    pub fn open_scan(&self, scan_ulid: &str) -> Result<OpenedScan, AppError> {
        let loader = if let Some(loader) = self.registry.allowlist_loader() {
            Some(loader)
        } else {
            let snapshot = self.registry.load_allowlist()?;
            (!snapshot.ignored_values.is_empty())
                .then(|| Arc::new(move || Ok(snapshot.clone())) as AllowlistLoader)
        };
        self.open_scan_with_loader(scan_ulid, loader)
    }

    fn open_scan_with_loader(
        &self,
        scan_ulid: &str,
        loader: Option<AllowlistLoader>,
    ) -> Result<OpenedScan, AppError> {
        let scan_dir = self.existing_scan_dir(scan_ulid)?;
        let store = Arc::new(ScanStore::open_readonly(&scan_dir)?);
        let meta = store.meta();
        let mut targets = self
            .registry
            .get_scan(scan_ulid)?
            .map(|entry| entry.targets)
            .unwrap_or_default();
        if targets.is_empty() {
            targets.clone_from(&meta.targets);
        }
        if targets.is_empty() {
            targets = read_targets_from_spec(&scan_dir);
        }
        Ok(OpenedScan::new(
            scan_ulid.to_owned(),
            targets,
            store,
            loader,
        ))
    }

    /// Returns a full Stage A overview (`ScanMeta`, `ScanSummary`, `DiscoveryStats`,
    /// `PluginFaultSummary`, and `FacetCounts`) for `scan_ulid`.
    pub fn show_scan(&self, scan_ulid: &str) -> Result<ScanOverview, AppError> {
        Ok(self.open_scan_with_loader(scan_ulid, None)?.overview())
    }

    /// Executes a Stage A faceted query against `scan_ulid`.
    pub fn query_objects(
        &self,
        scan_ulid: &str,
        request: &ObjectPageRequest,
    ) -> Result<ObjectPageResponse, AppError> {
        let store = self.open_store_only(scan_ulid)?;
        Ok(store.query_objects(request))
    }

    /// Returns the committed [`ObjectScanSummary`] for `object_id` in `scan_ulid`, if present.
    pub fn object_summary(
        &self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<Option<ObjectScanSummary>, AppError> {
        let store = self.open_store_only(scan_ulid)?;
        Ok(store.object_summary(object_id))
    }

    /// Reads Stage B [`FindingRecord`] items for `object_id` in `scan_ulid`, applying workspace
    /// `allowlist.toml` `ignored_values` suppression.
    pub fn object_findings(
        &self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<Vec<FindingRecord>, AppError> {
        self.object_findings_with_allowlist(scan_ulid, object_id, false)
    }

    /// Reads Stage B [`FindingRecord`] items for `object_id` in `scan_ulid`, optionally bypassing
    /// workspace `allowlist.toml` `ignored_values` suppression when `ignore_allowlist` is `true`.
    pub fn object_findings_with_allowlist(
        &self,
        scan_ulid: &str,
        object_id: u64,
        ignore_allowlist: bool,
    ) -> Result<Vec<FindingRecord>, AppError> {
        let store = self.open_store_only(scan_ulid)?;
        let mut findings = store.read_object_findings(object_id)?;
        if !ignore_allowlist {
            let allowlist = self.registry.load_allowlist()?;
            filter_findings_with_allowlist(&mut findings, &store.meta(), &allowlist);
        }
        Ok(findings)
    }

    /// Reads Stage B [`FindingRecord`] items for `object_id` in `scan_ulid` paired with their
    /// canonical 0-based `ScanStore` indices in a single pass, optionally applying workspace
    /// `allowlist.toml` `ignored_values` suppression when `ignore_allowlist` is `false`.
    pub fn object_findings_with_canonical_indices(
        &self,
        scan_ulid: &str,
        object_id: u64,
        ignore_allowlist: bool,
    ) -> Result<Vec<(usize, FindingRecord)>, AppError> {
        let store = self.open_store_only(scan_ulid)?;
        read_object_findings_with_canonical_indices(&store, object_id, ignore_allowlist, || {
            self.registry.load_allowlist()
        })
    }

    /// Streams `distinct/p{00..63}.seg` for `scan_ulid` and returns a sorted page of
    /// [`DistinctValueRow`] items, honoring `request.ignore_allowlist`.
    pub fn query_distinct_values(
        &self,
        scan_ulid: &str,
        request: &DistinctPageRequest,
    ) -> Result<DistinctPageResponse, AppError> {
        let allowlist = if request.ignore_allowlist {
            None
        } else {
            let cfg = self.registry.load_allowlist()?;
            (!cfg.ignored_values.is_empty()).then_some(cfg)
        };
        self.open_scan_with_loader(scan_ulid, None)?
            .query_distinct_values_with_config(request, allowlist.as_ref())
    }

    fn open_store_only(&self, scan_ulid: &str) -> Result<ScanStore, AppError> {
        let scan_dir = self.existing_scan_dir(scan_ulid)?;
        Ok(ScanStore::open_readonly(&scan_dir)?)
    }

    /// Computes a path-level and streaming `value_hmac` diff between `base_ulid` and `head_ulid`,
    /// applying workspace `allowlist.toml` `ignored_values` suppression to `value_diff`.
    pub fn diff_scans(
        &self,
        base_ulid: &str,
        head_ulid: &str,
        options: DiffOptions,
    ) -> Result<ScanDiff, AppError> {
        self.diff_scans_with_allowlist(base_ulid, head_ulid, options, false)
    }

    /// Computes a path-level and streaming `value_hmac` diff between `base_ulid` and `head_ulid`,
    /// optionally bypassing workspace `allowlist.toml` `ignored_values` suppression when
    /// `ignore_allowlist` is `true`.
    pub fn diff_scans_with_allowlist(
        &self,
        base_ulid: &str,
        head_ulid: &str,
        options: DiffOptions,
        ignore_allowlist: bool,
    ) -> Result<ScanDiff, AppError> {
        let base_dir = self.existing_scan_dir(base_ulid)?;
        let head_dir = self.existing_scan_dir(head_ulid)?;
        let base_store = ScanStore::open_readonly(&base_dir)?;
        let head_store = ScanStore::open_readonly(&head_dir)?;
        let mut diff = diff_scans_with_options(&base_store, &head_store, &options)?;
        if !ignore_allowlist
            && let ads_store::ValueDiffStatus::Available(ref mut value_diff) = diff.value_diff
        {
            let allowlist = self.registry.load_allowlist()?;
            if !allowlist.ignored_values.is_empty() {
                let base_meta = base_store.meta();
                let compiled = CompiledAllowlist::for_key_id(&allowlist, &base_meta.key_id);
                if !compiled.is_empty() {
                    value_diff.new_leaks.retain(|entry| {
                        let det_key =
                            (!entry.detector_key.is_empty()).then_some(entry.detector_key.as_str());
                        !compiled.matches(&entry.value_hmac, det_key)
                    });
                    value_diff.persisting_leaks.retain(|entry| {
                        let det_key =
                            (!entry.detector_key.is_empty()).then_some(entry.detector_key.as_str());
                        !compiled.matches(&entry.value_hmac, det_key)
                    });
                    value_diff.remediated_leaks.retain(|entry| {
                        let det_key =
                            (!entry.detector_key.is_empty()).then_some(entry.detector_key.as_str());
                        !compiled.matches(&entry.value_hmac, det_key)
                    });
                }
            }
        }
        Ok(diff)
    }

    /// Deletes a scan directory (`scans/<scan_ulid>/`) and removes its entry from `scans/index.json`.
    ///
    /// Performs a non-blocking exclusive lock probe on `scans/<scan_ulid>/scan.lock` before
    /// deleting anything. If the scan is currently active (lock held), returns
    /// [`AppError::Sink`]`(`[`ads_sink::SinkError::ScanAlreadyActive`]`)` without modifying
    /// `scans/index.json` or any files on disk.
    ///
    /// Callers must drop all [`OpenedScan`] and [`crate::ScanSession`] handles referencing this
    /// scan before calling `delete_scan` (especially on Windows, where open file handles inside
    /// the scan directory prevent removal).
    ///
    /// Returns `true` if either the index entry or the directory existed and was removed.
    pub fn delete_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
        let scan_dir = self.registry.scan_dir(scan_ulid)?;
        let dir_existed = scan_dir.exists();
        if dir_existed {
            let Some(lock_file) = try_acquire_exclusive_scan_lock(&scan_dir)? else {
                return Err(AppError::Sink(ads_sink::SinkError::ScanAlreadyActive {
                    scan_ulid: scan_ulid.to_owned(),
                }));
            };
            // Remove `meta.json` while still holding exclusive `scan.lock` so concurrent
            // shared-lock readers/writers (e.g. `ScanTriageStore`) never observe a live scan
            // after `lock_file` is released prior to `remove_dir_all`.
            let meta_path = scan_dir.join("meta.json");
            if let Err(err) = fs::remove_file(&meta_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(AppError::Io(err));
            }
            drop(lock_file);
            fs::remove_dir_all(&scan_dir)?;
        }
        let removed_from_index = self.registry.remove_scan(scan_ulid)?;
        Ok(removed_from_index || dir_existed)
    }

    fn existing_scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError> {
        let dir = self.registry.scan_dir(scan_ulid)?;
        if !dir.join("meta.json").is_file() {
            return Err(AppError::ScanNotFound {
                scan_ulid: scan_ulid.to_owned(),
            });
        }
        Ok(dir)
    }
}

/// Reconciles crashed `Running` / `Resumed` scans in `registry` whose `scan.lock` is no longer held.
///
/// Auto-rebuilds `scans/index.json` via [`ScanRegistry::list_scans`] when missing or corrupt,
/// checks `scans/<ulid>/scan.lock` non-blockingly for `Running` and `Resumed` entries, transitions
/// unlocked scans to [`ScanLifecycleState::Interrupted`] (preserving `epoch` and `targets`), and
/// never modifies `Failed`, `Completed`, `Cancelled`, `Paused`, or already `Interrupted` scans.
pub fn reconcile_interrupted_scans(registry: &dyn ScanRegistry) -> Result<usize, AppError> {
    let entries = registry.list_scans()?;
    let mut reconciled = 0usize;

    for mut entry in entries {
        if !matches!(
            entry.status,
            ScanLifecycleState::Running | ScanLifecycleState::Resumed { .. }
        ) {
            continue;
        }

        let scan_dir = registry.scan_dir(&entry.scan_ulid)?;
        if !scan_dir.is_dir() || !scan_dir.join("meta.json").is_file() {
            continue;
        }

        let Some(lock_file) = try_acquire_exclusive_scan_lock(&scan_dir)? else {
            continue;
        };

        let mut meta = ScanMeta::read(&scan_dir)?;
        if !matches!(
            meta.status,
            ScanLifecycleState::Running | ScanLifecycleState::Resumed { .. }
        ) {
            entry.status = meta.status;
            entry.finished_at_ns = meta.finished_at_ns;
            entry.epoch = meta.epoch;
            if !meta.targets.is_empty() {
                entry.targets.clone_from(&meta.targets);
            } else if entry.targets.is_empty() {
                enrich_entry_targets_from_spec(&scan_dir, &mut entry);
            }
            registry.upsert_scan(entry)?;
            drop(lock_file);
            continue;
        }

        let epoch = match meta.status {
            ScanLifecycleState::Resumed { epoch } => epoch,
            _ => meta.epoch,
        };
        let interrupted_state = ScanLifecycleState::Interrupted { epoch };

        meta.status = interrupted_state;
        meta.finished_at_ns = None;
        ScanMeta::write_atomic(&scan_dir, &meta)?;

        entry.status = interrupted_state;
        entry.finished_at_ns = None;
        entry.epoch = meta.epoch;
        if entry.targets.is_empty() {
            entry.targets.clone_from(&meta.targets);
        }
        if entry.targets.is_empty() {
            enrich_entry_targets_from_spec(&scan_dir, &mut entry);
        }

        registry.upsert_scan(entry)?;
        drop(lock_file);
        reconciled += 1;
    }

    Ok(reconciled)
}

fn try_acquire_exclusive_scan_lock(scan_dir: &Path) -> Result<Option<fs::File>, AppError> {
    use fs4::fs_std::FileExt;

    let lock_path = scan_dir.join("scan.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(true) => Ok(Some(file)),
        Ok(false) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(err) => Err(AppError::Io(err)),
    }
}

fn enrich_entry_targets_from_spec(scan_dir: &Path, entry: &mut ScanIndexEntry) {
    if entry.targets.is_empty() {
        let recovered = read_targets_from_spec(scan_dir);
        if !recovered.is_empty() {
            entry.targets = recovered;
        }
    }
}

fn read_targets_from_spec(scan_dir: &Path) -> Vec<String> {
    let spec_path = scan_dir.join(SCAN_SPEC_FILE_NAME);
    match ScanSpec::try_read(&spec_path) {
        Ok(Some(spec)) => labels_from_spec(Some(&spec)),
        Ok(None) | Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use ads_mem::{MemoryGovernor, MemoryProfile};
    use ads_sink::{FindingBatch, ObjectStatus, ResultSink};
    use ads_store::{DetectorManifestEntry, ScanStoreConfig};
    use ads_types::{FindingFlags, Locator, Normalizer};
    use tempfile::TempDir;

    fn test_governor() -> Arc<MemoryGovernor> {
        Arc::new(MemoryGovernor::new(
            MemoryProfile::EmbeddedUdf {
                explicit_budget_bytes: Some(32 * 1024 * 1024),
            },
            32 * 1024 * 1024,
            None,
            1,
        ))
    }

    fn detector_manifest() -> Vec<DetectorManifestEntry> {
        vec![
            DetectorManifestEntry {
                detector_id: DetectorId(1),
                key: String::from("test.det.1"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: None,
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
            },
            DetectorManifestEntry {
                detector_id: DetectorId(2),
                key: String::from("test.det.2"),
                category: String::from("secret"),
                severity: Severity::Critical,
                jurisdiction: None,
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
            },
            DetectorManifestEntry {
                detector_id: DetectorId(3),
                key: String::from("test.det.3"),
                category: String::from("pii"),
                severity: Severity::Medium,
                jurisdiction: None,
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
            },
        ]
    }

    fn make_hmac(tag: u8) -> Hmac256 {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        bytes[31] = tag;
        Hmac256(bytes)
    }

    fn make_finding(
        object_id: u64,
        uri: &str,
        detector_id: DetectorId,
        detector_key: &str,
        severity: Severity,
        hmac: Hmac256,
        preview: &str,
    ) -> FindingRecord {
        FindingRecord {
            object_id,
            detector_id,
            severity,
            flags: FindingFlags::EMPTY,
            value_hmac: hmac,
            masked_preview: MaskedPreview::new(preview),
            locator: Locator::new(uri.to_owned(), Vec::new()),
            confidence_bp: 9_500,
            detector_key: detector_key.to_owned(),
            normalizer: Normalizer::Raw,
            normalizer_version: 1,
            raw_value: None,
            sanitized_context: None,
        }
    }

    fn commit_object(
        store: &ScanStore,
        object_id: u64,
        uri: &str,
        format: &str,
        findings: Vec<FindingRecord>,
    ) {
        let mut writer = store.open_worker_writer(0).expect("open worker writer");
        let mut detector_ids: Vec<DetectorId> = findings.iter().map(|f| f.detector_id).collect();
        detector_ids.sort_unstable();
        detector_ids.dedup();
        let max_severity = findings.iter().map(|f| f.severity).max();
        let mut distinct_keys: Vec<(Hmac256, DetectorId)> = findings
            .iter()
            .map(|f| (f.value_hmac, f.detector_id))
            .collect();
        distinct_keys.sort_unstable();
        distinct_keys.dedup();

        let mut summary = ObjectScanSummary::new(object_id, uri, ObjectStatus::Affected);
        summary.total_bytes = 256;
        summary.scanned_bytes = 256;
        summary.detector_ids = detector_ids;
        summary.distinct_value_count = distinct_keys.len() as u64;
        summary.occurrence_count = findings.len() as u64;
        summary.format = Some(format.to_owned());
        summary.max_severity = max_severity;

        writer
            .emit_batch(FindingBatch {
                findings,
                object_summaries: vec![summary],
                plugin_faults: Vec::new(),
                batch_bytes: None,
            })
            .expect("emit batch");
        writer.flush().expect("flush writer");
    }

    fn init_workspace() -> (TempDir, WorkspaceStore) {
        let dir = TempDir::new().expect("tempdir");
        let ws = WorkspaceStore::portable(dir.path());
        ws.init_dirs().expect("init workspace dirs");
        (dir, ws)
    }

    fn build_findings(
        obj_id: u64,
        uri: &str,
        specs: &[(u16, Severity, Hmac256, &str, usize)],
    ) -> Vec<FindingRecord> {
        let mut out = Vec::new();
        for &(det, sev, hmac, preview, count) in specs {
            let key = format!("test.det.{det}");
            for _ in 0..count {
                out.push(make_finding(
                    obj_id,
                    uri,
                    DetectorId(det),
                    &key,
                    sev,
                    hmac,
                    preview,
                ));
            }
        }
        out
    }

    fn create_test_scan(
        ws: &WorkspaceStore,
        scan_ulid: &str,
        targets: Vec<String>,
        finalize: bool,
    ) -> ScanStore {
        let scans_dir = ws.paths().scans_dir();
        let root_dir = scans_dir.parent().expect("scans_dir parent");
        let store = ScanStore::create(
            root_dir,
            ScanStoreConfig {
                scan_ulid: Some(scan_ulid.to_owned()),
                started_at_ns: 1_700_000_000_000_000_000,
                detector_manifest: detector_manifest(),
                targets,
                ..ScanStoreConfig::default()
            },
            test_governor(),
        )
        .expect("create scan store");

        // Distinct values crafted to exercise all primary keys and tie-breakers:
        // Row A: hmac=0x01, det=1, High,     total=4, affected=1 (4 in obj 1)
        // Row B: hmac=0x02, det=1, High,     total=4, affected=2 (2 in obj 1, 2 in obj 2)
        // Row C: hmac=0x03, det=1, Medium,   total=2, affected=2 (1 in obj 1, 1 in obj 2)
        // Row D: hmac=0x03, det=2, Critical, total=2, affected=2 (1 in obj 1, 1 in obj 2)
        // Row E: hmac=0x04, det=1, High,     total=2, affected=2 (1 in obj 1, 1 in obj 2)
        // Row F: hmac=0x05, det=3, Medium,   total=1, affected=1 (1 in obj 3)
        let (h1, h2, h3, h4, h5) = (
            make_hmac(0x01),
            make_hmac(0x02),
            make_hmac(0x03),
            make_hmac(0x04),
            make_hmac(0x05),
        );

        let obj1_uri = "file:///data/dir_a/alpha.txt";
        commit_object(
            &store,
            1,
            obj1_uri,
            "text",
            build_findings(
                1,
                obj1_uri,
                &[
                    (1, Severity::High, h1, "***A", 4),
                    (1, Severity::High, h2, "***B", 2),
                    (1, Severity::Medium, h3, "***C", 1),
                    (2, Severity::Critical, h3, "***D", 1),
                    (1, Severity::High, h4, "***E", 1),
                ],
            ),
        );

        let obj2_uri = "file:///data/dir_a/beta.csv";
        commit_object(
            &store,
            2,
            obj2_uri,
            "csv",
            build_findings(
                2,
                obj2_uri,
                &[
                    (1, Severity::High, h2, "***B", 2),
                    (1, Severity::Medium, h3, "***C", 1),
                    (2, Severity::Critical, h3, "***D", 1),
                    (1, Severity::High, h4, "***E", 1),
                ],
            ),
        );

        let obj3_uri = "file:///data/dir_b/gamma.txt";
        commit_object(
            &store,
            3,
            obj3_uri,
            "text",
            build_findings(3, obj3_uri, &[(3, Severity::Medium, h5, "***F", 1)]),
        );

        store.publish_live_snapshot();
        if finalize {
            store.finalize().expect("finalize scan store");
        }
        store
    }

    #[test]
    fn distinct_sort_ordering_tie_breakers_and_filters() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTSORT000000000000001";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open finalized scan");

        let h1 = make_hmac(0x01);
        let h2 = make_hmac(0x02);
        let h3 = make_hmac(0x03);
        let h4 = make_hmac(0x04);
        let h5 = make_hmac(0x05);

        // 1. OccurrencesDesc: total_count DESC, affected_object_count DESC, value_hmac ASC, detector_id ASC
        let occ_resp = opened
            .query_distinct_values(&DistinctPageRequest {
                detector_id: None,
                severity: None,
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query OccurrencesDesc");
        assert!(occ_resp.finalized);
        assert_eq!(occ_resp.total_matched, 6);
        let occ_keys: Vec<(Hmac256, DetectorId)> = occ_resp
            .items
            .iter()
            .map(|r| (r.value_hmac, r.detector_id))
            .collect();
        assert_eq!(
            occ_keys,
            vec![
                (h2, DetectorId(1)), // total=4, affected=2
                (h1, DetectorId(1)), // total=4, affected=1
                (h3, DetectorId(1)), // total=2, affected=2, hmac=0x03, det=1
                (h3, DetectorId(2)), // total=2, affected=2, hmac=0x03, det=2
                (h4, DetectorId(1)), // total=2, affected=2, hmac=0x04, det=1
                (h5, DetectorId(3)), // total=1, affected=1
            ]
        );

        // 2. AffectedObjectsDesc: affected_object_count DESC, total_count DESC, value_hmac ASC, detector_id ASC
        let aff_resp = opened
            .query_distinct_values(&DistinctPageRequest {
                detector_id: None,
                severity: None,
                sort: DistinctSort::AffectedObjectsDesc,
                offset: 0,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query AffectedObjectsDesc");
        assert_eq!(aff_resp.total_matched, 6);
        let aff_keys: Vec<(Hmac256, DetectorId)> = aff_resp
            .items
            .iter()
            .map(|r| (r.value_hmac, r.detector_id))
            .collect();
        assert_eq!(
            aff_keys,
            vec![
                (h2, DetectorId(1)), // affected=2, total=4
                (h3, DetectorId(1)), // affected=2, total=2, hmac=0x03, det=1
                (h3, DetectorId(2)), // affected=2, total=2, hmac=0x03, det=2
                (h4, DetectorId(1)), // affected=2, total=2, hmac=0x04, det=1
                (h1, DetectorId(1)), // affected=1, total=4
                (h5, DetectorId(3)), // affected=1, total=1
            ]
        );

        // 3. SeverityDesc: severity DESC, total_count DESC, value_hmac ASC, detector_id ASC
        let sev_resp = opened
            .query_distinct_values(&DistinctPageRequest {
                detector_id: None,
                severity: None,
                sort: DistinctSort::SeverityDesc,
                offset: 0,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query SeverityDesc");
        assert_eq!(sev_resp.total_matched, 6);
        let sev_keys: Vec<(Hmac256, DetectorId)> = sev_resp
            .items
            .iter()
            .map(|r| (r.value_hmac, r.detector_id))
            .collect();
        assert_eq!(
            sev_keys,
            vec![
                (h3, DetectorId(2)), // Critical, total=2
                (h1, DetectorId(1)), // High, total=4, hmac=0x01
                (h2, DetectorId(1)), // High, total=4, hmac=0x02
                (h4, DetectorId(1)), // High, total=2
                (h3, DetectorId(1)), // Medium, total=2
                (h5, DetectorId(3)), // Medium, total=1
            ]
        );
    }

    #[test]
    fn distinct_filters_by_detector_and_severity() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTFILT000000000000001";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open finalized scan");

        let h1 = make_hmac(0x01);
        let h2 = make_hmac(0x02);
        let h4 = make_hmac(0x04);

        let det1_high = opened
            .query_distinct_values(&DistinctPageRequest {
                detector_id: Some(DetectorId(1)),
                severity: Some(Severity::High),
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query filtered");
        assert_eq!(det1_high.total_matched, 3);
        let det1_high_keys: Vec<(Hmac256, DetectorId)> = det1_high
            .items
            .iter()
            .map(|r| (r.value_hmac, r.detector_id))
            .collect();
        assert_eq!(
            det1_high_keys,
            vec![
                (h2, DetectorId(1)),
                (h1, DetectorId(1)),
                (h4, DetectorId(1)),
            ]
        );
    }

    #[test]
    fn distinct_pagination_boundaries_and_quota_validation() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTPAGE000000000000002";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open finalized scan");

        let full = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: 100,
                ..DistinctPageRequest::default()
            })
            .expect("full page");
        assert_eq!(full.total_matched, 6);
        assert_eq!(full.items.len(), 6);

        // limit == 0 returns empty items with exact total_matched and finalized == true.
        let zero = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: 0,
                ..DistinctPageRequest::default()
            })
            .expect("zero limit");
        assert!(zero.finalized);
        assert_eq!(zero.total_matched, 6);
        assert_eq!(zero.items.len(), 0);

        // Paginate in slices of 2 and verify concatenation matches full sorted list.
        let mut combined = Vec::new();
        for offset in (0..6).step_by(2) {
            let page = opened
                .query_distinct_values(&DistinctPageRequest {
                    sort: DistinctSort::OccurrencesDesc,
                    offset,
                    limit: 2,
                    ..DistinctPageRequest::default()
                })
                .expect("slice page");
            assert!(page.finalized);
            assert_eq!(page.total_matched, 6);
            assert_eq!(page.items.len(), 2);
            combined.extend(page.items);
        }
        assert_eq!(combined, full.items);

        // Offset past total_matched returns empty items with exact total_matched.
        let past_end = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::OccurrencesDesc,
                offset: 10,
                limit: 5,
                ..DistinctPageRequest::default()
            })
            .expect("past end");
        assert!(past_end.finalized);
        assert_eq!(past_end.total_matched, 6);
        assert_eq!(past_end.items.len(), 0);

        // limit > MAX_DISTINCT_PAGE_LIMIT is clamped cleanly without error.
        let clamped = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: MAX_DISTINCT_PAGE_LIMIT + 500,
                ..DistinctPageRequest::default()
            })
            .expect("clamped limit");
        assert_eq!(clamped.total_matched, 6);
        assert_eq!(clamped.items, full.items);

        // offset > MAX_DISTINCT_PAGE_OFFSET fails with InvalidInput.
        let too_large_offset = opened.query_distinct_values(&DistinctPageRequest {
            sort: DistinctSort::OccurrencesDesc,
            offset: MAX_DISTINCT_PAGE_OFFSET + 1,
            limit: 10,
            ..DistinctPageRequest::default()
        });
        assert!(matches!(too_large_offset, Err(AppError::InvalidInput(_))));

        // offset == usize::MAX fails with InvalidInput (never panics or overflows).
        let max_offset = opened.query_distinct_values(&DistinctPageRequest {
            sort: DistinctSort::OccurrencesDesc,
            offset: usize::MAX,
            limit: 10,
            ..DistinctPageRequest::default()
        });
        assert!(matches!(max_offset, Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn opened_scan_lifecycle_stage_a_and_distinct_before_and_after_finalization() {
        let (_dir, ws) = init_workspace();
        let view = ScanView::from_workspace_store(&ws);

        // Missing scan returns ScanNotFound.
        let missing = view.open_scan("01JMISSING0000000000000000");
        assert!(matches!(missing, Err(AppError::ScanNotFound { .. })));

        // Non-finalized scan (Running):
        let ulid = "01JTESTLIFE000000000000003";
        let live_store = create_test_scan(&ws, ulid, vec![String::from("/data")], false);

        // Wrap live store via OpenedScan::new to check live_snapshot_generation and non-finalized state.
        let live_opened = OpenedScan::new(
            ulid.to_owned(),
            vec![String::from("/data")],
            Arc::new(live_store.clone()),
            None,
        );
        assert_eq!(live_opened.scan_ulid(), ulid);
        assert_eq!(live_opened.targets(), &[String::from("/data")]);
        assert_eq!(live_opened.meta().status, ScanLifecycleState::Running);
        assert!(format!("{live_opened:?}").contains(ulid));
        assert!(live_opened.live_snapshot_generation() >= 1);

        // Before finalization: distinct APIs return None / empty / finalized=false.
        assert!(
            live_opened
                .distinct_stats()
                .expect("distinct_stats")
                .is_none()
        );
        let pre_distinct = live_opened
            .query_distinct_values(&DistinctPageRequest {
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("pre-finalization query_distinct_values");
        assert!(!pre_distinct.finalized);
        assert_eq!(pre_distinct.total_matched, 0);
        assert_eq!(pre_distinct.items.len(), 0);

        let pre_lookup = live_opened
            .lookup_objects_by_value_hmac(&make_hmac(0x02))
            .expect("pre-finalization lookup");
        assert_eq!(pre_lookup.len(), 0);

        // Invalid offset is still rejected even when scan is not finalized.
        let invalid_pre = live_opened.query_distinct_values(&DistinctPageRequest {
            offset: MAX_DISTINCT_PAGE_OFFSET + 1,
            limit: 10,
            ..DistinctPageRequest::default()
        });
        assert!(matches!(invalid_pre, Err(AppError::InvalidInput(_))));

        // Finalize scan and re-open via ScanView::open_scan.
        live_store.finalize().expect("finalize scan");
        drop(live_opened);
        drop(live_store);

        let opened = view.open_scan(ulid).expect("open finalized scan");
        assert_eq!(opened.scan_ulid(), ulid);
        assert_eq!(opened.targets(), &[String::from("/data")]);
        assert_eq!(opened.meta().status, ScanLifecycleState::Completed);

        // overview() matches ScanView::show_scan().
        let overview = opened.overview();
        let shown = view.show_scan(ulid).expect("show_scan");
        assert_eq!(overview, shown);
        assert_eq!(overview.summary.affected_objects, 3);
        assert_eq!(overview.targets, vec![String::from("/data")]);

        // After finalization: distinct_stats and lookup_objects_by_value_hmac work.
        let stats = opened
            .distinct_stats()
            .expect("distinct_stats")
            .expect("finalized distinct stats");
        assert_eq!(stats.total_distinct_values, 6);
        assert_eq!(stats.total_occurrences, 15);

        let h2_rows = opened
            .lookup_objects_by_value_hmac(&make_hmac(0x02))
            .expect("lookup h2");
        assert_eq!(h2_rows.len(), 2);
        let h2_ids: BTreeMap<u64, &str> = h2_rows
            .iter()
            .map(|row| (row.object_id, row.uri.as_str()))
            .collect();
        assert!(h2_ids.contains_key(&1));
        assert!(h2_ids.contains_key(&2));

        let unknown_rows = opened
            .lookup_objects_by_value_hmac(&make_hmac(0xFF))
            .expect("lookup unknown");
        assert_eq!(unknown_rows.len(), 0);
    }

    #[test]
    fn opened_scan_stage_a_analytics_and_one_shot_view_helpers() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTSTGA000000000000004";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open finalized scan");

        // Stage A queries on OpenedScan:
        let page = opened.query_objects(&ObjectPageRequest::default());
        assert_eq!(page.total_matches, 3);
        assert!(opened.object_summary(1).is_some());
        assert_eq!(opened.object_findings(1).expect("object findings").len(), 9);

        // One-shot ScanView helpers (open_store_only) work without scans/index.json entry:
        assert_eq!(
            view.query_objects(ulid, &ObjectPageRequest::default())
                .expect("view query_objects")
                .total_matches,
            3
        );
        assert!(
            view.object_summary(ulid, 1)
                .expect("view object_summary")
                .is_some()
        );
        assert_eq!(
            view.object_findings(ulid, 1)
                .expect("view object_findings")
                .len(),
            9
        );

        let treemap = opened.query_treemap(None, 4, None);
        assert_ne!(treemap.nodes.len(), 0);
        let treemap_limited = opened.query_treemap_limited(None, 4, Some(1), None);
        assert!(treemap_limited.nodes.len() <= 1);

        let heatmap = opened.query_detector_format_heatmap(None);
        assert_ne!(heatmap.cells.len(), 0);

        let intersection =
            opened.query_detector_intersection(&[DetectorId(1), DetectorId(2)], None);
        assert_eq!(intersection.object_count, 2);
        let intersection_limited =
            opened.query_detector_intersection_with_limit(&[DetectorId(1), DetectorId(2)], None, 1);
        assert_eq!(intersection_limited.object_count, 2);
        assert_eq!(intersection_limited.sample_row_ids.len(), 1);

        let coocc = opened.query_cooccurrence_matrix(None, 10);
        assert_ne!(coocc.pairs.len(), 0);
    }

    #[test]
    fn distinct_severity_desc_tie_breaker_orders_by_detector_id_asc() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTF100000000000000001";
        let scans_dir = ws.paths().scans_dir();
        let root_dir = scans_dir.parent().expect("scans_dir parent");
        let store = ScanStore::create(
            root_dir,
            ScanStoreConfig {
                scan_ulid: Some(ulid.to_owned()),
                started_at_ns: 1_700_000_000_000_000_000,
                detector_manifest: detector_manifest(),
                targets: vec![String::from("/data")],
                ..ScanStoreConfig::default()
            },
            test_governor(),
        )
        .expect("create scan store");

        let shared_hmac = make_hmac(0x42);
        let uri = "file:///data/tie.txt";
        // Identical (severity=High, total_count=2, value_hmac=0x42) across detector_id 3, 1, 2.
        commit_object(
            &store,
            1,
            uri,
            "text",
            build_findings(
                1,
                uri,
                &[
                    (3, Severity::High, shared_hmac, "***3", 2),
                    (1, Severity::High, shared_hmac, "***1", 2),
                    (2, Severity::High, shared_hmac, "***2", 2),
                ],
            ),
        );
        store.publish_live_snapshot();
        store.finalize().expect("finalize");
        drop(store);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open scan");
        let resp = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::SeverityDesc,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query SeverityDesc");
        assert_eq!(resp.total_matched, 3);
        let det_ids: Vec<DetectorId> = resp.items.iter().map(|r| r.detector_id).collect();
        assert_eq!(det_ids, vec![DetectorId(1), DetectorId(2), DetectorId(3)]);
    }

    #[test]
    fn distinct_filters_detector_only_and_combined_excluding_same_severity() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTF200000000000000002";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open finalized scan");

        let h1 = make_hmac(0x01);
        let h2 = make_hmac(0x02);
        let h3 = make_hmac(0x03);
        let h4 = make_hmac(0x04);

        // Detector-only filter: detector_id=1 matches High (h1, h2, h4) and Medium (h3),
        // excluding detector_id=2 (h3) and detector_id=3 (h5).
        let det1_only = opened
            .query_distinct_values(&DistinctPageRequest {
                detector_id: Some(DetectorId(1)),
                severity: None,
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query detector_id=1 only");
        assert_eq!(det1_only.total_matched, 4);
        let det1_keys: Vec<(Hmac256, DetectorId)> = det1_only
            .items
            .iter()
            .map(|r| (r.value_hmac, r.detector_id))
            .collect();
        assert_eq!(
            det1_keys,
            vec![
                (h2, DetectorId(1)),
                (h1, DetectorId(1)),
                (h3, DetectorId(1)),
                (h4, DetectorId(1)),
            ]
        );

        // Combined filter: detector_id=1 + severity=Medium excludes (h5, det=3, Medium)
        // which shares the same severity, as well as det=1 High rows.
        let det1_medium = opened
            .query_distinct_values(&DistinctPageRequest {
                detector_id: Some(DetectorId(1)),
                severity: Some(Severity::Medium),
                sort: DistinctSort::OccurrencesDesc,
                offset: 0,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("query detector_id=1 + Medium");
        assert_eq!(det1_medium.total_matched, 1);
        assert_eq!(det1_medium.items.len(), 1);
        assert_eq!(det1_medium.items[0].value_hmac, h3);
        assert_eq!(det1_medium.items[0].detector_id, DetectorId(1));
        assert_eq!(det1_medium.items[0].severity, Severity::Medium);
    }

    #[test]
    fn one_shot_scan_view_queries_do_not_call_get_scan() {
        struct PanicOnGetScanRegistry<'a> {
            inner: &'a WorkspaceStore,
        }

        impl ScanRegistry for PanicOnGetScanRegistry<'_> {
            fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError> {
                ScanRegistry::scan_dir(self.inner, scan_ulid)
            }

            fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError> {
                ScanRegistry::list_scans(self.inner)
            }

            fn get_scan(&self, _scan_ulid: &str) -> Result<Option<ScanIndexEntry>, AppError> {
                panic!("one-shot ScanView query must not call ScanRegistry::get_scan()");
            }

            fn upsert_scan(&self, entry: ScanIndexEntry) -> Result<(), AppError> {
                ScanRegistry::upsert_scan(self.inner, entry)
            }

            fn remove_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
                ScanRegistry::remove_scan(self.inner, scan_ulid)
            }

            fn rebuild_scan_index(&self) -> Result<ScanIndex, AppError> {
                ScanRegistry::rebuild_scan_index(self.inner)
            }
        }

        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTF300000000000000003";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let guard_registry = PanicOnGetScanRegistry { inner: &ws };
        let view = ScanView::new(&guard_registry);

        let page = view
            .query_objects(ulid, &ObjectPageRequest::default())
            .expect("query_objects");
        assert_eq!(page.total_matches, 3);
        assert!(
            view.object_summary(ulid, 1)
                .expect("object_summary")
                .is_some()
        );
        assert_eq!(
            view.object_findings(ulid, 1)
                .expect("object_findings")
                .len(),
            9
        );
    }

    #[test]
    fn distinct_max_offset_and_usize_max_limit_clamping() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTF400000000000000004";
        let _store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);

        let view = ScanView::from_workspace_store(&ws);
        let opened = view.open_scan(ulid).expect("open finalized scan");

        // offset == MAX_DISTINCT_PAGE_OFFSET returns Ok with empty items and exact total_matched.
        let at_max_offset = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::OccurrencesDesc,
                offset: MAX_DISTINCT_PAGE_OFFSET,
                limit: 10,
                ..DistinctPageRequest::default()
            })
            .expect("offset == MAX_DISTINCT_PAGE_OFFSET must succeed");
        assert!(at_max_offset.finalized);
        assert_eq!(at_max_offset.total_matched, 6);
        assert_eq!(at_max_offset.items.len(), 0);

        // offset: 1, limit: usize::MAX clamps limit before checked_add (never overflows).
        let huge_limit = opened
            .query_distinct_values(&DistinctPageRequest {
                sort: DistinctSort::OccurrencesDesc,
                offset: 1,
                limit: usize::MAX,
                ..DistinctPageRequest::default()
            })
            .expect("offset=1, limit=usize::MAX must clamp cleanly");
        assert!(huge_limit.finalized);
        assert_eq!(huge_limit.total_matched, 6);
        assert_eq!(huge_limit.items.len(), 5);
    }

    #[test]
    fn distinct_page_request_deserializes_empty_json_with_defaults() {
        let parsed: DistinctPageRequest = serde_json::from_str("{}")
            .expect("empty JSON should deserialize with #[serde(default)]");
        assert_eq!(parsed, DistinctPageRequest::default());
    }

    #[test]
    fn delete_scan_rejects_active_locked_scan_without_mutating_index_or_disk() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTLOCK000000000000005";
        let live_store = create_test_scan(&ws, ulid, vec![String::from("/data")], false);
        let meta = live_store.meta();
        let scan_dir = live_store.scan_dir().to_path_buf();
        ws.upsert_scan(ScanIndexEntry {
            scan_ulid: meta.scan_ulid.clone(),
            status: meta.status,
            started_at_ns: meta.started_at_ns,
            finished_at_ns: meta.finished_at_ns,
            epoch: meta.epoch,
            targets: meta.targets.clone(),
            scan_profile: meta.scan_profile.clone(),
            read_plan: meta.read_plan,
            untrusted_packs_allowed: meta.untrusted_packs_allowed,
            untrusted_pack_ids: meta.untrusted_pack_ids.clone(),
            include_raw_values: meta.include_raw_values,
            display_name: None,
            retry_of_scan_ulid: None,
        })
        .expect("register active scan");

        let view = ScanView::from_workspace_store(&ws);
        let err = view
            .delete_scan(ulid)
            .expect_err("delete_scan must fail while scan.lock is held");
        assert!(
            matches!(
                err,
                AppError::Sink(ads_sink::SinkError::ScanAlreadyActive { ref scan_ulid })
                if scan_ulid == ulid
            ),
            "expected ScanAlreadyActive, got {err:?}"
        );

        // Both scans/index.json and scan directory on disk must remain untouched.
        assert!(ws.get_scan(ulid).expect("get_scan").is_some());
        assert!(scan_dir.join("meta.json").is_file());

        // After releasing the live store (and its exclusive lock), delete_scan succeeds.
        drop(live_store);
        assert!(view.delete_scan(ulid).expect("delete after release"));
        assert!(!scan_dir.exists());
        assert!(ws.get_scan(ulid).expect("get_scan after delete").is_none());
    }

    #[test]
    fn scan_overview_serde_round_trip_preserves_domain_fields() {
        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTOVERVIEW00000000001";
        let store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);
        drop(store);

        let view = ScanView::from_workspace_store(&ws);
        let overview = view.show_scan(ulid).expect("show_scan");

        let json = serde_json::to_string(&overview).expect("serialize ScanOverview");
        let parsed: ScanOverview = serde_json::from_str(&json).expect("deserialize ScanOverview");
        assert_eq!(parsed, overview);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn custom_scan_registry_load_allowlist_only_avoids_duplicate_and_unnecessary_calls() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct CustomAllowlistRegistry {
            inner: WorkspaceStore,
            allowlist: AllowlistConfig,
            fail_load: AtomicBool,
            load_calls: AtomicUsize,
        }

        impl ScanRegistry for CustomAllowlistRegistry {
            fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError> {
                ScanRegistry::scan_dir(&self.inner, scan_ulid)
            }

            fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError> {
                ScanRegistry::list_scans(&self.inner)
            }

            fn get_scan(&self, scan_ulid: &str) -> Result<Option<ScanIndexEntry>, AppError> {
                ScanRegistry::get_scan(&self.inner, scan_ulid)
            }

            fn upsert_scan(&self, entry: ScanIndexEntry) -> Result<(), AppError> {
                ScanRegistry::upsert_scan(&self.inner, entry)
            }

            fn remove_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
                ScanRegistry::remove_scan(&self.inner, scan_ulid)
            }

            fn rebuild_scan_index(&self) -> Result<ScanIndex, AppError> {
                ScanRegistry::rebuild_scan_index(&self.inner)
            }

            fn load_allowlist(&self) -> Result<AllowlistConfig, AppError> {
                self.load_calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_load.load(Ordering::SeqCst) {
                    return Err(AppError::InvalidInput(String::from(
                        "simulated allowlist load failure",
                    )));
                }
                Ok(self.allowlist.clone())
            }
        }

        let (_dir, ws) = init_workspace();
        let ulid = "01JTESTCUSTREG000000000001";
        let store = create_test_scan(&ws, ulid, vec![String::from("/data")], true);
        let key_id = store.meta().key_id;
        drop(store);

        let h1 = make_hmac(0x01);
        let allowlist = AllowlistConfig {
            ignored_values: vec![ads_config::AllowlistValueEntry {
                value_hmac_hex: ads_config::encode_hex_32(h1.as_bytes()),
                key_id_hex: ads_config::encode_hex_32(&key_id),
                detector_key: Some(String::from("test.det.1")),
                note: None,
                created_at_ns: 1,
            }],
            ..AllowlistConfig::default()
        };

        let reg = CustomAllowlistRegistry {
            inner: ws,
            allowlist,
            fail_load: AtomicBool::new(true),
            load_calls: AtomicUsize::new(0),
        };
        let view = ScanView::new(&reg);

        // 1. show_scan and query_distinct_values(ignore_allowlist=true) must NOT call load_allowlist.
        let _overview = view
            .show_scan(ulid)
            .expect("show_scan must not depend on load_allowlist");
        let bypassed = view
            .query_distinct_values(
                ulid,
                &DistinctPageRequest {
                    limit: 20,
                    ignore_allowlist: true,
                    ..DistinctPageRequest::default()
                },
            )
            .expect("ignore_allowlist=true must not call load_allowlist");
        assert_eq!(bypassed.total_matched, 6);
        assert_eq!(reg.load_calls.load(Ordering::SeqCst), 0);

        // 2. query_distinct_values(ignore_allowlist=false) calls load_allowlist EXACTLY once.
        reg.fail_load.store(false, Ordering::SeqCst);
        let filtered = view
            .query_distinct_values(
                ulid,
                &DistinctPageRequest {
                    limit: 20,
                    ignore_allowlist: false,
                    ..DistinctPageRequest::default()
                },
            )
            .expect("filtered distinct");
        assert_eq!(filtered.total_matched, 5);
        assert_eq!(reg.load_calls.load(Ordering::SeqCst), 1);

        // 3. open_scan falls back to custom load_allowlist for object_findings & query_distinct_values.
        let opened = view.open_scan(ulid).expect("open_scan");
        assert_eq!(reg.load_calls.load(Ordering::SeqCst), 2);
        let opened_distinct = opened
            .query_distinct_values(&DistinctPageRequest {
                limit: 20,
                ..DistinctPageRequest::default()
            })
            .expect("opened distinct");
        assert_eq!(opened_distinct.total_matched, 5);
        let obj1_findings = opened.object_findings(1).expect("obj1 findings");
        assert!(
            !obj1_findings.iter().any(|f| f.value_hmac == h1),
            "custom registry allowlist must suppress h1 in OpenedScan::object_findings"
        );
    }
}

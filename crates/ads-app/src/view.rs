//! Stage A/B read-only scan inspection and scan lifecycle management (`ScanView`).

use std::fs;

use ads_config::ScanIndexEntry;
use ads_sink::{DiscoveryStats, FindingRecord, ObjectScanSummary, ScanSummary};
use ads_store::{
    DiffOptions, FacetCounts, ObjectFilter, ObjectPageRequest, ObjectPageResponse, ObjectSort,
    ScanDiff, ScanMeta, ScanStore, diff_scans_with_options,
};
use ads_types::PluginFaultSummary;

use crate::error::AppError;
use crate::workspace::Workspace;

/// Complete Stage A overview of a persisted scan returned by [`ScanView::show_scan`].
#[derive(Debug, Clone, PartialEq)]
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
#[derive(Debug, Clone, Copy)]
pub struct ScanView<'a> {
    workspace: &'a Workspace,
}

impl<'a> ScanView<'a> {
    /// Creates a [`ScanView`] bound to `workspace`.
    #[must_use]
    pub const fn new(workspace: &'a Workspace) -> Self {
        Self { workspace }
    }

    /// Lists all scans registered in `scans/index.json` (auto-rebuilding if missing or corrupt).
    pub fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, AppError> {
        Ok(self.workspace.store().list_scans()?)
    }

    /// Returns a full Stage A overview (`ScanMeta`, `ScanSummary`, `DiscoveryStats`,
    /// `PluginFaultSummary`, and `FacetCounts`) for `scan_ulid`.
    pub fn show_scan(&self, scan_ulid: &str) -> Result<ScanOverview, AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        let summary = store.scan_summary();
        let discovery_stats = store.discovery_stats();
        let plugin_faults = store.plugin_faults();
        let facets = store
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
        let targets = self
            .workspace
            .store()
            .get_scan(scan_ulid)?
            .map(|entry| entry.targets)
            .unwrap_or_default();

        Ok(ScanOverview {
            meta,
            summary,
            discovery_stats,
            plugin_faults,
            facets,
            targets,
        })
    }

    /// Executes a Stage A faceted query against `scan_ulid`.
    pub fn query_objects(
        &self,
        scan_ulid: &str,
        request: &ObjectPageRequest,
    ) -> Result<ObjectPageResponse, AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        Ok(store.query_objects(request))
    }

    /// Returns the committed [`ObjectScanSummary`] for `object_id` in `scan_ulid`, if present.
    pub fn object_summary(
        &self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<Option<ObjectScanSummary>, AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        Ok(store.object_summary(object_id))
    }

    /// Reads all Stage B [`FindingRecord`] items for `object_id` in `scan_ulid`.
    pub fn object_findings(
        &self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<Vec<FindingRecord>, AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        Ok(store.read_object_findings(object_id)?)
    }

    /// Computes a path-level and streaming `value_hmac` diff between `base_ulid` and `head_ulid`.
    pub fn diff_scans(
        &self,
        base_ulid: &str,
        head_ulid: &str,
        options: DiffOptions,
    ) -> Result<ScanDiff, AppError> {
        let base_dir = self.workspace.scan_dir(base_ulid)?;
        let head_dir = self.workspace.scan_dir(head_ulid)?;
        let base_store = ScanStore::open_readonly(&base_dir)?;
        let head_store = ScanStore::open_readonly(&head_dir)?;
        Ok(diff_scans_with_options(&base_store, &head_store, &options)?)
    }

    /// Deletes a scan directory (`scans/<scan_ulid>/`) and removes its entry from `scans/index.json`.
    ///
    /// Returns `true` if either the index entry or the directory existed and was removed.
    pub fn delete_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
        let scan_dir = self.workspace.paths().scan_dir(scan_ulid)?;
        let removed_from_index = self.workspace.store().remove_scan(scan_ulid)?;
        let dir_existed = scan_dir.exists();
        if dir_existed {
            fs::remove_dir_all(&scan_dir)?;
        }
        Ok(removed_from_index || dir_existed)
    }
}

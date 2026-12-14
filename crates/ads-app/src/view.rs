//! Stage A/B read-only scan inspection and scan lifecycle management (`ScanView`, `ScanRegistry`).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use ads_config::{SCAN_SPEC_FILE_NAME, ScanIndex, ScanIndexEntry, ScanSpec, WorkspaceStore};
use ads_sink::{DiscoveryStats, FindingRecord, ObjectScanSummary, ScanLifecycleState, ScanSummary};
use ads_store::{
    DiffOptions, FacetCounts, ObjectFilter, ObjectPageRequest, ObjectPageResponse, ObjectSort,
    ScanDiff, ScanMeta, ScanStore, diff_scans_with_options,
};
use ads_types::PluginFaultSummary;

use crate::error::AppError;
use crate::session::labels_from_spec;
use crate::workspace::Workspace;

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
}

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

    /// Returns a full Stage A overview (`ScanMeta`, `ScanSummary`, `DiscoveryStats`,
    /// `PluginFaultSummary`, and `FacetCounts`) for `scan_ulid`.
    pub fn show_scan(&self, scan_ulid: &str) -> Result<ScanOverview, AppError> {
        let scan_dir = self.existing_scan_dir(scan_ulid)?;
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
        let scan_dir = self.existing_scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        Ok(store.query_objects(request))
    }

    /// Returns the committed [`ObjectScanSummary`] for `object_id` in `scan_ulid`, if present.
    pub fn object_summary(
        &self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<Option<ObjectScanSummary>, AppError> {
        let scan_dir = self.existing_scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        Ok(store.object_summary(object_id))
    }

    /// Reads all Stage B [`FindingRecord`] items for `object_id` in `scan_ulid`.
    pub fn object_findings(
        &self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<Vec<FindingRecord>, AppError> {
        let scan_dir = self.existing_scan_dir(scan_ulid)?;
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
        let base_dir = self.existing_scan_dir(base_ulid)?;
        let head_dir = self.existing_scan_dir(head_ulid)?;
        let base_store = ScanStore::open_readonly(&base_dir)?;
        let head_store = ScanStore::open_readonly(&head_dir)?;
        Ok(diff_scans_with_options(&base_store, &head_store, &options)?)
    }

    /// Deletes a scan directory (`scans/<scan_ulid>/`) and removes its entry from `scans/index.json`.
    ///
    /// Returns `true` if either the index entry or the directory existed and was removed.
    pub fn delete_scan(&self, scan_ulid: &str) -> Result<bool, AppError> {
        let scan_dir = self.registry.scan_dir(scan_ulid)?;
        let removed_from_index = self.registry.remove_scan(scan_ulid)?;
        let dir_existed = scan_dir.exists();
        if dir_existed {
            fs::remove_dir_all(&scan_dir)?;
        }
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

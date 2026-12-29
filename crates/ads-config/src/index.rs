//! `scans/index.json` registry with cross-process `fs4` locking, auto-rebuild, and orphan cleanup.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, SystemTime};

use ads_reveal::FileLockGuard;
use ads_sink::ScanLifecycleState;
use ads_types::{ReadPlan, sanitize_uri};
use fs4::fs_std::FileExt;
use serde::{Deserialize, Serialize};

use crate::allowlist::ALLOWLIST_TEMP_PREFIX;
use crate::atomic::{try_acquire_restricted_exclusive_lock, write_json_atomic};
use crate::error::ConfigError;
use crate::model::validate_optional_display_name;
use crate::paths::{WorkspacePaths, validate_safe_id};

const TRIAGE_TEMP_PREFIX: &str = ".tmp_triage_";
const TRIAGE_LOCK_FILE_NAME: &str = ".triage.lock";
const MASK_STAGE_ORPHAN_GRACE: Duration = Duration::from_secs(60);
const REVEAL_STAGE_ORPHAN_GRACE: Duration = Duration::from_secs(3600);
const REVEAL_STAGE_FILE_PREFIX: &str = "ads-reveal-stage-";
const REVEAL_SST_FILE_PREFIX: &str = "ads-reveal-sst-";

/// Current schema version for `scans/index.json`.
pub const SCAN_INDEX_SCHEMA_VERSION: u32 = 1;

/// Supported schema version for `scans/<ulid>/meta.json`.
pub const SCAN_META_SCHEMA_VERSION: u32 = 1;

/// Entry stored in `scans/index.json`, mirroring `scans/<scan_ulid>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanIndexEntry {
    /// Unique scan ULID identifier.
    pub scan_ulid: String,
    /// Scan start timestamp in nanoseconds since Unix epoch.
    pub started_at_ns: u64,
    /// Terminal scan completion timestamp in nanoseconds since Unix epoch, if finished.
    #[serde(default)]
    pub finished_at_ns: Option<u64>,
    /// Current lifecycle status of the scan.
    pub status: ScanLifecycleState,
    /// Active store epoch (`0` on creation, incremented on resume).
    pub epoch: u32,
    /// Scan profile identifier.
    pub scan_profile: String,
    /// Read strategy (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Whether untrusted packs were explicitly allowed for this scan.
    #[serde(default)]
    pub untrusted_packs_allowed: bool,
    /// Identifiers of untrusted packs loaded during this scan.
    #[serde(default)]
    pub untrusted_pack_ids: Vec<String>,
    /// Whether raw matched values were retained.
    pub include_raw_values: bool,
    /// Optional target paths/URIs recorded for this scan.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Optional human-readable display name for this scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Optional parent scan ULID if this scan was launched as a retry of an earlier scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of_scan_ulid: Option<String>,
}

/// Top-level scan registry persisted atomically in `scans/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanIndex {
    /// Index schema version (`SCAN_INDEX_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Deterministic list of scan entries (newest first).
    #[serde(default)]
    pub entries: Vec<ScanIndexEntry>,
}

impl Default for ScanIndex {
    fn default() -> Self {
        Self {
            schema_version: SCAN_INDEX_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }
}

/// Summary of files removed by [`crate::WorkspaceStore::cleanup_orphaned_temp_files`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanupReport {
    /// Count of orphaned `.tmp*` files deleted across config/packs/profiles/jobs/connections/secrets/scans directories,
    /// plus removed orphaned `tmp/mask-stage/run-*` directories.
    pub removed_temp_files: usize,
    /// Count of orphaned spill/merge files deleted inside `Completed` scan `runs/` directories.
    pub removed_run_files: usize,
}

/// Minimal view of `ads-store`'s `scans/<ulid>/meta.json` (parsed without depending on `ads-store`).
#[derive(Debug, Deserialize)]
struct ScanMetaSnapshot {
    schema_version: u32,
    scan_ulid: String,
    started_at_ns: u64,
    #[serde(default)]
    finished_at_ns: Option<u64>,
    status: ScanLifecycleState,
    epoch: u32,
    scan_profile: String,
    read_plan: ReadPlan,
    #[serde(default)]
    untrusted_packs_allowed: bool,
    #[serde(default)]
    untrusted_pack_ids: Vec<String>,
    include_raw_values: bool,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    retry_of_scan_ulid: Option<String>,
}

fn sanitize_targets(targets: &mut [String]) {
    for target in targets {
        if let Cow::Owned(sanitized) = sanitize_uri(target) {
            *target = sanitized;
        }
    }
}

impl ScanIndexEntry {
    /// Parses a [`ScanIndexEntry`] directly from a `scans/<ulid>/meta.json` file.
    pub fn from_meta_file(meta_path: &Path) -> Result<Self, ConfigError> {
        let bytes = fs::read(meta_path).map_err(|err| ConfigError::io(meta_path, err))?;
        let mut meta: ScanMetaSnapshot =
            serde_json::from_slice(&bytes).map_err(|err| ConfigError::JsonParse {
                path: Some(meta_path.to_path_buf()),
                message: err.to_string(),
            })?;
        if meta.schema_version != SCAN_META_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                path: Some(meta_path.to_path_buf()),
                expected: SCAN_META_SCHEMA_VERSION,
                actual: meta.schema_version,
            });
        }
        validate_safe_id(&meta.scan_ulid)?;
        if let Some(ref retry_ulid) = meta.retry_of_scan_ulid {
            validate_safe_id(retry_ulid)?;
        }
        validate_optional_display_name("scan.display_name", meta.display_name.as_deref())?;
        sanitize_targets(&mut meta.targets);
        Ok(Self {
            scan_ulid: meta.scan_ulid,
            started_at_ns: meta.started_at_ns,
            finished_at_ns: meta.finished_at_ns,
            status: meta.status,
            epoch: meta.epoch,
            scan_profile: meta.scan_profile,
            read_plan: meta.read_plan,
            untrusted_packs_allowed: meta.untrusted_packs_allowed,
            untrusted_pack_ids: meta.untrusted_pack_ids,
            include_raw_values: meta.include_raw_values,
            targets: meta.targets,
            display_name: meta.display_name,
            retry_of_scan_ulid: meta.retry_of_scan_ulid,
        })
    }
}

fn acquire_shared_lock(lock_path: &Path) -> Result<FileLockGuard, ConfigError> {
    FileLockGuard::acquire_shared(lock_path).map_err(|err| ConfigError::io(lock_path, err))
}

fn acquire_exclusive_lock(lock_path: &Path) -> Result<FileLockGuard, ConfigError> {
    FileLockGuard::acquire_exclusive(lock_path).map_err(|err| ConfigError::io(lock_path, err))
}

pub(crate) fn load_or_rebuild_index(paths: &WorkspacePaths) -> Result<ScanIndex, ConfigError> {
    let lock_path = paths.scan_index_lock_file();
    let index_path = paths.scan_index_file();

    {
        let _shared = acquire_shared_lock(&lock_path)?;
        if let Some(index) = read_valid_index(&index_path) {
            return Ok(index);
        }
    }

    // Release shared lock before acquiring exclusive lock to prevent cross-platform upgrade deadlocks.
    let _exclusive = acquire_exclusive_lock(&lock_path)?;
    if let Some(index) = read_valid_index(&index_path) {
        return Ok(index);
    }
    rebuild_index_unlocked(paths)
}

pub(crate) fn upsert_scan_entry(
    paths: &WorkspacePaths,
    mut entry: ScanIndexEntry,
) -> Result<(), ConfigError> {
    validate_safe_id(&entry.scan_ulid)?;
    if let Some(ref retry_ulid) = entry.retry_of_scan_ulid {
        validate_safe_id(retry_ulid)?;
    }
    validate_optional_display_name("scan.display_name", entry.display_name.as_deref())?;
    sanitize_targets(&mut entry.targets);
    let lock_path = paths.scan_index_lock_file();
    let index_path = paths.scan_index_file();
    let _exclusive = acquire_exclusive_lock(&lock_path)?;

    let mut index = match read_valid_index(&index_path) {
        Some(existing) => existing,
        None => collect_index_from_meta(paths)?,
    };

    if let Some(slot) = index
        .entries
        .iter_mut()
        .find(|existing| existing.scan_ulid == entry.scan_ulid)
    {
        *slot = entry;
    } else {
        index.entries.push(entry);
    }
    sort_entries(&mut index.entries);
    write_json_atomic(&index_path, &index)
}

pub(crate) fn remove_scan_entry(
    paths: &WorkspacePaths,
    scan_ulid: &str,
) -> Result<bool, ConfigError> {
    validate_safe_id(scan_ulid)?;
    let lock_path = paths.scan_index_lock_file();
    let index_path = paths.scan_index_file();
    let _exclusive = acquire_exclusive_lock(&lock_path)?;

    let mut index = match read_valid_index(&index_path) {
        Some(existing) => existing,
        None => collect_index_from_meta(paths)?,
    };

    let before = index.entries.len();
    index.entries.retain(|entry| entry.scan_ulid != scan_ulid);
    let removed = index.entries.len() < before;
    if removed || !index_path.is_file() {
        write_json_atomic(&index_path, &index)?;
    }
    Ok(removed)
}

pub(crate) fn rebuild_scan_index(paths: &WorkspacePaths) -> Result<ScanIndex, ConfigError> {
    let lock_path = paths.scan_index_lock_file();
    let _exclusive = acquire_exclusive_lock(&lock_path)?;
    rebuild_index_unlocked(paths)
}

pub(crate) fn cleanup_orphaned_temp_files(
    paths: &WorkspacePaths,
) -> Result<CleanupReport, ConfigError> {
    let mut report = CleanupReport::default();

    let config_dir = paths.config_dir().to_path_buf();
    report.removed_temp_files += remove_matching_files_in_dir(&config_dir, |name| {
        is_orphan_temp_filename(name) && !name.starts_with(ALLOWLIST_TEMP_PREFIX)
    })?;

    if dir_has_matching_file(&config_dir, |name| name.starts_with(ALLOWLIST_TEMP_PREFIX))?
        && let Some(_exclusive) =
            try_acquire_restricted_exclusive_lock(&paths.allowlist_lock_file())?
    {
        report.removed_temp_files += remove_matching_files_in_dir(&config_dir, |name| {
            name.starts_with(ALLOWLIST_TEMP_PREFIX)
        })?;
    }

    for dir in [
        paths.packs_dir(),
        paths.jobs_dir(),
        paths.connections_dir(),
        paths.plugins_config_dir(),
        paths.plugins_module_config_dir(),
        paths.plugins_modules_dir(),
    ] {
        report.removed_temp_files += remove_temp_files_in_dir(&dir)?;
    }

    let rules_dir = paths.rules_dir();
    match fs::symlink_metadata(&rules_dir) {
        Ok(meta) if meta.file_type().is_dir() => {
            let rules_lock = paths.rules_lock_file();
            if let Some(_exclusive) = FileLockGuard::try_acquire_exclusive(&rules_lock)
                .map_err(|err| ConfigError::io(&rules_lock, err))?
            {
                report.removed_temp_files += remove_temp_files_in_dir(&rules_dir)?;
                report.removed_temp_files += remove_temp_files_in_dir(&paths.profiles_dir())?;
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            report.removed_temp_files += remove_temp_files_in_dir(&paths.profiles_dir())?;
        }
        _ => {}
    }

    let secrets_dir = paths.secrets_dir();
    if is_real_dir(&secrets_dir) {
        let vault_lock = paths.secret_vault_lock_file();
        let _exclusive = FileLockGuard::acquire_exclusive_restricted(&vault_lock)
            .map_err(|err| ConfigError::io(&vault_lock, err))?;
        report.removed_temp_files += remove_temp_files_in_dir(&secrets_dir)?;
    }

    let registry_dir = paths.plugins_registry_dir();
    let registry_lock = paths.plugins_registry_lock_file();
    if is_real_dir(&registry_dir)
        && let Some(_exclusive) = FileLockGuard::try_acquire_exclusive(&registry_lock)
            .map_err(|err| ConfigError::io(&registry_lock, err))?
    {
        report.removed_temp_files += remove_temp_files_in_dir(&registry_dir)?;
        let tuf_dir = paths.plugins_registry_tuf_dir();
        if is_real_dir(&tuf_dir) {
            report.removed_temp_files += remove_temp_files_in_dir(&tuf_dir)?;
            report.removed_temp_files += cleanup_tuf_stage_dirs(&tuf_dir)?;
        }
    }

    let scans_dir = paths.scans_dir();
    if is_real_dir(&scans_dir) {
        let _exclusive = acquire_exclusive_lock(&paths.scan_index_lock_file())?;
        report.removed_temp_files += remove_temp_files_in_dir(&scans_dir)?;

        for entry in fs::read_dir(&scans_dir).map_err(|err| ConfigError::io(&scans_dir, err))? {
            let entry = entry.map_err(|err| ConfigError::io(&scans_dir, err))?;
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) || is_hidden_entry(&entry.file_name())
            {
                continue;
            }
            let entry_dir = entry.path();
            let meta_path = entry_dir.join("meta.json");
            let Ok(meta) = ScanIndexEntry::from_meta_file(&meta_path) else {
                continue;
            };
            if matches!(meta.status, ScanLifecycleState::Completed) {
                report.removed_temp_files += remove_matching_files_in_dir(&entry_dir, |name| {
                    is_orphan_temp_filename(name) && !name.starts_with(TRIAGE_TEMP_PREFIX)
                })?;
                if dir_has_matching_file(&entry_dir, |name| name.starts_with(TRIAGE_TEMP_PREFIX))? {
                    let Some(removed) =
                        cleanup_completed_scan_triage_temps(&entry_dir, &meta_path)?
                    else {
                        continue;
                    };
                    report.removed_temp_files += removed;
                }
                report.removed_run_files += cleanup_completed_runs_dir(&entry_dir.join("runs"))?;
            }
        }
    }

    report.removed_temp_files +=
        cleanup_mask_stage_dir(&paths.mask_stage_dir(), MASK_STAGE_ORPHAN_GRACE)?;
    report.removed_temp_files +=
        cleanup_reveal_stage_files(&paths.data_dir().join("tmp"), REVEAL_STAGE_ORPHAN_GRACE)?;

    Ok(report)
}

fn cleanup_reveal_stage_files(tmp_dir: &Path, grace: Duration) -> Result<usize, ConfigError> {
    if !is_real_dir(tmp_dir) {
        return Ok(0);
    }
    let entries = match fs::read_dir(tmp_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(ConfigError::io(tmp_dir, err)),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::io(tmp_dir, err))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(REVEAL_STAGE_FILE_PREFIX) && !name.starts_with(REVEAL_SST_FILE_PREFIX)
        {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(ConfigError::io(&path, err)),
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let is_within_grace = meta
            .modified()
            .ok()
            .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
            .is_none_or(|age| age < grace);
        if is_within_grace {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => removed += 1,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::NotFound | ErrorKind::PermissionDenied
                ) => {}
            Err(err) => return Err(ConfigError::io(&path, err)),
        }
    }
    Ok(removed)
}

fn cleanup_completed_scan_triage_temps(
    entry_dir: &Path,
    meta_path: &Path,
) -> Result<Option<usize>, ConfigError> {
    let scan_lock_path = entry_dir.join("scan.lock");
    let scan_lock_file = match OpenOptions::new().read(true).open(&scan_lock_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ConfigError::io(&scan_lock_path, err)),
    };
    let shared_acquired = match FileExt::try_lock_shared(&scan_lock_file) {
        Ok(true) => true,
        Ok(false) => false,
        Err(err) if err.kind() == ErrorKind::WouldBlock => false,
        Err(err) => return Err(ConfigError::io(&scan_lock_path, err)),
    };
    if !shared_acquired || !meta_path.is_file() {
        let _ = FileExt::unlock(&scan_lock_file);
        return Ok(None);
    }
    let triage_lock_path = entry_dir.join(TRIAGE_LOCK_FILE_NAME);
    let removed = match try_acquire_restricted_exclusive_lock(&triage_lock_path) {
        Ok(Some(_exclusive)) => {
            remove_matching_files_in_dir(entry_dir, |name| name.starts_with(TRIAGE_TEMP_PREFIX))?
        }
        Ok(None) => 0,
        Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            let _ = FileExt::unlock(&scan_lock_file);
            return Ok(None);
        }
        Err(err) => {
            let _ = FileExt::unlock(&scan_lock_file);
            return Err(err);
        }
    };
    let _ = FileExt::unlock(&scan_lock_file);
    Ok(Some(removed))
}

fn cleanup_mask_stage_dir(mask_stage_dir: &Path, grace: Duration) -> Result<usize, ConfigError> {
    if !is_real_dir(mask_stage_dir) {
        return Ok(0);
    }
    let entries = match fs::read_dir(mask_stage_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(ConfigError::io(mask_stage_dir, err)),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::io(mask_stage_dir, err))?;
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("run-") {
            continue;
        }
        let run_dir = entry.path();
        let lock_path = run_dir.join(".run.lock");
        match OpenOptions::new().read(true).write(true).open(&lock_path) {
            Ok(lock_file) => {
                let acquired = match FileExt::try_lock_exclusive(&lock_file) {
                    Ok(true) => true,
                    Ok(false) => false,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => false,
                    Err(err) => return Err(ConfigError::io(&lock_path, err)),
                };
                if !acquired {
                    continue;
                }
                let _ = FileExt::unlock(&lock_file);
                // Explicitly drop handle before remove_dir_all (required on Windows).
                drop(lock_file);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let is_within_grace = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .ok()
                    .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
                    .is_none_or(|age| age < grace);
                if is_within_grace {
                    continue;
                }
            }
            Err(err) => return Err(ConfigError::io(&lock_path, err)),
        }

        match fs::remove_dir_all(&run_dir) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(ConfigError::io(&run_dir, err)),
        }
    }
    Ok(removed)
}

fn read_valid_index(index_path: &Path) -> Option<ScanIndex> {
    let bytes = fs::read(index_path).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut index: ScanIndex = serde_json::from_slice(&bytes).ok()?;
    if index.schema_version != SCAN_INDEX_SCHEMA_VERSION {
        return None;
    }
    if !index.entries.iter().all(|e| {
        validate_safe_id(&e.scan_ulid).is_ok()
            && e.retry_of_scan_ulid
                .as_deref()
                .is_none_or(|id| validate_safe_id(id).is_ok())
            && validate_optional_display_name("scan.display_name", e.display_name.as_deref())
                .is_ok()
    }) {
        return None;
    }
    sort_entries(&mut index.entries);
    Some(index)
}

fn collect_index_from_meta(paths: &WorkspacePaths) -> Result<ScanIndex, ConfigError> {
    let scans_dir = paths.scans_dir();
    let mut by_ulid = BTreeMap::new();

    if is_real_dir(&scans_dir) {
        for entry in fs::read_dir(&scans_dir).map_err(|err| ConfigError::io(&scans_dir, err))? {
            let entry = entry.map_err(|err| ConfigError::io(&scans_dir, err))?;
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) || is_hidden_entry(&entry.file_name())
            {
                continue;
            }
            let meta_path = entry.path().join("meta.json");
            if let Ok(parsed) = ScanIndexEntry::from_meta_file(&meta_path) {
                if entry.file_name().to_str() != Some(parsed.scan_ulid.as_str()) {
                    continue;
                }
                by_ulid.insert(parsed.scan_ulid.clone(), parsed);
            }
        }
    }

    let mut entries: Vec<ScanIndexEntry> = by_ulid.into_values().collect();
    sort_entries(&mut entries);
    Ok(ScanIndex {
        schema_version: SCAN_INDEX_SCHEMA_VERSION,
        entries,
    })
}

fn rebuild_index_unlocked(paths: &WorkspacePaths) -> Result<ScanIndex, ConfigError> {
    let index = collect_index_from_meta(paths)?;
    write_json_atomic(&paths.scan_index_file(), &index)?;
    Ok(index)
}

fn sort_entries(entries: &mut [ScanIndexEntry]) {
    entries.sort_by(|a, b| {
        b.started_at_ns
            .cmp(&a.started_at_ns)
            .then_with(|| b.scan_ulid.cmp(&a.scan_ulid))
    });
}

fn is_hidden_entry(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|s| s.starts_with('.'))
}

fn cleanup_tuf_stage_dirs(tuf_dir: &Path) -> Result<usize, ConfigError> {
    if !is_real_dir(tuf_dir) {
        return Ok(0);
    }
    let entries = match fs::read_dir(tuf_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(ConfigError::io(tuf_dir, err)),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::io(tuf_dir, err))?;
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("stage-") {
            continue;
        }
        let stage_dir = entry.path();
        match fs::remove_dir_all(&stage_dir) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(ConfigError::io(&stage_dir, err)),
        }
    }
    Ok(removed)
}

fn is_orphan_temp_filename(name: &str) -> bool {
    name != ".index.lock"
        && name != ".wal.lock"
        && name != ".vault.lock"
        && name != ".registry.lock"
        && name != ".rules.lock"
        && name != ".allowlist.lock"
        && name != ".triage.lock"
        && name != "vault.enc"
        && (name.starts_with(".tmp")
            || Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp")))
}

fn dir_has_matching_file<F>(dir: &Path, predicate: F) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> bool,
{
    if !is_real_dir(dir) {
        return Ok(false);
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(ConfigError::io(dir, err)),
    };
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::io(dir, err))?;
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        if entry.file_name().to_str().is_some_and(&predicate) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

fn remove_temp_files_in_dir(dir: &Path) -> Result<usize, ConfigError> {
    remove_matching_files_in_dir(dir, is_orphan_temp_filename)
}

fn cleanup_completed_runs_dir(runs_dir: &Path) -> Result<usize, ConfigError> {
    if !is_real_dir(runs_dir) {
        return Ok(0);
    }
    let entries = match fs::read_dir(runs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(ConfigError::io(runs_dir, err)),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::io(runs_dir, err))?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_file() {
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(ConfigError::io(&path, err)),
            }
        } else if ft.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("distinct-recount-"))
        {
            match fs::remove_dir_all(&path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(ConfigError::io(&path, err)),
            }
        }
    }
    Ok(removed)
}

fn remove_matching_files_in_dir<F>(dir: &Path, should_remove: F) -> Result<usize, ConfigError>
where
    F: Fn(&str) -> bool,
{
    if !is_real_dir(dir) {
        return Ok(0);
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(ConfigError::io(dir, err)),
    };
    let mut removed = 0usize;
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::io(dir, err))?;
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if should_remove(&name) {
            let path = entry.path();
            match fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(ConfigError::io(&path, err)),
            }
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn cleanup_mask_stage_dir_removes_unlocked_run_without_lock_file_after_grace_window() {
        let temp = TempDir::new().expect("temp dir");
        let stage_dir = temp.path().join("tmp").join("mask-stage");
        let run_dir = stage_dir.join("run-expired-no-lock");
        fs::create_dir_all(&run_dir).expect("create run dir");
        fs::write(run_dir.join("staged.csv"), b"orphan").expect("write staged file");

        // Within 60s grace window -> preserved
        let kept = cleanup_mask_stage_dir(&stage_dir, Duration::from_secs(60))
            .expect("cleanup within grace");
        assert_eq!(kept, 0);
        assert!(run_dir.is_dir());

        // Past grace window (Duration::ZERO) -> removed
        let removed =
            cleanup_mask_stage_dir(&stage_dir, Duration::ZERO).expect("cleanup past grace");
        assert_eq!(removed, 1);
        assert!(!run_dir.exists());
    }

    #[test]
    fn cleanup_completed_runs_dir_removes_orphaned_distinct_recount_dirs() {
        let temp = TempDir::new().expect("temp dir");
        let runs_dir = temp.path().join("runs");
        let recount_dir = runs_dir.join("distinct-recount-crash123");
        let other_dir = runs_dir.join("keep-other");
        fs::create_dir_all(&recount_dir).expect("create recount dir");
        fs::create_dir_all(&other_dir).expect("create other dir");
        fs::write(recount_dir.join("p00.bin"), [0u8; 32]).expect("write partition");
        fs::write(runs_dir.join("p00_e0_0.run"), b"run").expect("write run file");

        let removed = cleanup_completed_runs_dir(&runs_dir).expect("cleanup runs");
        assert_eq!(removed, 2);
        assert!(!recount_dir.exists());
        assert!(!runs_dir.join("p00_e0_0.run").exists());
        assert!(other_dir.is_dir());
    }

    #[test]
    fn cleanup_orphaned_temp_files_skips_triage_temp_when_scan_lock_missing_or_held() {
        let temp = TempDir::new().expect("temp dir");
        let paths = WorkspacePaths::portable(temp.path());
        fs::create_dir_all(paths.scans_dir()).expect("create scans dir");

        let mk_completed_scan = |ulid: &str| {
            let dir = paths.scan_dir(ulid).expect("scan dir");
            fs::create_dir_all(&dir).expect("create scan dir");
            let meta = ScanIndexEntry {
                scan_ulid: ulid.to_owned(),
                started_at_ns: 1,
                finished_at_ns: Some(2),
                status: ScanLifecycleState::Completed,
                epoch: 0,
                scan_profile: String::from("default"),
                read_plan: ReadPlan::Full,
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                include_raw_values: false,
                targets: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            };
            let mut val = serde_json::to_value(&meta).unwrap();
            val.as_object_mut()
                .unwrap()
                .insert(String::from("schema_version"), serde_json::json!(1));
            fs::write(dir.join("meta.json"), serde_json::to_vec(&val).unwrap())
                .expect("write meta.json");
            fs::write(dir.join(".tmp_triage_orphan"), b"orphan").expect("write triage tmp");
            dir
        };

        // 1. Missing scan.lock -> must skip without creating .triage.lock
        let dir_no_lock = mk_completed_scan("01JCLEAN000000000000000001");
        // 2. Exclusively locked scan.lock (e.g. delete_scan in progress) -> must skip without creating .triage.lock
        let dir_held_lock = mk_completed_scan("01JCLEAN000000000000000002");
        let held_lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir_held_lock.join("scan.lock"))
            .expect("open scan.lock");
        FileExt::lock_exclusive(&held_lock_file).expect("lock_exclusive scan.lock");

        // 3. Present and unlocked scan.lock -> must clean up .tmp_triage_orphan
        let dir_unlocked = mk_completed_scan("01JCLEAN000000000000000003");
        fs::write(dir_unlocked.join("scan.lock"), b"").expect("create unlocked scan.lock");

        let report = cleanup_orphaned_temp_files(&paths).expect("cleanup");
        assert_eq!(report.removed_temp_files, 1);

        assert!(
            dir_no_lock.join(".tmp_triage_orphan").is_file(),
            "missing scan.lock must skip triage temp cleanup"
        );
        assert!(
            !dir_no_lock.join(TRIAGE_LOCK_FILE_NAME).exists(),
            "missing scan.lock must not create .triage.lock"
        );

        assert!(
            dir_held_lock.join(".tmp_triage_orphan").is_file(),
            "held scan.lock must skip triage temp cleanup"
        );
        assert!(
            !dir_held_lock.join(TRIAGE_LOCK_FILE_NAME).exists(),
            "held scan.lock must not create .triage.lock"
        );

        assert!(
            !dir_unlocked.join(".tmp_triage_orphan").exists(),
            "unlocked scan.lock must allow triage temp cleanup"
        );
        drop(held_lock_file);
    }

    #[test]
    fn cleanup_orphaned_temp_files_cleans_profiles_dir_without_rules_dir() {
        let temp = TempDir::new().expect("temp dir");
        let paths = WorkspacePaths::portable(temp.path());
        fs::create_dir_all(paths.profiles_dir()).expect("create profiles dir");
        assert!(
            !paths.rules_dir().exists(),
            "rules_dir must not exist on older M2/M3 workspace"
        );
        let orphan = paths.profiles_dir().join(".tmp_profile_orphan");
        fs::write(&orphan, b"orphan").expect("write profile orphan");

        let report = cleanup_orphaned_temp_files(&paths).expect("cleanup");
        assert_eq!(report.removed_temp_files, 1);
        assert!(!orphan.exists(), "profile orphan must be removed");
        assert!(
            !paths.rules_dir().exists(),
            "cleanup must not create rules_dir"
        );
    }

    #[test]
    fn cleanup_reveal_stage_files_respects_grace_and_ignores_symlinks() {
        let temp = TempDir::new().expect("temp dir");
        let tmp_dir = temp.path().join("tmp");
        fs::create_dir_all(&tmp_dir).expect("create tmp dir");

        let stage_file = tmp_dir.join("ads-reveal-stage-abc123");
        let sst_file = tmp_dir.join("ads-reveal-sst-def456");
        let unrelated_file = tmp_dir.join("other-file.tmp");
        fs::write(&stage_file, b"stage").expect("write stage");
        fs::write(&sst_file, b"sst").expect("write sst");
        fs::write(&unrelated_file, b"other").expect("write unrelated");

        #[cfg(unix)]
        let target_file = temp.path().join("outside-target");
        #[cfg(unix)]
        let symlink_path = tmp_dir.join("ads-reveal-stage-symlink");
        #[cfg(unix)]
        {
            fs::write(&target_file, b"keep-me").expect("write target");
            std::os::unix::fs::symlink(&target_file, &symlink_path).expect("create symlink");
        }

        // Within grace window (1 hour) -> preserved
        assert_eq!(REVEAL_STAGE_ORPHAN_GRACE, Duration::from_secs(3600));
        let kept =
            cleanup_reveal_stage_files(&tmp_dir, REVEAL_STAGE_ORPHAN_GRACE).expect("within grace");
        assert_eq!(kept, 0);
        assert!(stage_file.is_file());
        assert!(sst_file.is_file());

        // Past grace window -> stage & sst removed; unrelated & symlink preserved
        let removed = cleanup_reveal_stage_files(&tmp_dir, Duration::ZERO).expect("past grace");
        assert_eq!(removed, 2);
        assert!(!stage_file.exists());
        assert!(!sst_file.exists());
        assert!(unrelated_file.is_file());
        #[cfg(unix)]
        {
            assert!(
                fs::symlink_metadata(&symlink_path).is_ok(),
                "symlink must never be removed or followed"
            );
            assert!(target_file.is_file());
        }
    }
}

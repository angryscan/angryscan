//! High-level workspace store API for configs, trust anchors, profiles, jobs, and scan index.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ads_pack::TrustStore;
use ads_reveal::FileLockGuard;

use crate::allowlist::{
    ALLOWLIST_TEMP_PREFIX, AllowlistConfig, AllowlistValueEntry, MAX_ALLOWLIST_FILE_BYTES,
    MAX_ALLOWLIST_PATHS, MAX_ALLOWLIST_VALUES, canonicalize_hex_32, validate_allowlist_glob,
};
use crate::atomic::{
    read_file_nofollow_bounded, read_toml_file, write_atomic_bytes, write_toml_atomic,
    write_toml_atomic_restricted,
};
use crate::error::ConfigError;
use crate::index::{
    CleanupReport, ScanIndex, ScanIndexEntry, cleanup_orphaned_temp_files, load_or_rebuild_index,
    rebuild_scan_index, remove_scan_entry, upsert_scan_entry,
};
use crate::model::{
    ConnectionConfig, CustomRuleGroupConfig, JobConfig, MAX_RULE_GROUPS, ScanProfileConfig,
    TrustConfig, WorkspaceConfig, parse_connection_toml, validate_config,
    validate_connection_config_inner, validate_job_config, validate_profile_config,
    validate_trust_config,
};
use crate::packs::{
    LoadedPacks, PackDiscoveryOptions, build_trust_store, discover_and_load_packs,
    load_trust_config_or_default,
};
use crate::paths::{WorkspaceMode, WorkspacePaths, resolve_id_or_path, validate_safe_id};
use crate::plugins::{
    PluginRegistryConfig, PluginStateConfig, PluginTrustConfig, validate_plugin_registry_config,
    validate_plugin_state_config, validate_plugin_trust_config,
};
use crate::scan_spec::ScanSpec;

/// Database-free workspace manager for configs, trust, profiles, jobs, and `scans/index.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceStore {
    paths: WorkspacePaths,
}

impl WorkspaceStore {
    /// Creates a [`WorkspaceStore`] from resolved [`WorkspacePaths`].
    #[must_use]
    pub const fn new(paths: WorkspacePaths) -> Self {
        Self { paths }
    }

    /// Creates a [`WorkspaceStore`] from a [`WorkspaceMode`].
    #[must_use]
    pub const fn from_mode(mode: WorkspaceMode) -> Self {
        Self::new(WorkspacePaths::new(mode))
    }

    /// Creates a `Portable` [`WorkspaceStore`] rooted at `root`.
    #[must_use]
    pub fn portable(root: impl Into<PathBuf>) -> Self {
        Self::new(WorkspacePaths::portable(root))
    }

    /// Returns the resolved [`WorkspacePaths`].
    #[must_use]
    pub const fn paths(&self) -> &WorkspacePaths {
        &self.paths
    }

    /// Creates workspace directories (`keys/`, `packs/`, `profiles/`, `jobs/`, `connections/`, `secrets/`, `scans/`).
    pub fn init_dirs(&self) -> Result<(), ConfigError> {
        self.paths.init_dirs()
    }

    /// Loads `config.toml` or returns [`WorkspaceConfig::default`] when `config.toml` does not exist.
    pub fn load_or_default_config(&self) -> Result<WorkspaceConfig, ConfigError> {
        let path = self.paths.config_file();
        match read_toml_file::<WorkspaceConfig>(&path) {
            Ok(config) => {
                validate_config(&config).map_err(|err| err.with_path(&path))?;
                Ok(config)
            }
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Ok(WorkspaceConfig::default())
            }
            Err(err) => Err(err),
        }
    }

    /// Validates and atomically persists `config.toml`.
    pub fn save_config(&self, config: &WorkspaceConfig) -> Result<(), ConfigError> {
        validate_config(config)?;
        write_toml_atomic(&self.paths.config_file(), config)
    }

    /// Validates a [`WorkspaceConfig`] instance.
    pub fn validate_config(&self, config: &WorkspaceConfig) -> Result<(), ConfigError> {
        validate_config(config)
    }

    fn acquire_allowlist_lock(&self) -> Result<FileLockGuard, ConfigError> {
        let config_dir = self.paths.config_dir();
        fs::create_dir_all(config_dir).map_err(|err| ConfigError::io(config_dir, err))?;
        let lock_path = self.paths.allowlist_lock_file();
        let guard = FileLockGuard::acquire_exclusive_restricted(&lock_path)
            .map_err(|err| ConfigError::io(&lock_path, err))?;
        #[cfg(windows)]
        ads_reveal::set_restricted_file_dacl(&lock_path)
            .map_err(|err| ConfigError::io(&lock_path, std::io::Error::other(err.to_string())))?;
        Ok(guard)
    }

    fn load_allowlist_unlocked(&self) -> Result<AllowlistConfig, ConfigError> {
        let path = self.paths.allowlist_file();
        let bytes = match read_file_nofollow_bounded(&path, MAX_ALLOWLIST_FILE_BYTES) {
            Ok(bytes) => bytes,
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                return Ok(AllowlistConfig::default());
            }
            Err(err) => return Err(err),
        };
        let content = String::from_utf8(bytes).map_err(|err| ConfigError::InvalidConfig {
            reason: format!(
                "allowlist file '{}' is not valid UTF-8: {err}",
                path.display()
            ),
        })?;
        let mut allowlist: AllowlistConfig =
            toml::from_str(&content).map_err(|err| ConfigError::TomlParse {
                path: Some(path.clone()),
                message: err.to_string(),
            })?;
        allowlist
            .validate_and_normalize()
            .map_err(|err| err.with_path(&path))?;
        Ok(allowlist)
    }

    fn save_allowlist_normalized_unlocked(
        &self,
        normalized: &AllowlistConfig,
    ) -> Result<(), ConfigError> {
        let path = self.paths.allowlist_file();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!(
                            "allowlist file '{}' must not be a symbolic link",
                            path.display()
                        ),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!(
                            "allowlist path '{}' is not a regular file",
                            path.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(ConfigError::io(&path, err)),
        }
        write_toml_atomic_restricted(&path, ALLOWLIST_TEMP_PREFIX, normalized)
    }

    /// Loads `<config_dir>/allowlist.toml` with `O_NOFOLLOW` symlink rejection, returning
    /// [`AllowlistConfig::default`] if the file does not exist.
    pub fn load_allowlist(&self) -> Result<AllowlistConfig, ConfigError> {
        self.load_allowlist_unlocked()
    }

    /// Validates, canonicalizes, and atomically persists `<config_dir>/allowlist.toml` with
    /// `0o600`/owner-only DACL permissions under `<config_dir>/.allowlist.lock`.
    pub fn save_allowlist(&self, allowlist: &AllowlistConfig) -> Result<(), ConfigError> {
        let mut normalized = allowlist.clone();
        normalized.validate_and_normalize()?;
        let _exclusive = self.acquire_allowlist_lock()?;
        self.save_allowlist_normalized_unlocked(&normalized)
    }

    /// Adds or updates an [`AllowlistValueEntry`] by `(value_hmac_hex, key_id_hex, detector_key)`
    /// under `<config_dir>/.allowlist.lock`.
    ///
    /// Returns `Ok(true)` if a new entry was inserted or an existing entry changed, and
    /// `Ok(false)` if an identical entry was already present.
    pub fn add_allowlist_value(&self, mut entry: AllowlistValueEntry) -> Result<bool, ConfigError> {
        entry.validate_and_normalize()?;
        let _exclusive = self.acquire_allowlist_lock()?;
        let mut allowlist = self.load_allowlist_unlocked()?;

        if let Some(existing) = allowlist
            .ignored_values
            .iter_mut()
            .find(|e| e.identity_key() == entry.identity_key())
        {
            if *existing == entry {
                return Ok(false);
            }
            *existing = entry;
            self.save_allowlist_normalized_unlocked(&allowlist)?;
            return Ok(true);
        }

        if allowlist.ignored_values.len() >= MAX_ALLOWLIST_VALUES {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "cannot add allowlist value: workspace already has {} entries (max {MAX_ALLOWLIST_VALUES})",
                    allowlist.ignored_values.len()
                ),
            });
        }
        allowlist.ignored_values.push(entry);
        self.save_allowlist_normalized_unlocked(&allowlist)?;
        Ok(true)
    }

    /// Removes an allowlist value entry by canonicalized `(value_hmac_hex, key_id_hex, detector_key)`
    /// under `<config_dir>/.allowlist.lock`.
    ///
    /// Returns `Ok(true)` if an entry was removed or `Ok(false)` if no matching entry existed.
    pub fn remove_allowlist_value(
        &self,
        value_hmac_hex: &str,
        key_id_hex: &str,
        detector_key: Option<&str>,
    ) -> Result<bool, ConfigError> {
        let canon_hmac =
            canonicalize_hex_32(value_hmac_hex).map_err(|err| ConfigError::InvalidConfig {
                reason: format!("invalid allowlist value_hmac_hex: {err}"),
            })?;
        let canon_key_id =
            canonicalize_hex_32(key_id_hex).map_err(|err| ConfigError::InvalidConfig {
                reason: format!("invalid allowlist key_id_hex: {err}"),
            })?;
        let _exclusive = self.acquire_allowlist_lock()?;
        let mut allowlist = self.load_allowlist_unlocked()?;
        let before = allowlist.ignored_values.len();
        allowlist.ignored_values.retain(|e| {
            !(e.value_hmac_hex == canon_hmac
                && e.key_id_hex == canon_key_id
                && e.detector_key.as_deref() == detector_key)
        });
        if allowlist.ignored_values.len() == before {
            return Ok(false);
        }
        self.save_allowlist_normalized_unlocked(&allowlist)?;
        Ok(true)
    }

    /// Adds a validated path glob pattern to `ignored_paths` under `<config_dir>/.allowlist.lock`.
    ///
    /// Returns `Ok(true)` if added or `Ok(false)` if already present.
    pub fn add_allowlist_path(&self, glob: &str) -> Result<bool, ConfigError> {
        validate_allowlist_glob(glob)?;
        let _exclusive = self.acquire_allowlist_lock()?;
        let mut allowlist = self.load_allowlist_unlocked()?;
        if allowlist.ignored_paths.iter().any(|p| p == glob) {
            return Ok(false);
        }
        if allowlist.ignored_paths.len() >= MAX_ALLOWLIST_PATHS {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "cannot add allowlist path: workspace already has {} paths (max {MAX_ALLOWLIST_PATHS})",
                    allowlist.ignored_paths.len()
                ),
            });
        }
        allowlist.ignored_paths.push(glob.to_owned());
        self.save_allowlist_normalized_unlocked(&allowlist)?;
        Ok(true)
    }

    /// Removes a path glob pattern from `ignored_paths` under `<config_dir>/.allowlist.lock`.
    ///
    /// Returns `Ok(true)` if removed or `Ok(false)` if not present.
    pub fn remove_allowlist_path(&self, glob: &str) -> Result<bool, ConfigError> {
        validate_allowlist_glob(glob)?;
        let _exclusive = self.acquire_allowlist_lock()?;
        let mut allowlist = self.load_allowlist_unlocked()?;
        let before = allowlist.ignored_paths.len();
        allowlist.ignored_paths.retain(|p| p != glob);
        if allowlist.ignored_paths.len() == before {
            return Ok(false);
        }
        self.save_allowlist_normalized_unlocked(&allowlist)?;
        Ok(true)
    }

    /// Loads `packs/trust.toml` or returns [`TrustConfig::default`] when `packs/trust.toml` does not exist.
    pub fn load_or_default_trust(&self) -> Result<TrustConfig, ConfigError> {
        load_trust_config_or_default(&self.paths)
    }

    /// Validates and atomically persists `packs/trust.toml`.
    pub fn save_trust(&self, trust: &TrustConfig) -> Result<(), ConfigError> {
        validate_trust_config(trust)?;
        write_toml_atomic(&self.paths.trust_file(), trust)
    }

    /// Builds a [`TrustStore`] from `packs/trust.toml` (or default) and explicit `--pubkey` entries.
    pub fn build_trust_store(
        &self,
        explicit_pubkeys: &[String],
    ) -> Result<TrustStore, ConfigError> {
        let trust = self.load_or_default_trust()?;
        build_trust_store(&trust, explicit_pubkeys)
    }

    /// Discovers `.adspack` files using the workspace priority chain and verifies them against `trust.toml` + `--pubkey`.
    pub fn load_packs(&self, options: &PackDiscoveryOptions) -> Result<LoadedPacks, ConfigError> {
        discover_and_load_packs(&self.paths, options)
    }

    /// Loads a [`ScanProfileConfig`] by safe `<id>` (`<workspace>/profiles/<id>.toml`) or explicit file path.
    pub fn load_profile(&self, id_or_path: &str) -> Result<ScanProfileConfig, ConfigError> {
        let path = resolve_id_or_path(&self.paths.profiles_dir(), id_or_path)?;
        let profile: ScanProfileConfig = read_toml_file(&path)?;
        validate_profile_config(&profile, false).map_err(|err| err.with_path(&path))?;
        Ok(profile)
    }

    /// Validates and atomically persists `profiles/<profile.id>.toml` under `<rules_dir>/.rules.lock`.
    pub fn save_profile(&self, profile: &ScanProfileConfig) -> Result<(), ConfigError> {
        validate_profile_config(profile, true)?;
        let _exclusive = self.acquire_rules_lock()?;
        let path = self
            .paths
            .profiles_dir()
            .join(format!("{}.toml", profile.id));
        write_toml_atomic(&path, profile)
    }

    /// Lists all valid profiles in `<workspace>/profiles/*.toml`, sorted by `id`.
    pub fn list_profiles(&self) -> Result<Vec<ScanProfileConfig>, ConfigError> {
        let dir = self.paths.profiles_dir();
        let mut profiles = Vec::new();
        for path in list_toml_files(&dir)? {
            let profile: ScanProfileConfig = read_toml_file(&path)?;
            validate_profile_config(&profile, false).map_err(|err| err.with_path(&path))?;
            profiles.push(profile);
        }
        profiles.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(profiles)
    }

    /// Deletes `profiles/<id>.toml` under `<rules_dir>/.rules.lock`, returning `Ok(true)` if removed or `Ok(false)` if absent.
    pub fn delete_profile(&self, id: &str) -> Result<bool, ConfigError> {
        validate_safe_id(id)?;
        let _exclusive = self.acquire_rules_lock()?;
        let path = self.paths.profiles_dir().join(format!("{id}.toml"));
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ConfigError::io(&path, err)),
        }
    }

    fn acquire_rules_lock(&self) -> Result<FileLockGuard, ConfigError> {
        let rules_dir = self.paths.rules_dir();
        fs::create_dir_all(&rules_dir).map_err(|err| ConfigError::io(&rules_dir, err))?;
        let lock_path = self.paths.rules_lock_file();
        FileLockGuard::acquire_exclusive(&lock_path).map_err(|err| ConfigError::io(&lock_path, err))
    }

    /// Loads a [`CustomRuleGroupConfig`] from `rules/<id>.toml`, rejecting symlinks and ID mismatches.
    pub fn load_rule_group(&self, id: &str) -> Result<CustomRuleGroupConfig, ConfigError> {
        let path = self.paths.rule_group_file(id)?;
        let meta = fs::symlink_metadata(&path).map_err(|err| ConfigError::io(&path, err))?;
        if meta.file_type().is_symlink() {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "rule group file '{}' must not be a symbolic link",
                    path.display()
                ),
            });
        }
        if !meta.file_type().is_file() {
            return Err(ConfigError::InvalidConfig {
                reason: format!("rule group path '{}' is not a regular file", path.display()),
            });
        }
        let group: CustomRuleGroupConfig = read_toml_file(&path)?;
        group.validate().map_err(|err| err.with_path(&path))?;
        if group.id != id {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "rule group id '{}' in {} does not match requested id '{id}'",
                    group.id,
                    path.display()
                ),
            });
        }
        Ok(group)
    }

    /// Validates and atomically persists `rules/<group.id>.toml` under `<rules_dir>/.rules.lock`,
    /// enforcing the workspace limit of [`MAX_RULE_GROUPS`] when creating a new group.
    pub fn save_rule_group(&self, group: &CustomRuleGroupConfig) -> Result<(), ConfigError> {
        group.validate()?;
        let path = self.paths.rule_group_file(&group.id)?;
        let rules_dir = self.paths.rules_dir();
        let _exclusive = self.acquire_rules_lock()?;

        let exists = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!(
                            "rule group file '{}' must not be a symbolic link",
                            path.display()
                        ),
                    });
                }
                if !meta.file_type().is_file() {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!(
                            "rule group path '{}' is not a regular file",
                            path.display()
                        ),
                    });
                }
                true
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => return Err(ConfigError::io(&path, err)),
        };

        if !exists {
            let count = list_valid_rule_group_ids(&rules_dir)?.len();
            if count >= MAX_RULE_GROUPS {
                return Err(ConfigError::InvalidConfig {
                    reason: format!(
                        "cannot create rule group '{}': workspace already has {count} rule groups (max {MAX_RULE_GROUPS})",
                        group.id
                    ),
                });
            }
        }

        write_toml_atomic(&path, group)
    }

    /// Lists all custom rule group IDs in `<workspace>/rules/*.toml`, sorted deterministically.
    pub fn list_rule_groups(&self) -> Result<Vec<String>, ConfigError> {
        list_valid_rule_group_ids(&self.paths.rules_dir())
    }

    /// Deletes `rules/<id>.toml` under `<rules_dir>/.rules.lock`.
    ///
    /// Scans `profiles/*.toml` for references in `enabled_rule_groups`:
    /// - If `!detach` and any profiles reference `id`, returns [`ConfigError::RuleGroupInUse`]
    ///   without deleting the group file.
    /// - If `detach` is `true`, atomically removes `id` from each referencing profile first and
    ///   then deletes `rules/<id>.toml`, returning the sorted list of detached profile IDs.
    pub fn delete_rule_group(&self, id: &str, detach: bool) -> Result<Vec<String>, ConfigError> {
        let path = self.paths.rule_group_file(id)?;
        let rules_dir = self.paths.rules_dir();
        if !rules_dir.is_dir() {
            return Err(ConfigError::io(
                &path,
                std::io::Error::new(
                    ErrorKind::NotFound,
                    format!("rule group '{id}' does not exist"),
                ),
            ));
        }

        let _exclusive = self.acquire_rules_lock()?;

        let meta = fs::symlink_metadata(&path).map_err(|err| ConfigError::io(&path, err))?;
        if meta.file_type().is_symlink() {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "rule group file '{}' must not be a symbolic link",
                    path.display()
                ),
            });
        }
        if !meta.file_type().is_file() {
            return Err(ConfigError::InvalidConfig {
                reason: format!("rule group path '{}' is not a regular file", path.display()),
            });
        }

        let mut dependent_profiles = Vec::new();
        for profile_path in list_toml_files(&self.paths.profiles_dir())? {
            let profile: ScanProfileConfig = read_toml_file(&profile_path)?;
            validate_profile_config(&profile, false).map_err(|err| err.with_path(&profile_path))?;
            if profile.enabled_rule_groups.iter().any(|g| g == id) {
                dependent_profiles.push((profile_path, profile));
            }
        }
        dependent_profiles.sort_by(|(_, a), (_, b)| a.id.cmp(&b.id));

        if !dependent_profiles.is_empty() && !detach {
            let profile_ids = dependent_profiles.into_iter().map(|(_, p)| p.id).collect();
            return Err(ConfigError::RuleGroupInUse {
                group_id: id.to_owned(),
                profile_ids,
            });
        }

        let mut detached_ids = Vec::with_capacity(dependent_profiles.len());
        for (profile_path, mut profile) in dependent_profiles {
            profile.enabled_rule_groups.retain(|g| g != id);
            write_toml_atomic(&profile_path, &profile)?;
            detached_ids.push(profile.id);
        }

        fs::remove_file(&path).map_err(|err| ConfigError::io(&path, err))?;
        Ok(detached_ids)
    }

    /// Loads a [`JobConfig`] by safe `<id>` (`<workspace>/jobs/<id>.toml`) or explicit file path.
    pub fn load_job(&self, id_or_path: &str) -> Result<JobConfig, ConfigError> {
        let path = resolve_id_or_path(&self.paths.jobs_dir(), id_or_path)?;
        let job: JobConfig = read_toml_file(&path)?;
        validate_job_config(&job, false).map_err(|err| err.with_path(&path))?;
        Ok(job)
    }

    /// Validates and atomically persists `jobs/<job.id>.toml`.
    pub fn save_job(&self, job: &JobConfig) -> Result<(), ConfigError> {
        validate_job_config(job, true)?;
        let path = self.paths.jobs_dir().join(format!("{}.toml", job.id));
        write_toml_atomic(&path, job)
    }

    /// Lists all valid jobs in `<workspace>/jobs/*.toml`, sorted by `id`.
    pub fn list_jobs(&self) -> Result<Vec<JobConfig>, ConfigError> {
        let dir = self.paths.jobs_dir();
        let mut jobs = Vec::new();
        for path in list_toml_files(&dir)? {
            let job: JobConfig = read_toml_file(&path)?;
            validate_job_config(&job, false).map_err(|err| err.with_path(&path))?;
            jobs.push(job);
        }
        jobs.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(jobs)
    }

    /// Deletes `jobs/<id>.toml`, returning `Ok(true)` if removed or `Ok(false)` if absent.
    pub fn delete_job(&self, id: &str) -> Result<bool, ConfigError> {
        validate_safe_id(id)?;
        let path = self.paths.jobs_dir().join(format!("{id}.toml"));
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ConfigError::io(&path, err)),
        }
    }

    /// Loads a [`ConnectionConfig`] by safe `<id>` (`<workspace>/connections/<id>.toml`) or explicit file path.
    pub fn load_connection(&self, id_or_path: &str) -> Result<ConnectionConfig, ConfigError> {
        let path = resolve_id_or_path(&self.paths.connections_dir(), id_or_path)?;
        read_and_validate_connection(&path)
    }

    /// Validates and atomically persists `connections/<conn.id>.toml`.
    pub fn save_connection(&self, conn: &ConnectionConfig) -> Result<(), ConfigError> {
        validate_connection_config_inner(conn, true)?;
        let path = self
            .paths
            .connections_dir()
            .join(format!("{}.toml", conn.id));
        write_toml_atomic(&path, conn)
    }

    /// Lists all valid connections in `<workspace>/connections/*.toml`, sorted by `id`.
    pub fn list_connections(&self) -> Result<Vec<ConnectionConfig>, ConfigError> {
        let dir = self.paths.connections_dir();
        let mut connections = Vec::new();
        for path in list_toml_files(&dir)? {
            connections.push(read_and_validate_connection(&path)?);
        }
        connections.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(connections)
    }

    /// Deletes `connections/<id>.toml`, returning `Ok(true)` if removed or `Ok(false)` if absent.
    pub fn delete_connection(&self, id: &str) -> Result<bool, ConfigError> {
        validate_safe_id(id)?;
        let path = self.paths.connections_dir().join(format!("{id}.toml"));
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ConfigError::io(&path, err)),
        }
    }

    /// Lists all scans from `scans/index.json`, auto-rebuilding from `scans/*/meta.json` if missing or corrupt.
    pub fn list_scans(&self) -> Result<Vec<ScanIndexEntry>, ConfigError> {
        Ok(load_or_rebuild_index(&self.paths)?.entries)
    }

    /// Looks up a single scan by `scan_ulid` from `scans/index.json` (auto-rebuilding if needed).
    pub fn get_scan(&self, scan_ulid: &str) -> Result<Option<ScanIndexEntry>, ConfigError> {
        validate_safe_id(scan_ulid)?;
        let index = load_or_rebuild_index(&self.paths)?;
        Ok(index
            .entries
            .into_iter()
            .find(|entry| entry.scan_ulid == scan_ulid))
    }

    /// Registers a new scan entry in `scans/index.json` under an exclusive `fs4` file lock.
    pub fn register_scan(&self, entry: ScanIndexEntry) -> Result<(), ConfigError> {
        upsert_scan_entry(&self.paths, entry)
    }

    /// Inserts or updates a scan entry in `scans/index.json` under an exclusive `fs4` file lock.
    pub fn upsert_scan(&self, entry: ScanIndexEntry) -> Result<(), ConfigError> {
        upsert_scan_entry(&self.paths, entry)
    }

    /// Removes `scan_ulid` from `scans/index.json` under an exclusive `fs4` file lock.
    pub fn remove_scan(&self, scan_ulid: &str) -> Result<bool, ConfigError> {
        remove_scan_entry(&self.paths, scan_ulid)
    }

    /// Rebuilds `scans/index.json` from `scans/*/meta.json` under an exclusive `fs4` file lock.
    pub fn rebuild_scan_index(&self) -> Result<ScanIndex, ConfigError> {
        rebuild_scan_index(&self.paths)
    }

    /// Removes orphaned `.tmp*` files and `runs/` spill files inside `Completed` scans.
    pub fn cleanup_orphaned_temp_files(&self) -> Result<CleanupReport, ConfigError> {
        cleanup_orphaned_temp_files(&self.paths)
    }

    /// Validates `scan_ulid` and atomically writes `scans/<scan_ulid>/scan_spec.json`.
    pub fn save_scan_spec(&self, scan_ulid: &str, spec: &ScanSpec) -> Result<(), ConfigError> {
        let path = self.paths.scan_spec_file(scan_ulid)?;
        spec.write_atomic(&path)
    }

    /// Validates `scan_ulid` and loads `scans/<scan_ulid>/scan_spec.json`.
    pub fn load_scan_spec(&self, scan_ulid: &str) -> Result<ScanSpec, ConfigError> {
        let path = self.paths.scan_spec_file(scan_ulid)?;
        ScanSpec::read(&path)
    }

    /// Validates `scan_ulid` and loads `scans/<scan_ulid>/scan_spec.json`, returning `Ok(None)` if absent.
    pub fn try_load_scan_spec(&self, scan_ulid: &str) -> Result<Option<ScanSpec>, ConfigError> {
        let path = self.paths.scan_spec_file(scan_ulid)?;
        ScanSpec::try_read(&path)
    }

    /// Loads `plugins/trust.toml` or returns [`PluginTrustConfig::default`] when absent.
    ///
    /// Invalid TOML syntax, unknown fields, and invalid Ed25519 hex keys fail with
    /// [`ConfigError::InvalidConfig`].
    pub fn load_plugin_trust(&self) -> Result<PluginTrustConfig, ConfigError> {
        let path = self.paths.plugins_trust_path();
        match read_toml_file::<PluginTrustConfig>(&path) {
            Ok(trust) => {
                validate_plugin_trust_config(&trust).map_err(|err| err.with_path(&path))?;
                Ok(trust)
            }
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Ok(PluginTrustConfig::default())
            }
            Err(ConfigError::TomlParse { message, .. }) => Err(ConfigError::InvalidConfig {
                reason: format!("invalid {}: {message}", path.display()),
            }),
            Err(err) => Err(err),
        }
    }

    /// Validates and atomically persists `plugins/trust.toml`.
    pub fn save_plugin_trust(&self, trust: &PluginTrustConfig) -> Result<(), ConfigError> {
        validate_plugin_trust_config(trust)?;
        write_toml_atomic(&self.paths.plugins_trust_path(), trust)
    }

    /// Loads `plugins/state.toml` or returns [`PluginStateConfig::default`] when absent.
    ///
    /// Invalid TOML syntax, unknown fields, and invalid isolation/tier enum values fail with
    /// [`ConfigError::InvalidConfig`].
    pub fn load_plugin_state(&self) -> Result<PluginStateConfig, ConfigError> {
        let path = self.paths.plugins_state_path();
        match read_toml_file::<PluginStateConfig>(&path) {
            Ok(state) => {
                validate_plugin_state_config(&state).map_err(|err| err.with_path(&path))?;
                Ok(state)
            }
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Ok(PluginStateConfig::default())
            }
            Err(ConfigError::TomlParse { message, .. }) => Err(ConfigError::InvalidConfig {
                reason: format!("invalid {}: {message}", path.display()),
            }),
            Err(err) => Err(err),
        }
    }

    /// Validates and atomically persists `plugins/state.toml`.
    pub fn save_plugin_state(&self, state: &PluginStateConfig) -> Result<(), ConfigError> {
        validate_plugin_state_config(state)?;
        write_toml_atomic(&self.paths.plugins_state_path(), state)
    }

    /// Loads `plugins/registry.toml` or returns [`PluginRegistryConfig::default`] when absent.
    pub fn load_plugin_registry_config(&self) -> Result<PluginRegistryConfig, ConfigError> {
        let path = self.paths.plugins_registry_config_path();
        match read_toml_file::<PluginRegistryConfig>(&path) {
            Ok(cfg) => {
                validate_plugin_registry_config(&cfg).map_err(|err| err.with_path(&path))?;
                Ok(cfg)
            }
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Ok(PluginRegistryConfig::default())
            }
            Err(ConfigError::TomlParse { message, .. }) => Err(ConfigError::InvalidConfig {
                reason: format!("invalid {}: {message}", path.display()),
            }),
            Err(err) => Err(err),
        }
    }

    /// Validates and atomically persists `plugins/registry.toml`.
    pub fn save_plugin_registry_config(
        &self,
        cfg: &PluginRegistryConfig,
    ) -> Result<(), ConfigError> {
        validate_plugin_registry_config(cfg)?;
        write_toml_atomic(&self.paths.plugins_registry_config_path(), cfg)
    }

    /// Loads raw TOML text for `plugins/config/<id>.toml`, returning `Ok(None)` when absent.
    pub fn load_plugin_config_raw(&self, id: &str) -> Result<Option<String>, ConfigError> {
        let path = self.paths.plugin_config_path(id)?;
        match fs::read_to_string(&path) {
            Ok(content) => Ok(Some(content)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ConfigError::io(&path, err)),
        }
    }

    /// Validates `id` and TOML syntax, then atomically persists raw TOML text to
    /// `plugins/config/<id>.toml`.
    pub fn save_plugin_config_raw(&self, id: &str, toml_content: &str) -> Result<(), ConfigError> {
        let path = self.paths.plugin_config_path(id)?;
        toml::from_str::<toml::Table>(toml_content).map_err(|err| ConfigError::InvalidConfig {
            reason: format!("invalid TOML for plugin '{id}': {err}"),
        })?;
        write_atomic_bytes(&path, toml_content.as_bytes())
    }
}

fn read_and_validate_connection(path: &Path) -> Result<ConnectionConfig, ConfigError> {
    let content = fs::read_to_string(path).map_err(|err| ConfigError::io(path, err))?;
    let conn = parse_connection_toml(&content, Some(path))?;
    validate_connection_config_inner(&conn, false).map_err(|err| err.with_path(path))?;
    Ok(conn)
}

fn list_valid_rule_group_ids(dir: &Path) -> Result<Vec<String>, ConfigError> {
    let mut ids = Vec::new();
    for path in list_toml_files(dir)? {
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_safe_id(stem).is_ok() {
            ids.push(stem.to_owned());
        }
    }
    ids.sort();
    Ok(ids)
}

fn list_toml_files(dir: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| ConfigError::io(dir, err))? {
        let entry = entry.map_err(|err| ConfigError::io(dir, err))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

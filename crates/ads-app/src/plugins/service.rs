//! Keyless `PluginService` managing `plugins/trust.toml`, `plugins/state.toml`,
//! `plugins/modules/`, and `plugins/config/<id>.toml` directly over `WorkspaceStore`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ads_config::{
    ConfigError, ConnectionConfig, IsolationOverride, JobConfig, PluginStateConfig, ScanIndex,
    ScanSpec, ScanSpecSource, SecretRef, WorkspaceStore, expand_tilde,
    validate_plugin_registry_config, validate_safe_id,
};
use ads_pack::{builtin_pubkeys, parse_pubkey_hex};
use ads_plugin::tuf::{
    MAX_ROOT_BYTES, TargetsMetadata, TufError, TufModuleDescriptor, verify_bootstrap_root,
};
use ads_plugin::{
    BundleError, BundleStreamLimits, ExecutionPolicy, NativeTrustOrigin, PluginAbi, PluginError,
    PluginIsolation, PluginKind, PluginLocales, PluginManifest, RegistryTrustStore,
    UiFieldDescriptor, install_adsbundle_to_modules_dir, select_execution_mode_with_policy,
    verify_adsbundle_file_streaming,
};
use ads_plugin_runtime::current_native_target_triple;
use ads_sink::ScanLifecycleState;
use ads_store::ScanMeta;
use semver::Version;
use serde::Serialize;
use serde_json::{Map, Value};
use tempfile::TempDir;

use crate::connections::zeroize_json_value;
use crate::error::AppError;
use crate::sanitize::sanitize_error_or_detail_text;

use super::{
    BundleInstallReport, BundleVerificationReport, InstalledPluginInfo, MAX_PLUGIN_META_BYTES,
    PluginTrustSummary, RegistryCatalogModule, RegistryInitReport, RegistryInstallReport,
    RegistryUpdateReport, TufMetadataStore, WASM_TARGET_TRIPLE,
    build_registry_trust_store_from_config, execution_mode_label, host_core_version,
    load_module_config_value, load_optional_config_schema_in_dir, load_optional_manifest_in_dir,
    load_verified_config_schema, load_verified_config_schema_from_companions,
    load_verified_manifest, load_verified_manifest_from_parts, lookup_json_dot_path,
    map_isolation_override, parse_pubkey_arg, read_bounded_regular_text,
    resolve_registry_candidates, summarize_registry_module, trust_origin_label,
    try_registry_candidates, validate_plugin_config_against_schema,
    verify_installed_module_auto_target, verify_installed_module_auto_target_lazy,
};

/// Hard byte cap (`4 MiB`) enforced when reading workspace metadata files in
/// [`PluginService::dependents`].
const MAX_DEPENDENTS_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Report of workspace resources (connections, jobs, and active/paused scans) referencing a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct PluginDependentsReport {
    /// Sorted identifiers of `connections/*.toml` profiles referencing this plugin.
    pub connection_ids: Vec<String>,
    /// Sorted identifiers of `jobs/*.toml` templates referencing affected connections or this exporter.
    pub job_ids: Vec<String>,
    /// Sorted ULIDs of active or paused scans referencing this plugin (connector, analyzer, or engine).
    pub active_or_paused_scan_ulids: Vec<String>,
    /// Sanitized diagnostic messages for skipped/corrupt/oversized/symlinked files (zero secrets).
    pub diagnostics: Vec<String>,
}

/// Complete localized UI form specification for an installed plugin, including
/// sanitized current configuration and any detected plaintext secret field paths.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PluginUiFormSpec {
    /// Canonical plugin module identifier.
    pub plugin_id: String,
    /// Semantic version string from `manifest.toml` or `bundle-index.json`.
    pub version: String,
    /// Plugin kind (`validator`, `analyzer`, `engine`, `extractor`, `connector`, `exporter`).
    pub kind: PluginKind,
    /// Localized display name (from `plugin-name` FTL message, falling back to `plugin_id`).
    pub display_name: String,
    /// Optional localized description (`plugin-description` FTL message, falling back to `manifest.description`).
    pub description: Option<String>,
    /// Localized UI field descriptors extracted from `config.schema.json`.
    pub fields: Vec<UiFieldDescriptor>,
    /// Sanitized current configuration (always `{}` for `PluginKind::Connector`;
    /// plaintext secret fields are removed rather than replaced with `[REDACTED]`).
    pub current_config: Value,
    /// Sorted, deduplicated dot-paths of schema-marked secret fields whose stored values
    /// were not valid `SecretRef` strings and were therefore stripped from `current_config`.
    pub plaintext_secret_fields: Vec<String>,
}

/// Service for managing workspace plugins (`plugins/trust.toml`, `plugins/state.toml`,
/// `plugins/modules/`, `plugins/config/<id>.toml`) directly over [`WorkspaceStore`]
/// without unlocking the master key or loading `.adspack` files.
#[derive(Debug, Clone, Copy)]
pub struct PluginService<'a> {
    store: &'a WorkspaceStore,
}

impl<'a> PluginService<'a> {
    /// Creates a [`PluginService`] bound directly to `store`.
    #[must_use]
    pub const fn new(store: &'a WorkspaceStore) -> Self {
        Self { store }
    }

    /// Returns the underlying [`WorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &'a WorkspaceStore {
        self.store
    }

    /// Builds a [`RegistryTrustStore`] from `plugins/trust.toml`, optional built-in keys,
    /// and any one-off `extra_pubkeys` (64-hex strings or file paths).
    pub fn build_registry_trust_store(
        &self,
        extra_pubkeys: &[String],
    ) -> Result<RegistryTrustStore, AppError> {
        let trust = self.store.load_plugin_trust()?;
        build_registry_trust_store_from_config(&trust, extra_pubkeys)
    }

    /// Lists configured plugin trust anchors (`plugins/trust.toml` + compile-time keys).
    pub fn trust_list(&self) -> Result<PluginTrustSummary, AppError> {
        let trust = self.store.load_plugin_trust()?;
        let builtin = builtin_pubkeys().iter().map(hex::encode).collect();
        Ok(PluginTrustSummary {
            use_builtin_keys: trust.use_builtin_keys,
            builtin_pubkeys: builtin,
            trusted_pubkeys: trust.trusted_pubkeys,
        })
    }

    /// Parses one or more 32-byte Ed25519 public keys from a 64-hex string or file path and
    /// atomically adds them to `plugins/trust.toml`.
    pub fn trust_add(&self, hex_or_file: &str) -> Result<Vec<String>, AppError> {
        let parsed_keys = parse_pubkey_arg(hex_or_file)?;
        let mut trust = self.store.load_plugin_trust()?;
        let mut added = Vec::new();
        for pk in parsed_keys {
            let normalized = hex::encode(pk);
            if !trust
                .trusted_pubkeys
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&normalized))
            {
                trust.trusted_pubkeys.push(normalized.clone());
                added.push(normalized);
            }
        }
        self.store.save_plugin_trust(&trust)?;
        Ok(added)
    }

    /// Removes a 64-hex Ed25519 public key from `plugins/trust.toml`, returning `Ok(true)` if removed.
    pub fn trust_remove(&self, hex_key: &str) -> Result<bool, AppError> {
        let pk = parse_pubkey_hex(hex_key.trim()).map_err(|err| {
            AppError::Config(ConfigError::InvalidConfig {
                reason: format!("invalid Ed25519 public key: {err}"),
            })
        })?;
        let canonical = hex::encode(pk);
        let mut trust = self.store.load_plugin_trust()?;
        let before = trust.trusted_pubkeys.len();
        trust
            .trusted_pubkeys
            .retain(|existing| !existing.eq_ignore_ascii_case(&canonical));
        let removed = trust.trusted_pubkeys.len() < before;
        if removed {
            self.store.save_plugin_trust(&trust)?;
        }
        Ok(removed)
    }

    /// Verifies an `.adsbundle` archive in O(1)-RAM streaming mode against `plugins/trust.toml`
    /// plus optional `extra_pubkeys`.
    ///
    /// When `trust_extra == true`, `extra_pubkeys` are persisted to `plugins/trust.toml`
    /// **strictly after** bundle verification succeeds.
    pub fn verify_bundle(
        &self,
        bundle_path: &Path,
        extra_pubkeys: &[String],
        trust_extra: bool,
    ) -> Result<BundleVerificationReport, AppError> {
        let trust_store = self.build_registry_trust_store(extra_pubkeys)?;
        let staging = TempDir::new()?;
        let installed = verify_adsbundle_file_streaming(
            bundle_path,
            staging.path(),
            &trust_store,
            &BundleStreamLimits::default(),
        )?;

        let trusted_keys_added = if trust_extra {
            self.persist_extra_pubkeys(extra_pubkeys)?
        } else {
            Vec::new()
        };

        Ok(BundleVerificationReport {
            schema_version: installed.index.schema_version,
            generated_at: installed.index.generated_at,
            trust_origin: trust_origin_label(installed.trust_origin).to_owned(),
            modules: installed
                .index
                .modules
                .iter()
                .map(summarize_registry_module)
                .collect(),
            trusted_keys_added,
        })
    }

    /// Verifies and atomically installs an `.adsbundle` into `plugins/modules/<id>/`.
    ///
    /// When `trust_extra == true`, `extra_pubkeys` are persisted to `plugins/trust.toml`
    /// **strictly after** installation succeeds.
    pub fn install_bundle(
        &self,
        bundle_path: &Path,
        extra_pubkeys: &[String],
        trust_extra: bool,
    ) -> Result<BundleInstallReport, AppError> {
        let trust_store = self.build_registry_trust_store(extra_pubkeys)?;
        let modules_dir = self.store.paths().plugins_modules_dir();
        let installed = install_adsbundle_to_modules_dir(
            bundle_path,
            &modules_dir,
            &trust_store,
            &BundleStreamLimits::default(),
        )?;

        let trusted_keys_added = if trust_extra {
            self.persist_extra_pubkeys(extra_pubkeys)?
        } else {
            Vec::new()
        };

        Ok(BundleInstallReport {
            schema_version: installed.index.schema_version,
            generated_at: installed.index.generated_at,
            trust_origin: trust_origin_label(installed.trust_origin).to_owned(),
            installed_modules: installed
                .index
                .modules
                .iter()
                .map(summarize_registry_module)
                .collect(),
            trusted_keys_added,
        })
    }

    /// Lists all installed plugin modules under `plugins/modules/`, sorted by `id`.
    pub fn list(&self) -> Result<Vec<InstalledPluginInfo>, AppError> {
        let modules_dir = self.store.paths().plugins_modules_dir();
        if !modules_dir.is_dir() {
            return Ok(Vec::new());
        }
        let state = self.store.load_plugin_state()?;
        let trust_store = self.build_registry_trust_store(&[])?;

        let mut ids = Vec::new();
        for entry in fs::read_dir(&modules_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            ids.push(name);
        }
        ids.sort();

        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.inspect_module(&id, &state, &trust_store));
        }
        Ok(out)
    }

    /// Returns detailed metadata and verification diagnostics for an installed plugin module.
    pub fn info(&self, id: &str) -> Result<InstalledPluginInfo, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }
        let state = self.store.load_plugin_state()?;
        let trust_store = self.build_registry_trust_store(&[])?;
        Ok(self.inspect_module(id, &state, &trust_store))
    }

    /// Enables an installed plugin in `plugins/state.toml` after verifying its signature/digests
    /// and isolation policy (rejecting untrusted signatures and `Untrusted` -> `in-process` downgrades).
    pub fn enable(&self, id: &str) -> Result<bool, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }
        let mut state = self.store.load_plugin_state()?;
        let trust_store = self.build_registry_trust_store(&[])?;
        let override_iso = state.isolation_overrides.get(id).copied();

        let verified = match verify_installed_module_auto_target(&module_dir, id, &trust_store) {
            Ok(v) => v,
            Err(BundleError::InvalidRegistrySignature)
                if override_iso == Some(IsolationOverride::InProcess) =>
            {
                return Err(AppError::Plugin(PluginError::IsolationPolicyViolation(
                    format!(
                        "untrusted native plugin '{id}' cannot be downgraded to in-process execution"
                    ),
                )));
            }
            Err(err) => return Err(AppError::Bundle(err)),
        };

        let core_version = host_core_version()?;
        if !verified.module.requires_core.matches(&core_version) {
            return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
                required: verified.module.requires_core.to_string(),
                host: core_version.to_string(),
            }));
        }

        let manifest_iso =
            load_verified_manifest(&verified)?.map_or(PluginIsolation::Auto, |m| m.isolation);
        let policy =
            ExecutionPolicy::with_override(manifest_iso, override_iso.map(map_isolation_override));
        let _ =
            select_execution_mode_with_policy(verified.module.abi, verified.trust_origin, policy)?;

        if state.enabled.iter().any(|existing| existing == id) {
            return Ok(false);
        }
        state.enabled.push(id.to_owned());
        state.enabled.sort();
        state.enabled.dedup();
        self.store.save_plugin_state(&state)?;
        Ok(true)
    }

    /// Disables a plugin in `plugins/state.toml`, returning `Ok(true)` if it was previously enabled.
    pub fn disable(&self, id: &str) -> Result<bool, AppError> {
        validate_safe_id(id)?;
        let mut state = self.store.load_plugin_state()?;
        let before = state.enabled.len();
        state.enabled.retain(|existing| existing != id);
        let removed = state.enabled.len() < before;
        if removed {
            self.store.save_plugin_state(&state)?;
        }
        Ok(removed)
    }

    /// Uninstalls a plugin module from `plugins/modules/<id>`, cleans its entries from
    /// `plugins/state.toml`, and optionally deletes `plugins/config/<id>.toml` when
    /// `purge_config == true`.
    ///
    /// Returns `Ok(true)` if `plugins/modules/<id>` existed and was removed, or `Ok(false)`
    /// when the module directory was already absent (still cleaning any stale state/config).
    /// Refuses symlinked module or config paths.
    pub fn uninstall(&self, id: &str, purge_config: bool) -> Result<bool, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        let module_exists = match fs::symlink_metadata(&module_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AppError::InvalidInput(format!(
                        "refusing to uninstall symlinked plugin module '{id}'"
                    )));
                }
                if !meta.is_dir() {
                    return Err(AppError::InvalidInput(format!(
                        "plugin module path '{id}' is not a directory"
                    )));
                }
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(AppError::Io(err)),
        };

        let config_path = if purge_config {
            let path = self.store.paths().plugin_config_path(id)?;
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(AppError::InvalidInput(format!(
                            "refusing to remove symlinked plugin config for '{id}'"
                        )));
                    }
                    Some(path)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(AppError::Io(err)),
            }
        } else {
            None
        };

        // Clean plugins/state.toml before removing files so an interrupted uninstall never
        // leaves an enabled/overridden dangling reference.
        let mut state = self.store.load_plugin_state()?;
        let enabled_before = state.enabled.len();
        state.enabled.retain(|existing| existing != id);
        let disabled_before = state.disabled_extractors.len();
        state.disabled_extractors.retain(|existing| existing != id);
        let removed_iso = state.isolation_overrides.remove(id).is_some();
        let removed_tier = state.extractor_tier_overrides.remove(id).is_some();
        if state.enabled.len() < enabled_before
            || state.disabled_extractors.len() < disabled_before
            || removed_iso
            || removed_tier
        {
            self.store.save_plugin_state(&state)?;
        }

        if module_exists {
            fs::remove_dir_all(&module_dir)?;
        }

        if let Some(path) = config_path {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(AppError::Io(err)),
            }
        }

        Ok(module_exists)
    }

    /// Scans workspace `connections/*.toml`, `jobs/*.toml`, and active/paused scans
    /// (`scans/index.json`, `scans/<ulid>/meta.json`, `scans/<ulid>/scan_spec.json`) to find
    /// all resources referencing `plugin_id`.
    ///
    /// Resilient by design: enforces `O_NOFOLLOW` symlink rejection and a `4 MiB` per-file byte
    /// limit; corrupt, oversized, or symlinked files are recorded as sanitized entries in
    /// `diagnostics` without failing the call or leaking secrets.
    #[allow(clippy::too_many_lines)]
    pub fn dependents(&self, plugin_id: &str) -> Result<PluginDependentsReport, AppError> {
        validate_safe_id(plugin_id)?;

        let mut connection_ids = BTreeSet::new();
        let mut job_ids = BTreeSet::new();
        let mut active_or_paused_scan_ulids = BTreeSet::new();
        let mut diagnostics = Vec::new();

        let exporter_formats = self.resolve_exporter_formats_for_dependents(plugin_id);

        // 1. Scan connections/*.toml
        let connections_dir = self.store.paths().connections_dir();
        if connections_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&connections_dir)
        {
            let mut paths: Vec<PathBuf> =
                entries.filter_map(Result::ok).map(|e| e.path()).collect();
            paths.sort();
            for path in paths {
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let label = file_label(&path);
                let text = match read_nofollow_bounded_utf8(&path, MAX_DEPENDENTS_FILE_BYTES) {
                    Ok(t) => t,
                    Err(reason) => {
                        diagnostics.push(sanitize_error_or_detail_text(&format!(
                            "connections/{label}: {reason}"
                        )));
                        continue;
                    }
                };
                match toml::from_str::<ConnectionConfig>(&text) {
                    Ok(conn) => {
                        if conn.plugin_id == plugin_id {
                            connection_ids.insert(conn.id);
                        }
                    }
                    Err(err) => {
                        diagnostics.push(format_toml_parse_diagnostic(
                            &format!("connections/{label}"),
                            &err,
                        ));
                    }
                }
            }
        }

        // 2. Scan jobs/*.toml
        let jobs_dir = self.store.paths().jobs_dir();
        if jobs_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&jobs_dir)
        {
            let mut paths: Vec<PathBuf> =
                entries.filter_map(Result::ok).map(|e| e.path()).collect();
            paths.sort();
            for path in paths {
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let label = file_label(&path);
                let text = match read_nofollow_bounded_utf8(&path, MAX_DEPENDENTS_FILE_BYTES) {
                    Ok(t) => t,
                    Err(reason) => {
                        diagnostics.push(sanitize_error_or_detail_text(&format!(
                            "jobs/{label}: {reason}"
                        )));
                        continue;
                    }
                };
                let job = match toml::from_str::<JobConfig>(&text) {
                    Ok(j) => j,
                    Err(err) => {
                        diagnostics
                            .push(format_toml_parse_diagnostic(&format!("jobs/{label}"), &err));
                        continue;
                    }
                };

                let mut matched = false;
                if let Some(cid) = job.connection_id.as_deref() {
                    if connection_ids.contains(cid) {
                        matched = true;
                    } else if looks_like_external_toml_path(cid) {
                        let ext_path = expand_tilde(cid);
                        match read_nofollow_bounded_utf8(&ext_path, MAX_DEPENDENTS_FILE_BYTES) {
                            Ok(ext_text) => match toml::from_str::<ConnectionConfig>(&ext_text) {
                                Ok(ext_conn) => {
                                    if ext_conn.plugin_id == plugin_id {
                                        matched = true;
                                    }
                                }
                                Err(err) => {
                                    diagnostics.push(format_toml_parse_diagnostic(
                                        &format!("jobs/{label} external connection"),
                                        &err,
                                    ));
                                }
                            },
                            Err(reason) => {
                                diagnostics.push(sanitize_error_or_detail_text(&format!(
                                    "jobs/{label} external connection: {reason}"
                                )));
                            }
                        }
                    }
                }
                if !matched
                    && let Some(fmt) = job.export_format.as_deref()
                    && exporter_formats
                        .iter()
                        .any(|ef| ef.eq_ignore_ascii_case(fmt))
                {
                    matched = true;
                }
                if matched {
                    job_ids.insert(job.id);
                }
            }
        }

        // 3. Scan scans/index.json and active/paused scan directories
        let mut candidate_ulids = BTreeSet::new();
        let mut index_active_ulids = BTreeSet::new();
        let mut known_terminal_ulids = BTreeSet::new();

        let index_path = self.store.paths().scan_index_file();
        if fs::symlink_metadata(&index_path).is_ok() {
            match read_nofollow_bounded_utf8(&index_path, MAX_DEPENDENTS_FILE_BYTES) {
                Ok(text) => match serde_json::from_str::<ScanIndex>(&text) {
                    Ok(index) => {
                        for entry in index.entries {
                            if let Err(err) = self.store.paths().scan_dir(&entry.scan_ulid) {
                                diagnostics.push(sanitize_error_or_detail_text(&format!(
                                    "scans/index.json: skipping invalid scan_ulid ({err})"
                                )));
                                continue;
                            }
                            if is_active_or_paused(entry.status) {
                                index_active_ulids.insert(entry.scan_ulid.clone());
                                candidate_ulids.insert(entry.scan_ulid);
                            } else {
                                known_terminal_ulids.insert(entry.scan_ulid);
                            }
                        }
                    }
                    Err(err) => {
                        diagnostics.push(format_json_parse_diagnostic("scans/index.json", &err));
                    }
                },
                Err(reason) => {
                    diagnostics.push(sanitize_error_or_detail_text(&format!(
                        "scans/index.json: {reason}"
                    )));
                }
            }
        }

        let scans_dir = self.store.paths().scans_dir();
        if scans_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&scans_dir)
        {
            let mut dir_entries: Vec<(String, PathBuf)> = entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().to_str().map(str::to_owned)?;
                    Some((name, entry.path()))
                })
                .collect();
            dir_entries.sort_by(|a, b| a.0.cmp(&b.0));

            for (name, path) in dir_entries {
                if name.starts_with('.') || known_terminal_ulids.contains(&name) {
                    continue;
                }
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        diagnostics.push(sanitize_error_or_detail_text(&format!(
                            "scans/{name}: refusing to follow symbolic link"
                        )));
                    }
                    Ok(meta) if meta.file_type().is_dir() => {
                        candidate_ulids.insert(name);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        diagnostics.push(sanitize_error_or_detail_text(&format!(
                            "scans/{name}: metadata failed ({err})"
                        )));
                    }
                }
            }
        }

        for ulid in candidate_ulids {
            let entry_dir = match self.store.paths().scan_dir(&ulid) {
                Ok(dir) => dir,
                Err(err) => {
                    diagnostics.push(sanitize_error_or_detail_text(&format!(
                        "scans: skipping invalid scan_ulid ({err})"
                    )));
                    continue;
                }
            };
            if let Ok(dir_meta) = fs::symlink_metadata(&entry_dir)
                && dir_meta.file_type().is_symlink()
            {
                diagnostics.push(sanitize_error_or_detail_text(&format!(
                    "scans/{ulid}: refusing to follow symbolic link"
                )));
                continue;
            }
            let meta_path = entry_dir.join("meta.json");
            let mut scan_is_active = false;
            let mut matched = false;

            if fs::symlink_metadata(&meta_path).is_ok() {
                match read_nofollow_bounded_utf8(&meta_path, MAX_DEPENDENTS_FILE_BYTES) {
                    Ok(text) => match serde_json::from_str::<ScanMeta>(&text) {
                        Ok(meta) => {
                            if !is_active_or_paused(meta.status) {
                                continue;
                            }
                            scan_is_active = true;
                            if meta
                                .active_analyzers
                                .iter()
                                .any(|a| a.plugin_id == plugin_id)
                                || meta.active_engines.iter().any(|e| e.plugin_id == plugin_id)
                            {
                                matched = true;
                            }
                        }
                        Err(err) => {
                            diagnostics.push(format_json_parse_diagnostic(
                                &format!("scans/{ulid}/meta.json"),
                                &err,
                            ));
                            // Still inspect scan_spec.json below when meta.json is corrupt.
                            scan_is_active = true;
                        }
                    },
                    Err(reason) => {
                        diagnostics.push(sanitize_error_or_detail_text(&format!(
                            "scans/{ulid}/meta.json: {reason}"
                        )));
                        scan_is_active = true;
                    }
                }
            } else if index_active_ulids.contains(&ulid) {
                diagnostics.push(format!(
                    "scans/{ulid}/meta.json: missing for active/paused index entry"
                ));
                scan_is_active = true;
            }

            if !scan_is_active {
                continue;
            }

            let spec_path = entry_dir.join(ads_config::SCAN_SPEC_FILE_NAME);
            if fs::symlink_metadata(&spec_path).is_ok() {
                match read_nofollow_bounded_utf8(&spec_path, MAX_DEPENDENTS_FILE_BYTES) {
                    Ok(text) => match serde_json::from_str::<ScanSpec>(&text) {
                        Ok(spec) => {
                            if let ScanSpecSource::Connector {
                                plugin_id: spec_pid,
                                ..
                            } = spec.source
                                && spec_pid == plugin_id
                            {
                                matched = true;
                            }
                        }
                        Err(err) => {
                            diagnostics.push(format_json_parse_diagnostic(
                                &format!("scans/{ulid}/scan_spec.json"),
                                &err,
                            ));
                        }
                    },
                    Err(reason) => {
                        diagnostics.push(sanitize_error_or_detail_text(&format!(
                            "scans/{ulid}/scan_spec.json: {reason}"
                        )));
                    }
                }
            }

            if matched {
                active_or_paused_scan_ulids.insert(ulid);
            }
        }

        Ok(PluginDependentsReport {
            connection_ids: connection_ids.into_iter().collect(),
            job_ids: job_ids.into_iter().collect(),
            active_or_paused_scan_ulids: active_or_paused_scan_ulids.into_iter().collect(),
            diagnostics,
        })
    }

    fn resolve_exporter_formats_for_dependents(self, plugin_id: &str) -> BTreeSet<String> {
        let mut formats = BTreeSet::new();
        let manifest_path = self
            .store
            .paths()
            .plugins_modules_dir()
            .join(plugin_id)
            .join("manifest.toml");
        if let Ok(core_ver) = host_core_version()
            && let Ok(text) = read_nofollow_bounded_utf8(&manifest_path, MAX_DEPENDENTS_FILE_BYTES)
            && let Ok(manifest) = PluginManifest::from_toml_str(&text, &core_ver)
        {
            if manifest.kind != PluginKind::Exporter {
                return formats;
            }
            formats.insert(plugin_id.to_owned());
            for cap in &manifest.capabilities {
                if let Some(fmt) = cap
                    .strip_prefix("exporter:")
                    .or_else(|| cap.strip_prefix("format:"))
                    && !fmt.is_empty()
                {
                    formats.insert(fmt.to_owned());
                }
            }
            if let Some(stripped) = plugin_id.strip_prefix("ads-exporter-")
                && !stripped.is_empty()
            {
                formats.insert(stripped.to_owned());
            }
            return formats;
        }
        // Fallback when manifest is absent or plugin is uninstalled: match explicit `ads-exporter-<fmt>`
        // convention and `plugin_id` (consistent with `infer_format_from_plugin_id`).
        formats.insert(plugin_id.to_owned());
        if let Some(stripped) = plugin_id.strip_prefix("ads-exporter-")
            && !stripped.is_empty()
        {
            formats.insert(stripped.to_owned());
        }
        formats
    }

    /// Updates `isolation_overrides` for an installed plugin in `plugins/state.toml`,
    /// rejecting attempts to downgrade an `Untrusted` native module to `in-process`.
    pub fn set_isolation_override(
        &self,
        id: &str,
        override_mode: IsolationOverride,
    ) -> Result<(), AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }
        let trust_store = self.build_registry_trust_store(&[])?;
        validate_isolation_override_policy(&module_dir, id, override_mode, &trust_store)?;

        let mut state = self.store.load_plugin_state()?;
        state
            .isolation_overrides
            .insert(id.to_owned(), override_mode);
        self.store.save_plugin_state(&state)?;
        Ok(())
    }

    /// Returns localized UI field descriptors from `config.schema.json` and `locales/*.ftl`
    /// using lazy module verification (without hashing large `> 4 MiB` companions).
    pub fn ui_fields(&self, id: &str, locale: &str) -> Result<Vec<UiFieldDescriptor>, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }
        let trust_store = self.build_registry_trust_store(&[])?;
        let lazy = verify_installed_module_auto_target_lazy(&module_dir, id, &trust_store)?;
        let manifest = load_verified_manifest_from_parts(lazy.module(), lazy.companion_paths())?;
        let Some(schema) =
            load_verified_config_schema_from_companions(lazy.companion_paths(), manifest.as_ref())?
        else {
            return Ok(Vec::new());
        };
        let locales = load_plugin_locales_from_companions(lazy.companion_paths())?;
        Ok(schema.ui_descriptors(locales.as_ref(), locale)?)
    }

    /// Returns a complete localized UI form specification for an installed plugin using lazy
    /// module verification (without hashing large `> 4 MiB` companions), stripping any plaintext
    /// secret values from `current_config` and sanitizing remaining non-secret strings.
    pub fn ui_form_spec(&self, id: &str, locale: &str) -> Result<PluginUiFormSpec, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }
        let trust_store = self.build_registry_trust_store(&[])?;
        let lazy = verify_installed_module_auto_target_lazy(&module_dir, id, &trust_store)?;
        let manifest = load_verified_manifest_from_parts(lazy.module(), lazy.companion_paths())?;
        let schema =
            load_verified_config_schema_from_companions(lazy.companion_paths(), manifest.as_ref())?;
        let locales = load_plugin_locales_from_companions(lazy.companion_paths())?;

        let version = manifest.as_ref().map_or_else(
            || lazy.module().version.to_string(),
            |m| m.version.to_string(),
        );
        let kind = manifest.as_ref().map_or(lazy.module().kind, |m| m.kind);
        let display_name = locales
            .as_ref()
            .and_then(|l| l.localize(locale, "plugin-name"))
            .unwrap_or_else(|| id.to_owned());
        let description = locales
            .as_ref()
            .and_then(|l| l.localize(locale, "plugin-description"))
            .or_else(|| manifest.as_ref().and_then(|m| m.description.clone()));
        let fields = match schema.as_ref() {
            Some(s) => s.ui_descriptors(locales.as_ref(), locale)?,
            None => Vec::new(),
        };

        let (current_config, plaintext_secret_fields) = if kind == PluginKind::Connector {
            (serde_json::json!({}), Vec::new())
        } else {
            let mut config = load_module_config_value(self.store, id)?;
            let secret_paths = match schema.as_ref() {
                Some(s) => s.secret_field_paths()?,
                None => BTreeSet::new(),
            };
            let mut plaintext_secret_set = BTreeSet::new();
            for dot_path in &secret_paths {
                let is_plaintext = match lookup_json_dot_path(&config, dot_path) {
                    Some(val) => val.as_str().is_none_or(|s| SecretRef::parse(s).is_err()),
                    None => false,
                };
                if is_plaintext {
                    if let Some(mut removed) = remove_json_dot_path(&mut config, dot_path) {
                        zeroize_json_value(&mut removed);
                    }
                    plaintext_secret_set.insert(dot_path.clone());
                }
            }
            sanitize_config_value(&mut config, Some(""), &secret_paths);
            (config, plaintext_secret_set.into_iter().collect())
        };

        Ok(PluginUiFormSpec {
            plugin_id: id.to_owned(),
            version,
            kind,
            display_name,
            description,
            fields,
            current_config,
            plaintext_secret_fields,
        })
    }

    /// Reads `plugins/config/<id>.toml` as a JSON object (returning `{}` when absent).
    pub fn get_config(&self, id: &str) -> Result<Value, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }
        load_module_config_value(self.store, id)
    }

    /// Merges `updates` into `plugins/config/<id>.toml`, validates against the module's
    /// [`ConfigSchema`] (enforcing typed `SecretRef` on secret fields), and atomically persists TOML.
    pub fn set_config(&self, id: &str, updates: &Map<String, Value>) -> Result<Value, AppError> {
        validate_safe_id(id)?;
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        if !module_dir.is_dir() {
            return Err(AppError::PluginNotFound { id: id.to_owned() });
        }

        let mut current = load_module_config_value(self.store, id)?;
        let Value::Object(ref mut map) = current else {
            return Err(AppError::InvalidInput(format!(
                "plugin '{id}' config root must be a table/object"
            )));
        };
        for (k, v) in updates {
            insert_json_dot_path(map, k, v.clone())?;
        }

        let trust_store = self.build_registry_trust_store(&[])?;
        let verified = verify_installed_module_auto_target(&module_dir, id, &trust_store)?;
        let manifest = load_verified_manifest(&verified)?;
        if let Some(schema) = load_verified_config_schema(&verified, manifest.as_ref())? {
            validate_plugin_config_against_schema(&current, &schema)?;
        }

        let toml_val: toml::Value = serde_json::from_value(current.clone()).map_err(|err| {
            AppError::InvalidInput(format!(
                "failed to convert plugin '{id}' config to TOML: {err}"
            ))
        })?;
        let toml_str = toml::to_string_pretty(&toml_val).map_err(|err| {
            AppError::Config(ConfigError::TomlSerialize {
                message: err.to_string(),
            })
        })?;
        self.store.save_plugin_config_raw(id, &toml_str)?;
        Ok(current)
    }

    /// Bootstraps the local TUF plugin registry from `root_path` without unlocking the master key
    /// or loading `.adspack` files.
    ///
    /// Enforces separate trust: the TUF root key authorizes catalog metadata only; `pubkey` is
    /// persisted into `plugins/trust.toml` **only** when `trust_bundle_key == true` (which
    /// requires `pubkey.is_some()`). When `url` is `None`, any existing `default_url` in
    /// `plugins/registry.toml` is preserved untouched.
    pub fn registry_init(
        &self,
        root_path: &Path,
        url: Option<&str>,
        pubkey: Option<&str>,
        trust_bundle_key: bool,
        trust_root_unverified: bool,
    ) -> Result<RegistryInitReport, AppError> {
        if trust_bundle_key && pubkey.is_none() {
            return Err(AppError::InvalidInput(String::from(
                "trust_bundle_key requires an explicit pubkey",
            )));
        }
        if trust_root_unverified && pubkey.is_some() {
            return Err(AppError::InvalidInput(String::from(
                "trust_root_unverified cannot be combined with pubkey",
            )));
        }

        let root_bytes = read_bounded_root_bytes(root_path)?;

        let parsed_pubkeys = match pubkey {
            Some(raw) => Some(parse_pubkey_arg(raw)?),
            None => None,
        };

        let root_meta = match parsed_pubkeys.as_deref() {
            Some([single_pk]) => {
                let trust_store = self.build_registry_trust_store(&[])?;
                verify_bootstrap_root(
                    &root_bytes,
                    &trust_store,
                    Some(single_pk),
                    trust_root_unverified,
                )?
            }
            Some(multi_pks) => {
                let mut explicit_store = RegistryTrustStore::empty();
                for pk in multi_pks {
                    explicit_store.add_admin_pubkey(pk)?;
                }
                verify_bootstrap_root(&root_bytes, &explicit_store, None, trust_root_unverified)?
            }
            None => {
                let trust_store = self.build_registry_trust_store(&[])?;
                verify_bootstrap_root(&root_bytes, &trust_store, None, trust_root_unverified)?
            }
        };

        let mut registry_cfg = self.store.load_plugin_registry_config()?;
        if let Some(new_url) = url {
            registry_cfg.default_url = Some(new_url.to_owned());
            validate_plugin_registry_config(&registry_cfg)?;
        }

        let tuf_store = TufMetadataStore::new(self.store.paths());
        tuf_store.save_bootstrap_root(&root_bytes)?;

        if url.is_some() {
            self.store.save_plugin_registry_config(&registry_cfg)?;
        }

        let trusted_bundle_key_added = if trust_bundle_key {
            let raw_pk = pubkey.expect("validated above");
            !self.trust_add(raw_pk)?.is_empty()
        } else {
            false
        };

        let mut warnings = Vec::new();
        if trust_root_unverified {
            warnings.push(String::from(
                "warning: bootstrap root.json was accepted without verifying against a trusted public key (--trust-root)",
            ));
        }

        Ok(RegistryInitReport {
            root_version: root_meta.version,
            consistent_snapshot: root_meta.consistent_snapshot,
            url: registry_cfg.default_url,
            trusted_bundle_key_added,
            warnings,
        })
    }

    /// Refreshes local TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) from
    /// `url_override` or `plugins/registry.toml` (`default_url` -> `mirrors`) and atomically
    /// commits the updated generation under `.registry.lock`.
    ///
    /// Never installs or enables plugins automatically.
    pub fn registry_update(
        &self,
        url_override: Option<&str>,
        allow_insecure_http: bool,
    ) -> Result<RegistryUpdateReport, AppError> {
        let tuf_store = TufMetadataStore::new(self.store.paths());
        if tuf_store.load_client()?.is_none() {
            return Err(AppError::InvalidInput(String::from(
                "plugin registry is not initialized; run `angryscan plugin registry init --root <FILE>` first",
            )));
        }

        let registry_cfg = self.store.load_plugin_registry_config()?;
        let candidates = resolve_registry_candidates(url_override, &registry_cfg)?;
        let effective_allow_insecure = allow_insecure_http || registry_cfg.allow_insecure_http;
        let now_unix_secs = current_unix_secs()?;

        let (source_url, bundle) =
            try_registry_candidates(&candidates, effective_allow_insecure, |_url, transport| {
                tuf_store.refresh_and_commit(transport, now_unix_secs)
            })?;

        let target_count = bundle.targets.targets.len();
        let module_count = bundle
            .targets
            .targets
            .values()
            .map(|t| t.custom.as_ref().map_or(0, |c| c.modules.len()))
            .sum();

        Ok(RegistryUpdateReport {
            source_url,
            root_version: bundle.root.version,
            timestamp_version: bundle.timestamp.version,
            snapshot_version: bundle.snapshot.version,
            targets_version: bundle.targets.version,
            target_count,
            module_count,
        })
    }

    /// Lists plugin modules from the locally cached TUF `targets.json` (offline, no network I/O),
    /// deterministically sorted by `(id asc, SemVer desc, target_triple asc)`.
    pub fn registry_list(
        &self,
        target_filter: Option<&str>,
    ) -> Result<Vec<RegistryCatalogModule>, AppError> {
        let tuf_store = TufMetadataStore::new(self.store.paths());
        if tuf_store.load_client()?.is_none() {
            return Err(AppError::InvalidInput(String::from(
                "plugin registry is not initialized; run `angryscan plugin registry init --root <FILE>` first",
            )));
        }
        let Some(targets) = tuf_store.load_cached_targets()? else {
            return Err(AppError::InvalidInput(String::from(
                "plugin registry metadata cache is empty; run `angryscan plugin update` first",
            )));
        };

        let core_version = host_core_version()?;
        let mut entries: Vec<(Version, RegistryCatalogModule)> = Vec::new();
        for (target_filename, target_meta) in &targets.targets {
            let Some(custom) = &target_meta.custom else {
                continue;
            };
            for m in &custom.modules {
                if let Some(filter) = target_filter
                    && m.target_triple != filter
                {
                    continue;
                }
                entries.push((
                    m.version.clone(),
                    RegistryCatalogModule {
                        id: m.id.clone(),
                        version: m.version.to_string(),
                        kind: m.kind.as_str().to_owned(),
                        abi: m.abi.as_str().to_owned(),
                        target_triple: m.target_triple.clone(),
                        requires_core: m.requires_core.to_string(),
                        target_filename: target_filename.clone(),
                        size_bytes: target_meta.length,
                        compatible_with_core: m.requires_core.matches(&core_version),
                    },
                ));
            }
        }

        entries.sort_by(|a, b| {
            a.1.id
                .cmp(&b.1.id)
                .then_with(|| b.0.cmp(&a.0))
                .then_with(|| a.1.target_triple.cmp(&b.1.target_triple))
                .then_with(|| a.1.target_filename.cmp(&b.1.target_filename))
        });

        Ok(entries.into_iter().map(|(_, item)| item).collect())
    }

    /// Selects a compatible target `.adsbundle` for `plugin_id` from the locally cached TUF
    /// metadata, downloads and double-verifies it via `TufClient::fetch_and_install_target`,
    /// and optionally enables **strictly** `plugin_id` in `plugins/state.toml`.
    pub fn registry_install(
        &self,
        plugin_id: &str,
        version: Option<&Version>,
        target_override: Option<&str>,
        url_override: Option<&str>,
        allow_insecure_http: bool,
        enable: bool,
    ) -> Result<RegistryInstallReport, AppError> {
        validate_safe_id(plugin_id)?;

        let tuf_store = TufMetadataStore::new(self.store.paths());
        let Some(client) = tuf_store.load_client()? else {
            return Err(AppError::InvalidInput(String::from(
                "plugin registry is not initialized; run `angryscan plugin registry init --root <FILE>` first",
            )));
        };
        let Some(targets) = client.targets() else {
            return Err(AppError::InvalidInput(String::from(
                "plugin registry metadata cache is empty; run `angryscan plugin update` first",
            )));
        };

        let core_version = host_core_version()?;
        let selected =
            select_registry_candidate(targets, plugin_id, version, target_override, &core_version)?;

        let registry_cfg = self.store.load_plugin_registry_config()?;
        let candidates = resolve_registry_candidates(url_override, &registry_cfg)?;
        let effective_allow_insecure = allow_insecure_http || registry_cfg.allow_insecure_http;
        let trust_store = self.build_registry_trust_store(&[])?;
        let modules_dir = self.store.paths().plugins_modules_dir();
        let now_unix_secs = current_unix_secs()?;

        let staging = TempDir::new()?;

        let (source_url, installed) =
            try_registry_candidates(&candidates, effective_allow_insecure, |_url, transport| {
                let installed = client.fetch_and_install_target(
                    &selected.target_filename,
                    transport,
                    &modules_dir,
                    staging.path(),
                    &trust_store,
                    &BundleStreamLimits::default(),
                    now_unix_secs,
                )?;
                Ok(installed)
            })?;

        if enable {
            self.enable(plugin_id)?;
        }

        Ok(RegistryInstallReport {
            plugin_id: plugin_id.to_owned(),
            version: selected.version.to_string(),
            target_triple: selected.target_triple,
            target_filename: selected.target_filename,
            source_url,
            installed_modules: installed
                .index
                .modules
                .iter()
                .map(summarize_registry_module)
                .collect(),
            enabled: enable,
        })
    }

    fn persist_extra_pubkeys(self, extra_pubkeys: &[String]) -> Result<Vec<String>, AppError> {
        let mut added = Vec::new();
        for entry in extra_pubkeys {
            added.extend(self.trust_add(entry)?);
        }
        Ok(added)
    }

    fn inspect_module(
        self,
        id: &str,
        state: &PluginStateConfig,
        trust_store: &RegistryTrustStore,
    ) -> InstalledPluginInfo {
        let module_dir = self.store.paths().plugins_modules_dir().join(id);
        let has_config = self
            .store
            .paths()
            .plugin_config_path(id)
            .is_ok_and(|p| p.is_file());
        let enabled = state.enabled.iter().any(|e| e == id);
        let isolation_override = state.isolation_overrides.get(id).copied();

        let (verified, diagnostic, verified_mod) =
            match verify_installed_module_auto_target(&module_dir, id, trust_store) {
                Ok(v) => (true, None, Some(v)),
                Err(err) => (false, Some(err.to_string()), None),
            };

        let (manifest, has_config_schema) = if let Some(ref v) = verified_mod {
            let m = load_verified_manifest(v).ok().flatten();
            let has_schema = load_verified_config_schema(v, m.as_ref())
                .ok()
                .flatten()
                .is_some();
            (m, has_schema)
        } else {
            let m = load_optional_manifest_in_dir(&module_dir).ok().flatten();
            let has_schema = load_optional_config_schema_in_dir(&module_dir, m.as_ref())
                .ok()
                .flatten()
                .is_some();
            (m, has_schema)
        };

        let version = manifest
            .as_ref()
            .map(|m| m.version.to_string())
            .or_else(|| verified_mod.as_ref().map(|v| v.module.version.to_string()));
        let kind = manifest
            .as_ref()
            .map(|m| m.kind.as_str().to_owned())
            .or_else(|| {
                verified_mod
                    .as_ref()
                    .map(|v| v.module.kind.as_str().to_owned())
            });
        let abi_enum = manifest
            .as_ref()
            .map(|m| m.abi)
            .or_else(|| verified_mod.as_ref().map(|v| v.module.abi));
        let abi = abi_enum.map(|a| a.as_str().to_owned());
        let description = manifest.as_ref().and_then(|m| m.description.clone());
        let manifest_isolation_enum = manifest
            .as_ref()
            .map_or(PluginIsolation::Auto, |m| m.isolation);

        let companions = verified_mod
            .as_ref()
            .map(|v| v.companion_paths.keys().cloned().collect())
            .unwrap_or_default();

        let trust_origin = verified_mod
            .as_ref()
            .map_or(NativeTrustOrigin::Untrusted, |v| v.trust_origin);
        let effective_execution_mode = abi_enum.and_then(|abi_val| {
            let policy = ExecutionPolicy::with_override(
                manifest_isolation_enum,
                isolation_override.map(map_isolation_override),
            );
            select_execution_mode_with_policy(abi_val, trust_origin, policy)
                .ok()
                .map(|m| execution_mode_label(m).to_owned())
        });

        InstalledPluginInfo {
            id: id.to_owned(),
            enabled,
            version,
            kind,
            abi,
            description,
            manifest_isolation: manifest_isolation_enum.as_str().to_owned(),
            isolation_override: isolation_override.map(|o| o.as_str().to_owned()),
            effective_execution_mode,
            companions,
            has_config,
            has_config_schema,
            verified,
            diagnostic,
        }
    }
}

fn validate_isolation_override_policy(
    module_dir: &Path,
    id: &str,
    override_iso: IsolationOverride,
    trust_store: &RegistryTrustStore,
) -> Result<(), AppError> {
    let (abi, trust_origin, manifest_iso) =
        match verify_installed_module_auto_target(module_dir, id, trust_store) {
            Ok(verified) => {
                let manifest = load_verified_manifest(&verified)?;
                let manifest_iso = manifest
                    .as_ref()
                    .map_or(PluginIsolation::Auto, |m| m.isolation);
                (verified.module.abi, verified.trust_origin, manifest_iso)
            }
            Err(BundleError::InvalidRegistrySignature) => (
                PluginAbi::NativeCAbi,
                NativeTrustOrigin::Untrusted,
                PluginIsolation::Auto,
            ),
            Err(err) => return Err(AppError::Bundle(err)),
        };

    let policy =
        ExecutionPolicy::with_override(manifest_iso, Some(map_isolation_override(override_iso)));
    let _ = select_execution_mode_with_policy(abi, trust_origin, policy)?;
    Ok(())
}

fn insert_json_dot_path(
    root: &mut Map<String, Value>,
    dot_path: &str,
    value: Value,
) -> Result<(), AppError> {
    if dot_path.trim().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "config key must not be empty",
        )));
    }
    let segments: Vec<&str> = dot_path.split('.').collect();
    if segments.iter().any(|s| s.trim().is_empty()) {
        return Err(AppError::InvalidInput(format!(
            "invalid config key '{dot_path}': empty path segment"
        )));
    }
    let mut current = root;
    let last_idx = segments.len() - 1;
    for seg in &segments[..last_idx] {
        let entry = current
            .entry((*seg).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(child) = entry else {
            return Err(AppError::InvalidInput(format!(
                "structural conflict at config key '{dot_path}': '{seg}' is not an object"
            )));
        };
        current = child;
    }
    current.insert(segments[last_idx].to_owned(), value);
    Ok(())
}

struct SelectedTargetCandidate {
    target_filename: String,
    version: Version,
    target_triple: String,
}

fn select_registry_candidate(
    targets: &TargetsMetadata,
    plugin_id: &str,
    requested_version: Option<&Version>,
    target_override: Option<&str>,
    core_version: &Version,
) -> Result<SelectedTargetCandidate, AppError> {
    let mut matching: Vec<(&str, &TufModuleDescriptor)> = Vec::new();
    for (target_filename, target_meta) in &targets.targets {
        let Some(custom) = &target_meta.custom else {
            continue;
        };
        for m in &custom.modules {
            if m.id == plugin_id {
                matching.push((target_filename.as_str(), m));
            }
        }
    }

    if matching.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "plugin '{plugin_id}' not found in cached registry catalog (run `angryscan plugin update` to refresh)"
        )));
    }

    let version_filtered: Vec<(&str, &TufModuleDescriptor)> = match requested_version {
        Some(req_ver) => {
            let filtered: Vec<_> = matching
                .into_iter()
                .filter(|(_, m)| &m.version == req_ver)
                .collect();
            if filtered.is_empty() {
                return Err(AppError::InvalidInput(format!(
                    "plugin '{plugin_id}' version '{req_ver}' not found in cached registry catalog"
                )));
            }
            filtered
        }
        None => matching,
    };

    let compatible: Vec<(&str, &TufModuleDescriptor)> = version_filtered
        .iter()
        .copied()
        .filter(|(_, m)| m.requires_core.matches(core_version))
        .collect();
    if compatible.is_empty() {
        let required = version_filtered[0].1.requires_core.to_string();
        return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
            required,
            host: core_version.to_string(),
        }));
    }

    let target_filtered: Vec<(&str, &TufModuleDescriptor)> = if let Some(req_target) =
        target_override
    {
        let filtered: Vec<_> = compatible
            .into_iter()
            .filter(|(_, m)| m.target_triple == req_target)
            .collect();
        if filtered.is_empty() {
            return Err(AppError::InvalidInput(format!(
                "plugin '{plugin_id}' has no compatible build for target '{req_target}'"
            )));
        }
        filtered
    } else {
        let native_target = current_native_target_triple();
        let native_matches: Vec<_> = compatible
            .iter()
            .copied()
            .filter(|(_, m)| m.target_triple == native_target)
            .collect();
        if native_matches.is_empty() {
            let wasm_matches: Vec<_> = compatible
                .into_iter()
                .filter(|(_, m)| m.target_triple == WASM_TARGET_TRIPLE)
                .collect();
            if wasm_matches.is_empty() {
                return Err(AppError::InvalidInput(format!(
                    "plugin '{plugin_id}' has no compatible build for native target '{native_target}' or '{WASM_TARGET_TRIPLE}'"
                )));
            }
            wasm_matches
        } else {
            native_matches
        }
    };

    let (best_filename, best_mod) = target_filtered
        .into_iter()
        .max_by(|a, b| a.1.version.cmp(&b.1.version).then_with(|| b.0.cmp(a.0)))
        .expect("non-empty candidate list");

    Ok(SelectedTargetCandidate {
        target_filename: best_filename.to_owned(),
        version: best_mod.version.clone(),
        target_triple: best_mod.target_triple.clone(),
    })
}

fn read_bounded_root_bytes(path: &Path) -> Result<Vec<u8>, AppError> {
    let file = File::open(path)?;
    let max_u64 = u64::try_from(MAX_ROOT_BYTES).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(max_u64.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_ROOT_BYTES {
        return Err(AppError::Tuf(TufError::SizeLimitExceeded {
            path: String::from("root.json"),
            max_bytes: max_u64,
        }));
    }
    Ok(buf)
}

fn current_unix_secs() -> Result<u64, AppError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|err| AppError::InvalidInput(format!("system clock before UNIX epoch: {err}")))
}

fn load_plugin_locales_from_companions(
    companion_paths: &BTreeMap<String, PathBuf>,
) -> Result<Option<PluginLocales>, AppError> {
    let mut ftl_entries = BTreeMap::new();
    for (relpath, full_path) in companion_paths {
        let Some(file_name) = relpath.strip_prefix("locales/") else {
            continue;
        };
        if file_name.contains('/') {
            continue;
        }
        let file_path = Path::new(file_name);
        let is_ftl = file_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ftl"));
        if !is_ftl {
            continue;
        }
        let Some(stem) = file_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let content = read_bounded_regular_text(full_path, MAX_PLUGIN_META_BYTES)?;
        ftl_entries.insert(stem.to_owned(), content);
    }

    if ftl_entries.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PluginLocales::from_ftl_map(ftl_entries)?))
    }
}

fn remove_json_dot_path(root: &mut Value, dot_path: &str) -> Option<Value> {
    let mut segments = dot_path.split('.');
    let first = segments.next()?;
    let remaining: Vec<&str> = segments.collect();
    if remaining.is_empty() {
        return root.as_object_mut()?.remove(first);
    }
    let mut current = root.as_object_mut()?.get_mut(first)?;
    let last_idx = remaining.len() - 1;
    for seg in &remaining[..last_idx] {
        current = current.as_object_mut()?.get_mut(*seg)?;
    }
    current.as_object_mut()?.remove(remaining[last_idx])
}

fn sanitize_config_value(
    value: &mut Value,
    current_path: Option<&str>,
    secret_paths: &BTreeSet<String>,
) {
    match value {
        Value::String(s) => {
            if !current_path.is_some_and(|p| secret_paths.contains(p)) {
                *s = sanitize_error_or_detail_text(s);
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_config_value(item, None, secret_paths);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let next_path = current_path.and_then(|prefix| {
                    if k.is_empty() || k.contains('.') {
                        None
                    } else if prefix.is_empty() {
                        Some(k.clone())
                    } else {
                        Some(format!("{prefix}.{k}"))
                    }
                });
                sanitize_config_value(v, next_path.as_deref(), secret_paths);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn file_label(path: &Path) -> String {
    path.file_name().map_or_else(
        || String::from("<unknown>"),
        |n| n.to_string_lossy().into_owned(),
    )
}

fn looks_like_external_toml_path(raw: &str) -> bool {
    raw.contains('/')
        || raw.contains('\\')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || Path::new(raw)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
}

const fn is_active_or_paused(status: ScanLifecycleState) -> bool {
    matches!(
        status,
        ScanLifecycleState::Running
            | ScanLifecycleState::Paused { .. }
            | ScanLifecycleState::Resumed { .. }
    )
}

fn read_nofollow_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let lmeta = fs::symlink_metadata(path).map_err(|err| format!("metadata failed: {err}"))?;
    if lmeta.file_type().is_symlink() {
        return Err(String::from("refusing to follow symbolic link"));
    }
    if !lmeta.file_type().is_file() {
        return Err(String::from("not a regular file"));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if lmeta.len() > max_u64 {
        return Err(format!("exceeds maximum size of {max_bytes} bytes"));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    let o_nofollow = unix_o_nofollow_flag();
    #[cfg(unix)]
    if o_nofollow != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(o_nofollow);
    }

    let file = opts.open(path).map_err(|err| {
        if is_symlink_loop_error(&err) {
            String::from("refusing to follow symbolic link")
        } else {
            format!("open failed: {err}")
        }
    })?;

    let fmeta = file
        .metadata()
        .map_err(|err| format!("fstat failed: {err}"))?;
    if !fmeta.file_type().is_file() {
        return Err(String::from("not a regular file"));
    }
    #[cfg(unix)]
    if o_nofollow == 0 {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(String::from("file changed identity concurrently"));
        }
    }
    if fmeta.len() > max_u64 {
        return Err(format!("exceeds maximum size of {max_bytes} bytes"));
    }

    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read failed: {err}"))?;
    if bytes.len() > max_bytes {
        return Err(format!("exceeds maximum size of {max_bytes} bytes"));
    }
    String::from_utf8(bytes).map_err(|err| format!("invalid UTF-8: {err}"))
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    {
        0o400_000 // 0x20000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000 // 0x8000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn format_toml_parse_diagnostic(label: &str, err: &toml::de::Error) -> String {
    match err.span() {
        Some(span) => format!(
            "{label}: invalid TOML (parse/validation error at byte {})",
            span.start
        ),
        None => format!("{label}: invalid TOML (parse/validation error)"),
    }
}

fn format_json_parse_diagnostic(label: &str, err: &serde_json::Error) -> String {
    format!(
        "{label}: invalid JSON ({:?} at line {}, column {})",
        err.classify(),
        err.line(),
        err.column()
    )
}

fn is_symlink_loop_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(40) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if err.raw_os_error() == Some(62) {
        return true;
    }
    // FreeBSD returns ELOOP (62) for symlink loops and EMLINK (31) specifically when open(O_NOFOLLOW)
    // encounters a symbolic link.
    #[cfg(target_os = "freebsd")]
    if matches!(err.raw_os_error(), Some(62 | 31)) {
        return true;
    }
    let _ = err;
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::io::Cursor;

    fn sha256_hex(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    fn build_signed_bundle(
        signing_key: &SigningKey,
        index_json: &[u8],
        artifacts: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let sig = signing_key.sign(index_json);
        let mut builder = tar::Builder::new(Vec::new());
        let mut append = |path: &str, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, Cursor::new(data))
                .expect("append tar entry");
        };
        append("index.json", index_json);
        append("index.sig", &sig.to_bytes());
        for (name, bytes) in artifacts {
            append(&format!("artifacts/{name}"), bytes);
        }
        builder.into_inner().expect("finish tar")
    }

    fn install_test_plugin(
        store: &WorkspaceStore,
        signing_key: &SigningKey,
        id: &str,
        kind: &str,
        manifest: &[u8],
        schema: &[u8],
        ftl_en: &[u8],
    ) {
        let target = current_native_target_triple();
        let main_bin = b"fake-plugin-binary";
        let index = json!({
            "schema_version": 1,
            "generated_at": "2026-04-01T00:00:00Z",
            "modules": [
                {
                    "id": id,
                    "version": "1.2.0",
                    "kind": kind,
                    "abi": "native-c-abi",
                    "target_triple": target,
                    "filename": "libtest_plugin.so",
                    "sha256_hex": sha256_hex(main_bin),
                    "size_bytes": main_bin.len(),
                    "requires_core": ">=0.1.0",
                    "companions": [
                        {
                            "filename": "manifest.toml",
                            "sha256_hex": sha256_hex(manifest),
                            "size_bytes": manifest.len(),
                            "install_relpath": "manifest.toml"
                        },
                        {
                            "filename": "config.schema.json",
                            "sha256_hex": sha256_hex(schema),
                            "size_bytes": schema.len(),
                            "install_relpath": "config.schema.json"
                        },
                        {
                            "filename": "en.ftl",
                            "sha256_hex": sha256_hex(ftl_en),
                            "size_bytes": ftl_en.len(),
                            "install_relpath": "locales/en.ftl"
                        }
                    ]
                }
            ]
        });
        let index_bytes = serde_json::to_vec(&index).expect("serialize index");
        let bundle = build_signed_bundle(
            signing_key,
            &index_bytes,
            &[
                ("libtest_plugin.so", main_bin),
                ("manifest.toml", manifest),
                ("config.schema.json", schema),
                ("en.ftl", ftl_en),
            ],
        );
        let bundle_path = store.paths().config_dir().join(format!("{id}.adsbundle"));
        fs::write(&bundle_path, &bundle).expect("write bundle");

        let service = PluginService::new(store);
        let pubkey_hex = hex::encode(signing_key.verifying_key().as_bytes());
        service
            .install_bundle(&bundle_path, &[pubkey_hex], true)
            .expect("install bundle");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ui_form_spec_strips_plaintext_secrets_preserves_secret_refs_and_sanitizes_uris() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");
        let sk = SigningKey::from_bytes(&[11u8; 32]);

        let manifest = br#"
id = "ads-extractor-demo"
version = "1.2.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:demo"]
description = "Fallback manifest description"

[extractor]
format_name = "demo"
extensions = ["demo"]
"#;
        let schema = serde_json::to_vec(&json!({
            "type": "object",
            "properties": {
                "endpoint": { "type": "string" },
                "api_token": { "type": "string", "x-ads-widget": "secret" },
                "key_file": { "type": "string", "x-ads-widget": "secret" },
                "auth": {
                    "type": "object",
                    "properties": {
                        "password": { "type": "string", "x-ads-widget": "password" },
                        "secondary_key": { "type": "string", "x-ads-widget": "secret" }
                    }
                },
                "mirrors": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            }
        }))
        .expect("schema json");
        let ftl_en = b"plugin-name = Demo Extractor\nplugin-description = Localized description\n";

        install_test_plugin(
            &store,
            &sk,
            "ads-extractor-demo",
            "extractor",
            manifest,
            &schema,
            ftl_en,
        );

        let raw_cfg = r#"
endpoint = "https://admin:super_secret_pw@api.example.com/v1"
api_token = "vault:demo_token"
key_file = "file:/tmp/password=1"
mirrors = ["https://svc:mirror_secret@m1.example.com/"]
"auth.password" = "https://flat:flat_secret@example.com/"

[auth]
password = "hardcoded-plaintext-password"
secondary_key = 12345

[""]
api_token = "https://empty_tbl:empty_tbl_secret@example.com/"

[[targets]]
api_token = "https://arr_obj:arr_secret@example.com/"
[targets.auth]
password = "https://arr_nested:arr_nested_secret@example.com/"
"#;
        store
            .save_plugin_config_raw("ads-extractor-demo", raw_cfg)
            .expect("save config");

        let service = PluginService::new(&store);
        let spec = service
            .ui_form_spec("ads-extractor-demo", "en")
            .expect("ui_form_spec");

        assert_eq!(spec.plugin_id, "ads-extractor-demo");
        assert_eq!(spec.version, "1.2.0");
        assert_eq!(spec.kind, PluginKind::Extractor);
        assert_eq!(spec.display_name, "Demo Extractor");
        assert_eq!(spec.description.as_deref(), Some("Localized description"));
        assert_ne!(spec.fields.len(), 0);

        assert_eq!(
            spec.plaintext_secret_fields,
            vec![
                String::from("auth.password"),
                String::from("auth.secondary_key"),
            ]
        );

        // Plaintext secret fields are removed (not replaced with "[REDACTED]").
        assert!(spec.current_config["auth"].get("password").is_none());
        assert!(spec.current_config["auth"].get("secondary_key").is_none());

        // Valid SecretRef values (including file: with `password=`) are preserved untouched.
        assert_eq!(spec.current_config["api_token"], json!("vault:demo_token"));
        assert_eq!(
            spec.current_config["key_file"],
            json!("file:/tmp/password=1")
        );

        // Non-secret string fields, array elements, and path-aliasing keys are all sanitized.
        let endpoint = spec.current_config["endpoint"]
            .as_str()
            .expect("endpoint str");
        assert!(!endpoint.contains("super_secret_pw"));
        let mirror0 = spec.current_config["mirrors"][0]
            .as_str()
            .expect("mirror0 str");
        assert!(!mirror0.contains("mirror_secret"));
        let flat_dotted = spec.current_config["auth.password"]
            .as_str()
            .expect("flat dotted key str");
        assert!(!flat_dotted.contains("flat_secret"));
        let empty_tbl = spec.current_config[""]["api_token"]
            .as_str()
            .expect("empty table key str");
        assert!(!empty_tbl.contains("empty_tbl_secret"));
        let arr_obj = spec.current_config["targets"][0]["api_token"]
            .as_str()
            .expect("array object key str");
        assert!(!arr_obj.contains("arr_secret"));
        let arr_nested = spec.current_config["targets"][0]["auth"]["password"]
            .as_str()
            .expect("array nested object key str");
        assert!(!arr_nested.contains("arr_nested_secret"));
    }

    #[test]
    fn ui_form_spec_returns_empty_config_for_connector_plugins() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");
        let sk = SigningKey::from_bytes(&[13u8; 32]);

        let manifest = br#"
id = "ads-connector-s3"
version = "1.2.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["connector:s3"]
description = "S3 connector"

[connector]
uri_schemes = ["s3"]
category = "file_object"
"#;
        let schema = serde_json::to_vec(&json!({
            "type": "object",
            "properties": {
                "secret_key": { "type": "string", "x-ads-widget": "secret" }
            }
        }))
        .expect("schema json");
        let ftl_en = b"plugin-name = S3 Connector\n";

        install_test_plugin(
            &store,
            &sk,
            "ads-connector-s3",
            "connector",
            manifest,
            &schema,
            ftl_en,
        );

        // Even if a plugins/config/<id>.toml exists (or has plaintext), Connector ignores it.
        store
            .save_plugin_config_raw("ads-connector-s3", "secret_key = \"should-not-be-read\"\n")
            .expect("save dummy connector config");

        let service = PluginService::new(&store);
        let spec = service
            .ui_form_spec("ads-connector-s3", "en")
            .expect("connector ui_form_spec");

        assert_eq!(spec.kind, PluginKind::Connector);
        assert_eq!(spec.display_name, "S3 Connector");
        assert_eq!(spec.description.as_deref(), Some("S3 connector"));
        assert_eq!(spec.current_config, json!({}));
        assert_eq!(spec.plaintext_secret_fields, Vec::<String>::new());
    }

    #[test]
    fn uninstall_removes_module_cleans_state_and_respects_purge_config() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");
        let sk = SigningKey::from_bytes(&[19u8; 32]);

        let manifest = br#"
id = "ads-extractor-removable"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extract:demo"]
description = "Removable extractor"

[extractor]
format_name = "demo"
is_container = false
supports_fast_scan = true
requires_random_access = false
"#;
        install_test_plugin(
            &store,
            &sk,
            "ads-extractor-removable",
            "extractor",
            manifest,
            b"{}",
            b"plugin-name = Removable\n",
        );

        let mut state = store.load_plugin_state().expect("load state");
        state.enabled.push(String::from("ads-extractor-removable"));
        state.enabled.push(String::from("other-plugin"));
        state.isolation_overrides.insert(
            String::from("ads-extractor-removable"),
            IsolationOverride::OutOfProcess,
        );
        state
            .disabled_extractors
            .push(String::from("ads-extractor-removable"));
        state.extractor_tier_overrides.insert(
            String::from("ads-extractor-removable"),
            ads_config::ExtractorTierSetting::PluginNative,
        );
        store.save_plugin_state(&state).expect("save state");
        store
            .save_plugin_config_raw("ads-extractor-removable", "threads = 2\n")
            .expect("save config");

        let service = PluginService::new(&store);
        // Uninstall without purging config removes module and cleans state.toml, keeps config.
        assert!(
            service
                .uninstall("ads-extractor-removable", false)
                .expect("uninstall keep config")
        );
        assert!(
            !store
                .paths()
                .plugins_modules_dir()
                .join("ads-extractor-removable")
                .exists()
        );
        let state_after = store.load_plugin_state().expect("state after uninstall");
        assert_eq!(state_after.enabled, vec![String::from("other-plugin")]);
        assert!(
            !state_after
                .isolation_overrides
                .contains_key("ads-extractor-removable")
        );
        assert_eq!(state_after.disabled_extractors, Vec::<String>::new());
        assert!(
            !state_after
                .extractor_tier_overrides
                .contains_key("ads-extractor-removable")
        );
        assert!(
            store
                .load_plugin_config_raw("ads-extractor-removable")
                .expect("load kept config")
                .is_some()
        );

        // Second uninstall with purge_config == true returns Ok(false) (module already absent)
        // and deletes the leftover config file.
        assert!(
            !service
                .uninstall("ads-extractor-removable", true)
                .expect("idempotent uninstall purge config")
        );
        assert!(
            store
                .load_plugin_config_raw("ads-extractor-removable")
                .expect("load purged config")
                .is_none()
        );

        // Invalid plugin ID rejected.
        assert!(matches!(
            service.uninstall("../escape", true),
            Err(AppError::Config(ConfigError::InvalidId { .. }))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_refuses_symlinked_module_dir_or_config_file() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");
        let outside_dir = tmp.path().join("outside-dir");
        fs::create_dir_all(&outside_dir).expect("create outside dir");
        fs::write(outside_dir.join("keep.txt"), b"important").expect("write outside file");

        let link_module = store.paths().plugins_modules_dir().join("evil-mod");
        symlink(&outside_dir, &link_module).expect("symlink module dir");

        let service = PluginService::new(&store);
        let err = service
            .uninstall("evil-mod", false)
            .expect_err("must reject symlinked module dir");
        assert!(matches!(err, AppError::InvalidInput(_)));
        assert!(outside_dir.join("keep.txt").is_file());

        let outside_cfg = tmp.path().join("outside.toml");
        fs::write(&outside_cfg, b"key = 1\n").expect("write outside cfg");
        let cfg_dir = store.paths().plugins_module_config_dir();
        fs::create_dir_all(&cfg_dir).expect("create cfg dir");
        symlink(&outside_cfg, cfg_dir.join("evil-cfg.toml")).expect("symlink cfg");

        let err2 = service
            .uninstall("evil-cfg", true)
            .expect_err("must reject symlinked config file");
        assert!(matches!(err2, AppError::InvalidInput(_)));
        assert!(outside_cfg.is_file());
    }
}

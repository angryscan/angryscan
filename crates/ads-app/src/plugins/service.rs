//! Keyless `PluginService` managing `plugins/trust.toml`, `plugins/state.toml`,
//! `plugins/modules/`, and `plugins/config/<id>.toml` directly over `WorkspaceStore`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ads_config::{
    ConfigError, IsolationOverride, PluginStateConfig, WorkspaceStore,
    validate_plugin_registry_config, validate_safe_id,
};
use ads_pack::{builtin_pubkeys, parse_pubkey_hex};
use ads_plugin::tuf::{
    MAX_ROOT_BYTES, TargetsMetadata, TufError, TufModuleDescriptor, verify_bootstrap_root,
};
use ads_plugin::{
    BundleError, BundleStreamLimits, ExecutionPolicy, NativeTrustOrigin, PluginAbi, PluginError,
    PluginIsolation, PluginLocales, RegistryTrustStore, UiFieldDescriptor,
    install_adsbundle_to_modules_dir, select_execution_mode_with_policy,
    verify_adsbundle_file_streaming,
};
use ads_plugin_runtime::current_native_target_triple;
use semver::Version;
use serde_json::{Map, Value};
use tempfile::TempDir;

use crate::error::AppError;

use super::{
    BundleInstallReport, BundleVerificationReport, InstalledPluginInfo, MAX_PLUGIN_META_BYTES,
    PluginTrustSummary, RegistryCatalogModule, RegistryInitReport, RegistryInstallReport,
    RegistryUpdateReport, TufMetadataStore, WASM_TARGET_TRIPLE,
    build_registry_trust_store_from_config, execution_mode_label, host_core_version,
    load_module_config_value, load_optional_config_schema_in_dir, load_optional_manifest_in_dir,
    load_verified_config_schema, load_verified_config_schema_from_companions,
    load_verified_manifest, load_verified_manifest_from_parts, map_isolation_override,
    parse_pubkey_arg, read_bounded_regular_text, resolve_registry_candidates,
    summarize_registry_module, trust_origin_label, try_registry_candidates,
    validate_plugin_config_against_schema, verify_installed_module_auto_target,
    verify_installed_module_auto_target_lazy,
};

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

        let mut ftl_entries = BTreeMap::new();
        for (relpath, full_path) in lazy.companion_paths() {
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

        let locales = if ftl_entries.is_empty() {
            None
        } else {
            Some(PluginLocales::from_ftl_map(ftl_entries)?)
        };
        Ok(schema.ui_descriptors(locales.as_ref(), locale)?)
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

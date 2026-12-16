//! Runtime cryptographic autoloading of enabled workspace plugins during `Workspace::open`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use ads_config::{ExtractorTierSetting, IsolationOverride, WorkspaceStore};
use ads_export::ExporterRegistry;
use ads_extract::{
    AttemptObserver, ExtractorRegistry, ExtractorTier, LocatorResolverDelegate,
    SharedSupervisorAttemptObserver,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    BundleError, ConfigSchema, DEFAULT_MAX_CONSECUTIVE_FAULTS, ExecutionMode, ExecutionPolicy,
    PluginAbi, PluginError, PluginIsolation, PluginKind, PluginManifest, PluginSupervisor,
    select_execution_mode_with_policy,
};
use ads_plugin_runtime::{
    ExporterRuntimeBackend, ExtractorRuntimeBackend, NativeInProcessRuntime, OutOfProcessPool,
    OutOfProcessPoolConfig, PluginExporterAdapter, PluginExporterBackend, PluginExtractorAdapter,
    PluginExtractorBackend, PluginLocatorDelegate, VerifiedInstalledModule, WasmSandbox,
    WasmSandboxConfig,
};

use crate::error::AppError;

use super::{
    MAX_PLUGIN_META_BYTES, PluginLoadWarning, build_registry_trust_store_from_config,
    host_core_version, load_manifest_from_path, load_module_config_value, map_isolation_override,
    read_bounded_regular_text, validate_plugin_config_against_schema,
    verify_installed_module_auto_target,
};

/// Result of autoloading workspace plugins during [`crate::Workspace::open`].
pub(crate) struct AutoloadedPlugins {
    pub(crate) extractor_registry: Option<Arc<ExtractorRegistry>>,
    pub(crate) attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    pub(crate) locator_delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
    pub(crate) exporter_registry: Arc<ExporterRegistry>,
    pub(crate) warnings: Vec<PluginLoadWarning>,
}

/// Cryptographically verifies and loads enabled workspace plugins into `ExtractorRegistry`,
/// `FormatLocatorResolver` delegates, `ExporterRegistry`, and `SharedSupervisorAttemptObserver`,
/// while strictly preserving priority of explicit `WorkspaceOpenOptions` overrides.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn autoload_workspace_plugins(
    store: &WorkspaceStore,
    governor: &Arc<MemoryGovernor>,
    memory_profile: MemoryProfile,
    explicit_extractor_registry: Option<Arc<ExtractorRegistry>>,
    explicit_attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    explicit_locator_delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
    explicit_exporter_registry: Option<Arc<ExporterRegistry>>,
) -> Result<AutoloadedPlugins, AppError> {
    let trust_cfg = store.load_plugin_trust()?;
    let state_cfg = store.load_plugin_state()?;
    let trust_store = build_registry_trust_store_from_config(&trust_cfg, &[])?;
    let modules_dir = store.paths().plugins_modules_dir();
    let core_version = host_core_version()?;

    let mut warnings = Vec::new();

    for id in state_cfg.isolation_overrides.keys() {
        if !modules_dir.join(id).is_dir() {
            warnings.push(PluginLoadWarning::UnknownIsolationOverride {
                plugin_id: id.clone(),
            });
        }
    }

    let build_extractor_reg = explicit_extractor_registry.is_none();
    let mut extractor_reg = ExtractorRegistry::with_builtin_extractors();
    let mut extractor_reg_modified = false;

    let mut supervisor_observer = SharedSupervisorAttemptObserver::new();
    let mut supervisor_observer_modified = false;

    let mut locator_delegates = explicit_locator_delegates;

    let build_exporter_reg = explicit_exporter_registry.is_none();
    let mut exporter_reg = ExporterRegistry::with_builtin_exporters();

    let mut seen_enabled = BTreeSet::new();
    for plugin_id in &state_cfg.enabled {
        if !seen_enabled.insert(plugin_id.as_str()) {
            continue;
        }
        let plugin_dir = modules_dir.join(plugin_id);
        if !plugin_dir.is_dir() {
            warnings.push(PluginLoadWarning::UnknownEnabledPlugin {
                plugin_id: plugin_id.clone(),
            });
            continue;
        }

        let override_iso = state_cfg.isolation_overrides.get(plugin_id).copied();
        let verified = match verify_installed_module_auto_target(&plugin_dir, plugin_id, &trust_store)
        {
            Ok(v) => v,
            Err(BundleError::InvalidRegistrySignature)
                if override_iso == Some(IsolationOverride::InProcess) =>
            {
                return Err(AppError::Plugin(PluginError::IsolationPolicyViolation(
                    format!(
                        "untrusted native plugin '{plugin_id}' cannot be downgraded to in-process execution"
                    ),
                )));
            }
            Err(err) => return Err(AppError::Bundle(err)),
        };

        if !verified.module.requires_core.matches(&core_version) {
            return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
                required: verified.module.requires_core.to_string(),
                host: core_version.to_string(),
            }));
        }

        // Load manifest.toml and config.schema.json strictly from cryptographically verified
        // companion_paths — never from unverified files on disk.
        let manifest = load_verified_manifest(&verified)?;
        let config_val = load_module_config_value(store, plugin_id)?;
        if let Some(schema) = load_verified_config_schema(&verified, manifest.as_ref())? {
            validate_plugin_config_against_schema(&config_val, &schema)?;
        }
        let cfg_json_str = serde_json::to_string(&config_val).map_err(|err| {
            AppError::InvalidInput(format!(
                "failed to serialize plugin '{plugin_id}' config: {err}"
            ))
        })?;
        let cfg_json_bytes = cfg_json_str.as_bytes().to_vec();

        let manifest_iso = manifest
            .as_ref()
            .map_or(PluginIsolation::Auto, |m| m.isolation);
        let policy =
            ExecutionPolicy::with_override(manifest_iso, override_iso.map(map_isolation_override));
        let mode = select_execution_mode_with_policy(
            verified.module.abi,
            verified.trust_origin,
            policy,
        )?;

        match verified.module.kind {
            PluginKind::Extractor => {
                if !build_extractor_reg {
                    continue;
                }
                let (backend, default_tier) = load_extractor_backend(
                    &verified,
                    mode,
                    &cfg_json_str,
                    cfg_json_bytes,
                    governor,
                    memory_profile,
                )?;
                let backend_dyn: Arc<dyn ExtractorRuntimeBackend> = backend;

                let ext_meta = manifest.as_ref().and_then(|m| m.extractor.as_ref());
                let fallback_format = ext_meta
                    .map(|m| m.format_name.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| infer_format_from_plugin_id(plugin_id));

                let mut adapter = PluginExtractorAdapter::from_backend(
                    plugin_id,
                    default_tier,
                    fallback_format,
                    Arc::clone(&backend_dyn),
                )?;
                if let Some(meta) = ext_meta {
                    if let Some(priority) = meta.priority {
                        adapter = adapter.with_priority(priority);
                    }
                    if !meta.extensions.is_empty() {
                        adapter = adapter.with_extensions(meta.extensions.iter().cloned());
                    }
                    if !meta.mime_types.is_empty() {
                        adapter = adapter.with_mime_types(meta.mime_types.iter().cloned());
                    }
                }
                let caps_for_delegate = adapter.runtime_capabilities().clone();
                extractor_reg.register(Arc::new(adapter));
                extractor_reg_modified = true;

                if caps_for_delegate.supports_reveal_resolve {
                    let mut delegate =
                        PluginLocatorDelegate::new(plugin_id, caps_for_delegate, backend_dyn);
                    if let Some(meta) = ext_meta
                        && !meta.extensions.is_empty()
                    {
                        delegate = delegate.with_extensions(meta.extensions.iter().cloned());
                    }
                    locator_delegates.push(Arc::new(delegate));
                }

                if explicit_attempt_observer.is_none() {
                    let sup = Arc::new(Mutex::new(PluginSupervisor::new(
                        plugin_id.clone(),
                        PluginKind::Extractor,
                        Arc::clone(governor),
                        DEFAULT_MAX_CONSECUTIVE_FAULTS,
                    )));
                    supervisor_observer.add_supervisor(sup);
                    supervisor_observer_modified = true;
                }
            }
            PluginKind::Exporter => {
                if !build_exporter_reg {
                    continue;
                }
                let backend =
                    load_exporter_backend(&verified, mode, cfg_json_bytes, governor, memory_profile)?;
                let backend_dyn: Arc<dyn ExporterRuntimeBackend> = backend;
                let format_id = infer_exporter_format_id(plugin_id, manifest.as_ref());
                let adapter = PluginExporterAdapter::new(format_id, false, backend_dyn);
                exporter_reg.register(Arc::new(adapter));
            }
            other => {
                warnings.push(PluginLoadWarning::UnsupportedPluginKindSkipped {
                    plugin_id: plugin_id.clone(),
                    plugin_kind: other.as_str().to_owned(),
                });
            }
        }
    }

    if build_extractor_reg {
        for extractor_id in &state_cfg.disabled_extractors {
            if extractor_reg.disable(extractor_id) {
                extractor_reg_modified = true;
            } else {
                warnings.push(PluginLoadWarning::UnknownDisabledExtractor {
                    extractor_id: extractor_id.clone(),
                });
            }
        }
        for (extractor_id, tier_setting) in &state_cfg.extractor_tier_overrides {
            if extractor_reg.override_tier(extractor_id, map_extractor_tier(*tier_setting)) {
                extractor_reg_modified = true;
            } else {
                warnings.push(PluginLoadWarning::UnknownExtractorTierOverride {
                    extractor_id: extractor_id.clone(),
                });
            }
        }
    }

    let final_extractor_registry = if let Some(explicit) = explicit_extractor_registry {
        Some(explicit)
    } else if build_extractor_reg && extractor_reg_modified {
        Some(Arc::new(extractor_reg))
    } else {
        None
    };

    let final_attempt_observer = if let Some(explicit) = explicit_attempt_observer {
        Some(explicit)
    } else if supervisor_observer_modified {
        Some(Arc::new(supervisor_observer) as Arc<dyn AttemptObserver + Send + Sync>)
    } else {
        None
    };

    let final_exporter_registry =
        explicit_exporter_registry.unwrap_or_else(|| Arc::new(exporter_reg));

    Ok(AutoloadedPlugins {
        extractor_registry: final_extractor_registry,
        attempt_observer: final_attempt_observer,
        locator_delegates,
        exporter_registry: final_exporter_registry,
        warnings,
    })
}

fn load_verified_manifest(
    verified: &VerifiedInstalledModule,
) -> Result<Option<PluginManifest>, AppError> {
    let Some(manifest_path) = verified.companion_paths.get("manifest.toml") else {
        return Ok(None);
    };
    let manifest = load_manifest_from_path(manifest_path)?;
    if manifest.id != verified.module.id {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "manifest id '{}' does not match signed bundle module id '{}'",
            manifest.id, verified.module.id
        ))));
    }
    if manifest.kind != verified.module.kind {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "manifest kind '{}' does not match signed bundle module kind '{}'",
            manifest.kind.as_str(),
            verified.module.kind.as_str()
        ))));
    }
    if manifest.abi != verified.module.abi {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "manifest abi '{}' does not match signed bundle module abi '{}'",
            manifest.abi.as_str(),
            verified.module.abi.as_str()
        ))));
    }
    Ok(Some(manifest))
}

fn load_verified_config_schema(
    verified: &VerifiedInstalledModule,
    manifest: Option<&PluginManifest>,
) -> Result<Option<ConfigSchema>, AppError> {
    if let Some(m) = manifest
        && let Some(schema_val) = &m.config_schema
    {
        return Ok(Some(ConfigSchema::from_value(schema_val.clone())?));
    }
    let Some(schema_path) = verified.companion_paths.get("config.schema.json") else {
        return Ok(None);
    };
    let content = read_bounded_regular_text(schema_path, MAX_PLUGIN_META_BYTES)?;
    Ok(Some(ConfigSchema::from_json_str(&content)?))
}

fn load_extractor_backend(
    verified: &VerifiedInstalledModule,
    mode: ExecutionMode,
    cfg_json_str: &str,
    cfg_json_bytes: Vec<u8>,
    governor: &Arc<MemoryGovernor>,
    memory_profile: MemoryProfile,
) -> Result<(Arc<PluginExtractorBackend>, ExtractorTier), AppError> {
    match mode {
        ExecutionMode::NativeInProcess => {
            let loaded = NativeInProcessRuntime::load_verified(
                verified,
                &cfg_json_bytes,
                Arc::clone(governor),
            )?;
            Ok((
                Arc::new(PluginExtractorBackend::NativeInProcess(Arc::new(loaded))),
                ExtractorTier::PluginNative,
            ))
        }
        ExecutionMode::NativeOutOfProcess => {
            let oop_cfg = OutOfProcessPoolConfig {
                effective_cpu_threads: governor.plan().cpu_threads,
                memory_profile,
                ..OutOfProcessPoolConfig::default()
            };
            let pool = OutOfProcessPool::from_verified(
                verified,
                cfg_json_bytes,
                Arc::clone(governor),
                oop_cfg,
            )?;
            Ok((
                Arc::new(PluginExtractorBackend::OutOfProcess(Arc::new(pool))),
                ExtractorTier::PluginNative,
            ))
        }
        ExecutionMode::WasmSandbox => {
            let sandbox = WasmSandbox::from_verified(
                verified,
                Arc::clone(governor),
                WasmSandboxConfig::default(),
            )?;
            sandbox.set_config_json(cfg_json_str);
            Ok((
                Arc::new(PluginExtractorBackend::Wasm(Arc::new(sandbox))),
                ExtractorTier::PluginWasm,
            ))
        }
    }
}

fn load_exporter_backend(
    verified: &VerifiedInstalledModule,
    mode: ExecutionMode,
    cfg_json_bytes: Vec<u8>,
    governor: &Arc<MemoryGovernor>,
    memory_profile: MemoryProfile,
) -> Result<Arc<PluginExporterBackend>, AppError> {
    match mode {
        ExecutionMode::NativeInProcess => {
            let loaded = NativeInProcessRuntime::load_verified(
                verified,
                &cfg_json_bytes,
                Arc::clone(governor),
            )?;
            Ok(Arc::new(PluginExporterBackend::NativeInProcess(Arc::new(
                loaded,
            ))))
        }
        ExecutionMode::NativeOutOfProcess => {
            let oop_cfg = OutOfProcessPoolConfig {
                effective_cpu_threads: governor.plan().cpu_threads,
                memory_profile,
                ..OutOfProcessPoolConfig::default()
            };
            let pool = OutOfProcessPool::from_verified(
                verified,
                cfg_json_bytes,
                Arc::clone(governor),
                oop_cfg,
            )?;
            Ok(Arc::new(PluginExporterBackend::OutOfProcess(Arc::new(pool))))
        }
        ExecutionMode::WasmSandbox => Err(AppError::Plugin(PluginError::IncompatibleAbiForKind {
            kind: PluginKind::Exporter,
            abi: PluginAbi::WasmWit,
        })),
    }
}

const fn map_extractor_tier(setting: ExtractorTierSetting) -> ExtractorTier {
    match setting {
        ExtractorTierSetting::BuiltinFast => ExtractorTier::BuiltinFast,
        ExtractorTierSetting::BuiltinStandard => ExtractorTier::BuiltinStandard,
        ExtractorTierSetting::PluginWasm => ExtractorTier::PluginWasm,
        ExtractorTierSetting::PluginNative => ExtractorTier::PluginNative,
    }
}

fn infer_format_from_plugin_id(plugin_id: &str) -> String {
    plugin_id
        .strip_prefix("ads-extractor-")
        .or_else(|| plugin_id.strip_prefix("ads-exporter-"))
        .unwrap_or(plugin_id)
        .to_owned()
}

fn infer_exporter_format_id(plugin_id: &str, manifest: Option<&PluginManifest>) -> String {
    if let Some(m) = manifest {
        for cap in &m.capabilities {
            if let Some(fmt) = cap
                .strip_prefix("exporter:")
                .or_else(|| cap.strip_prefix("format:"))
                && !fmt.is_empty()
            {
                return fmt.to_owned();
            }
        }
    }
    infer_format_from_plugin_id(plugin_id)
}

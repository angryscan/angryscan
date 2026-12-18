//! Runtime cryptographic autoloading of enabled workspace plugins during `Workspace::open`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use ads_config::{ExtractorTierSetting, IsolationOverride, WorkspaceStore};
use ads_detect::AnalyzerBackend;
use ads_export::ExporterRegistry;
use ads_extract::{
    AttemptObserver, ExtractorRegistry, ExtractorTier, LocatorResolverDelegate,
    SharedSupervisorAttemptObserver,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    AnalyzerManifestMetadata, BundleError, DEFAULT_MAX_CONSECUTIVE_FAULTS, ExecutionMode,
    ExecutionPolicy, PluginAbi, PluginError, PluginIsolation, PluginKind, PluginManifest,
    PluginSupervisor, select_execution_mode_with_policy,
};
use ads_plugin_runtime::{
    AnalyzerLaunchMode, ExporterRuntimeBackend, ExtractorRuntimeBackend, NativeInProcessRuntime,
    OutOfProcessPool, OutOfProcessPoolConfig, PluginAnalyzerAdapter, PluginAnalyzerConfig,
    PluginExporterAdapter, PluginExporterBackend, PluginExtractorAdapter, PluginExtractorBackend,
    PluginLocatorDelegate, VerifiedInstalledModule, WasmSandbox, WasmSandboxConfig,
};

use crate::error::AppError;

use super::{
    PluginLoadWarning, build_registry_trust_store_from_config, host_core_version,
    load_module_config_value, load_verified_config_schema_from_companions,
    load_verified_manifest_from_parts, map_isolation_override,
    validate_plugin_config_against_schema, verify_installed_module_auto_target_lazy,
};

/// Default estimated RSS footprint (MiB) when `[analyzer].estimated_rss_mib` is omitted.
const DEFAULT_ANALYZER_ESTIMATED_RSS_MIB: u32 = 256;

/// Result of autoloading workspace plugins during [`crate::Workspace::open`].
pub(crate) struct AutoloadedPlugins {
    pub(crate) analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
    pub(crate) extractor_registry: Option<Arc<ExtractorRegistry>>,
    pub(crate) attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    pub(crate) locator_delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
    pub(crate) exporter_registry: Arc<ExporterRegistry>,
    pub(crate) warnings: Vec<PluginLoadWarning>,
}

/// Cryptographically verifies and loads enabled workspace plugins into `AnalyzerBackend`s,
/// `ExtractorRegistry`, `FormatLocatorResolver` delegates, `ExporterRegistry`, and
/// `SharedSupervisorAttemptObserver`, while strictly preserving priority of explicit
/// `WorkspaceOpenOptions` overrides.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn autoload_workspace_plugins(
    store: &WorkspaceStore,
    governor: &Arc<MemoryGovernor>,
    memory_profile: MemoryProfile,
    disable_analyzers: bool,
    explicit_analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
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

    let mut analyzer_backends = if disable_analyzers {
        Vec::new()
    } else {
        explicit_analyzer_backends
    };
    let analyzer_budget_mib = (governor.plan().total_budget_bytes / (1024 * 1024)) / 2;
    let mut used_analyzer_rss_mib: u64 = 0;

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
        let lazy_verified = match verify_installed_module_auto_target_lazy(
            &plugin_dir,
            plugin_id,
            &trust_store,
        ) {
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

        if lazy_verified.module().kind == PluginKind::Analyzer && disable_analyzers {
            continue;
        }

        if !lazy_verified.module().requires_core.matches(&core_version) {
            return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
                required: lazy_verified.module().requires_core.to_string(),
                host: core_version.to_string(),
            }));
        }

        // Load manifest.toml and config.schema.json strictly from cryptographically verified
        // companion_paths — never from unverified files on disk.
        let manifest = load_verified_manifest_from_parts(
            lazy_verified.module(),
            lazy_verified.companion_paths(),
        )?;
        let config_val = load_module_config_value(store, plugin_id)?;
        if let Some(schema) = load_verified_config_schema_from_companions(
            lazy_verified.companion_paths(),
            manifest.as_ref(),
        )? {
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
            lazy_verified.module().abi,
            lazy_verified.trust_origin(),
            policy,
        )?;

        match lazy_verified.module().kind {
            PluginKind::Analyzer => {
                let analyzer_meta = manifest
                    .as_ref()
                    .and_then(|m| m.analyzer.clone())
                    .unwrap_or_else(AnalyzerManifestMetadata::default);
                let est_rss_mib = analyzer_meta
                    .estimated_rss_mib
                    .unwrap_or(DEFAULT_ANALYZER_ESTIMATED_RSS_MIB);
                let next_used = used_analyzer_rss_mib.saturating_add(u64::from(est_rss_mib));
                if next_used > analyzer_budget_mib {
                    warnings.push(PluginLoadWarning::AnalyzerSkippedMemoryBudget {
                        plugin_id: plugin_id.clone(),
                        estimated_rss_mib: est_rss_mib,
                        budget_mib: analyzer_budget_mib,
                    });
                    continue;
                }
                used_analyzer_rss_mib = next_used;

                let launch_mode = match mode {
                    ExecutionMode::NativeInProcess => AnalyzerLaunchMode::NativeInProcess,
                    ExecutionMode::NativeOutOfProcess => {
                        let oop_cfg = OutOfProcessPoolConfig {
                            effective_cpu_threads: governor.plan().cpu_threads,
                            memory_profile,
                            ..OutOfProcessPoolConfig::default()
                        }
                        .for_kind(PluginKind::Analyzer);
                        AnalyzerLaunchMode::NativeOutOfProcess(oop_cfg)
                    }
                    ExecutionMode::WasmSandbox => {
                        AnalyzerLaunchMode::WasmSandbox(WasmSandboxConfig::default())
                    }
                };

                let adapter = PluginAnalyzerAdapter::from_lazy_verified(
                    lazy_verified,
                    analyzer_meta,
                    launch_mode,
                    cfg_json_bytes,
                    Arc::clone(governor),
                    PluginAnalyzerConfig::default(),
                );
                analyzer_backends.push(Arc::new(adapter));
            }
            PluginKind::Extractor => {
                if !build_extractor_reg {
                    continue;
                }
                let (verified, _) = lazy_verified.verify_deferred_files()?;
                let (backend, default_tier) = load_extractor_backend(
                    verified,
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
                let (verified, _) = lazy_verified.verify_deferred_files()?;
                let backend = load_exporter_backend(
                    verified,
                    mode,
                    cfg_json_bytes,
                    governor,
                    memory_profile,
                )?;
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
        analyzer_backends,
        extractor_registry: final_extractor_registry,
        attempt_observer: final_attempt_observer,
        locator_delegates,
        exporter_registry: final_exporter_registry,
        warnings,
    })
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
            Ok(Arc::new(PluginExporterBackend::OutOfProcess(Arc::new(
                pool,
            ))))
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

//! Runtime cryptographic autoloading of enabled workspace plugins during `Workspace::open`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ads_config::{ExtractorTierSetting, IsolationOverride, WorkspaceStore};
use ads_detect::{AnalyzerBackend, CandidateBackend};
use ads_export::ExporterRegistry;
use ads_extract::{
    AttemptObserver, EscalateReason, ExtractError, ExtractorCapabilities, ExtractorRegistry,
    ExtractorTier, FormatExtractor, LocatorResolverDelegate, SharedSupervisorAttemptObserver,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    ADS_ERR_UNSUPPORTED, AnalyzerManifestMetadata, BundleError, DEFAULT_ENGINE_ESTIMATED_DB_MIB,
    DEFAULT_MAX_CONSECUTIVE_FAULTS, ExecutionMode, ExecutionPolicy, ExtractorManifestMetadata,
    NativeTrustOrigin, PluginAbi, PluginError, PluginIsolation, PluginKind, PluginManifest,
    PluginState, PluginSupervisor, PluginValidatorDispatcher, select_execution_mode_with_policy,
};
use ads_plugin_runtime::{
    AnalyzerLaunchMode, DEFAULT_MAX_OOP_WORKERS, ExporterRuntimeBackend, ExtractorLaunchMode,
    ExtractorRuntimeBackend, LazyExtractorBackend, LazyVerifiedInstalledModule,
    NativeInProcessRuntime, OutOfProcessPool, OutOfProcessPoolConfig, PluginAnalyzerAdapter,
    PluginAnalyzerConfig, PluginEngineAdapter, PluginExporterAdapter, PluginExporterBackend,
    PluginExtractorAdapter, PluginExtractorBackend, PluginLocatorDelegate, PluginValidatorBackend,
    ValidatorRuntimeBackend, VerifiedInstalledModule, WasmSandbox, WasmSandboxConfig,
};
use ads_types::PluginFaultSummary;
use ads_validate::{CustomValidator, Verdict};
use sha2::{Digest, Sha256};

use crate::error::AppError;
use crate::fingerprint::ActiveValidatorFingerprintMeta;

use super::connectors::{
    ConnectorFactory, ConnectorRegistry, ReadyConnectorEntry, companion_sha256_map,
};
use super::{
    PluginLoadWarning, build_registry_trust_store_from_config, host_core_version,
    load_module_config_value, load_verified_config_schema_from_companions,
    load_verified_manifest_from_parts, map_isolation_override,
    validate_plugin_config_against_schema, verify_installed_module_auto_target_lazy,
    verify_installed_module_auto_target_lazy_unsigned_for_test,
};

/// Composite [`CustomValidator`] combining an explicit host validator with autoloaded workspace
/// validator plugins using canonical priority `explicit > autoloaded`.
pub struct CompositeCustomValidator {
    explicit: Arc<dyn CustomValidator + Send + Sync>,
    autoloaded: Arc<dyn CustomValidator + Send + Sync>,
}

impl std::fmt::Debug for CompositeCustomValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeCustomValidator")
            .finish_non_exhaustive()
    }
}

impl CompositeCustomValidator {
    /// Creates a composite validator where `explicit` takes precedence over `autoloaded`.
    #[must_use]
    pub fn new(
        explicit: Arc<dyn CustomValidator + Send + Sync>,
        autoloaded: Arc<dyn CustomValidator + Send + Sync>,
    ) -> Self {
        Self {
            explicit,
            autoloaded,
        }
    }
}

impl CustomValidator for CompositeCustomValidator {
    fn handles_plugin(&self, plugin_id: &str) -> bool {
        self.explicit.handles_plugin(plugin_id) || self.autoloaded.handles_plugin(plugin_id)
    }

    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        if self.explicit.handles_plugin(plugin_id) {
            self.explicit
                .validate_batch(plugin_id, detector_key, candidates, out_verdicts);
        } else {
            self.autoloaded
                .validate_batch(plugin_id, detector_key, candidates, out_verdicts);
        }
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        if self.explicit.handles_plugin(plugin_id) {
            self.explicit.fault_summary(plugin_id)
        } else {
            self.autoloaded.fault_summary(plugin_id)
        }
    }
}

/// Default estimated RSS footprint (MiB) when `[analyzer].estimated_rss_mib` is omitted.
const DEFAULT_ANALYZER_ESTIMATED_RSS_MIB: u32 = 256;

/// Result of keylessly loading enabled workspace `PluginKind::Engine` plugins.
pub struct LoadedWorkspaceEngines {
    /// Loaded external [`CandidateBackend`]s (`PluginKind::Engine`).
    pub engines: Vec<Arc<dyn CandidateBackend>>,
    /// Non-fatal load-time warnings (isolation, ABI, platform, budget, unknown IDs).
    pub warnings: Vec<PluginLoadWarning>,
}

impl std::fmt::Debug for LoadedWorkspaceEngines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let engine_ids: Vec<&str> = self.engines.iter().map(|e| e.backend_id()).collect();
        f.debug_struct("LoadedWorkspaceEngines")
            .field("engines", &engine_ids)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Keylessly loads enabled workspace `PluginKind::Engine` plugins directly from [`WorkspaceStore`]
/// without unlocking `LedgerMasterKey`, preserving the exact same trust, isolation, schema/secret
/// validation, and `MemoryGovernor` admission rules as [`crate::Workspace::open`].
#[allow(clippy::too_many_lines)]
pub fn autoload_workspace_engines_keyless(
    store: &WorkspaceStore,
    disable_engines: bool,
) -> Result<LoadedWorkspaceEngines, AppError> {
    if disable_engines {
        return Ok(LoadedWorkspaceEngines {
            engines: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let trust_cfg = store.load_plugin_trust()?;
    let state_cfg = store.load_plugin_state()?;
    let ws_cfg = store.load_or_default_config()?;
    let trust_store = build_registry_trust_store_from_config(&trust_cfg, &[])?;
    let modules_dir = store.paths().plugins_modules_dir();
    let core_version = host_core_version()?;
    let governor = Arc::new(MemoryGovernor::from_system(
        ws_cfg.memory_profile.to_memory_profile(),
    ));

    let mut warnings = Vec::new();
    for id in state_cfg.isolation_overrides.keys() {
        if !modules_dir.join(id).is_dir() {
            warnings.push(PluginLoadWarning::UnknownIsolationOverride {
                plugin_id: id.clone(),
            });
        }
    }

    let engine_db_budget_bytes = governor.plan().total_budget_bytes / 8;
    let engine_budget_mib = (governor.plan().total_budget_bytes / (1024 * 1024)) / 8;
    let mut used_engine_db_bytes: u64 = 0;
    let mut engines: Vec<Arc<dyn CandidateBackend>> = Vec::new();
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

        if lazy_verified.module().kind != PluginKind::Engine {
            continue;
        }

        if !lazy_verified.module().requires_core.matches(&core_version) {
            return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
                required: lazy_verified.module().requires_core.to_string(),
                host: core_version.to_string(),
            }));
        }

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
        let cfg_json_bytes = serde_json::to_vec(&config_val).map_err(|err| {
            AppError::InvalidInput(format!(
                "failed to serialize plugin '{plugin_id}' config: {err}"
            ))
        })?;

        let manifest_iso = manifest
            .as_ref()
            .map_or(PluginIsolation::Auto, |m| m.isolation);
        let policy =
            ExecutionPolicy::with_override(manifest_iso, override_iso.map(map_isolation_override));
        let mode = match select_execution_mode_with_policy(
            lazy_verified.module().abi,
            lazy_verified.trust_origin(),
            policy,
        ) {
            Ok(mode) => mode,
            Err(PluginError::IsolationPolicyViolation(_)) => {
                warnings.push(PluginLoadWarning::UnsupportedEngineIsolation {
                    plugin_id: plugin_id.clone(),
                });
                continue;
            }
            Err(err) => return Err(AppError::Plugin(err)),
        };

        if let Some(adapter) = load_verified_engine_from_lazy(
            &lazy_verified,
            manifest.as_ref(),
            mode,
            &cfg_json_bytes,
            &governor,
            engine_db_budget_bytes,
            engine_budget_mib,
            &mut used_engine_db_bytes,
            &mut warnings,
        )? {
            engines.push(adapter);
        }
    }

    Ok(LoadedWorkspaceEngines { engines, warnings })
}

/// Result of keylessly indexing enabled workspace `PluginKind::Connector` plugins.
#[derive(Debug)]
pub struct LoadedWorkspaceConnectors {
    /// Lazy [`ConnectorRegistry`] populated with verified connector metadata (zero `dlopen`).
    pub registry: ConnectorRegistry,
    /// Non-fatal load-time warnings (isolation, unknown IDs).
    pub warnings: Vec<PluginLoadWarning>,
}

/// Keylessly indexes enabled workspace `PluginKind::Connector` plugins directly from
/// [`WorkspaceStore`] without unlocking `LedgerMasterKey` or loading `.adspack` files.
///
/// Mirrors the exact trust, isolation, and SHA-256 verification rules used by
/// [`crate::Workspace::open`]. Zero `dlopen` calls happen here; modules are verified and
/// loaded lazily on [`ConnectorRegistry::open_connection`].
#[allow(clippy::too_many_lines)]
pub fn autoload_workspace_connectors_keyless(
    store: &WorkspaceStore,
) -> Result<LoadedWorkspaceConnectors, AppError> {
    let trust_cfg = store.load_plugin_trust()?;
    let state_cfg = store.load_plugin_state()?;
    let ws_cfg = store.load_or_default_config()?;
    let trust_store = Arc::new(build_registry_trust_store_from_config(&trust_cfg, &[])?);
    let modules_dir = store.paths().plugins_modules_dir();
    let core_version = host_core_version()?;
    let governor = Arc::new(MemoryGovernor::from_system(
        ws_cfg.memory_profile.to_memory_profile(),
    ));

    let mut registry = ConnectorRegistry::new(governor);
    let mut warnings = Vec::new();
    for id in state_cfg.isolation_overrides.keys() {
        if !modules_dir.join(id).is_dir() {
            warnings.push(PluginLoadWarning::UnknownIsolationOverride {
                plugin_id: id.clone(),
            });
        }
    }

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

        if lazy_verified.module().kind != PluginKind::Connector {
            continue;
        }

        if !lazy_verified.module().requires_core.matches(&core_version) {
            return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
                required: lazy_verified.module().requires_core.to_string(),
                host: core_version.to_string(),
            }));
        }

        let manifest = load_verified_manifest_from_parts(
            lazy_verified.module(),
            lazy_verified.companion_paths(),
        )?;
        let config_schema = load_verified_config_schema_from_companions(
            lazy_verified.companion_paths(),
            manifest.as_ref(),
        )?;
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

        register_connector_from_lazy(
            &mut registry,
            plugin_id,
            &lazy_verified,
            manifest.as_ref(),
            config_schema,
            mode,
            &trust_store,
            &mut warnings,
        );
    }

    Ok(LoadedWorkspaceConnectors { registry, warnings })
}

#[allow(clippy::too_many_arguments)]
fn register_connector_from_lazy(
    connector_registry: &mut ConnectorRegistry,
    plugin_id: &str,
    lazy_verified: &LazyVerifiedInstalledModule,
    manifest: Option<&PluginManifest>,
    config_schema: Option<ads_plugin::ConfigSchema>,
    mode: ExecutionMode,
    trust_store: &Arc<ads_plugin::RegistryTrustStore>,
    warnings: &mut Vec<PluginLoadWarning>,
) {
    if connector_registry.has_plugin(plugin_id) {
        return;
    }
    if mode != ExecutionMode::NativeInProcess
        || lazy_verified.trust_origin() == NativeTrustOrigin::Untrusted
    {
        let reason = format!(
            "connector plugin '{plugin_id}' requires trusted native in-process execution (selected mode: {mode:?})"
        );
        connector_registry.register_blocked_isolation(plugin_id.to_owned(), reason);
        warnings.push(PluginLoadWarning::UnsupportedConnectorIsolation {
            plugin_id: plugin_id.to_owned(),
        });
        return;
    }

    let connector_dir = lazy_verified.module_dir().to_path_buf();
    let library_path = connector_dir.join(&lazy_verified.module().filename);
    connector_registry.register_ready(ReadyConnectorEntry {
        plugin_id: plugin_id.to_owned(),
        target_triple: lazy_verified.module().target_triple.clone(),
        module_dir: connector_dir,
        library_path,
        expected_artifact_sha256: lazy_verified.module().sha256_hex.clone(),
        expected_companion_sha256: companion_sha256_map(lazy_verified.module()),
        trust_store: Arc::clone(trust_store),
        connector_meta: manifest.and_then(|m| m.connector.clone()),
        config_schema: config_schema.map(Arc::new),
    });
}

/// Validates isolation, admission memory budget, ABI v1.3, and `probe_platform()` for a
/// lazy-verified `PluginKind::Engine` module, returning `Ok(Some(adapter))` on success or
/// `Ok(None)` after recording a typed [`PluginLoadWarning`] on non-fatal fallback conditions.
#[allow(clippy::too_many_arguments)]
pub fn load_verified_engine_from_lazy(
    lazy_verified: &LazyVerifiedInstalledModule,
    manifest: Option<&PluginManifest>,
    mode: ExecutionMode,
    cfg_json_bytes: &[u8],
    governor: &Arc<MemoryGovernor>,
    engine_db_budget_bytes: u64,
    engine_budget_mib: u64,
    used_engine_db_bytes: &mut u64,
    warnings: &mut Vec<PluginLoadWarning>,
) -> Result<Option<Arc<dyn CandidateBackend>>, AppError> {
    let plugin_id = lazy_verified.module().id.clone();

    if lazy_verified.trust_origin() == NativeTrustOrigin::Untrusted
        || mode != ExecutionMode::NativeInProcess
    {
        warnings.push(PluginLoadWarning::UnsupportedEngineIsolation { plugin_id });
        return Ok(None);
    }

    let estimated_db_mib = manifest
        .and_then(|m| m.engine.as_ref())
        .and_then(|e| e.estimated_db_mib)
        .unwrap_or(DEFAULT_ENGINE_ESTIMATED_DB_MIB);
    let estimated_db_bytes = u64::from(estimated_db_mib).saturating_mul(1024 * 1024);
    let next_used = used_engine_db_bytes.saturating_add(estimated_db_bytes);
    if next_used > engine_db_budget_bytes {
        warnings.push(PluginLoadWarning::EngineSkippedMemoryBudget {
            plugin_id,
            estimated_db_mib: u64::from(estimated_db_mib),
            budget_mib: engine_budget_mib,
        });
        return Ok(None);
    }

    let (verified, _) = lazy_verified.verify_deferred_files()?;
    let remaining_db_budget = engine_db_budget_bytes.saturating_sub(*used_engine_db_bytes);
    let adapter = match PluginEngineAdapter::load_in_process(
        verified,
        cfg_json_bytes,
        Arc::clone(governor),
        remaining_db_budget,
    ) {
        Ok(mut adapter) => {
            if let Some(dialect) = manifest
                .and_then(|m| m.engine.as_ref())
                .map(|e| e.dialect.as_str())
                .filter(|d| !d.is_empty())
            {
                adapter = adapter.with_dialect(dialect);
            }
            adapter
        }
        Err(PluginError::EngineAbiTooOld { .. }) => {
            warnings.push(PluginLoadWarning::EngineAbiTooOld { plugin_id });
            return Ok(None);
        }
        Err(PluginError::PluginInvocationFailed { status, message })
            if status == ADS_ERR_UNSUPPORTED =>
        {
            warnings.push(PluginLoadWarning::EnginePlatformUnsupported {
                plugin_id,
                reason: message,
            });
            return Ok(None);
        }
        Err(PluginError::IsolationPolicyViolation(_)) => {
            warnings.push(PluginLoadWarning::UnsupportedEngineIsolation { plugin_id });
            return Ok(None);
        }
        Err(err) => return Err(AppError::Plugin(err)),
    };

    *used_engine_db_bytes = next_used;
    Ok(Some(Arc::new(adapter)))
}

/// Result of autoloading workspace plugins during [`crate::Workspace::open`].
pub(crate) struct AutoloadedPlugins {
    pub(crate) candidate_backends: Vec<Arc<dyn CandidateBackend>>,
    pub(crate) analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
    pub(crate) custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    pub(crate) active_validators: Vec<ActiveValidatorFingerprintMeta>,
    pub(crate) extractor_registry: Option<Arc<ExtractorRegistry>>,
    pub(crate) attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    pub(crate) locator_delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
    pub(crate) exporter_registry: Arc<ExporterRegistry>,
    pub(crate) connector_registry: Arc<ConnectorRegistry>,
    pub(crate) warnings: Vec<PluginLoadWarning>,
}

/// Options controlling plugin autoloading during [`crate::Workspace::open`].
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct AutoloadOptions {
    pub(crate) memory_profile: MemoryProfile,
    pub(crate) disable_engines: bool,
    pub(crate) explicit_candidate_backends: Vec<Arc<dyn CandidateBackend>>,
    pub(crate) disable_analyzers: bool,
    pub(crate) explicit_analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
    pub(crate) disable_validators: bool,
    pub(crate) allow_unsigned_plugins_for_test: bool,
    pub(crate) explicit_custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    pub(crate) explicit_extractor_registry: Option<Arc<ExtractorRegistry>>,
    pub(crate) explicit_attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    pub(crate) explicit_locator_delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
    pub(crate) explicit_exporter_registry: Option<Arc<ExporterRegistry>>,
    pub(crate) connector_factories: BTreeMap<String, Arc<dyn ConnectorFactory>>,
}

/// [`AttemptObserver`] combining eager extractors (via [`SharedSupervisorAttemptObserver`])
/// with lazily initialized extractors whose [`LazyExtractorBackend`] and shared runtime pool
/// already record every fault once on the same `Arc<Mutex<PluginSupervisor>>` (preventing
/// double-counting and preserving original diagnostic `last_error` messages).
struct AutoloadExtractorAttemptObserver {
    eager: SharedSupervisorAttemptObserver,
    lazy: BTreeMap<String, Arc<Mutex<PluginSupervisor>>>,
}

impl AutoloadExtractorAttemptObserver {
    fn new() -> Self {
        Self {
            eager: SharedSupervisorAttemptObserver::new(),
            lazy: BTreeMap::new(),
        }
    }

    fn add_eager(&mut self, supervisor: Arc<Mutex<PluginSupervisor>>) {
        self.eager.add_supervisor(supervisor);
    }

    fn add_lazy(&mut self, supervisor: Arc<Mutex<PluginSupervisor>>) {
        let plugin_id = {
            let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
            guard.plugin_id().to_owned()
        };
        self.lazy.insert(plugin_id, supervisor);
    }
}

impl AttemptObserver for AutoloadExtractorAttemptObserver {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        if let Some(sup) = self.lazy.get(&caps.id) {
            return sup.lock().unwrap_or_else(PoisonError::into_inner).state()
                != PluginState::DisabledFaulted;
        }
        self.eager.is_candidate_enabled(caps)
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        if let Some(sup) = self.lazy.get(&caps.id) {
            return sup.lock().unwrap_or_else(PoisonError::into_inner).state()
                != PluginState::DisabledFaulted;
        }
        self.eager.before_attempt(caps)
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        if let Some(sup) = self.lazy.get(&caps.id) {
            sup.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record_success();
            return;
        }
        self.eager.on_completed(caps);
    }

    fn on_escalate(&self, caps: &ExtractorCapabilities, reason: &EscalateReason) {
        self.eager.on_escalate(caps, reason);
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        if self.lazy.contains_key(&caps.id) {
            // `LazyExtractorBackend` (and its shared `OutOfProcessPool` / `WasmSandbox`) already
            // recorded this failure once with full typed diagnostic context on the shared
            // `PluginSupervisor`. Do not double-count or overwrite `last_error`.
            return;
        }
        self.eager.on_error(caps, error);
    }
}

type AutoloadedLocatorDelegate = (
    (ExtractorTier, u16, String),
    Arc<dyn LocatorResolverDelegate>,
);

/// Cryptographically verifies and loads enabled workspace plugins into `CandidateBackend`s,
/// `AnalyzerBackend`s, `PluginValidatorDispatcher`, `ExtractorRegistry`, `FormatLocatorResolver`
/// delegates, `ExporterRegistry`, and `SharedSupervisorAttemptObserver`, while strictly preserving
/// priority of explicit `WorkspaceOpenOptions` overrides.
#[allow(clippy::too_many_lines)]
pub(crate) fn autoload_workspace_plugins(
    store: &WorkspaceStore,
    governor: &Arc<MemoryGovernor>,
    opts: AutoloadOptions,
) -> Result<AutoloadedPlugins, AppError> {
    let AutoloadOptions {
        memory_profile,
        disable_engines,
        explicit_candidate_backends,
        disable_analyzers,
        explicit_analyzer_backends,
        disable_validators,
        allow_unsigned_plugins_for_test,
        explicit_custom_validator,
        explicit_extractor_registry,
        explicit_attempt_observer,
        explicit_locator_delegates,
        explicit_exporter_registry,
        connector_factories,
    } = opts;
    let trust_cfg = store.load_plugin_trust()?;
    let state_cfg = store.load_plugin_state()?;
    let trust_store = Arc::new(build_registry_trust_store_from_config(&trust_cfg, &[])?);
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

    let mut supervisor_observer = AutoloadExtractorAttemptObserver::new();
    let mut supervisor_observer_modified = false;

    let mut locator_delegates = explicit_locator_delegates;
    let mut autoloaded_locator_delegates: Vec<AutoloadedLocatorDelegate> = Vec::new();

    let build_exporter_reg = explicit_exporter_registry.is_none();
    let mut exporter_reg = ExporterRegistry::with_builtin_exporters();

    let mut connector_registry = ConnectorRegistry::new(Arc::clone(governor));
    for (plugin_id, factory) in connector_factories {
        connector_registry.register_factory(plugin_id, factory);
    }

    let mut candidate_backends = if disable_engines {
        Vec::new()
    } else {
        explicit_candidate_backends
    };
    let engine_db_budget_bytes = governor.plan().total_budget_bytes / 8;
    let engine_budget_mib = (governor.plan().total_budget_bytes / (1024 * 1024)) / 8;
    let mut used_engine_db_bytes: u64 = 0;

    let mut analyzer_backends = if disable_analyzers {
        Vec::new()
    } else {
        explicit_analyzer_backends
    };
    let analyzer_budget_mib = (governor.plan().total_budget_bytes / (1024 * 1024)) / 2;
    let mut used_analyzer_rss_mib: u64 = 0;

    let mut validator_dispatcher = PluginValidatorDispatcher::new();
    let mut autoloaded_validator_metas: Vec<ActiveValidatorFingerprintMeta> = Vec::new();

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
        let (lazy_verified, bypassed_unsigned_for_test) =
            match verify_installed_module_auto_target_lazy(&plugin_dir, plugin_id, &trust_store) {
                Ok(v) => (v, false),
                Err(BundleError::InvalidRegistrySignature)
                    if override_iso == Some(IsolationOverride::InProcess) =>
                {
                    return Err(AppError::Plugin(PluginError::IsolationPolicyViolation(
                        format!(
                            "untrusted native plugin '{plugin_id}' cannot be downgraded to in-process execution"
                        ),
                    )));
                }
                Err(BundleError::InvalidRegistrySignature) if allow_unsigned_plugins_for_test => {
                    let v = verify_installed_module_auto_target_lazy_unsigned_for_test(
                        &plugin_dir,
                        plugin_id,
                    )?;
                    if v.module().kind != PluginKind::Validator
                        || v.module().abi != PluginAbi::NativeCAbi
                    {
                        return Err(AppError::Bundle(BundleError::InvalidRegistrySignature));
                    }
                    (v, true)
                }
                Err(err) => return Err(AppError::Bundle(err)),
            };

        if lazy_verified.module().kind == PluginKind::Analyzer && disable_analyzers {
            continue;
        }
        if lazy_verified.module().kind == PluginKind::Engine && disable_engines {
            continue;
        }
        if lazy_verified.module().kind == PluginKind::Validator && disable_validators {
            continue;
        }
        if bypassed_unsigned_for_test {
            warnings.push(
                PluginLoadWarning::UnsignedPluginSignatureCheckBypassedForTest {
                    plugin_id: plugin_id.clone(),
                },
            );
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
        let config_schema = load_verified_config_schema_from_companions(
            lazy_verified.companion_paths(),
            manifest.as_ref(),
        )?;
        let (cfg_json_str, cfg_json_bytes) = if lazy_verified.module().kind == PluginKind::Connector
        {
            // Connector connection parameters live in `connections/<id>.toml`, not `plugins/config/<id>.toml`.
            (String::new(), Vec::new())
        } else {
            let config_val = load_module_config_value(store, plugin_id)?;
            if let Some(ref schema) = config_schema {
                validate_plugin_config_against_schema(&config_val, schema)?;
            }
            let json_str = serde_json::to_string(&config_val).map_err(|err| {
                AppError::InvalidInput(format!(
                    "failed to serialize plugin '{plugin_id}' config: {err}"
                ))
            })?;
            let json_bytes = json_str.as_bytes().to_vec();
            (json_str, json_bytes)
        };

        let manifest_iso = manifest
            .as_ref()
            .map_or(PluginIsolation::Auto, |m| m.isolation);
        let policy =
            ExecutionPolicy::with_override(manifest_iso, override_iso.map(map_isolation_override));
        let mode = match select_execution_mode_with_policy(
            lazy_verified.module().abi,
            lazy_verified.trust_origin(),
            policy,
        ) {
            Ok(mode) => mode,
            Err(PluginError::IsolationPolicyViolation(_))
                if lazy_verified.module().kind == PluginKind::Engine =>
            {
                warnings.push(PluginLoadWarning::UnsupportedEngineIsolation {
                    plugin_id: plugin_id.clone(),
                });
                continue;
            }
            Err(err) => return Err(AppError::Plugin(err)),
        };

        match lazy_verified.module().kind {
            PluginKind::Engine => {
                if let Some(adapter) = load_verified_engine_from_lazy(
                    &lazy_verified,
                    manifest.as_ref(),
                    mode,
                    &cfg_json_bytes,
                    governor,
                    engine_db_budget_bytes,
                    engine_budget_mib,
                    &mut used_engine_db_bytes,
                    &mut warnings,
                )? {
                    candidate_backends.push(adapter);
                }
            }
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
                let ext_meta = manifest.as_ref().and_then(|m| m.extractor.as_ref());
                let sup = Arc::new(Mutex::new(PluginSupervisor::new(
                    plugin_id.clone(),
                    PluginKind::Extractor,
                    Arc::clone(governor),
                    DEFAULT_MAX_CONSECUTIVE_FAULTS,
                )));
                let oop_cfg = build_extractor_oop_config(governor, memory_profile, ext_meta);

                let is_lazy_extractor = ext_meta.is_some_and(|m| m.lazy_init);
                let (backend_dyn, mut adapter): (
                    Arc<dyn ExtractorRuntimeBackend>,
                    PluginExtractorAdapter,
                ) = if let Some(meta) = ext_meta.filter(|m| m.lazy_init) {
                    let mut effective_meta = meta.clone();
                    if effective_meta.format_name.is_empty() {
                        effective_meta.format_name = infer_format_from_plugin_id(plugin_id);
                    }
                    let (launch_mode, default_tier) = match mode {
                        ExecutionMode::NativeInProcess => (
                            ExtractorLaunchMode::NativeInProcess,
                            ExtractorTier::PluginNative,
                        ),
                        ExecutionMode::NativeOutOfProcess => (
                            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg),
                            ExtractorTier::PluginNative,
                        ),
                        ExecutionMode::WasmSandbox => (
                            ExtractorLaunchMode::WasmSandbox(WasmSandboxConfig::default()),
                            ExtractorTier::PluginWasm,
                        ),
                    };
                    let lazy_backend = Arc::new(LazyExtractorBackend::new(
                        lazy_verified,
                        effective_meta,
                        launch_mode,
                        cfg_json_str,
                        cfg_json_bytes,
                        Arc::clone(governor),
                        Arc::clone(&sup),
                    ));
                    let runtime_caps = lazy_backend.capabilities().clone();
                    let backend_dyn: Arc<dyn ExtractorRuntimeBackend> = lazy_backend;
                    let adapter = PluginExtractorAdapter::new(
                        plugin_id,
                        default_tier,
                        runtime_caps,
                        Arc::clone(&backend_dyn),
                    );
                    (backend_dyn, adapter)
                } else {
                    let (verified, _) = lazy_verified.verify_deferred_files()?;
                    let (backend, default_tier) = load_extractor_backend(
                        verified,
                        mode,
                        &cfg_json_str,
                        cfg_json_bytes,
                        governor,
                        oop_cfg,
                    )?;
                    let backend_dyn: Arc<dyn ExtractorRuntimeBackend> = backend;
                    let fallback_format = ext_meta
                        .map(|m| m.format_name.clone())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| infer_format_from_plugin_id(plugin_id));
                    let adapter = PluginExtractorAdapter::from_backend(
                        plugin_id,
                        default_tier,
                        fallback_format,
                        Arc::clone(&backend_dyn),
                    )?;
                    (backend_dyn, adapter)
                };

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
                    if meta.supports_ocr {
                        adapter = adapter.with_supports_ocr(true);
                    }
                }
                let caps_for_delegate = adapter.runtime_capabilities().clone();
                let adapter_caps = adapter.capabilities();
                let delegate_tier = state_cfg
                    .extractor_tier_overrides
                    .get(plugin_id)
                    .map_or(adapter_caps.tier, |setting| map_extractor_tier(*setting));
                let delegate_priority = adapter_caps.priority;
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
                    autoloaded_locator_delegates.push((
                        (delegate_tier, delegate_priority, plugin_id.clone()),
                        Arc::new(delegate),
                    ));
                }

                if explicit_attempt_observer.is_none() {
                    if is_lazy_extractor {
                        supervisor_observer.add_lazy(sup);
                    } else {
                        supervisor_observer.add_eager(sup);
                    }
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
            PluginKind::Connector => {
                register_connector_from_lazy(
                    &mut connector_registry,
                    plugin_id,
                    &lazy_verified,
                    manifest.as_ref(),
                    config_schema,
                    mode,
                    &trust_store,
                    &mut warnings,
                );
            }
            PluginKind::Validator => {
                if explicit_custom_validator
                    .as_ref()
                    .is_some_and(|e| e.handles_plugin(plugin_id))
                {
                    warnings.push(PluginLoadWarning::ValidatorShadowedByExplicit {
                        plugin_id: plugin_id.clone(),
                    });
                    continue;
                }
                let (verified, _) = lazy_verified.verify_deferred_files()?;
                let config_sha256 = hex::encode(Sha256::digest(&cfg_json_bytes));
                let backend = load_validator_backend(
                    verified,
                    mode,
                    &cfg_json_str,
                    cfg_json_bytes,
                    governor,
                    memory_profile,
                )?;
                let runtime_backend = ValidatorRuntimeBackend::new(
                    plugin_id.clone(),
                    verified.module.version.to_string(),
                    config_sha256.clone(),
                    backend,
                );
                let supervisor = PluginSupervisor::with_default_threshold(
                    plugin_id.clone(),
                    PluginKind::Validator,
                    Arc::clone(governor),
                );
                runtime_backend.register_into(&mut validator_dispatcher, supervisor);
                autoloaded_validator_metas.push(ActiveValidatorFingerprintMeta {
                    plugin_id: plugin_id.clone(),
                    version: verified.module.version.to_string(),
                    config_sha256,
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

    let (final_custom_validator, active_validators): (
        Option<Arc<dyn CustomValidator + Send + Sync>>,
        Vec<ActiveValidatorFingerprintMeta>,
    ) = if validator_dispatcher.is_empty() {
        (explicit_custom_validator, Vec::new())
    } else {
        let autoloaded_arc: Arc<dyn CustomValidator + Send + Sync> = Arc::new(validator_dispatcher);
        let combined = match explicit_custom_validator {
            Some(explicit) => Arc::new(CompositeCustomValidator::new(explicit, autoloaded_arc))
                as Arc<dyn CustomValidator + Send + Sync>,
            None => autoloaded_arc,
        };
        (Some(combined), autoloaded_validator_metas)
    };

    autoloaded_locator_delegates.sort_by(|(a, _), (b, _)| a.cmp(b));
    locator_delegates.extend(autoloaded_locator_delegates.into_iter().map(|(_, d)| d));

    Ok(AutoloadedPlugins {
        candidate_backends,
        analyzer_backends,
        custom_validator: final_custom_validator,
        active_validators,
        extractor_registry: final_extractor_registry,
        attempt_observer: final_attempt_observer,
        locator_delegates,
        exporter_registry: final_exporter_registry,
        connector_registry: Arc::new(connector_registry),
        warnings,
    })
}

fn load_validator_backend(
    verified: &VerifiedInstalledModule,
    mode: ExecutionMode,
    cfg_json_str: &str,
    cfg_json_bytes: Vec<u8>,
    governor: &Arc<MemoryGovernor>,
    memory_profile: MemoryProfile,
) -> Result<PluginValidatorBackend, AppError> {
    match mode {
        ExecutionMode::NativeInProcess => {
            let loaded = NativeInProcessRuntime::load_verified(
                verified,
                &cfg_json_bytes,
                Arc::clone(governor),
            )?;
            Ok(PluginValidatorBackend::NativeInProcess(Arc::new(loaded)))
        }
        ExecutionMode::NativeOutOfProcess => {
            let oop_cfg = OutOfProcessPoolConfig {
                effective_cpu_threads: governor.plan().cpu_threads,
                memory_profile,
                ..OutOfProcessPoolConfig::default()
            }
            .for_kind(PluginKind::Validator);
            let pool = OutOfProcessPool::from_verified(
                verified,
                cfg_json_bytes,
                Arc::clone(governor),
                oop_cfg,
            )?;
            Ok(PluginValidatorBackend::OutOfProcess(Arc::new(pool)))
        }
        ExecutionMode::WasmSandbox => {
            let sandbox = WasmSandbox::from_verified(
                verified,
                Arc::clone(governor),
                WasmSandboxConfig::default(),
            )?;
            sandbox.set_config_json(cfg_json_str);
            Ok(PluginValidatorBackend::Wasm(Arc::new(sandbox)))
        }
    }
}

fn build_extractor_oop_config(
    governor: &Arc<MemoryGovernor>,
    memory_profile: MemoryProfile,
    ext_meta: Option<&ExtractorManifestMetadata>,
) -> OutOfProcessPoolConfig {
    let defaults = OutOfProcessPoolConfig::default();
    OutOfProcessPoolConfig {
        effective_cpu_threads: governor.plan().cpu_threads,
        max_oop_workers: ext_meta
            .and_then(|m| m.max_oop_workers)
            .unwrap_or(DEFAULT_MAX_OOP_WORKERS),
        memory_profile,
        frame_deadline: ext_meta
            .and_then(|m| m.frame_deadline_ms)
            .map_or(defaults.frame_deadline, Duration::from_millis),
        init_deadline: ext_meta
            .and_then(|m| m.init_deadline_ms)
            .map(Duration::from_millis),
        child_memory_limit_bytes: None,
        ..defaults
    }
}

fn load_extractor_backend(
    verified: &VerifiedInstalledModule,
    mode: ExecutionMode,
    cfg_json_str: &str,
    cfg_json_bytes: Vec<u8>,
    governor: &Arc<MemoryGovernor>,
    oop_cfg: OutOfProcessPoolConfig,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autoload_attempt_observer_is_candidate_enabled_checks_lazy_and_eager_supervisors() {
        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let lazy_sup = Arc::new(Mutex::new(PluginSupervisor::new(
            "ads-extractor-ocr-lazy",
            PluginKind::Extractor,
            Arc::clone(&gov),
            1,
        )));
        let eager_sup = Arc::new(Mutex::new(PluginSupervisor::new(
            "ads-extractor-ocr-eager",
            PluginKind::Extractor,
            Arc::clone(&gov),
            1,
        )));

        let mut observer = AutoloadExtractorAttemptObserver::new();
        observer.add_lazy(Arc::clone(&lazy_sup));
        observer.add_eager(Arc::clone(&eager_sup));

        let lazy_caps = ExtractorCapabilities::new(
            "ads-extractor-ocr-lazy",
            "pdf",
            ExtractorTier::PluginNative,
        )
        .with_supports_ocr(true);
        let eager_caps = ExtractorCapabilities::new(
            "ads-extractor-ocr-eager",
            "pdf",
            ExtractorTier::PluginNative,
        )
        .with_supports_ocr(true);

        assert!(observer.is_candidate_enabled(&lazy_caps));
        assert!(observer.is_candidate_enabled(&eager_caps));

        lazy_sup.lock().expect("lock").record_fault("lazy fault");
        assert!(!observer.is_candidate_enabled(&lazy_caps));
        assert!(observer.is_candidate_enabled(&eager_caps));

        eager_sup.lock().expect("lock").record_fault("eager fault");
        assert!(!observer.is_candidate_enabled(&eager_caps));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn autoload_locator_delegates_sorted_after_explicit_by_tier_priority_id() {
        use std::io::Cursor;
        use std::path::Path;

        use ads_extract::LocatorResolverDelegate;
        use ads_plugin_runtime::current_native_target_triple;
        use ads_types::Locator;
        use ed25519_dalek::{Signer, SigningKey};
        use serde_json::json;
        use tempfile::TempDir;

        use crate::plugins::PluginService;

        struct NamedExplicitDelegate(&'static str);

        impl LocatorResolverDelegate for NamedExplicitDelegate {
            fn delegate_name(&self) -> &str {
                self.0
            }

            fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
                false
            }
        }

        let tmp = TempDir::new().expect("tempdir");
        let ws_root = tmp.path().join("ws");
        let store = WorkspaceStore::portable(&ws_root);
        store.init_dirs().expect("init dirs");

        let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let target = current_native_target_triple();
        let svc = PluginService::new(&store);

        let install_lazy_extractor = |plugin_id: &str, format: &str, priority: u16| {
            let lib_name = format!("lib{}.so", plugin_id.replace('-', "_"));
            let lib_bytes = b"dummy-lazy-cdylib-bytes".as_slice();
            let manifest_toml = format!(
                r#"
id = "{plugin_id}"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:{format}"]
isolation = "out-of-process"
description = "Lazy test extractor"

[extractor]
format_name = "{format}"
extensions = ["pdf"]
priority = {priority}
lazy_init = true
supports_reveal_resolve = true
"#
            );
            let index = json!({
                "schema_version": 1,
                "generated_at": "2026-04-01T00:00:00Z",
                "modules": [{
                    "id": plugin_id,
                    "version": "1.0.0",
                    "kind": "extractor",
                    "abi": "native-c-abi",
                    "target_triple": target,
                    "filename": lib_name,
                    "sha256_hex": hex::encode(Sha256::digest(lib_bytes)),
                    "size_bytes": lib_bytes.len(),
                    "requires_core": ">=0.1.0",
                    "companions": [{
                        "filename": "manifest.toml",
                        "sha256_hex": hex::encode(Sha256::digest(manifest_toml.as_bytes())),
                        "size_bytes": manifest_toml.len(),
                        "install_relpath": "manifest.toml"
                    }]
                }]
            });
            let index_bytes = serde_json::to_vec(&index).expect("serialize index");
            let sig = signing_key.sign(&index_bytes);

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
            append("index.json", &index_bytes);
            append("index.sig", &sig.to_bytes());
            append(&format!("artifacts/{lib_name}"), lib_bytes);
            append("artifacts/manifest.toml", manifest_toml.as_bytes());
            let bundle_bytes = builder.into_inner().expect("finish tar");

            let bundle_path = tmp.path().join(format!("{plugin_id}.adsbundle"));
            std::fs::write(&bundle_path, &bundle_bytes).expect("write bundle");
            svc.install_bundle(&bundle_path, std::slice::from_ref(&pubkey_hex), true)
                .expect("install bundle");
            svc.enable(plugin_id).expect("enable plugin");
        };

        // Enable in deliberately unsorted order: ocr(200), pdfium(100), alpha(100),
        // plus a plugin whose tier is overridden to PluginWasm despite higher priority (300).
        install_lazy_extractor("ads-extractor-ocr", "ocr", 200);
        install_lazy_extractor("ads-extractor-pdfium", "pdf", 100);
        install_lazy_extractor("ads-extractor-alpha", "pdf", 100);
        install_lazy_extractor("ads-extractor-wasm-tier", "pdf", 300);

        let mut state_cfg = store.load_plugin_state().expect("load plugin state");
        state_cfg.extractor_tier_overrides.insert(
            String::from("ads-extractor-wasm-tier"),
            ExtractorTierSetting::PluginWasm,
        );
        store
            .save_plugin_state(&state_cfg)
            .expect("save plugin state with tier override");

        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let explicit: Vec<Arc<dyn LocatorResolverDelegate>> = vec![
            Arc::new(NamedExplicitDelegate("explicit-z")),
            Arc::new(NamedExplicitDelegate("explicit-a")),
        ];
        let loaded = autoload_workspace_plugins(
            &store,
            &gov,
            AutoloadOptions {
                memory_profile: MemoryProfile::Balanced,
                disable_engines: true,
                explicit_candidate_backends: Vec::new(),
                disable_analyzers: true,
                explicit_analyzer_backends: Vec::new(),
                disable_validators: true,
                allow_unsigned_plugins_for_test: false,
                explicit_custom_validator: None,
                explicit_extractor_registry: None,
                explicit_attempt_observer: None,
                explicit_locator_delegates: explicit,
                explicit_exporter_registry: None,
                connector_factories: BTreeMap::new(),
            },
        )
        .expect("autoload plugins");

        let names: Vec<&str> = loaded
            .locator_delegates
            .iter()
            .map(|d| d.delegate_name())
            .collect();
        assert_eq!(
            names,
            vec![
                "explicit-z",
                "explicit-a",
                "ads-extractor-wasm-tier",
                "ads-extractor-alpha",
                "ads-extractor-pdfium",
                "ads-extractor-ocr",
            ],
            "explicit delegates must come first in original order, followed by autoloaded delegates sorted by (tier, priority, id)"
        );
    }
}

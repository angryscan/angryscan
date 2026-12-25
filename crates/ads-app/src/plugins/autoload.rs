//! Runtime cryptographic autoloading of enabled workspace plugins during `Workspace::open`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ads_config::{ExtractorTierSetting, IsolationOverride, PluginStateConfig, WorkspaceStore};
use ads_detect::{AnalyzerBackend, CandidateBackend};
use ads_export::ExporterRegistry;
use ads_extract::{
    AttemptObserver, EscalateReason, ExtractError, ExtractorCapabilities, ExtractorRegistry,
    ExtractorTier, FormatExtractor,
};
use ads_extract_reveal::LocatorResolverDelegate;
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    ADS_ERR_UNSUPPORTED, AnalyzerManifestMetadata, BundleError, ConfigSchema,
    DEFAULT_ENGINE_ESTIMATED_DB_MIB, DEFAULT_MAX_CONSECUTIVE_FAULTS, ExecutionMode,
    ExecutionPolicy, ExtractorManifestMetadata, NativeTrustOrigin, PluginAbi, PluginError,
    PluginIsolation, PluginKind, PluginManifest, PluginState, PluginSupervisor,
    PluginValidatorDispatcher, RegistryTrustStore, select_execution_mode_with_policy,
};
use ads_plugin_runtime::{
    AnalyzerLaunchMode, DEFAULT_MAX_OOP_WORKERS, ExporterRuntimeBackend, ExtractorLaunchMode,
    ExtractorRuntimeBackend, LazyExtractorBackend, LazyVerifiedInstalledModule,
    NativeInProcessRuntime, OutOfProcessPool, OutOfProcessPoolConfig, PluginAnalyzerAdapter,
    PluginAnalyzerConfig, PluginEngineAdapter, PluginExporterAdapter, PluginExporterBackend,
    PluginExtractorAdapter, PluginExtractorBackend, PluginLocatorDelegate, PluginValidatorBackend,
    SharedSupervisorAttemptObserver, ValidatorRuntimeBackend, VerifiedInstalledModule, WasmSandbox,
    WasmSandboxConfig,
};
use ads_types::PluginFaultSummary;
use ads_validate::{CustomValidator, Verdict};
use semver::Version;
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

/// Kind filtering and test-only unsigned bypass policy applied by the shared autoload prelude.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
enum AutoloadKindPolicy {
    /// Keyless engine loader: strictly `allow_unsigned == false`, loads only `PluginKind::Engine`.
    EnginesOnly,
    /// Keyless connector loader: strictly `allow_unsigned == false`, loads only `PluginKind::Connector`.
    ConnectorsOnly,
    /// Full `Workspace::open` plugin loader with post-signature `disable_*` gates.
    Workspace {
        disable_engines: bool,
        disable_analyzers: bool,
        disable_validators: bool,
        allow_unsigned_plugins_for_test: bool,
    },
}

impl AutoloadKindPolicy {
    const fn allow_unsigned_for_test(self) -> bool {
        matches!(
            self,
            Self::Workspace {
                allow_unsigned_plugins_for_test: true,
                ..
            }
        )
    }

    const fn is_kind_enabled(self, kind: PluginKind) -> bool {
        match self {
            Self::EnginesOnly => matches!(kind, PluginKind::Engine),
            Self::ConnectorsOnly => matches!(kind, PluginKind::Connector),
            Self::Workspace {
                disable_engines,
                disable_analyzers,
                disable_validators,
                ..
            } => match kind {
                PluginKind::Engine => !disable_engines,
                PluginKind::Analyzer => !disable_analyzers,
                PluginKind::Validator => !disable_validators,
                PluginKind::Extractor | PluginKind::Exporter | PluginKind::Connector => true,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectedExecutionMode {
    Run(ExecutionMode),
    SkipUnsupportedEngineIsolation,
}

fn resolve_plugin_execution_mode(
    kind: PluginKind,
    abi: PluginAbi,
    trust_origin: NativeTrustOrigin,
    manifest_iso: PluginIsolation,
    override_iso: Option<IsolationOverride>,
) -> Result<SelectedExecutionMode, AppError> {
    let policy =
        ExecutionPolicy::with_override(manifest_iso, override_iso.map(map_isolation_override));
    match select_execution_mode_with_policy(abi, trust_origin, policy) {
        Ok(mode) => Ok(SelectedExecutionMode::Run(mode)),
        Err(PluginError::IsolationPolicyViolation(_)) if kind == PluginKind::Engine => {
            Ok(SelectedExecutionMode::SkipUnsupportedEngineIsolation)
        }
        Err(err) => Err(AppError::Plugin(err)),
    }
}

struct VerifiedAutoloadPlugin {
    plugin_id: String,
    lazy_verified: LazyVerifiedInstalledModule,
    manifest: Option<PluginManifest>,
    config_schema: Option<ConfigSchema>,
    cfg_json_str: String,
    cfg_json_bytes: Vec<u8>,
    mode: ExecutionMode,
}

/// Shared workspace trust, state, paths, and single-pass security prelude for plugin autoloading.
struct AutoloadPrelude<'a> {
    store: &'a WorkspaceStore,
    policy: AutoloadKindPolicy,
    state_cfg: PluginStateConfig,
    trust_store: Arc<RegistryTrustStore>,
    modules_dir: PathBuf,
    core_version: Version,
    enabled_idx: usize,
    seen_enabled: BTreeSet<String>,
}

impl<'a> AutoloadPrelude<'a> {
    fn load(
        store: &'a WorkspaceStore,
        policy: AutoloadKindPolicy,
    ) -> Result<(Self, Vec<PluginLoadWarning>), AppError> {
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

        Ok((
            Self {
                store,
                policy,
                state_cfg,
                trust_store,
                modules_dir,
                core_version,
                enabled_idx: 0,
                seen_enabled: BTreeSet::new(),
            },
            warnings,
        ))
    }

    fn load_keyless(
        store: &'a WorkspaceStore,
        policy: AutoloadKindPolicy,
    ) -> Result<(Self, Arc<MemoryGovernor>, Vec<PluginLoadWarning>), AppError> {
        let (prelude, warnings) = Self::load(store, policy)?;
        let ws_cfg = store.load_or_default_config()?;
        let governor = Arc::new(MemoryGovernor::from_system(
            ws_cfg.memory_profile.to_memory_profile(),
        ));
        Ok((prelude, governor, warnings))
    }

    fn next_verified(
        &mut self,
        warnings: &mut Vec<PluginLoadWarning>,
    ) -> Result<Option<VerifiedAutoloadPlugin>, AppError> {
        while self.enabled_idx < self.state_cfg.enabled.len() {
            let idx = self.enabled_idx;
            self.enabled_idx += 1;
            let plugin_id = &self.state_cfg.enabled[idx];
            if !self.seen_enabled.insert(plugin_id.clone()) {
                continue;
            }
            let plugin_dir = self.modules_dir.join(plugin_id);
            if !plugin_dir.is_dir() {
                warnings.push(PluginLoadWarning::UnknownEnabledPlugin {
                    plugin_id: plugin_id.clone(),
                });
                continue;
            }

            let override_iso = self.state_cfg.isolation_overrides.get(plugin_id).copied();
            let (lazy_verified, bypassed_unsigned_for_test) = verify_installed_plugin_module(
                &plugin_dir,
                plugin_id,
                &self.trust_store,
                override_iso,
                self.policy.allow_unsigned_for_test(),
            )?;

            // Security Invariant 4:
            // `disable_*` (and keyless kind filtering) executes strictly AFTER signature
            // verification so untrusted or tampered enabled modules never bypass verification.
            let kind = lazy_verified.module().kind;
            if !self.policy.is_kind_enabled(kind) {
                continue;
            }
            if bypassed_unsigned_for_test {
                warnings.push(
                    PluginLoadWarning::UnsignedPluginSignatureCheckBypassedForTest {
                        plugin_id: plugin_id.clone(),
                    },
                );
            }

            if !lazy_verified
                .module()
                .requires_core
                .matches(&self.core_version)
            {
                return Err(AppError::Plugin(PluginError::IncompatibleCoreVersion {
                    required: lazy_verified.module().requires_core.to_string(),
                    host: self.core_version.to_string(),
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
            let (cfg_json_str, cfg_json_bytes) =
                load_plugin_config_for_kind(self.store, plugin_id, kind, config_schema.as_ref())?;

            // Security Invariant 3:
            // Catching `IsolationPolicyViolation` into `UnsupportedEngineIsolation` + `continue`
            // applies strictly ONLY to `PluginKind::Engine`; all other kinds propagate the error.
            let manifest_iso = manifest
                .as_ref()
                .map_or(PluginIsolation::Auto, |m| m.isolation);
            let mode = match resolve_plugin_execution_mode(
                kind,
                lazy_verified.module().abi,
                lazy_verified.trust_origin(),
                manifest_iso,
                override_iso,
            )? {
                SelectedExecutionMode::Run(mode) => mode,
                SelectedExecutionMode::SkipUnsupportedEngineIsolation => {
                    warnings.push(PluginLoadWarning::UnsupportedEngineIsolation {
                        plugin_id: plugin_id.clone(),
                    });
                    continue;
                }
            };

            return Ok(Some(VerifiedAutoloadPlugin {
                plugin_id: plugin_id.clone(),
                lazy_verified,
                manifest,
                config_schema,
                cfg_json_str,
                cfg_json_bytes,
                mode,
            }));
        }
        Ok(None)
    }
}

/// Security Invariant 1:
/// `InvalidRegistrySignature` + `IsolationOverride::InProcess` MUST execute strictly BEFORE
/// `allow_unsigned_plugins_for_test` (which is strictly `false` in keyless modes and applies
/// ONLY to `PluginKind::Validator && PluginAbi::NativeCAbi`).
fn verify_installed_plugin_module(
    plugin_dir: &Path,
    plugin_id: &str,
    trust_store: &RegistryTrustStore,
    override_iso: Option<IsolationOverride>,
    allow_unsigned_for_test: bool,
) -> Result<(LazyVerifiedInstalledModule, bool), AppError> {
    match verify_installed_module_auto_target_lazy(plugin_dir, plugin_id, trust_store) {
        Ok(v) => Ok((v, false)),
        Err(BundleError::InvalidRegistrySignature)
            if override_iso == Some(IsolationOverride::InProcess) =>
        {
            Err(AppError::Plugin(PluginError::IsolationPolicyViolation(
                format!(
                    "untrusted native plugin '{plugin_id}' cannot be downgraded to in-process execution"
                ),
            )))
        }
        Err(BundleError::InvalidRegistrySignature) if allow_unsigned_for_test => {
            let v =
                verify_installed_module_auto_target_lazy_unsigned_for_test(plugin_dir, plugin_id)?;
            if v.module().kind != PluginKind::Validator || v.module().abi != PluginAbi::NativeCAbi {
                return Err(AppError::Bundle(BundleError::InvalidRegistrySignature));
            }
            Ok((v, true))
        }
        Err(err) => Err(AppError::Bundle(err)),
    }
}

/// Security Invariant 2:
/// `PluginKind::Connector` does NOT read `plugins/config/<id>.toml` (connector connection
/// parameters live in `connections/<id>.toml`). All other plugin kinds load and validate their
/// module config against `schema`.
fn load_plugin_config_for_kind(
    store: &WorkspaceStore,
    plugin_id: &str,
    kind: PluginKind,
    schema: Option<&ConfigSchema>,
) -> Result<(String, Vec<u8>), AppError> {
    if kind == PluginKind::Connector {
        return Ok((String::new(), Vec::new()));
    }
    let config_val = load_module_config_value(store, plugin_id)?;
    if let Some(schema) = schema {
        validate_plugin_config_against_schema(&config_val, schema)?;
    }
    let json_str = serde_json::to_string(&config_val).map_err(|err| {
        AppError::InvalidInput(format!(
            "failed to serialize plugin '{plugin_id}' config: {err}"
        ))
    })?;
    let json_bytes = json_str.as_bytes().to_vec();
    Ok((json_str, json_bytes))
}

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

    let (mut prelude, governor, mut warnings) =
        AutoloadPrelude::load_keyless(store, AutoloadKindPolicy::EnginesOnly)?;
    let engine_db_budget_bytes = governor.plan().total_budget_bytes / 8;
    let engine_budget_mib = (governor.plan().total_budget_bytes / (1024 * 1024)) / 8;
    let mut used_engine_db_bytes: u64 = 0;
    let mut engines: Vec<Arc<dyn CandidateBackend>> = Vec::new();

    while let Some(plugin) = prelude.next_verified(&mut warnings)? {
        if let Some(adapter) = load_verified_engine_from_lazy(
            &plugin.lazy_verified,
            plugin.manifest.as_ref(),
            plugin.mode,
            &plugin.cfg_json_bytes,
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
pub fn autoload_workspace_connectors_keyless(
    store: &WorkspaceStore,
) -> Result<LoadedWorkspaceConnectors, AppError> {
    let (mut prelude, governor, mut warnings) =
        AutoloadPrelude::load_keyless(store, AutoloadKindPolicy::ConnectorsOnly)?;
    let mut registry = ConnectorRegistry::new(governor);

    while let Some(plugin) = prelude.next_verified(&mut warnings)? {
        register_connector_from_lazy(
            &mut registry,
            &plugin.plugin_id,
            &plugin.lazy_verified,
            plugin.manifest.as_ref(),
            plugin.config_schema,
            plugin.mode,
            &prelude.trust_store,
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
    config_schema: Option<ConfigSchema>,
    mode: ExecutionMode,
    trust_store: &Arc<RegistryTrustStore>,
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
    let (mut prelude, mut warnings) = AutoloadPrelude::load(
        store,
        AutoloadKindPolicy::Workspace {
            disable_engines,
            disable_analyzers,
            disable_validators,
            allow_unsigned_plugins_for_test,
        },
    )?;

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

    while let Some(VerifiedAutoloadPlugin {
        plugin_id,
        lazy_verified,
        manifest,
        config_schema,
        cfg_json_str,
        cfg_json_bytes,
        mode,
    }) = prelude.next_verified(&mut warnings)?
    {
        let plugin_id = &plugin_id;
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
                let delegate_tier = prelude
                    .state_cfg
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
                    &prelude.trust_store,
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
        for extractor_id in &prelude.state_cfg.disabled_extractors {
            if extractor_reg.disable(extractor_id) {
                extractor_reg_modified = true;
            } else {
                warnings.push(PluginLoadWarning::UnknownDisabledExtractor {
                    extractor_id: extractor_id.clone(),
                });
            }
        }
        for (extractor_id, tier_setting) in &prelude.state_cfg.extractor_tier_overrides {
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

        use ads_extract_reveal::LocatorResolverDelegate;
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

    #[derive(Clone, Copy)]
    enum TestSigMode<'a> {
        Signed(&'a ed25519_dalek::SigningKey),
        BadSig,
        MissingSig,
    }

    struct TestModuleSpec<'a> {
        plugin_id: &'a str,
        kind: PluginKind,
        abi: PluginAbi,
        isolation: &'a str,
        extra_manifest_toml: &'a str,
        config_schema_json: Option<&'a str>,
    }

    fn setup_autoload_test_store() -> (
        tempfile::TempDir,
        WorkspaceStore,
        ed25519_dalek::SigningKey,
        Arc<MemoryGovernor>,
    ) {
        use ads_config::PluginTrustConfig;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let ws_root = tmp.path().join("ws");
        let store = WorkspaceStore::portable(&ws_root);
        store.init_dirs().expect("init dirs");

        let trusted_key = ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]);
        let pubkey_hex = hex::encode(trusted_key.verifying_key().to_bytes());
        store
            .save_plugin_trust(&PluginTrustConfig {
                schema_version: 1,
                use_builtin_keys: false,
                trusted_pubkeys: vec![pubkey_hex],
            })
            .expect("save plugin trust");

        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            256 * 1024 * 1024,
            None,
            2,
        ));
        (tmp, store, trusted_key, gov)
    }

    fn default_autoload_options() -> AutoloadOptions {
        AutoloadOptions {
            memory_profile: MemoryProfile::Balanced,
            disable_engines: false,
            explicit_candidate_backends: Vec::new(),
            disable_analyzers: false,
            explicit_analyzer_backends: Vec::new(),
            disable_validators: false,
            allow_unsigned_plugins_for_test: false,
            explicit_custom_validator: None,
            explicit_extractor_registry: None,
            explicit_attempt_observer: None,
            explicit_locator_delegates: Vec::new(),
            explicit_exporter_registry: None,
            connector_factories: BTreeMap::new(),
        }
    }

    fn write_test_installed_module(
        store: &WorkspaceStore,
        spec: &TestModuleSpec<'_>,
        sig_mode: TestSigMode<'_>,
    ) {
        use ads_plugin_runtime::current_native_target_triple;
        use ed25519_dalek::Signer;
        use serde_json::json;

        let mod_dir = store.paths().plugins_modules_dir().join(spec.plugin_id);
        std::fs::create_dir_all(&mod_dir).expect("create module dir");

        let (target_triple, filename) = match spec.abi {
            PluginAbi::NativeCAbi => (
                current_native_target_triple(),
                format!("lib{}.so", spec.plugin_id.replace(['-', '.'], "_")),
            ),
            PluginAbi::WasmWit => (
                crate::plugins::WASM_TARGET_TRIPLE,
                format!("{}.wasm", spec.plugin_id.replace(['-', '.'], "_")),
            ),
        };
        let artifact_bytes = b"dummy-plugin-artifact-bytes";
        let manifest_toml = format!(
            "id = \"{id}\"\n\
             version = \"1.0.0\"\n\
             kind = \"{kind}\"\n\
             abi = \"{abi}\"\n\
             license = \"Apache-2.0\"\n\
             requires_core = \">=0.1.0\"\n\
             capabilities = [\"{kind}:test\"]\n\
             isolation = \"{iso}\"\n\
             {extra}\n",
            id = spec.plugin_id,
            kind = spec.kind.as_str(),
            abi = spec.abi.as_str(),
            iso = spec.isolation,
            extra = spec.extra_manifest_toml,
        );
        std::fs::write(mod_dir.join("manifest.toml"), manifest_toml.as_bytes())
            .expect("write manifest");
        std::fs::write(mod_dir.join(&filename), artifact_bytes).expect("write artifact");

        let mut companions = vec![json!({
            "filename": "manifest.toml",
            "sha256_hex": hex::encode(Sha256::digest(manifest_toml.as_bytes())),
            "size_bytes": manifest_toml.len(),
            "install_relpath": "manifest.toml"
        })];
        if let Some(schema_str) = spec.config_schema_json {
            std::fs::write(mod_dir.join("config.schema.json"), schema_str.as_bytes())
                .expect("write config.schema.json");
            companions.push(json!({
                "filename": "config.schema.json",
                "sha256_hex": hex::encode(Sha256::digest(schema_str.as_bytes())),
                "size_bytes": schema_str.len(),
                "install_relpath": "config.schema.json"
            }));
        }

        let index = json!({
            "schema_version": 1,
            "generated_at": "2026-04-01T00:00:00Z",
            "modules": [{
                "id": spec.plugin_id,
                "version": "1.0.0",
                "kind": spec.kind.as_str(),
                "abi": spec.abi.as_str(),
                "target_triple": target_triple,
                "filename": filename,
                "sha256_hex": hex::encode(Sha256::digest(artifact_bytes)),
                "size_bytes": artifact_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": companions,
            }]
        });
        let index_bytes = serde_json::to_vec(&index).expect("serialize bundle-index.json");
        std::fs::write(mod_dir.join("bundle-index.json"), &index_bytes)
            .expect("write bundle-index.json");

        let sig_path = mod_dir.join("bundle-index.sig");
        let _ = std::fs::remove_file(&sig_path);
        match sig_mode {
            TestSigMode::Signed(sk) => {
                let sig = sk.sign(&index_bytes);
                std::fs::write(&sig_path, sig.to_bytes()).expect("write bundle-index.sig");
            }
            TestSigMode::BadSig => {
                std::fs::write(&sig_path, [0xEEu8; 64]).expect("write bad sig");
            }
            TestSigMode::MissingSig => {}
        }
    }

    #[test]
    fn security_invariant_1_in_process_override_precedes_unsigned_bypass_and_scopes_to_native_validator()
     {
        let (_tmp, store, _trusted_key, gov) = setup_autoload_test_store();

        let candidates = [
            ("test-eng", PluginKind::Engine, PluginAbi::NativeCAbi),
            ("test-conn", PluginKind::Connector, PluginAbi::NativeCAbi),
            ("test-ext", PluginKind::Extractor, PluginAbi::NativeCAbi),
            ("test-anl", PluginKind::Analyzer, PluginAbi::NativeCAbi),
            ("test-exp", PluginKind::Exporter, PluginAbi::NativeCAbi),
            ("test-val-wasm", PluginKind::Validator, PluginAbi::WasmWit),
            ("test-val-c", PluginKind::Validator, PluginAbi::NativeCAbi),
        ];

        for (plugin_id, kind, abi) in candidates {
            write_test_installed_module(
                &store,
                &TestModuleSpec {
                    plugin_id,
                    kind,
                    abi,
                    isolation: "auto",
                    extra_manifest_toml: "",
                    config_schema_json: None,
                },
                TestSigMode::MissingSig,
            );

            // 1a. With `IsolationOverride::InProcess`, EVERY unsigned/untrusted module MUST fail
            // with `IsolationPolicyViolation` strictly BEFORE `allow_unsigned_plugins_for_test`
            // (even when `allow_unsigned_plugins_for_test = true`, and in both keyless loaders).
            let mut overrides = BTreeMap::new();
            overrides.insert(String::from(plugin_id), IsolationOverride::InProcess);
            store
                .save_plugin_state(&PluginStateConfig {
                    schema_version: 1,
                    enabled: vec![String::from(plugin_id)],
                    isolation_overrides: overrides,
                    ..PluginStateConfig::default()
                })
                .expect("save state with InProcess override");

            let mut opts_allow = default_autoload_options();
            opts_allow.allow_unsigned_plugins_for_test = true;
            let ws_err = autoload_workspace_plugins(&store, &gov, opts_allow)
                .err()
                .expect("unsigned + InProcess must fail in workspace autoload");
            assert!(
                matches!(
                    ws_err,
                    AppError::Plugin(PluginError::IsolationPolicyViolation(_))
                ),
                "expected IsolationPolicyViolation before unsigned check for {plugin_id} ({kind:?}/{abi:?}), got {ws_err:?}"
            );

            let eng_err = autoload_workspace_engines_keyless(&store, false)
                .expect_err("unsigned + InProcess must fail in keyless engine autoload");
            assert!(
                matches!(
                    eng_err,
                    AppError::Plugin(PluginError::IsolationPolicyViolation(_))
                ),
                "expected IsolationPolicyViolation in engines_keyless for {plugin_id}, got {eng_err:?}"
            );

            let conn_err = autoload_workspace_connectors_keyless(&store)
                .expect_err("unsigned + InProcess must fail in keyless connector autoload");
            assert!(
                matches!(
                    conn_err,
                    AppError::Plugin(PluginError::IsolationPolicyViolation(_))
                ),
                "expected IsolationPolicyViolation in connectors_keyless for {plugin_id}, got {conn_err:?}"
            );

            // 1b. Without `InProcess` override:
            // - Keyless loaders ALWAYS enforce `allow_unsigned == false` (`InvalidRegistrySignature`).
            // - `autoload_workspace_plugins` with `allow_unsigned_plugins_for_test = true` rejects
            //   every non-`(Validator, NativeCAbi)` module with `InvalidRegistrySignature`.
            store
                .save_plugin_state(&PluginStateConfig {
                    schema_version: 1,
                    enabled: vec![String::from(plugin_id)],
                    ..PluginStateConfig::default()
                })
                .expect("save state without overrides");

            assert!(
                matches!(
                    autoload_workspace_engines_keyless(&store, false),
                    Err(AppError::Bundle(BundleError::InvalidRegistrySignature))
                ),
                "engines_keyless must reject unsigned {plugin_id}"
            );
            assert!(
                matches!(
                    autoload_workspace_connectors_keyless(&store),
                    Err(AppError::Bundle(BundleError::InvalidRegistrySignature))
                ),
                "connectors_keyless must reject unsigned {plugin_id}"
            );

            if !(kind == PluginKind::Validator && abi == PluginAbi::NativeCAbi) {
                let mut opts_allow = default_autoload_options();
                opts_allow.allow_unsigned_plugins_for_test = true;
                let err = autoload_workspace_plugins(&store, &gov, opts_allow)
                    .err()
                    .expect("non-native-validator unsigned plugin must be rejected");
                assert!(
                    matches!(err, AppError::Bundle(BundleError::InvalidRegistrySignature)),
                    "expected InvalidRegistrySignature for unsigned {plugin_id} ({kind:?}/{abi:?}), got {err:?}"
                );
            }
        }
    }

    #[test]
    fn security_invariant_2_connector_never_reads_plugins_config_toml_unlike_other_kinds() {
        use ads_config::ConfigError;

        let (_tmp, store, trusted_key, gov) = setup_autoload_test_store();
        let strict_schema = r#"{
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "api_secret": { "type": "string", "x-ads-widget": "password" }
            }
        }"#;

        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "ads-connector-s3",
                kind: PluginKind::Connector,
                abi: PluginAbi::NativeCAbi,
                isolation: "auto",
                extra_manifest_toml: "[connector]\ncategory = \"file_object\"\nuri_schemes = [\"s3\"]\n",
                config_schema_json: Some(strict_schema),
            },
            TestSigMode::Signed(&trusted_key),
        );

        // Write deliberately broken TOML directly to `plugins/config/ads-connector-s3.toml`
        // (using `plugin_config_path`, the exact path read by `load_plugin_config_raw`).
        let connector_cfg_path = store
            .paths()
            .plugin_config_path("ads-connector-s3")
            .expect("connector plugin_config_path");
        std::fs::create_dir_all(connector_cfg_path.parent().expect("parent"))
            .expect("mkdir plugins/config");
        std::fs::write(
            &connector_cfg_path,
            "{{{{ broken toml AND api_secret = \"plaintext\" !!!",
        )
        .expect("write poisoned connector plugin config");

        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![String::from("ads-connector-s3")],
                ..PluginStateConfig::default()
            })
            .expect("save connector state");

        let keyless_connectors = autoload_workspace_connectors_keyless(&store)
            .expect("keyless connector autoload must NOT read plugins/config/<id>.toml");
        assert_eq!(keyless_connectors.warnings, Vec::new());
        assert!(keyless_connectors.registry.has_plugin("ads-connector-s3"));

        let ws_loaded = autoload_workspace_plugins(&store, &gov, default_autoload_options())
            .expect("workspace connector autoload must NOT read plugins/config/<id>.toml");
        assert_eq!(ws_loaded.warnings, Vec::new());
        assert!(ws_loaded.connector_registry.has_plugin("ads-connector-s3"));

        // Also test valid TOML containing a plaintext secret in `plugins/config/ads-connector-s3.toml`.
        store
            .save_plugin_config_raw("ads-connector-s3", "api_secret = \"plaintext-secret\"\n")
            .expect("save valid toml with plaintext secret");
        assert!(autoload_workspace_connectors_keyless(&store).is_ok());
        assert!(autoload_workspace_plugins(&store, &gov, default_autoload_options()).is_ok());

        // Negative control: non-connector plugins (e.g. Engine) DO read and validate
        // `plugins/config/<id>.toml` in both keyless and workspace autoloaders.
        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "ads-engine-cfg-check",
                kind: PluginKind::Engine,
                abi: PluginAbi::NativeCAbi,
                isolation: "out-of-process",
                extra_manifest_toml: "[engine]\ndialect = \"vectorscan\"\n",
                config_schema_json: Some(strict_schema),
            },
            TestSigMode::Signed(&trusted_key),
        );
        let engine_cfg_path = store
            .paths()
            .plugin_config_path("ads-engine-cfg-check")
            .expect("engine plugin_config_path");
        std::fs::write(&engine_cfg_path, "{{{{ broken toml").expect("write broken engine config");
        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![String::from("ads-engine-cfg-check")],
                ..PluginStateConfig::default()
            })
            .expect("save engine state");

        assert!(matches!(
            autoload_workspace_engines_keyless(&store, false),
            Err(AppError::Config(ConfigError::InvalidConfig { .. }))
        ));
        assert!(matches!(
            autoload_workspace_plugins(&store, &gov, default_autoload_options()),
            Err(AppError::Config(ConfigError::InvalidConfig { .. }))
        ));

        store
            .save_plugin_config_raw(
                "ads-engine-cfg-check",
                "api_secret = \"plaintext-secret\"\n",
            )
            .expect("save plaintext secret engine config");
        assert!(matches!(
            autoload_workspace_engines_keyless(&store, false),
            Err(AppError::PlaintextSecretRejected { .. })
        ));
        assert!(matches!(
            autoload_workspace_plugins(&store, &gov, default_autoload_options()),
            Err(AppError::PlaintextSecretRejected { .. })
        ));
    }

    #[test]
    fn security_invariant_3_isolation_policy_violation_warns_only_for_engine_and_propagates_for_others()
     {
        // Direct unit check on `resolve_plugin_execution_mode` across all 6 `PluginKind` variants:
        // when `select_execution_mode_with_policy` returns `Err(IsolationPolicyViolation)`
        // (`NativeCAbi` + `Untrusted` + `IsolationOverride::InProcess`), ONLY `PluginKind::Engine`
        // converts it to `SkipUnsupportedEngineIsolation`; all other 5 kinds propagate the error.
        assert_eq!(
            resolve_plugin_execution_mode(
                PluginKind::Engine,
                PluginAbi::NativeCAbi,
                NativeTrustOrigin::Untrusted,
                PluginIsolation::Auto,
                Some(IsolationOverride::InProcess),
            )
            .expect("Engine IsolationPolicyViolation must degrade to skip+warning"),
            SelectedExecutionMode::SkipUnsupportedEngineIsolation
        );

        for non_engine_kind in [
            PluginKind::Connector,
            PluginKind::Validator,
            PluginKind::Extractor,
            PluginKind::Analyzer,
            PluginKind::Exporter,
        ] {
            let err = resolve_plugin_execution_mode(
                non_engine_kind,
                PluginAbi::NativeCAbi,
                NativeTrustOrigin::Untrusted,
                PluginIsolation::Auto,
                Some(IsolationOverride::InProcess),
            )
            .expect_err("non-Engine IsolationPolicyViolation must propagate");
            assert!(
                matches!(
                    err,
                    AppError::Plugin(PluginError::IsolationPolicyViolation(_))
                ),
                "expected IsolationPolicyViolation for {non_engine_kind:?}, got {err:?}"
            );
        }

        // End-to-end check: an enabled Engine whose isolation cannot run in-process emits
        // `UnsupportedEngineIsolation` and allows subsequent enabled plugins to load cleanly
        // in both `autoload_workspace_engines_keyless` and `autoload_workspace_plugins`.
        let (_tmp, store, trusted_key, gov) = setup_autoload_test_store();
        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "ads-engine-oop-skip",
                kind: PluginKind::Engine,
                abi: PluginAbi::NativeCAbi,
                isolation: "out-of-process",
                extra_manifest_toml: "[engine]\ndialect = \"vectorscan\"\n",
                config_schema_json: None,
            },
            TestSigMode::Signed(&trusted_key),
        );
        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "ads-analyzer-after-engine",
                kind: PluginKind::Analyzer,
                abi: PluginAbi::NativeCAbi,
                isolation: "out-of-process",
                extra_manifest_toml: "[analyzer]\ntarget_detectors = [\"pii.person_name\"]\nestimated_rss_mib = 16\n",
                config_schema_json: None,
            },
            TestSigMode::Signed(&trusted_key),
        );
        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![
                    String::from("ads-engine-oop-skip"),
                    String::from("ads-analyzer-after-engine"),
                ],
                ..PluginStateConfig::default()
            })
            .expect("save state");

        let keyless_engines = autoload_workspace_engines_keyless(&store, false)
            .expect("engines_keyless must warn and continue on non-in-process engine");
        assert!(keyless_engines.engines.is_empty());
        assert_eq!(
            keyless_engines.warnings,
            vec![PluginLoadWarning::UnsupportedEngineIsolation {
                plugin_id: String::from("ads-engine-oop-skip"),
            }]
        );

        let ws_loaded = autoload_workspace_plugins(&store, &gov, default_autoload_options())
            .expect("workspace autoload must warn on engine isolation and continue to analyzer");
        assert!(ws_loaded.candidate_backends.is_empty());
        assert_eq!(ws_loaded.analyzer_backends.len(), 1);
        assert_eq!(
            ws_loaded.warnings,
            vec![PluginLoadWarning::UnsupportedEngineIsolation {
                plugin_id: String::from("ads-engine-oop-skip"),
            }]
        );
    }

    #[test]
    fn security_invariant_4_workspace_disable_flags_execute_after_signature_verification() {
        let (_tmp, store, _trusted_key, gov) = setup_autoload_test_store();

        // `disable_engines`, `disable_analyzers`, and `disable_validators` in
        // `autoload_workspace_plugins` MUST NOT skip signature verification of enabled plugins!
        for (plugin_id, kind) in [
            ("tampered-engine", PluginKind::Engine),
            ("tampered-analyzer", PluginKind::Analyzer),
            ("tampered-validator", PluginKind::Validator),
        ] {
            write_test_installed_module(
                &store,
                &TestModuleSpec {
                    plugin_id,
                    kind,
                    abi: PluginAbi::NativeCAbi,
                    isolation: "auto",
                    extra_manifest_toml: "",
                    config_schema_json: None,
                },
                TestSigMode::BadSig,
            );
            store
                .save_plugin_state(&PluginStateConfig {
                    schema_version: 1,
                    enabled: vec![String::from(plugin_id)],
                    ..PluginStateConfig::default()
                })
                .expect("save tampered state");

            let mut opts_all_disabled = default_autoload_options();
            opts_all_disabled.disable_engines = true;
            opts_all_disabled.disable_analyzers = true;
            opts_all_disabled.disable_validators = true;

            let err = autoload_workspace_plugins(&store, &gov, opts_all_disabled)
                .err()
                .expect("disable_* must NOT bypass signature verification");
            assert!(
                matches!(err, AppError::Bundle(BundleError::InvalidRegistrySignature)),
                "expected InvalidRegistrySignature for disabled {plugin_id} ({kind:?}), got {err:?}"
            );
        }

        // Even with `allow_unsigned_plugins_for_test = true`, a disabled unsigned WasmWit
        // Validator MUST still fail with `InvalidRegistrySignature`, whereas a disabled unsigned
        // NativeCAbi Validator passes verification and skips cleanly without emitting a warning.
        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "unsigned-wasm-val",
                kind: PluginKind::Validator,
                abi: PluginAbi::WasmWit,
                isolation: "auto",
                extra_manifest_toml: "",
                config_schema_json: None,
            },
            TestSigMode::MissingSig,
        );
        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![String::from("unsigned-wasm-val")],
                ..PluginStateConfig::default()
            })
            .expect("save unsigned wasm validator");
        let mut opts_disabled_val = default_autoload_options();
        opts_disabled_val.disable_validators = true;
        opts_disabled_val.allow_unsigned_plugins_for_test = true;
        assert!(matches!(
            autoload_workspace_plugins(&store, &gov, opts_disabled_val),
            Err(AppError::Bundle(BundleError::InvalidRegistrySignature))
        ));

        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "unsigned-native-val-disabled",
                kind: PluginKind::Validator,
                abi: PluginAbi::NativeCAbi,
                isolation: "auto",
                extra_manifest_toml: "",
                config_schema_json: None,
            },
            TestSigMode::MissingSig,
        );
        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![String::from("unsigned-native-val-disabled")],
                ..PluginStateConfig::default()
            })
            .expect("save unsigned native validator");
        let mut opts_disabled_native_val = default_autoload_options();
        opts_disabled_native_val.disable_validators = true;
        opts_disabled_native_val.allow_unsigned_plugins_for_test = true;
        let loaded = autoload_workspace_plugins(&store, &gov, opts_disabled_native_val)
            .expect("disabled unsigned native validator skips after test-bypass check");
        assert!(loaded.custom_validator.is_none());
        assert_eq!(loaded.warnings, Vec::new());
    }

    #[test]
    fn security_invariant_4_keyless_kind_filters_execute_after_signature_verification() {
        let (_tmp, store, trusted_key, _gov) = setup_autoload_test_store();

        for (plugin_id, kind) in [
            ("tampered-engine", PluginKind::Engine),
            ("tampered-analyzer", PluginKind::Analyzer),
        ] {
            write_test_installed_module(
                &store,
                &TestModuleSpec {
                    plugin_id,
                    kind,
                    abi: PluginAbi::NativeCAbi,
                    isolation: "auto",
                    extra_manifest_toml: "",
                    config_schema_json: None,
                },
                TestSigMode::BadSig,
            );
        }
        write_test_installed_module(
            &store,
            &TestModuleSpec {
                plugin_id: "signed-connector-ok",
                kind: PluginKind::Connector,
                abi: PluginAbi::NativeCAbi,
                isolation: "auto",
                extra_manifest_toml: "[connector]\ncategory = \"file_object\"\nuri_schemes = [\"s3\"]\n",
                config_schema_json: None,
            },
            TestSigMode::Signed(&trusted_key),
        );
        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![
                    String::from("signed-connector-ok"),
                    String::from("tampered-engine"),
                ],
                ..PluginStateConfig::default()
            })
            .expect("save mixed state");

        assert!(
            matches!(
                autoload_workspace_connectors_keyless(&store),
                Err(AppError::Bundle(BundleError::InvalidRegistrySignature))
            ),
            "connectors_keyless must verify tampered non-connector enabled module before skipping"
        );
        assert!(
            autoload_workspace_engines_keyless(&store, true)
                .expect("disable_engines=true short-circuits keyless engine loader")
                .engines
                .is_empty()
        );

        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![String::from("tampered-analyzer")],
                ..PluginStateConfig::default()
            })
            .expect("save tampered analyzer state");
        assert!(
            matches!(
                autoload_workspace_engines_keyless(&store, false),
                Err(AppError::Bundle(BundleError::InvalidRegistrySignature))
            ),
            "engines_keyless(false) must verify tampered non-engine enabled module before skipping"
        );
    }
}

//! Workspace initialization, `KeyStore`, `Localizer`, and hot-reloadable `ArcSwap<DetectionPlan>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use ads_config::{
    AllowlistConfig, ConfigError, DEFAULT_PORTABLE_DIR, DEFAULT_SCAN_PROFILE_ID, LoadedPacks,
    Localizer, PackDiscoveryOptions, PackDiscoveryOrigin, PackLoadWarning, ScanPackSnapshot,
    ScanProfileConfig, WorkspaceConfig, WorkspaceMode, WorkspacePaths, WorkspaceStore,
};
use ads_detect::{
    AnalyzerBackend, AnalyzerFingerprintMeta, CandidateBackend, DetectionPlan,
    DetectionPlanDiagnostics, PlanOptions, ScanProfile, ScratchBudget,
};
use ads_export::ExporterRegistry;
use ads_extract::{AttemptObserver, ExtractorRegistry};
use ads_extract_reveal::{FormatLocatorResolver, LocatorResolverDelegate};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{OverlayResolver, Pack, PackSourceKind, ResolvedCatalog};
use ads_reveal::{
    CompositeSourceLocatorProvider, DetectionPlanCatalog, KeyLookup, KeyProviderWarning, KeySource,
    KeyStore, LedgerMasterKey, OsKeystoreBackend, SourceLocatorProvider,
};
use ads_validate::CustomValidator;
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::fingerprint::{
    ActiveValidatorFingerprintMeta, collect_active_analyzer_fingerprint_meta,
    compute_pack_snapshot_digest_hex, compute_profile_plan_fingerprint_with_plugins,
    plan_options_for_sources_in_dir,
};
use crate::plugins::{
    AutoloadOptions, ConnectorFactory, ConnectorRegistry, PluginLoadWarning, PluginService,
    autoload_workspace_plugins, map_compile_warning,
};

/// Thread-safe [`KeyLookup`] registry backed by [`ads_reveal::KeyStore`].
#[derive(Debug, Clone)]
pub struct WorkspaceKeyRegistry {
    inner: Arc<RwLock<KeyStore>>,
}

impl WorkspaceKeyRegistry {
    /// Creates an empty [`WorkspaceKeyRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(KeyStore::new())),
        }
    }

    /// Inserts or replaces a [`LedgerMasterKey`] under its `key_id`.
    pub fn insert(&self, key: LedgerMasterKey) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(key);
    }

    /// Returns `true` if `key_id` is registered.
    #[must_use]
    pub fn contains(&self, key_id: &[u8; 32]) -> bool {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.contains(key_id)
    }

    /// Removes and zeroizes all loaded master keys in this registry (affecting [`KeyLookup`]
    /// callers such as [`crate::RevealContextService`] and [`crate::MaskService`]).
    ///
    /// To also clear and zeroize the active workspace master key (for `Passphrase` workspaces),
    /// call [`Workspace::lock_keys`].
    pub fn clear(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }
}

impl Default for WorkspaceKeyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyLookup for WorkspaceKeyRegistry {
    fn lookup_key(&self, key_id: &[u8; 32]) -> Option<LedgerMasterKey> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.lookup_key(key_id)
    }
}

/// Options for opening a [`Workspace`].
#[allow(clippy::struct_excessive_bools)]
pub struct WorkspaceOpenOptions {
    /// Workspace storage mode (`Portable` or `Installed`).
    pub mode: WorkspaceMode,
    /// Optional locale override (`"auto"`, `"ru"`, `"en"`, or BCP-47 tag); overrides `config.locale`.
    pub locale_override: Option<String>,
    /// Optional runtime passphrase when `config.key_provider` is `Passphrase`.
    pub passphrase: Option<Zeroizing<String>>,
    /// Optional `.adspack` discovery options.
    pub pack_discovery: PackDiscoveryOptions,
    /// Optional scan profile ID or path to a `.toml` profile file (defaults to `config.default_scan_profile`).
    pub profile_selector: Option<String>,
    /// Host capabilities passed to [`DetectionPlan`] overlay resolution.
    pub host_capabilities: BTreeSet<String>,
    /// Optional injected OS keystore backend (defaults to [`ads_reveal::SystemKeystoreBackend`]).
    pub keystore_backend: Option<Box<dyn OsKeystoreBackend>>,
    /// Optional external linear [`CandidateBackend`]s evaluated before pure-Rust fallback.
    pub candidate_backends: Vec<Arc<dyn CandidateBackend>>,
    /// When `true`, disables autoloading and registration of all external `Engine` plugins (`--no-engines`).
    pub disable_engines: bool,
    /// Optional external [`AnalyzerBackend`]s invoked during scans opened from this workspace.
    pub analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
    /// When `true`, disables autoloading and registration of all external `Analyzer` plugins (`--no-analyzers`).
    pub disable_analyzers: bool,
    /// Optional memory profile override applied during `Workspace::open` (e.g. CLI `--memory-profile`).
    pub memory_profile_override: Option<MemoryProfile>,
    /// Optional pre-configured [`MemoryGovernor`] override (primarily for deterministic budget tests).
    pub governor_override: Option<Arc<MemoryGovernor>>,
    /// Optional external [`CustomValidator`] invoked during scans opened from this workspace.
    pub custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    /// When `true`, skips autoloading of installed `PluginKind::Validator` plugins while
    /// preserving any explicit [`Self::custom_validator`] (unlike [`Self::disable_engines`] and
    /// [`Self::disable_analyzers`], which also disable explicit backends).
    pub disable_validators: bool,
    /// Test-only opt-in allowing unsigned `NativeCAbi` `PluginKind::Validator` modules to load
    /// strictly in `OutOfProcessPool` (`Untrusted` + `InProcess` still fails fast with
    /// `IsolationPolicyViolation`). Never exposed in CLI flags or workspace TOML.
    pub allow_unsigned_plugins_for_test: bool,
    /// Optional [`ExtractorRegistry`] overriding the built-in extractors for scans opened from this workspace.
    pub extractor_registry: Option<Arc<ExtractorRegistry>>,
    /// Optional external [`AttemptObserver`] observing extractor attempts across scans opened from this workspace.
    pub attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    /// Optional [`SourceLocatorProvider`]s used by Reveal and `--reveal-on-export` for non-`file://` URIs.
    pub source_locator_providers: Vec<Arc<dyn SourceLocatorProvider>>,
    /// Optional [`LocatorResolverDelegate`]s registered on [`FormatLocatorResolver`] for Reveal and Export.
    pub locator_delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
    /// Optional [`ExporterRegistry`] overriding the built-in post-scan exporters (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    pub exporter_registry: Option<Arc<ExporterRegistry>>,
    /// Optional injected [`ConnectorFactory`] overrides keyed by `plugin_id` (primarily for tests).
    pub connector_factories: BTreeMap<String, Arc<dyn ConnectorFactory>>,
    /// Whether to ensure workspace directories exist on open.
    pub init_dirs: bool,
}

impl Default for WorkspaceOpenOptions {
    fn default() -> Self {
        Self {
            mode: WorkspaceMode::Portable {
                root: PathBuf::from(DEFAULT_PORTABLE_DIR),
            },
            locale_override: None,
            passphrase: None,
            pack_discovery: PackDiscoveryOptions::default(),
            profile_selector: None,
            host_capabilities: BTreeSet::new(),
            keystore_backend: None,
            candidate_backends: Vec::new(),
            disable_engines: false,
            analyzer_backends: Vec::new(),
            disable_analyzers: false,
            memory_profile_override: None,
            governor_override: None,
            custom_validator: None,
            disable_validators: false,
            allow_unsigned_plugins_for_test: false,
            extractor_registry: None,
            attempt_observer: None,
            source_locator_providers: Vec::new(),
            locator_delegates: Vec::new(),
            exporter_registry: None,
            connector_factories: BTreeMap::new(),
            init_dirs: false,
        }
    }
}

impl fmt::Debug for WorkspaceOpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let backend_ids: Vec<&str> = self
            .candidate_backends
            .iter()
            .map(|b| b.backend_id())
            .collect();
        let analyzer_ids: Vec<&str> = self
            .analyzer_backends
            .iter()
            .map(|b| b.backend_id())
            .collect();
        let provider_names: Vec<&str> = self
            .source_locator_providers
            .iter()
            .map(|p| p.provider_name())
            .collect();
        let delegate_names: Vec<&str> = self
            .locator_delegates
            .iter()
            .map(|d| d.delegate_name())
            .collect();
        let connector_factory_ids: Vec<&str> = self
            .connector_factories
            .keys()
            .map(String::as_str)
            .collect();
        f.debug_struct("WorkspaceOpenOptions")
            .field("mode", &self.mode)
            .field("locale_override", &self.locale_override)
            .field("has_passphrase", &self.passphrase.is_some())
            .field("pack_discovery", &self.pack_discovery)
            .field("profile_selector", &self.profile_selector)
            .field("host_capabilities", &self.host_capabilities)
            .field("has_custom_keystore", &self.keystore_backend.is_some())
            .field("candidate_backends", &backend_ids)
            .field("disable_engines", &self.disable_engines)
            .field("analyzer_backends", &analyzer_ids)
            .field("disable_analyzers", &self.disable_analyzers)
            .field("memory_profile_override", &self.memory_profile_override)
            .field("has_governor_override", &self.governor_override.is_some())
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("disable_validators", &self.disable_validators)
            .field(
                "allow_unsigned_plugins_for_test",
                &self.allow_unsigned_plugins_for_test,
            )
            .field("has_extractor_registry", &self.extractor_registry.is_some())
            .field("has_attempt_observer", &self.attempt_observer.is_some())
            .field("source_locator_providers", &provider_names)
            .field("locator_delegates", &delegate_names)
            .field("has_exporter_registry", &self.exporter_registry.is_some())
            .field("connector_factories", &connector_factory_ids)
            .field("init_dirs", &self.init_dirs)
            .finish()
    }
}

impl WorkspaceOpenOptions {
    /// Creates default open options for a `Portable` workspace rooted at `root`.
    #[must_use]
    pub fn portable(root: impl Into<PathBuf>) -> Self {
        Self {
            mode: WorkspaceMode::Portable { root: root.into() },
            ..Self::default()
        }
    }

    /// Creates default open options from an explicit [`WorkspaceMode`].
    #[must_use]
    pub fn with_mode(mode: WorkspaceMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }
}

/// Immutable snapshot of the compiled [`DetectionPlan`], loaded `.adspack` metadata,
/// active profile, and `plan_fingerprint` published atomically as a single unit.
#[derive(Debug)]
pub struct LoadedPlanState {
    /// Compiled immutable [`DetectionPlan`] matching `packs`, `profile`, and `plan_fingerprint`.
    pub plan: Arc<DetectionPlan>,
    /// Shared [`Arc<Pack>`] instances matching the active compiled [`DetectionPlan`] (zero duplicate load).
    pub packs: Arc<Vec<Arc<Pack>>>,
    /// Immutable audit snapshots for `packs`, computed at pack load time from the verified in-memory packs.
    pub packs_snapshot: Vec<ScanPackSnapshot>,
    /// Filesystem paths from which `packs` were loaded.
    pub source_paths: Vec<PathBuf>,
    /// Discovery origin tier that supplied `packs`.
    pub origin: PackDiscoveryOrigin,
    /// Whether untrusted packs were permitted during discovery.
    pub untrusted_packs_allowed: bool,
    /// Sorted, deduplicated IDs of loaded untrusted packs (`pack.is_untrusted()`).
    pub untrusted_pack_ids: Vec<String>,
    /// Non-fatal warnings emitted during pack loading.
    pub warnings: Vec<PackLoadWarning>,
    /// Active [`ScanProfileConfig`] (original profile before rule-group expansion).
    pub profile: ScanProfileConfig,
    /// Self-contained [`ScanProfileConfig`] snapshot with `enabled_rule_groups` expanded,
    /// active file-backed `user_dictionaries` inlined into `entries`, and `enabled_rule_groups` cleared.
    pub materialized_profile: ScanProfileConfig,
    /// Compiled [`PlanOptions`] used to build the active [`DetectionPlan`].
    pub plan_options: PlanOptions,
    /// Effective [`ScanProfile`] (`Balanced` or `HighRecall`).
    pub scan_profile: ScanProfile,
    /// Deterministic 32-byte SHA-256 fingerprint of the active plan, options, and profile.
    pub plan_fingerprint: [u8; 32],
    /// Unfiltered capability-compatible catalog resolved across `packs`, shared across profile reloads.
    full_catalog: Arc<ResolvedCatalog>,
    /// Lazily-initialized [`DetectionPlanCatalog`] sharing `OnceLock` user-dictionary caches across
    /// Reveal, Mask, and Export calls for this plan.
    catalog: DetectionPlanCatalog,
}

/// Profile-independent metadata for a resolved pack detector in the active workspace catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorCatalogEntry {
    /// Canonical detector key (e.g. `"ru.inn_12"`).
    pub key: String,
    /// Semantic version of the winning detector definition.
    pub version: semver::Version,
    /// Canonical detector category (e.g. `"pii"`, `"financial"`).
    pub category: String,
    /// Canonical detector jurisdiction (e.g. `"RU"`, `"GLOBAL"`).
    pub jurisdiction: String,
    /// Configured severity of the winning detector.
    pub severity: ads_types::Severity,
    /// Associated detector tags.
    pub tags: Vec<String>,
    /// Localized display name (falling back to `key` when no FTL translation exists).
    pub display_name: String,
    /// Optional localized description from the owning pack's Fluent resources.
    pub description: Option<String>,
    /// Identifier of the `.adspack` supplying this winning detector version.
    pub pack_id: String,
    /// Origin kind (`builtin` or `external`) of the winning pack.
    pub source_kind: PackSourceKind,
}

/// Localized metadata summary for a loaded `.adspack` container in the active workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledPackInfo {
    /// Canonical pack identifier (`pack.pack_id()`).
    pub pack_id: String,
    /// Semantic version string (`pack.pack_version().to_string()`).
    pub version: String,
    /// Lowercase 64-character hex Ed25519 signing `key_id`.
    pub key_id_hex: String,
    /// Optional localized pack display name from FTL key `"pack-name"`.
    pub display_name: Option<String>,
    /// Optional localized pack description from FTL key `"pack-description"`.
    pub description: Option<String>,
    /// Optional localized pack publisher from FTL key `"pack-publisher"`.
    pub publisher: Option<String>,
    /// Filesystem path from which this `.adspack` was loaded.
    pub file_path: PathBuf,
    /// File size in bytes on disk (`0` if unavailable).
    pub size_bytes: u64,
    /// Pack origin kind (`builtin` or `external`).
    pub source_kind: PackSourceKind,
    /// Whether the pack passed Ed25519 trust verification (`!pack.is_untrusted()`).
    pub trusted: bool,
    /// Number of detectors defined in this pack.
    pub detector_count: usize,
}

/// Kind of user-defined detection rule (`user_signatures`, `user_regexes`, or `user_dictionaries`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRuleKind {
    /// Literal user signature (`category = "user_signature"`).
    Signature,
    /// Linear regex rule (`category = "user_regex"`).
    Regex,
    /// Dictionary rule (`category = "user_dictionary"`).
    Dictionary,
}

impl UserRuleKind {
    /// Returns the canonical category string matched against `ScanProfileConfig::disabled_categories`.
    #[must_use]
    pub const fn category_name(self) -> &'static str {
        match self {
            Self::Signature => "user_signature",
            Self::Regex => "user_regex",
            Self::Dictionary => "user_dictionary",
        }
    }
}

/// Profile-independent metadata for a user-defined rule passed to [`evaluate_user_rule_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRuleStatusInput {
    /// Rule kind (`Signature`, `Regex`, or `Dictionary`).
    pub kind: UserRuleKind,
    /// Canonical rule key.
    pub key: String,
    /// Configured severity of the rule.
    pub severity: ads_types::Severity,
    /// Whether the rule's own `enabled` flag is `true`.
    pub enabled: bool,
}

impl UserRuleStatusInput {
    /// Constructs a [`UserRuleStatusInput`] from a [`ads_config::UserSignatureConfig`].
    #[must_use]
    pub fn from_signature(sig: &ads_config::UserSignatureConfig) -> Self {
        Self {
            kind: UserRuleKind::Signature,
            key: sig.key.clone(),
            severity: sig.severity,
            enabled: sig.enabled,
        }
    }

    /// Constructs a [`UserRuleStatusInput`] from a [`ads_config::UserRegexConfig`].
    #[must_use]
    pub fn from_regex(rule: &ads_config::UserRegexConfig) -> Self {
        Self {
            kind: UserRuleKind::Regex,
            key: rule.key.clone(),
            severity: rule.severity,
            enabled: rule.enabled,
        }
    }

    /// Constructs a [`UserRuleStatusInput`] from a [`ads_config::UserDictionaryConfig`].
    #[must_use]
    pub fn from_dictionary(dict: &ads_config::UserDictionaryConfig) -> Self {
        Self {
            kind: UserRuleKind::Dictionary,
            key: dict.key.clone(),
            severity: dict.severity,
            enabled: dict.enabled,
        }
    }
}

/// Effective status of a [`DetectorCatalogEntry`] or [`UserRuleStatusInput`] under a [`ScanProfileConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorProfileStatus {
    /// Detector or user rule is enabled under the profile.
    Enabled,
    /// User rule has `enabled = false`.
    DisabledByRuleFlag,
    /// Detector is excluded by `enabled_detectors` or `disabled_detectors`.
    DisabledByDetector,
    /// Detector or user rule is excluded by `enabled_categories` or `disabled_categories`.
    DisabledByCategory,
    /// Detector is excluded by `enabled_jurisdictions`.
    DisabledByJurisdiction,
    /// Detector or user rule severity is strictly below `min_severity`.
    DisabledByMinSeverity,
}

/// Evaluates whether a user-defined rule (`user_signatures`, `user_regexes`, or `user_dictionaries`)
/// is active under `profile`, mirroring [`crate::plan_options_for_sources_in_dir`] and
/// [`DetectionPlan`] compilation semantics.
#[must_use]
pub fn evaluate_user_rule_status(
    rule: &UserRuleStatusInput,
    profile: &ScanProfileConfig,
) -> DetectorProfileStatus {
    if !rule.enabled {
        return DetectorProfileStatus::DisabledByRuleFlag;
    }
    let category = rule.kind.category_name();
    if profile.disabled_categories.iter().any(|c| c == category) {
        return DetectorProfileStatus::DisabledByCategory;
    }
    if profile.min_severity.is_some_and(|min| rule.severity < min) {
        return DetectorProfileStatus::DisabledByMinSeverity;
    }
    DetectorProfileStatus::Enabled
}

/// Evaluates whether a [`DetectorCatalogEntry`] is enabled or why it is disabled under `profile`.
#[must_use]
pub fn evaluate_detector_status(
    entry: &DetectorCatalogEntry,
    profile: &ScanProfileConfig,
) -> DetectorProfileStatus {
    if !profile.enabled_detectors.is_empty()
        && !profile.enabled_detectors.iter().any(|k| k == &entry.key)
    {
        return DetectorProfileStatus::DisabledByDetector;
    }
    if profile.disabled_detectors.iter().any(|k| k == &entry.key) {
        return DetectorProfileStatus::DisabledByDetector;
    }
    if !profile.enabled_categories.is_empty()
        && !profile
            .enabled_categories
            .iter()
            .any(|c| c == &entry.category)
    {
        return DetectorProfileStatus::DisabledByCategory;
    }
    if profile
        .disabled_categories
        .iter()
        .any(|c| c == &entry.category)
    {
        return DetectorProfileStatus::DisabledByCategory;
    }
    if !profile.enabled_jurisdictions.is_empty()
        && !profile
            .enabled_jurisdictions
            .iter()
            .any(|j| j == &entry.jurisdiction)
    {
        return DetectorProfileStatus::DisabledByJurisdiction;
    }
    if profile.min_severity.is_some_and(|min| entry.severity < min) {
        return DetectorProfileStatus::DisabledByMinSeverity;
    }
    DetectorProfileStatus::Enabled
}

impl LoadedPlanState {
    /// Returns the shared [`DetectionPlanCatalog`] bound to `self.plan`.
    #[must_use]
    pub const fn catalog(&self) -> &DetectionPlanCatalog {
        &self.catalog
    }
}

struct ActiveKeyState {
    master_key: LedgerMasterKey,
    key_source: KeySource,
    key_warning: Option<KeyProviderWarning>,
}

/// Central L2 workspace facade holding configuration, localization, keys, and a hot-reloadable
/// `Arc<ArcSwap<DetectionPlan>>`.
pub struct Workspace {
    store: WorkspaceStore,
    config_swap: ArcSwap<WorkspaceConfig>,
    governor: Arc<MemoryGovernor>,
    localizer_swap: ArcSwap<Localizer>,
    locale_override: Option<String>,
    keys: WorkspaceKeyRegistry,
    key_state: RwLock<Option<ActiveKeyState>>,
    key_op_lock: Mutex<()>,
    host_capabilities: BTreeSet<String>,
    candidate_backends: Arc<[Arc<dyn CandidateBackend>]>,
    analyzer_backends: Arc<[Arc<dyn AnalyzerBackend>]>,
    custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    active_validators: Arc<[ActiveValidatorFingerprintMeta]>,
    extractor_registry: Option<Arc<ExtractorRegistry>>,
    attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    source_locator_providers: Arc<[Arc<dyn SourceLocatorProvider>]>,
    composite_source_provider: Option<Arc<CompositeSourceLocatorProvider>>,
    locator_delegates: Arc<[Arc<dyn LocatorResolverDelegate>]>,
    exporter_registry: Arc<ExporterRegistry>,
    connector_registry: Arc<ConnectorRegistry>,
    plugin_warnings: Vec<PluginLoadWarning>,
    pack_discovery: RwLock<PackDiscoveryOptions>,
    plan_swap: Arc<ArcSwap<DetectionPlan>>,
    state_swap: Arc<ArcSwap<LoadedPlanState>>,
    reload_lock: Mutex<()>,
}

impl fmt::Debug for Workspace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state_swap.load();
        let localizer = self.localizer();
        let (unlocked, key_source, key_warning) = {
            let guard = self
                .key_state
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(ks) => (true, Some(ks.key_source), ks.key_warning),
                None => (false, None, None),
            }
        };
        f.debug_struct("Workspace")
            .field("paths", self.store.paths())
            .field("locale", &localizer.locale())
            .field("unlocked", &unlocked)
            .field("key_source", &key_source)
            .field("key_warning", &key_warning)
            .field("packs_count", &state.packs.len())
            .field("candidate_backends_count", &self.candidate_backends.len())
            .field("analyzer_backends_count", &self.analyzer_backends.len())
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("active_validators_count", &self.active_validators.len())
            .field("has_extractor_registry", &self.extractor_registry.is_some())
            .field("has_attempt_observer", &self.attempt_observer.is_some())
            .field(
                "source_locator_providers_count",
                &self.source_locator_providers.len(),
            )
            .field("locator_delegates_count", &self.locator_delegates.len())
            .field(
                "exporter_formats",
                &self.exporter_registry.available_formats(),
            )
            .field("connector_plugins", &self.connector_registry.list_ids())
            .field("plugin_warnings_count", &self.plugin_warnings.len())
            .field("untrusted_packs_allowed", &state.untrusted_packs_allowed)
            .field("untrusted_pack_ids", &state.untrusted_pack_ids)
            .field("profile_id", &state.profile.id)
            .finish_non_exhaustive()
    }
}

impl Workspace {
    /// Opens a `Portable` workspace rooted at `root` with default options.
    pub fn open_portable(root: impl Into<PathBuf>) -> Result<Self, AppError> {
        Self::open(WorkspaceOpenOptions::portable(root))
    }

    /// Opens a workspace with explicit [`WorkspaceOpenOptions`] and an injected [`OsKeystoreBackend`].
    pub fn open_with_keystore(
        mut options: WorkspaceOpenOptions,
        keystore: Box<dyn OsKeystoreBackend>,
    ) -> Result<Self, AppError> {
        options.keystore_backend = Some(keystore);
        Self::open(options)
    }

    /// Opens a workspace, loading config, localization, master key, scan profile, `.adspack`s,
    /// and compiling the initial [`DetectionPlan`].
    pub fn open(options: WorkspaceOpenOptions) -> Result<Self, AppError> {
        Self::open_inner(options, true)
    }

    /// Opens a workspace in a locked state without loading or deriving the master key.
    ///
    /// Loads `config.toml` (or defaults), [`Localizer`], [`MemoryGovernor`], plugins, `.adspack`s,
    /// and compiles the initial [`DetectionPlan`] with [`Self::is_unlocked`] returning `false` and
    /// an empty [`WorkspaceKeyRegistry`]. Call [`Self::unlock_keys`] to unlock key material later
    /// without reloading packs or plugins.
    pub fn open_locked(options: WorkspaceOpenOptions) -> Result<Self, AppError> {
        Self::open_inner(options, false)
    }

    #[allow(clippy::too_many_lines)]
    fn open_inner(options: WorkspaceOpenOptions, load_key: bool) -> Result<Self, AppError> {
        let store = WorkspaceStore::from_mode(options.mode);
        if options.init_dirs {
            store.init_dirs()?;
        }

        let (config, initial_key_state) = if load_key {
            let key_handle = crate::open_workspace_key(
                &store,
                options.passphrase.as_deref().map(String::as_str),
                options.keystore_backend.as_deref(),
            )?;
            (
                key_handle.config,
                Some(ActiveKeyState {
                    master_key: key_handle.master_key,
                    key_source: key_handle.key_source,
                    key_warning: key_handle.key_warning,
                }),
            )
        } else {
            (store.load_or_default_config()?, None)
        };

        let effective_locale = options.locale_override.as_deref().unwrap_or(&config.locale);
        let localizer = Localizer::new(effective_locale);

        let keys = WorkspaceKeyRegistry::new();
        if let Some(ref key_state) = initial_key_state {
            keys.insert(key_state.master_key.clone());
        }

        let profile = load_effective_profile(
            &store,
            options.profile_selector.as_deref(),
            &config.default_scan_profile,
        )?;

        let composite_source_provider = (!options.source_locator_providers.is_empty()).then(|| {
            Arc::new(CompositeSourceLocatorProvider::from_providers(
                options.source_locator_providers.clone(),
            ))
        });
        let source_locator_providers: Arc<[Arc<dyn SourceLocatorProvider>]> =
            Arc::from(options.source_locator_providers);
        let memory_profile = options
            .memory_profile_override
            .unwrap_or_else(|| config.memory_profile.to_memory_profile());
        let governor = options
            .governor_override
            .unwrap_or_else(|| Arc::new(MemoryGovernor::from_system(memory_profile)));
        let autoloaded = autoload_workspace_plugins(
            &store,
            &governor,
            AutoloadOptions {
                memory_profile,
                disable_engines: options.disable_engines,
                explicit_candidate_backends: options.candidate_backends,
                disable_analyzers: options.disable_analyzers,
                explicit_analyzer_backends: options.analyzer_backends,
                disable_validators: options.disable_validators,
                allow_unsigned_plugins_for_test: options.allow_unsigned_plugins_for_test,
                explicit_custom_validator: options.custom_validator,
                explicit_extractor_registry: options.extractor_registry,
                explicit_attempt_observer: options.attempt_observer,
                explicit_locator_delegates: options.locator_delegates,
                explicit_exporter_registry: options.exporter_registry,
                connector_factories: options.connector_factories,
            },
        )?;
        let candidate_backends: Arc<[Arc<dyn CandidateBackend>]> =
            Arc::from(autoloaded.candidate_backends);
        let analyzer_backends: Arc<[Arc<dyn AnalyzerBackend>]> =
            Arc::from(autoloaded.analyzer_backends);
        let active_analyzer_meta = collect_active_analyzer_fingerprint_meta(&analyzer_backends);
        let active_validators: Arc<[ActiveValidatorFingerprintMeta]> =
            Arc::from(autoloaded.active_validators);
        let locator_delegates: Arc<[Arc<dyn LocatorResolverDelegate>]> =
            Arc::from(autoloaded.locator_delegates);
        let exporter_registry = autoloaded.exporter_registry;
        let connector_registry = autoloaded.connector_registry;
        let state = compile_plan_and_state(
            &store,
            &options.pack_discovery,
            &options.host_capabilities,
            &candidate_backends,
            &active_analyzer_meta,
            &active_validators,
            profile,
        )?;
        let plan_swap = Arc::new(ArcSwap::from(Arc::clone(&state.plan)));

        Ok(Self {
            store,
            config_swap: ArcSwap::from_pointee(config),
            governor,
            localizer_swap: ArcSwap::from_pointee(localizer),
            locale_override: options.locale_override,
            keys,
            key_state: RwLock::new(initial_key_state),
            key_op_lock: Mutex::new(()),
            host_capabilities: options.host_capabilities,
            candidate_backends,
            analyzer_backends,
            custom_validator: autoloaded.custom_validator,
            active_validators,
            extractor_registry: autoloaded.extractor_registry,
            attempt_observer: autoloaded.attempt_observer,
            source_locator_providers,
            composite_source_provider,
            locator_delegates,
            exporter_registry,
            connector_registry,
            plugin_warnings: autoloaded.warnings,
            pack_discovery: RwLock::new(options.pack_discovery),
            plan_swap,
            state_swap: Arc::new(ArcSwap::from_pointee(state)),
            reload_lock: Mutex::new(()),
        })
    }

    /// Returns the immutable slice of custom [`CandidateBackend`]s registered on this workspace.
    #[must_use]
    pub fn candidate_backends(&self) -> &[Arc<dyn CandidateBackend>] {
        &self.candidate_backends
    }

    /// Returns the immutable slice of custom [`AnalyzerBackend`]s registered on this workspace.
    #[must_use]
    pub fn analyzer_backends(&self) -> &[Arc<dyn AnalyzerBackend>] {
        &self.analyzer_backends
    }

    /// Returns the optional [`CustomValidator`] registered on this workspace.
    #[must_use]
    pub const fn custom_validator(&self) -> Option<&Arc<dyn CustomValidator + Send + Sync>> {
        self.custom_validator.as_ref()
    }

    /// Returns the active autoloaded validator fingerprint metadata registered on this workspace.
    #[must_use]
    pub fn active_validators(&self) -> &[ActiveValidatorFingerprintMeta] {
        &self.active_validators
    }

    /// Returns the optional [`ExtractorRegistry`] registered on this workspace.
    #[must_use]
    pub const fn extractor_registry(&self) -> Option<&Arc<ExtractorRegistry>> {
        self.extractor_registry.as_ref()
    }

    /// Returns the optional [`AttemptObserver`] registered on this workspace.
    #[must_use]
    pub const fn attempt_observer(&self) -> Option<&Arc<dyn AttemptObserver + Send + Sync>> {
        self.attempt_observer.as_ref()
    }

    /// Returns the immutable slice of [`SourceLocatorProvider`]s registered on this workspace.
    #[must_use]
    pub fn source_locator_providers(&self) -> &[Arc<dyn SourceLocatorProvider>] {
        &self.source_locator_providers
    }

    /// Returns the immutable slice of [`LocatorResolverDelegate`]s registered on this workspace.
    #[must_use]
    pub fn locator_delegates(&self) -> &[Arc<dyn LocatorResolverDelegate>] {
        &self.locator_delegates
    }

    /// Returns the immutable [`ExporterRegistry`] configured on this workspace.
    #[must_use]
    pub const fn exporter_registry(&self) -> &Arc<ExporterRegistry> {
        &self.exporter_registry
    }

    /// Returns the lazy [`ConnectorRegistry`] configured on this workspace.
    #[must_use]
    pub fn connector_registry(&self) -> &ConnectorRegistry {
        &self.connector_registry
    }

    pub(crate) fn composite_source_provider(&self) -> Option<Arc<dyn SourceLocatorProvider>> {
        self.composite_source_provider
            .as_ref()
            .map(|p| Arc::clone(p) as Arc<dyn SourceLocatorProvider>)
    }

    pub(crate) fn build_format_resolver(&self) -> FormatLocatorResolver {
        FormatLocatorResolver::new()
            .with_stage_dir(self.paths().data_dir().join("tmp"))
            .with_delegates(self.locator_delegates.iter().cloned())
            .with_governor(Arc::clone(&self.governor))
    }

    /// Returns the underlying [`WorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &WorkspaceStore {
        &self.store
    }

    /// Loads the workspace-level zero-PII [`AllowlistConfig`] (`allowlist.toml`), returning an
    /// empty allowlist when the file does not exist.
    pub fn allowlist(&self) -> Result<AllowlistConfig, AppError> {
        Ok(self.store.load_allowlist()?)
    }

    /// Returns the resolved [`WorkspacePaths`].
    #[must_use]
    pub const fn paths(&self) -> &WorkspacePaths {
        self.store.paths()
    }

    /// Returns an `Arc` clone of the currently active [`WorkspaceConfig`].
    #[must_use]
    pub fn config(&self) -> Arc<WorkspaceConfig> {
        self.config_swap.load_full()
    }

    /// Returns the workspace [`MemoryGovernor`].
    #[must_use]
    pub const fn governor(&self) -> &Arc<MemoryGovernor> {
        &self.governor
    }

    /// Returns an `Arc` clone of the currently active [`Localizer`].
    #[must_use]
    pub fn localizer(&self) -> Arc<Localizer> {
        self.localizer_swap.load_full()
    }

    /// Returns the thread-safe [`WorkspaceKeyRegistry`] (`impl KeyLookup`).
    #[must_use]
    pub const fn key_registry(&self) -> &WorkspaceKeyRegistry {
        &self.keys
    }

    /// Inserts an additional [`LedgerMasterKey`] (for example from a historical scan) into the key registry.
    pub fn register_key(&self, key: LedgerMasterKey) {
        self.keys.insert(key);
    }

    /// Returns `true` when the workspace master key is currently unlocked and loaded in memory.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.key_state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Returns the active [`LedgerMasterKey`] for new scans, or
    /// `Err(AppError::Config(ConfigError::MissingPassphrase))` when the workspace is locked.
    pub fn try_active_key(&self) -> Result<LedgerMasterKey, AppError> {
        let guard = self
            .key_state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .map(|state| state.master_key.clone())
            .ok_or(AppError::Config(ConfigError::MissingPassphrase))
    }

    /// Returns the 32-byte `key_id` of the active master key when unlocked, or `None` when locked.
    #[must_use]
    pub fn active_key_id_opt(&self) -> Option<[u8; 32]> {
        let guard = self
            .key_state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|state| *state.master_key.key_id())
    }

    /// Returns the [`KeySource`] that supplied the active master key when unlocked, or `None` when locked.
    #[must_use]
    pub fn key_source_opt(&self) -> Option<KeySource> {
        let guard = self
            .key_state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(|state| state.key_source)
    }

    /// Returns the optional [`KeyProviderWarning`] emitted on key initialization.
    #[must_use]
    pub fn key_warning(&self) -> Option<KeyProviderWarning> {
        let guard = self
            .key_state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().and_then(|state| state.key_warning)
    }

    /// Zeroizes and clears the active [`LedgerMasterKey`] and [`WorkspaceKeyRegistry`] without
    /// unloading packs, plugins, or interrupting active [`crate::ScanSession`]s.
    ///
    /// Idempotent for `Passphrase` workspaces; returns [`AppError::InvalidInput`] for `Auto` and
    /// `KeyFile` workspaces.
    pub fn lock_keys(&self) -> Result<(), AppError> {
        let _op_guard = self
            .key_op_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let config = self.config();
        if !matches!(
            config.key_provider,
            ads_config::KeyProviderSetting::Passphrase { .. }
        ) {
            return Err(AppError::InvalidInput(String::from(
                "lock_keys is only supported for passphrase-protected workspaces",
            )));
        }
        {
            let mut guard = self
                .key_state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = None;
            self.keys.clear();
        }
        Ok(())
    }

    /// Unlocks or refreshes the workspace master key and [`WorkspaceKeyRegistry`] without
    /// recompiling `.adspack` plans or reloading plugins, atomically updating `config()` and
    /// `localizer()` (preserving `locale_override`).
    pub fn unlock_keys(
        &self,
        passphrase: Option<&str>,
        keystore: Option<&dyn OsKeystoreBackend>,
    ) -> Result<KeySource, AppError> {
        let _op_guard = self
            .key_op_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key_handle = crate::open_workspace_key(&self.store, passphrase, keystore)?;
        let effective_locale = self
            .locale_override
            .as_deref()
            .unwrap_or(&key_handle.config.locale);
        let next_localizer = Localizer::new(effective_locale);
        let key_source = key_handle.key_source;
        {
            let mut guard = self
                .key_state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            self.config_swap.store(Arc::new(key_handle.config));
            self.localizer_swap.store(Arc::new(next_localizer));
            self.keys.insert(key_handle.master_key.clone());
            *guard = Some(ActiveKeyState {
                master_key: key_handle.master_key,
                key_source,
                key_warning: key_handle.key_warning,
            });
        }
        Ok(key_source)
    }

    /// Reloads `config.toml` from disk and atomically updates [`Self::config`] and
    /// [`Self::localizer`] (preserving `locale_override`) without reloading packs or plugins.
    pub fn reload_config(&self) -> Result<Arc<WorkspaceConfig>, AppError> {
        let _op_guard = self
            .key_op_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let config = self.store.load_or_default_config()?;
        let effective_locale = self.locale_override.as_deref().unwrap_or(&config.locale);
        let next_localizer = Localizer::new(effective_locale);
        let next_config = Arc::new(config);
        self.config_swap.store(Arc::clone(&next_config));
        self.localizer_swap.store(Arc::new(next_localizer));
        Ok(next_config)
    }

    /// Returns the shared [`Arc<ArcSwap<DetectionPlan>>`] handle for lock-free hot-reload access.
    #[must_use]
    pub const fn plan_swap(&self) -> &Arc<ArcSwap<DetectionPlan>> {
        &self.plan_swap
    }

    /// Returns an `Arc` clone of the currently active [`DetectionPlan`].
    #[must_use]
    pub fn plan(&self) -> Arc<DetectionPlan> {
        Arc::clone(&self.state_swap.load().plan)
    }

    /// Returns a cheap clone of the currently active [`DetectionPlanCatalog`], sharing lazily
    /// initialized `UserDictionarySpec` caches across calls for the active plan.
    #[must_use]
    pub fn plan_catalog(&self) -> DetectionPlanCatalog {
        self.state_swap.load().catalog.clone()
    }

    /// Returns an `Arc` clone of the currently active [`LoadedPlanState`].
    #[must_use]
    pub fn plan_state(&self) -> Arc<LoadedPlanState> {
        self.state_swap.load_full()
    }

    /// Returns the currently loaded `.adspack` containers for localized reporting/export.
    #[must_use]
    pub fn packs(&self) -> Arc<Vec<Arc<Pack>>> {
        Arc::clone(&self.state_swap.load().packs)
    }

    /// Returns localized metadata for all currently loaded `.adspack` containers in deterministic
    /// order `(pack_id, version, file_path)`.
    #[must_use]
    pub fn list_packs(&self, locale: Option<&str>) -> Vec<InstalledPackInfo> {
        let state = self.state_swap.load();
        let localizer = self.localizer();
        let effective_locale = locale.unwrap_or_else(|| localizer.locale());
        let mut out: Vec<InstalledPackInfo> = state
            .packs
            .iter()
            .enumerate()
            .map(|(idx, pack)| {
                let file_path = state.source_paths.get(idx).cloned().unwrap_or_default();
                let size_bytes = if file_path.as_os_str().is_empty() {
                    0
                } else {
                    std::fs::metadata(&file_path).map_or(0, |m| m.len())
                };
                InstalledPackInfo {
                    pack_id: pack.pack_id().to_owned(),
                    version: pack.pack_version().to_string(),
                    key_id_hex: hex::encode(pack.key_id()),
                    display_name: pack.localize(effective_locale, "pack-name"),
                    description: pack.localize(effective_locale, "pack-description"),
                    publisher: pack.localize(effective_locale, "pack-publisher"),
                    file_path,
                    size_bytes,
                    source_kind: PackSourceKind::External,
                    trusted: !pack.is_untrusted(),
                    detector_count: pack.detector_count(),
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.pack_id
                .cmp(&b.pack_id)
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.file_path.cmp(&b.file_path))
        });
        out
    }

    /// Returns the profile-independent catalog of all capability-compatible detectors from
    /// currently loaded packs, localized for `locale` (or the workspace's active locale when
    /// `None`) and sorted deterministically by `key` ascending.
    #[must_use]
    pub fn detector_catalog(&self, locale: Option<&str>) -> Vec<DetectorCatalogEntry> {
        let state = self.state_swap.load();
        let localizer = self.localizer();
        let effective_locale = locale.unwrap_or_else(|| localizer.locale());
        let mut entries: Vec<DetectorCatalogEntry> = state
            .full_catalog
            .detectors()
            .iter()
            .map(|resolved| {
                let det = &resolved.detector;
                let display_name = resolved
                    .source_pack
                    .detector_name(effective_locale, &det.key)
                    .unwrap_or_else(|| det.key.clone());
                let description = resolved
                    .source_pack
                    .detector_description(effective_locale, &det.key);
                DetectorCatalogEntry {
                    key: det.key.clone(),
                    version: det.version.clone(),
                    category: det.category.clone(),
                    jurisdiction: det.jurisdiction.clone(),
                    severity: det.severity,
                    tags: det.tags.clone(),
                    display_name,
                    description,
                    pack_id: resolved.source_pack.pack_id().to_owned(),
                    source_kind: resolved.source,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        entries
    }

    /// Returns the active [`ScanProfileConfig`].
    #[must_use]
    pub fn active_profile(&self) -> ScanProfileConfig {
        self.state_swap.load().profile.clone()
    }

    /// Returns the deterministic 32-byte SHA-256 `plan_fingerprint` of the active plan.
    #[must_use]
    pub fn plan_fingerprint(&self) -> [u8; 32] {
        self.state_swap.load().plan_fingerprint
    }

    /// Returns warnings produced during the last `.adspack` discovery/load.
    #[must_use]
    pub fn pack_warnings(&self) -> Vec<PackLoadWarning> {
        self.state_swap.load().warnings.clone()
    }

    /// Returns non-fatal diagnostic warnings produced while loading workspace plugins
    /// and compiling the active [`DetectionPlan`].
    #[must_use]
    pub fn plugin_warnings(&self) -> Vec<PluginLoadWarning> {
        let mut out = self.plugin_warnings.clone();
        let state = self.state_swap.load();
        for warning in state.plan.compile_warnings() {
            out.push(map_compile_warning(warning));
        }
        out
    }

    /// Returns compilation, tier, backend, and user-regex diagnostics for the currently active
    /// [`DetectionPlan`]. Uses [`ScratchBudget::default()`] when `scratch_budget` is `None`.
    #[must_use]
    pub fn plan_diagnostics(
        &self,
        scratch_budget: Option<ScratchBudget>,
    ) -> DetectionPlanDiagnostics {
        let budget = scratch_budget.unwrap_or_default();
        self.state_swap.load().plan.plan_diagnostics(budget)
    }

    /// Returns metadata for all active external `Engine` plugins attached to the currently active
    /// [`DetectionPlan`].
    #[must_use]
    pub fn active_engine_metas(&self) -> Vec<ads_store::ActiveEngineMeta> {
        active_engine_metas_from_plan(&self.state_swap.load().plan)
    }

    /// Returns a [`PluginService`] bound to this workspace's [`WorkspaceStore`].
    #[must_use]
    pub const fn plugins(&self) -> PluginService<'_> {
        PluginService::new(self.store())
    }

    /// Hot-reloads `.adspack` files using the workspace's current [`PackDiscoveryOptions`] and active
    /// [`ScanProfileConfig`], atomically swapping the active [`DetectionPlan`] without restarting.
    pub fn reload_packs(&self) -> Result<Arc<LoadedPlanState>, AppError> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let discovery = self
            .pack_discovery
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let profile = self.state_swap.load().profile.clone();
        self.reload_inner(&discovery, profile)
    }

    /// Hot-reloads `.adspack` files with updated [`PackDiscoveryOptions`] and/or [`ScanProfileConfig`].
    pub fn reload_plan(
        &self,
        pack_discovery: Option<PackDiscoveryOptions>,
        profile_override: Option<ScanProfileConfig>,
    ) -> Result<Arc<LoadedPlanState>, AppError> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let discovery = match &pack_discovery {
            Some(next) => next.clone(),
            None => self
                .pack_discovery
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        };
        let profile = match profile_override {
            Some(p) => p,
            None => self.state_swap.load().profile.clone(),
        };
        let next_state = self.reload_inner(&discovery, profile)?;
        if let Some(next) = pack_discovery {
            *self
                .pack_discovery
                .write()
                .unwrap_or_else(PoisonError::into_inner) = next;
        }
        Ok(next_state)
    }

    /// Hot-reloads using a profile selector (`<id>` or `.toml` path), recompiling the plan
    /// from the already-loaded [`Arc<Pack>`] instances without re-reading `.adspack` files from disk.
    pub fn reload_profile(&self, profile_selector: &str) -> Result<Arc<LoadedPlanState>, AppError> {
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let profile = self.store.load_profile(profile_selector)?;
        let current = self.state_swap.load_full();
        let active_analyzer_meta =
            collect_active_analyzer_fingerprint_meta(&self.analyzer_backends);
        let state = build_plan_from_shared_packs(
            Some(&self.store),
            Arc::clone(&current.packs),
            Some(Arc::clone(&current.full_catalog)),
            current.source_paths.clone(),
            current.origin,
            current.untrusted_packs_allowed,
            current.untrusted_pack_ids.clone(),
            current.warnings.clone(),
            &self.host_capabilities,
            &self.candidate_backends,
            &active_analyzer_meta,
            &self.active_validators,
            profile,
        )?;
        let next_state = Arc::new(state);
        let next_plan = Arc::clone(&next_state.plan);
        self.state_swap.store(Arc::clone(&next_state));
        self.plan_swap.store(next_plan);
        Ok(next_state)
    }

    fn reload_inner(
        &self,
        discovery: &PackDiscoveryOptions,
        profile: ScanProfileConfig,
    ) -> Result<Arc<LoadedPlanState>, AppError> {
        let active_analyzer_meta =
            collect_active_analyzer_fingerprint_meta(&self.analyzer_backends);
        let state = compile_plan_and_state(
            &self.store,
            discovery,
            &self.host_capabilities,
            &self.candidate_backends,
            &active_analyzer_meta,
            &self.active_validators,
            profile,
        )?;
        let next_state = Arc::new(state);
        let next_plan = Arc::clone(&next_state.plan);
        self.state_swap.store(Arc::clone(&next_state));
        self.plan_swap.store(next_plan);
        Ok(next_state)
    }

    /// Returns a [`crate::ScanView`] bound to this workspace's [`WorkspaceStore`].
    #[must_use]
    pub fn scan_view(&self) -> crate::ScanView<'_> {
        crate::ScanView::new(self.store())
    }

    /// Reconciles crashed `Running` / `Resumed` scans whose `scan.lock` is no longer held.
    pub fn reconcile_interrupted_scans(&self) -> Result<usize, AppError> {
        crate::reconcile_interrupted_scans(self.store())
    }

    /// Returns a [`crate::RevealContextService`] bound to this workspace (tracking hot-reloaded plans).
    #[must_use]
    pub fn reveal_service(&self) -> crate::RevealContextService<'_> {
        crate::RevealContextService::new(self)
    }

    /// Returns a [`crate::MaskService`] bound to this workspace (tracking hot-reloaded plans).
    #[must_use]
    pub fn mask_service(&self) -> crate::MaskService<'_> {
        crate::MaskService::new(self)
    }

    /// Returns a [`crate::ExportService`] bound to this workspace.
    #[must_use]
    pub fn export_service(&self) -> crate::ExportService<'_> {
        crate::ExportService::new(self)
    }

    /// Returns a [`crate::SandboxService`] bound to this workspace.
    #[must_use]
    pub const fn sandbox(&self) -> crate::SandboxService<'_> {
        crate::SandboxService::new(self)
    }

    /// Tests a single custom rule against UTF-8 `text` in an isolated synchronous sandbox
    /// without mutating workspace state or persisting any files.
    pub fn test_custom_rule_on_text(
        &self,
        rule: &crate::SandboxCustomRule,
        text: &str,
    ) -> Result<crate::SandboxRuleTestResult, AppError> {
        self.sandbox().test_custom_rule_on_text(rule, text)
    }

    /// Tests an unsaved or existing [`ScanProfileConfig`] against a single local regular file
    /// in an isolated synchronous sandbox without creating a `ScanStore`.
    pub fn test_profile_on_file(
        &self,
        profile: &ScanProfileConfig,
        file_path: &std::path::Path,
    ) -> Result<crate::SandboxFileTestResult, AppError> {
        self.sandbox().test_profile_on_file(profile, file_path)
    }

    /// Returns a [`crate::ConnectionService`] bound to this workspace's [`WorkspaceStore`].
    #[must_use]
    pub const fn connections(&self) -> crate::ConnectionService<'_> {
        crate::ConnectionService::new(self.store())
    }

    /// Returns a [`crate::SecretVaultService`] bound to this workspace's [`WorkspaceStore`] and
    /// active master key, or `Err(AppError::Config(ConfigError::MissingPassphrase))` when locked.
    pub fn try_secret_vault(&self) -> Result<crate::SecretVaultService<'_>, AppError> {
        let guard = self
            .key_state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let state = guard
            .as_ref()
            .ok_or(AppError::Config(ConfigError::MissingPassphrase))?;
        Ok(crate::SecretVaultService::new(
            self.store(),
            state.master_key.clone(),
            state.key_source,
        ))
    }

    pub(crate) fn build_per_scan_plan_state(
        &self,
        profile_override: Option<ScanProfileConfig>,
        disabled_packs: &[String],
        allowed_pack_ids: Option<&BTreeSet<String>>,
        active_analyzers: &[AnalyzerFingerprintMeta],
        active_validators: &[ActiveValidatorFingerprintMeta],
    ) -> Result<Arc<LoadedPlanState>, AppError> {
        let current = self.state_swap.load_full();
        let profile = profile_override.unwrap_or_else(|| current.profile.clone());
        let disabled_set: BTreeSet<&str> = disabled_packs.iter().map(String::as_str).collect();
        let mut filtered_packs = Vec::with_capacity(current.packs.len());
        let mut filtered_paths = Vec::with_capacity(current.packs.len());
        let mut filtered_untrusted_ids = Vec::new();

        for (idx, pack) in current.packs.iter().enumerate() {
            let source_path = current.source_paths.get(idx).cloned().unwrap_or_default();
            let effective_id = if pack.pack_id().is_empty() {
                source_path.file_name().map_or_else(
                    || source_path.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                )
            } else {
                pack.pack_id().to_owned()
            };
            if disabled_set.contains(effective_id.as_str()) {
                continue;
            }
            if let Some(allowed) = allowed_pack_ids
                && !allowed.contains(&effective_id)
            {
                continue;
            }
            if pack.is_untrusted() {
                filtered_untrusted_ids.push(effective_id);
            }
            filtered_packs.push(Arc::clone(pack));
            filtered_paths.push(source_path);
        }
        filtered_untrusted_ids.sort();
        filtered_untrusted_ids.dedup();

        let state = build_plan_from_shared_packs(
            Some(&self.store),
            Arc::new(filtered_packs),
            None,
            filtered_paths,
            current.origin,
            current.untrusted_packs_allowed,
            filtered_untrusted_ids,
            current.warnings.clone(),
            &self.host_capabilities,
            &self.candidate_backends,
            active_analyzers,
            active_validators,
            profile,
        )?;
        Ok(Arc::new(state))
    }

    pub(crate) fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, AppError> {
        let dir = self.store.paths().scan_dir(scan_ulid)?;
        if !dir.join("meta.json").is_file() {
            return Err(AppError::ScanNotFound {
                scan_ulid: scan_ulid.to_owned(),
            });
        }
        Ok(dir)
    }
}

pub(crate) fn active_engine_metas_from_plan(
    plan: &DetectionPlan,
) -> Vec<ads_store::ActiveEngineMeta> {
    plan.active_engine_meta()
        .into_iter()
        .map(|(backend_id, meta, diag)| ads_store::ActiveEngineMeta {
            plugin_id: meta.plugin_id,
            version: meta.version,
            backend_id,
            rules_claimed: u32::try_from(diag.claimed_rule_count).unwrap_or(u32::MAX),
            som_rules: u32::try_from(diag.som_rule_count).unwrap_or(u32::MAX),
            end_only_rules: u32::try_from(diag.end_only_rule_count).unwrap_or(u32::MAX),
            fallback_rules: u32::try_from(diag.fallback_rule_count).unwrap_or(u32::MAX),
        })
        .collect()
}

fn load_effective_profile(
    store: &WorkspaceStore,
    explicit_selector: Option<&str>,
    default_profile_id: &str,
) -> Result<ScanProfileConfig, AppError> {
    if let Some(selector) = explicit_selector {
        return Ok(store.load_profile(selector)?);
    }

    match store.load_profile(default_profile_id) {
        Ok(profile) => Ok(profile),
        Err(ConfigError::Io { source, .. })
            if source.kind() == ErrorKind::NotFound
                && default_profile_id == DEFAULT_SCAN_PROFILE_ID =>
        {
            Ok(ScanProfileConfig::default())
        }
        Err(err) => Err(AppError::Config(err)),
    }
}

fn compile_plan_and_state(
    store: &WorkspaceStore,
    discovery: &PackDiscoveryOptions,
    host_capabilities: &BTreeSet<String>,
    candidate_backends: &[Arc<dyn CandidateBackend>],
    active_analyzers: &[AnalyzerFingerprintMeta],
    active_validators: &[ActiveValidatorFingerprintMeta],
    profile: ScanProfileConfig,
) -> Result<LoadedPlanState, AppError> {
    let LoadedPacks {
        packs,
        source_paths,
        origin,
        untrusted_packs_allowed,
        untrusted_pack_ids,
        warnings,
    } = store.load_packs(discovery)?;

    let shared_packs: Arc<Vec<Arc<Pack>>> = Arc::new(packs.into_iter().map(Arc::new).collect());

    build_plan_from_shared_packs(
        Some(store),
        shared_packs,
        None,
        source_paths,
        origin,
        untrusted_packs_allowed,
        untrusted_pack_ids,
        warnings,
        host_capabilities,
        candidate_backends,
        active_analyzers,
        active_validators,
        profile,
    )
}

fn check_unique_rule_key(
    key: &str,
    active_pack_keys: &BTreeSet<String>,
    seen_keys: &mut BTreeSet<String>,
    origin: &str,
) -> Result<(), AppError> {
    if active_pack_keys.contains(key) {
        return Err(AppError::InvalidInput(format!(
            "rule key '{key}' ({origin}) collides with active pack detector key"
        )));
    }
    if !seen_keys.insert(key.to_owned()) {
        return Err(AppError::InvalidInput(format!(
            "duplicate or colliding rule key '{key}' ({origin})"
        )));
    }
    Ok(())
}

fn materialize_profile_rules(
    profile: &ScanProfileConfig,
    store: Option<&WorkspaceStore>,
    active_pack_keys: &BTreeSet<String>,
) -> Result<ScanProfileConfig, AppError> {
    let mut materialized = profile.clone();
    let mut seen_keys = BTreeSet::new();

    for sig in &materialized.user_signatures {
        check_unique_rule_key(
            &sig.key,
            active_pack_keys,
            &mut seen_keys,
            "profile user_signature",
        )?;
    }
    for rule in &materialized.user_regexes {
        check_unique_rule_key(
            &rule.key,
            active_pack_keys,
            &mut seen_keys,
            "profile user_regex",
        )?;
    }
    for dict in &materialized.user_dictionaries {
        check_unique_rule_key(
            &dict.key,
            active_pack_keys,
            &mut seen_keys,
            "profile user_dictionary",
        )?;
    }

    if !materialized.enabled_rule_groups.is_empty() {
        let Some(ws_store) = store else {
            return Err(AppError::InvalidInput(String::from(
                "cannot resolve profile.enabled_rule_groups without a workspace store",
            )));
        };
        let mut seen_groups = BTreeSet::new();
        let group_ids = std::mem::take(&mut materialized.enabled_rule_groups);
        for group_id in group_ids {
            if !seen_groups.insert(group_id.clone()) {
                return Err(AppError::InvalidInput(format!(
                    "duplicate rule group '{group_id}' in profile.enabled_rule_groups"
                )));
            }
            let group = ws_store.load_rule_group(&group_id)?;
            for sig in group.signatures {
                check_unique_rule_key(
                    &sig.key,
                    active_pack_keys,
                    &mut seen_keys,
                    &format!("rule group '{group_id}' signature"),
                )?;
                materialized.user_signatures.push(sig);
            }
            for rule in group.regexes {
                check_unique_rule_key(
                    &rule.key,
                    active_pack_keys,
                    &mut seen_keys,
                    &format!("rule group '{group_id}' regex"),
                )?;
                materialized.user_regexes.push(rule);
            }
            for dict in group.dictionaries {
                check_unique_rule_key(
                    &dict.key,
                    active_pack_keys,
                    &mut seen_keys,
                    &format!("rule group '{group_id}' dictionary"),
                )?;
                materialized.user_dictionaries.push(dict);
            }
        }
    }

    let config_dir = store.map(|s| s.paths().config_dir());
    let user_dicts_disabled = materialized
        .disabled_categories
        .iter()
        .any(|c| c == "user_dictionary");
    for dict in &mut materialized.user_dictionaries {
        if dict.path.is_some() {
            if !dict.enabled
                || user_dicts_disabled
                || materialized
                    .min_severity
                    .is_some_and(|min| dict.severity < min)
            {
                continue;
            }
            let resolved = ads_config::resolve_user_dictionary_rule(dict, config_dir)?;
            dict.entries = Some(resolved.entries);
            dict.path = None;
        }
    }

    Ok(materialized)
}

#[allow(clippy::too_many_arguments)]
fn build_plan_from_shared_packs(
    store: Option<&WorkspaceStore>,
    shared_packs: Arc<Vec<Arc<Pack>>>,
    cached_full_catalog: Option<Arc<ResolvedCatalog>>,
    source_paths: Vec<PathBuf>,
    origin: PackDiscoveryOrigin,
    untrusted_packs_allowed: bool,
    untrusted_pack_ids: Vec<String>,
    warnings: Vec<PackLoadWarning>,
    host_capabilities: &BTreeSet<String>,
    candidate_backends: &[Arc<dyn CandidateBackend>],
    active_analyzers: &[AnalyzerFingerprintMeta],
    active_validators: &[ActiveValidatorFingerprintMeta],
    profile: ScanProfileConfig,
) -> Result<LoadedPlanState, AppError> {
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = shared_packs
        .iter()
        .map(|pack| (PackSourceKind::External, Arc::clone(pack)))
        .collect();

    let full_catalog = if let Some(existing) = cached_full_catalog {
        existing
    } else {
        let supported_capabilities = ads_detect::filter_pure_rust_capabilities(host_capabilities);
        Arc::new(
            OverlayResolver::resolve(sources.iter().cloned(), &supported_capabilities)
                .map_err(ads_detect::DetectError::from)?,
        )
    };

    let active_pack_keys: BTreeSet<String> = full_catalog
        .detectors()
        .iter()
        .map(|resolved| resolved.detector.key.clone())
        .collect();
    let materialized_profile = materialize_profile_rules(&profile, store, &active_pack_keys)?;
    let config_dir = store.map(|s| s.paths().config_dir());

    let plan_options = plan_options_for_sources_in_dir(
        &materialized_profile,
        config_dir,
        &sources,
        host_capabilities,
    )?;
    let scan_profile: ScanProfile = materialized_profile.scan_profile.into();
    let plan = Arc::new(DetectionPlan::from_sources_with_backends(
        sources,
        host_capabilities,
        &plan_options,
        candidate_backends,
    )?);
    let plan_fingerprint = compute_profile_plan_fingerprint_with_plugins(
        &plan,
        &plan_options,
        &materialized_profile,
        active_analyzers,
        active_validators,
    );
    let packs_snapshot = build_packs_snapshot(&shared_packs, &source_paths);
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));

    Ok(LoadedPlanState {
        plan,
        packs: shared_packs,
        packs_snapshot,
        source_paths,
        origin,
        untrusted_packs_allowed,
        untrusted_pack_ids,
        warnings,
        profile,
        materialized_profile,
        plan_options,
        scan_profile,
        plan_fingerprint,
        full_catalog,
        catalog,
    })
}

fn build_packs_snapshot(packs: &[Arc<Pack>], source_paths: &[PathBuf]) -> Vec<ScanPackSnapshot> {
    packs
        .iter()
        .enumerate()
        .map(|(idx, pack)| {
            let source_path = source_paths.get(idx).map(PathBuf::as_path);
            let id = if !pack.pack_id().is_empty() {
                pack.pack_id().to_owned()
            } else if let Some(path) = source_path {
                path.file_name().map_or_else(
                    || path.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                )
            } else {
                String::new()
            };
            ScanPackSnapshot {
                id,
                version: pack.pack_version().to_string(),
                digest_sha256: compute_pack_snapshot_digest_hex(pack),
                trusted: !pack.is_untrusted(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_config::TrustConfig;
    use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
    use ads_reveal::InMemoryKeystoreBackend;
    use ads_types::Severity;
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use tempfile::TempDir;

    fn sample_entry() -> DetectorCatalogEntry {
        DetectorCatalogEntry {
            key: String::from("ru.inn_12"),
            version: semver::Version::new(1, 0, 0),
            category: String::from("pii"),
            jurisdiction: String::from("RU"),
            severity: Severity::Medium,
            tags: vec![String::from("tax")],
            display_name: String::from("ИНН"),
            description: Some(String::from("12-digit INN")),
            pack_id: String::from("core-ru"),
            source_kind: PackSourceKind::External,
        }
    }

    #[test]
    fn evaluate_detector_status_covers_all_reasons_and_precedence() {
        let entry = sample_entry();

        let default_profile = ScanProfileConfig::default();
        assert_eq!(
            evaluate_detector_status(&entry, &default_profile),
            DetectorProfileStatus::Enabled
        );

        let by_enabled_detectors = ScanProfileConfig {
            enabled_detectors: vec![String::from("other.key")],
            disabled_categories: vec![String::from("pii")],
            min_severity: Some(Severity::Critical),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &by_enabled_detectors),
            DetectorProfileStatus::DisabledByDetector
        );

        let by_disabled_detectors = ScanProfileConfig {
            enabled_detectors: vec![String::from("ru.inn_12")],
            disabled_detectors: vec![String::from("ru.inn_12")],
            disabled_categories: vec![String::from("pii")],
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &by_disabled_detectors),
            DetectorProfileStatus::DisabledByDetector
        );

        let by_enabled_categories = ScanProfileConfig {
            enabled_categories: vec![String::from("financial")],
            enabled_jurisdictions: vec![String::from("US")],
            min_severity: Some(Severity::Critical),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &by_enabled_categories),
            DetectorProfileStatus::DisabledByCategory
        );

        let by_disabled_categories = ScanProfileConfig {
            disabled_categories: vec![String::from("pii")],
            enabled_jurisdictions: vec![String::from("US")],
            min_severity: Some(Severity::Critical),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &by_disabled_categories),
            DetectorProfileStatus::DisabledByCategory
        );

        let by_jurisdiction = ScanProfileConfig {
            enabled_jurisdictions: vec![String::from("US")],
            min_severity: Some(Severity::Critical),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &by_jurisdiction),
            DetectorProfileStatus::DisabledByJurisdiction
        );

        let by_min_severity = ScanProfileConfig {
            min_severity: Some(Severity::High),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &by_min_severity),
            DetectorProfileStatus::DisabledByMinSeverity
        );

        let exact_min_severity = ScanProfileConfig {
            min_severity: Some(Severity::Medium),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            evaluate_detector_status(&entry, &exact_min_severity),
            DetectorProfileStatus::Enabled
        );
    }

    fn test_cbor_detector(
        key: &str,
        category: &str,
        jurisdiction: &str,
        severity: &str,
    ) -> ciborium::Value {
        cbor!({
            "key" => key,
            "version" => "1.2.3",
            "severity" => severity,
            "category" => category,
            "jurisdiction" => jurisdiction,
            "tags" => ["tag-a"],
            "pattern" => "TOKEN_[0-9]{4}",
            "capabilities_required" => [],
            "max_match_bytes" => null,
            "boundary" => { "left" => "None", "right" => "None" },
            "normalizer" => "Raw",
            "normalizer_version" => 1,
            "validators" => [],
            "scoring" => {
                "prior" => -2.0,
                "report_threshold" => 0.5,
                "high_recall_threshold" => 0.35,
                "pattern_llr" => 3.5,
                "field_weights" => {},
                "context_weights" => {},
                "left_ctx" => 16,
                "right_ctx" => 16
            },
            "mask_default" => {
                "strategy" => "PreserveFormat",
                "keep_first" => 2,
                "keep_last" => 2,
                "mask_char" => '*'
            }
        })
        .expect("detector cbor")
    }

    fn build_signed_pack(
        sk: &SigningKey,
        pack_id: &str,
        detectors: &[ciborium::Value],
        locales: &BTreeMap<&str, &str>,
    ) -> Vec<u8> {
        let payload = cbor!({
            "pack_id" => pack_id,
            "pack_version" => "1.0.0",
            "min_engine_abi" => 1,
            "detectors" => detectors,
            "dictionaries" => {
                "bin_tables" => {},
                "fst_sets" => {}
            },
            "locales" => locales
        })
        .expect("payload cbor");

        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

        let key_id = compute_pack_key_id(sk.verifying_key().as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);

        let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&sig.to_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn detector_catalog_is_localized_profile_independent_and_reloads_with_packs() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        store
            .save_trust(&TrustConfig {
                schema_version: 1,
                use_builtin_keys: false,
                trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
            })
            .expect("save trust");

        let mut locales = BTreeMap::new();
        locales.insert(
            "en",
            "detector-ru-inn-12-name = Russian INN\ndetector-ru-inn-12-description = 12-digit taxpayer ID\n",
        );
        locales.insert(
            "ru",
            "detector-ru-inn-12-name = ИНН (12 цифр)\ndetector-ru-inn-12-description = Индивидуальный номер налогоплательщика\n",
        );

        let pack_bytes = build_signed_pack(
            &sk,
            "pack-alpha",
            &[
                test_cbor_detector("z.secret_token", "secrets", "GLOBAL", "high"),
                test_cbor_detector("ru.inn_12", "pii", "RU", "medium"),
            ],
            &locales,
        );
        let pack_path = store.paths().packs_dir().join("alpha.adspack");
        std::fs::write(&pack_path, &pack_bytes).expect("write pack");

        let restrictive = ScanProfileConfig {
            id: String::from("strict"),
            disabled_categories: vec![String::from("pii")],
            min_severity: Some(Severity::High),
            ..ScanProfileConfig::default()
        };
        store
            .save_profile(&restrictive)
            .expect("save strict profile");

        let mut opts = WorkspaceOpenOptions::portable(tmp.path());
        opts.locale_override = Some(String::from("en"));
        opts.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
        let ws = Workspace::open(opts).expect("open workspace");

        // Default locale ("en"), sorted by key ASC, fallback to key for z.secret_token.
        let catalog_en = ws.detector_catalog(None);
        assert_eq!(catalog_en.len(), 2);
        assert_eq!(catalog_en[0].key, "ru.inn_12");
        assert_eq!(catalog_en[0].display_name, "Russian INN");
        assert_eq!(
            catalog_en[0].description.as_deref(),
            Some("12-digit taxpayer ID")
        );
        assert_eq!(catalog_en[0].pack_id, "pack-alpha");
        assert_eq!(catalog_en[0].source_kind, PackSourceKind::External);
        assert_eq!(catalog_en[1].key, "z.secret_token");
        assert_eq!(catalog_en[1].display_name, "z.secret_token");
        assert_eq!(catalog_en[1].description, None);

        // Explicit locale override ("ru").
        let catalog_ru = ws.detector_catalog(Some("ru"));
        assert_eq!(catalog_ru[0].display_name, "ИНН (12 цифр)");
        assert_eq!(
            catalog_ru[0].description.as_deref(),
            Some("Индивидуальный номер налогоплательщика")
        );

        // Reloading a restrictive profile keeps full_catalog intact and reuses the Arc.
        let state_before = ws.plan_state();
        let state_after = ws.reload_profile("strict").expect("reload strict profile");
        assert!(Arc::ptr_eq(
            &state_before.full_catalog,
            &state_after.full_catalog
        ));
        assert_eq!(ws.plan().detector_count(), 1);
        let catalog_after_profile = ws.detector_catalog(None);
        assert_eq!(catalog_after_profile.len(), 2);
        assert_eq!(
            evaluate_detector_status(&catalog_after_profile[0], &restrictive),
            DetectorProfileStatus::DisabledByCategory
        );
        assert_eq!(
            evaluate_detector_status(&catalog_after_profile[1], &restrictive),
            DetectorProfileStatus::Enabled
        );

        // Adding a new pack and calling reload_packs refreshes full_catalog.
        let pack_b = build_signed_pack(
            &sk,
            "pack-beta",
            &[test_cbor_detector(
                "a.card_pan",
                "financial",
                "GLOBAL",
                "critical",
            )],
            &BTreeMap::new(),
        );
        std::fs::write(store.paths().packs_dir().join("beta.adspack"), &pack_b)
            .expect("write beta pack");
        let state_reloaded = ws.reload_packs().expect("reload packs");
        assert!(!Arc::ptr_eq(
            &state_after.full_catalog,
            &state_reloaded.full_catalog
        ));
        let catalog_reloaded = ws.detector_catalog(None);
        let keys: Vec<&str> = catalog_reloaded.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, vec!["a.card_pan", "ru.inn_12", "z.secret_token"]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn open_locked_unlock_lock_and_reload_config_lifecycle() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");

        let cfg = WorkspaceConfig {
            locale: String::from("en"),
            key_provider: ads_config::KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        };
        store.save_config(&cfg).expect("save passphrase config");

        // Initialize key_meta.json with a known passphrase first.
        let initial_handle = crate::open_workspace_key(&store, Some("correct-horse"), None)
            .expect("init passphrase key");
        let expected_key_id = *initial_handle.master_key.key_id();

        // 1. open_locked loads config, localizer, and plan without unlocking keys.
        let mut opts = WorkspaceOpenOptions::portable(tmp.path());
        opts.locale_override = Some(String::from("ru"));
        let ws = Workspace::open_locked(opts).expect("open_locked");

        assert!(!ws.is_unlocked());
        assert_eq!(ws.active_key_id_opt(), None);
        assert_eq!(ws.key_source_opt(), None);
        assert_eq!(ws.key_warning(), None);
        assert!(!ws.key_registry().contains(&expected_key_id));
        assert_eq!(ws.localizer().locale(), "ru");

        let err_key = ws.try_active_key().expect_err("locked active key");
        assert_eq!(err_key.code(), crate::AppErrorCode::PassphraseRequired);
        let err_vault = ws.try_secret_vault().expect_err("locked secret vault");
        assert_eq!(err_vault.code(), crate::AppErrorCode::PassphraseRequired);

        let dbg_locked = format!("{ws:?}");
        assert!(dbg_locked.contains("unlocked: false"));

        let plan_before = ws.plan();
        let state_before = ws.plan_state();

        // 2. Wrong passphrase fails with WrongPassphrase and keeps workspace locked.
        let wrong_err = ws
            .unlock_keys(Some("wrong-pass"), None)
            .expect_err("wrong passphrase");
        assert_eq!(wrong_err.code(), crate::AppErrorCode::WrongPassphrase);
        assert!(!ws.is_unlocked());

        // 3. Correct passphrase unlocks key and registry without recompiling plan, preserving locale_override.
        let source = ws
            .unlock_keys(Some("correct-horse"), None)
            .expect("unlock with correct passphrase");
        assert_eq!(source, KeySource::ExplicitPassphrase);
        assert!(ws.is_unlocked());
        assert_eq!(ws.active_key_id_opt(), Some(expected_key_id));
        assert_eq!(ws.key_source_opt(), Some(KeySource::ExplicitPassphrase));
        assert!(ws.key_registry().contains(&expected_key_id));
        assert_eq!(
            *ws.try_active_key().expect("unlocked key").key_id(),
            expected_key_id
        );
        assert!(ws.try_secret_vault().is_ok());
        assert!(Arc::ptr_eq(&plan_before, &ws.plan()));
        assert!(Arc::ptr_eq(&state_before, &ws.plan_state()));
        assert_eq!(ws.localizer().locale(), "ru");

        let dbg_unlocked = format!("{ws:?}");
        assert!(dbg_unlocked.contains("unlocked: true"));

        // 3b. Wrong passphrase on an already-unlocked workspace returns WrongPassphrase and preserves active key.
        let wrong_while_unlocked = ws
            .unlock_keys(Some("wrong-pass"), None)
            .expect_err("wrong passphrase while unlocked");
        assert_eq!(
            wrong_while_unlocked.code(),
            crate::AppErrorCode::WrongPassphrase
        );
        assert!(ws.is_unlocked());
        assert_eq!(ws.active_key_id_opt(), Some(expected_key_id));
        assert!(ws.key_registry().contains(&expected_key_id));
        assert_eq!(
            *ws.try_active_key().expect("active key preserved").key_id(),
            expected_key_id
        );

        // 4. lock_keys clears active key & registry, is idempotent, and preserves plan Arc.
        ws.lock_keys().expect("first lock_keys");
        assert!(!ws.is_unlocked());
        assert_eq!(ws.active_key_id_opt(), None);
        assert!(!ws.key_registry().contains(&expected_key_id));
        assert!(Arc::ptr_eq(&plan_before, &ws.plan()));
        assert!(Arc::ptr_eq(&state_before, &ws.plan_state()));
        ws.lock_keys().expect("second lock_keys is idempotent");

        // 5. reload_config updates config atomically and preserves locale_override.
        let mut updated_cfg = store.load_or_default_config().expect("load cfg");
        updated_cfg.locale = String::from("en");
        updated_cfg.memory_profile = ads_config::MemoryProfileSetting::MaxServer;
        store.save_config(&updated_cfg).expect("save updated cfg");

        let reloaded = ws.reload_config().expect("reload_config");
        assert_eq!(
            reloaded.memory_profile,
            ads_config::MemoryProfileSetting::MaxServer
        );
        assert_eq!(
            ws.config().memory_profile,
            ads_config::MemoryProfileSetting::MaxServer
        );
        // locale_override ("ru") is preserved even though config.locale is "en".
        assert_eq!(ws.localizer().locale(), "ru");
        assert!(Arc::ptr_eq(&plan_before, &ws.plan()));
        assert!(Arc::ptr_eq(&state_before, &ws.plan_state()));

        // 6. reload_config with corrupted config.toml returns Err and preserves previous config/localizer.
        let cfg_before_corrupt = ws.config();
        let loc_before_corrupt = ws.localizer();
        std::fs::write(store.paths().config_file(), "not = [valid toml")
            .expect("write corrupt config.toml");
        assert!(ws.reload_config().is_err());
        assert!(Arc::ptr_eq(&cfg_before_corrupt, &ws.config()));
        assert!(Arc::ptr_eq(&loc_before_corrupt, &ws.localizer()));
    }

    #[test]
    fn reload_config_updates_localizer_when_no_locale_override() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");

        let mut cfg = WorkspaceConfig {
            locale: String::from("en"),
            ..WorkspaceConfig::default()
        };
        store.save_config(&cfg).expect("save initial config");

        let ws = Workspace::open_locked(WorkspaceOpenOptions::portable(tmp.path()))
            .expect("open_locked");
        assert_eq!(ws.localizer().locale(), "en");

        cfg.locale = String::from("ru");
        store.save_config(&cfg).expect("save ru config");
        ws.reload_config().expect("reload_config");
        assert_eq!(ws.localizer().locale(), "ru");
    }

    #[test]
    fn lock_keys_rejects_auto_and_key_file_providers() {
        let tmp_auto = TempDir::new().expect("tempdir auto");
        let mut opts_auto = WorkspaceOpenOptions::portable(tmp_auto.path());
        opts_auto.init_dirs = true;
        opts_auto.keystore_backend = Some(Box::new(InMemoryKeystoreBackend::new()));
        let ws_auto = Workspace::open(opts_auto).expect("open auto workspace");
        let err_auto = ws_auto.lock_keys().expect_err("lock_keys on Auto");
        assert_eq!(err_auto.code(), crate::AppErrorCode::InvalidInput);
        assert!(ws_auto.is_unlocked());

        let tmp_kf = TempDir::new().expect("tempdir keyfile");
        let store_kf = WorkspaceStore::portable(tmp_kf.path());
        store_kf.init_dirs().expect("init dirs");
        let key_file = tmp_kf.path().join("master.key");
        let cfg_kf = WorkspaceConfig {
            key_provider: ads_config::KeyProviderSetting::KeyFile { path: key_file },
            ..WorkspaceConfig::default()
        };
        store_kf.save_config(&cfg_kf).expect("save keyfile config");
        let ws_kf = Workspace::open_locked(WorkspaceOpenOptions::portable(tmp_kf.path()))
            .expect("open_locked keyfile");
        let err_kf = ws_kf.lock_keys().expect_err("lock_keys on KeyFile");
        assert_eq!(err_kf.code(), crate::AppErrorCode::InvalidInput);
    }
}

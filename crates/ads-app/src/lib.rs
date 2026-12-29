//! Unified reactive L2 application facade (`ads-app`) shared across `ads-cli`,
//! future interactive TUI, and M4 Desktop without `clap`, GUI frameworks, `tokio`, or SQLite.

#![forbid(unsafe_code)]

mod allowlist_index;
pub mod connections;
mod connector_scope;
pub mod error;
pub mod export;
pub mod fingerprint;
pub mod mask;
pub mod plugins;
pub mod reveal;
pub mod sandbox;
pub mod sanitize;
pub mod secrets;
pub mod session;
pub mod uri;
pub mod view;
pub mod workspace;

pub use connections::{
    ConnectionService, ConnectionTestReport, ResolvedPluginConfig, zeroize_json_value,
};
pub use error::{AppError, AppErrorCode, SafeAppError};
pub use export::{ExportScanOptions, ExportService, StreamingSinkOptions};
pub use fingerprint::{
    ActiveValidatorFingerprintMeta, compute_plan_fingerprint, compute_profile_plan_fingerprint,
    compute_profile_plan_fingerprint_with_analyzers, compute_profile_plan_fingerprint_with_plugins,
    detector_manifest_from_plan, plan_options_for_sources, plan_options_for_sources_in_dir,
    plan_options_from_profile,
};
pub use mask::{
    DEFAULT_MAX_REMOTE_STAGE_BYTES, MaskDryRunObjectSummary, MaskDryRunSummary, MaskMode,
    MaskObjectDisposition, MaskObjectResult, MaskPreviewSample, MaskRequestOptions, MaskScanReport,
    MaskService, plan_batch_output_paths, resolve_single_out_path,
};
#[cfg(feature = "online-registry")]
pub use plugins::HttpTufTransport;
pub use plugins::{
    BundleInstallReport, BundleModuleSummary, BundleVerificationReport, CompositeCustomValidator,
    ConnectorFactory, ConnectorRegistry, InstalledPluginInfo, LoadedWorkspaceConnectors,
    LoadedWorkspaceEngines, OpenedConnection, PluginDependentsReport, PluginLoadWarning,
    PluginService, PluginTrustSummary, PluginUiFormSpec, RegistryCatalogModule, RegistryInitReport,
    RegistryInstallReport, RegistryUpdateReport, TufMetadataStore,
    autoload_workspace_connectors_keyless, autoload_workspace_engines_keyless, map_compile_warning,
    open_tuf_transport, parse_registry_file_url, resolve_registry_candidates,
    try_registry_candidates,
};
pub use reveal::{
    DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK, DEFAULT_REVEAL_BATCH_CAP, DistinctRevealSkipReason,
    DistinctValueRevealResult, MAX_DISTINCT_REVEAL_FALLBACK, MAX_REVEAL_BATCH_CAP,
    RevealContextOptions, RevealContextService,
};
pub use sandbox::{
    SANDBOX_FILE_TIMEOUT, SANDBOX_MAX_FILE_BYTES, SANDBOX_MAX_MATCHES, SANDBOX_MAX_PATTERN_BYTES,
    SANDBOX_MAX_TEXT_BYTES, SandboxCustomRule, SandboxFileFinding, SandboxFileTestOptions,
    SandboxFileTestResult, SandboxRuleMatch, SandboxRuleTestResult, SandboxService,
};
pub use sanitize::sanitize_error_or_detail_text;
pub use secrets::{
    NonInteractivePromptProvider, SecretPromptProvider, SecretResolver, SecretVaultService,
    WorkspaceKeyHandle, open_workspace_key,
};
pub use session::{
    EMA_ALPHA, IncrementalMode, ResumeScanOptions, ScanEvent, ScanOutputTarget, ScanRunOutcome,
    ScanSession, ScanSource, ScanTraySummary, StallTimeoutOverride, StartScanOptions,
    apply_job_options_to_start_options, prepare_scan_from_job, resume_scan, start_scan,
};
pub use uri::parse_file_uri_to_path;
pub use view::{
    DistinctPageRequest, DistinctPageResponse, DistinctSort, DistinctValueRow,
    MAX_DISTINCT_PAGE_LIMIT, MAX_DISTINCT_PAGE_OFFSET, OpenedScan, ScanOverview, ScanRegistry,
    ScanView, reconcile_interrupted_scans,
};
pub use workspace::{
    DetectorCatalogEntry, DetectorProfileStatus, InstalledPackInfo, LoadedPlanState, UserRuleKind,
    UserRuleStatusInput, Workspace, WorkspaceKeyRegistry, WorkspaceOpenOptions,
    evaluate_detector_status, evaluate_user_rule_status,
};

// Re-export commonly used L2 domain contracts so callers (CLI/TUI/Desktop) need minimal boilerplate.
pub use ads_config::{
    AllowlistConfig, AllowlistValueEntry, ConfigError, ConnectionConfig, ConnectorScopeOverride,
    CustomRuleGroupConfig, ExtractorTierSetting, IsolationOverride, JobConfig, Localizer,
    MAX_RULE_GROUPS, MAX_RULES_PER_GROUP, PackDiscoveryOptions, PackDiscoveryOrigin,
    PackLoadWarning, PluginRegistryConfig, PluginStateConfig, PluginTrustConfig,
    SCAN_SPEC_FILE_NAME, SCAN_SPEC_SCHEMA_VERSION, ScanIndexEntry, ScanLoadProfile,
    ScanPackSnapshot, ScanProfileConfig, ScanSpec, ScanSpecSource, SecretRef, TrustConfig,
    UserDictionaryConfig, UserRegexConfig, UserSignatureConfig, WorkspaceConfig, WorkspaceMode,
    WorkspacePaths, WorkspaceStore, validate_connection_config,
};
pub use ads_detect::{
    AnalyzerBackend, AnalyzerFingerprintMeta, AnalyzerOutput, BackendDiagnostics,
    BackendEngineMeta, CandidateBackend, CandidateCompileWarning, CandidateProgram, CandidateRule,
    CandidateScratch, CompiledUserDictionary, CompiledUserRegex, DEFAULT_SCRATCH_MAX_BYTES,
    DenseDfaStatus, DetectionPlan, DetectionPlanDiagnostics, EngineTier, ExternalSpanSignal,
    PlanOptions, RuleEnginePlacement, ScanProfile, ScratchBudget, UserDictionaryRule,
    UserRegexRule, UserRuleDiagnostic, UserSignature,
};
pub use ads_export::{
    ExportError, ExportFormat, ExportFormatSelector, ExportGroupBy, ExporterRegistry,
    PostScanExportOptions, PostScanExporter, StreamExportFormat, StreamingExportSink,
};
pub use ads_extract::{AttemptObserver, ExtractorRegistry, ExtractorTier, NoopAttemptObserver};
pub use ads_extract_reveal::LocatorResolverDelegate;
pub use ads_flow::{FsDiscoveryConfig, STDIN_SOURCE_URI};
pub use ads_mask::{MaskConfig, MaskStrategy};
pub use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryProfile};
pub use ads_pack::PackSourceKind;
pub use ads_plugin::{PluginKind, UiFieldDescriptor};
pub use ads_plugin_runtime::{
    ConnectorChildEntry, ConnectorChildKind, ConnectorHasChildrenHint, ConnectorListPage,
    ConnectorListRequest, SharedSupervisorAttemptObserver,
};
pub use ads_reveal::{
    CompositeSourceLocatorProvider, ContextDisplayMode, InMemoryKeystoreBackend, KeyLookup,
    KeyProviderConfig, KeyProviderError, KeyProviderWarning, KeySource, KeyStore, LedgerMasterKey,
    LocalFileSourceProvider, MaskOutcome, MaskWarning, OsKeystoreBackend, RevealContextOutcome,
    RotateReport, SecretEntryMeta, SecretVaultError, SourceLocatorProvider, SourceProviderError,
    SourceSlice, SpanVerifyStatus,
};
pub use ads_sink::{
    DiscoveryStats, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink,
    ScanLifecycleState, ScanProgressSnapshot, ScanSummary, ScanTrigger, SourceCheckpoint,
    WorkerResultWriter,
};
pub use ads_store::{
    ActiveEngineMeta, CooccurrenceMatrix, CooccurrencePair, DEFAULT_INTERSECTION_SAMPLE_LIMIT,
    DetectorFormatHeatmap, DiffOptions, DistinctIndexSummary, DistinctPartitionMeta, FacetCounts,
    HeatmapCell, IntersectionResult, MAX_TRIAGE_FILE_BYTES, MAX_TRIAGE_NOTE_BYTES, ObjectFilter,
    ObjectPageRequest, ObjectPageResponse, ObjectRow, ObjectSort, ScanDiff, ScanMeta,
    ScanTriageData, ScanTriageStore, TRIAGE_SCHEMA_VERSION, TreemapNode, TreemapResult,
    TriageEntry, TriageLoadResult, TriageLoadWarning, TriageStatus,
};
pub use ads_types::{
    DetectorId, Hmac256, IncludeRawValues, Locator, MaskedPreview, PluginFaultSummary, ReadPlan,
    Severity,
};
pub use ads_validate::{CustomValidator, NoopCustomValidator, Verdict};

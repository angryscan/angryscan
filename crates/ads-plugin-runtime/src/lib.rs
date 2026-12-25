//! Live plugin execution runtimes (`NativeInProcess`, `NativeOutOfProcess` pool, `WasmSandbox`)
//! and runtime verification of installed plugin module directories.

pub mod adapters;
pub mod native_in_process;
pub mod oop;
pub mod types;
pub mod verify;
pub mod wasm_sandbox;

pub use adapters::{
    AnalyzerLaunchMode, AnalyzerRuntimeBackend, AnalyzerSanitizationStats, ConnectorCapabilities,
    ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError, ConnectorOpenMode,
    ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend, ConnectorRuntimeHandle,
    ConnectorWriteRequest, ConnectorWriteResult, DEFAULT_MAX_CONCURRENT_INFERENCES,
    ExporterRuntimeBackend, ExporterRuntimeSession, ExtractorLaunchMode, ExtractorRuntimeBackend,
    LazyExtractorBackend, MAX_CONCURRENT_INFERENCES, MAX_EXTERNAL_LLR, MIN_CONCURRENT_INFERENCES,
    MIN_EXTERNAL_LLR, PluginAnalyzerAdapter, PluginAnalyzerBackend, PluginAnalyzerConfig,
    PluginConnectorAdapter, PluginEngineAdapter, PluginExporterAdapter, PluginExporterBackend,
    PluginExtractorAdapter, PluginExtractorBackend, PluginLocatorDelegate, PluginValidatorBackend,
    RemoteObjectWriteBackend, SharedSupervisorAttemptObserver, SupervisorAttemptObserver,
    ValidatorRuntimeBackend, map_plugin_error_to_supervisor,
    parse_max_concurrent_inferences_from_json, register_oop_validator,
};
pub use native_in_process::{
    INITIAL_ENGINE_MATCH_BUF_CAP, LoadedNativePlugin, NativeConnectorHandle,
    NativeConnectorInstance, NativeEngineCompileOutcome, NativeEngineProgram,
    NativeEngineRuleStatus, NativeEngineScratch, NativeExportSession, NativeInProcessRuntime,
};
pub use oop::{
    DEFAULT_MAX_OOP_WORKERS, MAX_OOP_BULK_CHUNK_BYTES, NativeOutOfProcessRuntime,
    OutOfProcessExportSession, OutOfProcessPool, OutOfProcessPoolConfig, effective_pool_size,
    resolve_plugin_host_binary,
};
pub use types::{
    RuntimeAntiBombLimits, RuntimeChildStream, RuntimeChunkInput, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus, RuntimeExportSink,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorCapabilities,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeOffsetMap,
    RuntimeOffsetRun, RuntimeProbeInfo, RuntimeProbeMatch, RuntimeProgressInfo, RuntimeReadPlan,
    RuntimeRecordField, RuntimeResolvedLocatorText, RuntimeSpanFinding,
};
pub use verify::{
    DeferredDigestCache, DeferredVerifiedFile, DeferredVerifyStats, FileStatFingerprint,
    LAZY_COMPANION_THRESHOLD_BYTES, LazyVerifiedInstalledModule, VerifiedInstalledModule,
    verify_installed_module_dir, verify_installed_module_dir_lazy,
    verify_installed_module_dir_lazy_unsigned_for_test, verify_installed_module_dir_with_threshold,
    verify_installed_module_dir_with_threshold_unsigned_for_test,
};
pub use wasm_sandbox::{
    WasmSandbox, WasmSandboxConfig, register_native_validator, register_wasm_validator,
};

/// Returns the compile-time Rust target triple of the host binary.
#[must_use]
pub const fn current_native_target_triple() -> &'static str {
    env!("ADS_HOST_TARGET_TRIPLE")
}

//! Live plugin execution runtimes (`NativeInProcess`, `NativeOutOfProcess` pool, `WasmSandbox`)
//! and runtime verification of installed plugin module directories.

pub mod adapters;
pub mod native_in_process;
pub mod oop;
pub mod types;
pub mod verify;
pub mod wasm_sandbox;

pub use adapters::{
    ExporterRuntimeBackend, ExporterRuntimeSession, ExtractorRuntimeBackend, PluginExporterAdapter,
    PluginExporterBackend, PluginExtractorAdapter, PluginExtractorBackend, PluginLocatorDelegate,
};
pub use native_in_process::{LoadedNativePlugin, NativeExportSession, NativeInProcessRuntime};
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
pub use verify::{VerifiedInstalledModule, verify_installed_module_dir};
pub use wasm_sandbox::{
    WasmSandbox, WasmSandboxConfig, register_native_validator, register_wasm_validator,
};

/// Returns the compile-time Rust target triple of the host binary.
#[must_use]
pub const fn current_native_target_triple() -> &'static str {
    env!("ADS_HOST_TARGET_TRIPLE")
}

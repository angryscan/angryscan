//! In-process native `ADS_ABI_V1` (v1.1–v1.4) loader backed by `libloading` with strict RAII
//! teardown (`shutdown(state)` executes strictly before `dlclose`).

mod analyzer;
mod codecs;
mod connector;
mod engine;
mod exporter;
mod extractor;
mod library;
mod validator;

pub use connector::{NativeConnectorHandle, NativeConnectorInstance};
pub use engine::{
    INITIAL_ENGINE_MATCH_BUF_CAP, NativeEngineCompileOutcome, NativeEngineProgram,
    NativeEngineRuleStatus, NativeEngineScratch,
};
pub use exporter::NativeExportSession;
pub use library::{LoadedNativePlugin, NativeInProcessRuntime};

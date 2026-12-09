//! Plugin ABI v1 manifest/schema validator, quota supervisor, `ADS_ABI_V1` host API,
//! SHM frame codec, and signed `.adsbundle` registry verifier.

pub mod error;
pub mod ipc;
pub mod manifest;
pub mod native_abi;
pub mod registry;
pub mod supervisor;

pub use error::{BundleError, IpcFault, PluginError};
pub use ipc::{
    DEFAULT_FRAME_DEADLINE_MS, DEFAULT_MAX_FRAME_PAYLOAD_BYTES, DecodedFrame, ExecutionMode,
    FrameStatus, NativeTrustOrigin, SHM_FRAME_HEADER_LEN, SHM_FRAME_MAGIC, ShmFrameCodec,
    ShmFrameSession, select_execution_mode,
};
pub use manifest::{
    ConfigSchema, PluginAbi, PluginKind, PluginLocales, PluginManifest, UiFieldDescriptor, UiWidget,
};
pub use native_abi::{
    ADS_ABI_V1, ADS_PLUGIN_KIND_ANALYZER, ADS_PLUGIN_KIND_CONNECTOR, ADS_PLUGIN_KIND_ENGINE,
    ADS_PLUGIN_KIND_EXPORTER, ADS_PLUGIN_KIND_EXTRACTOR, ADS_PLUGIN_KIND_VALIDATOR,
    ADS_PLUGIN_MIN_V1_STRUCT_SIZE, ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, AdsHostApi, AdsHostApiV1,
    AdsPluginDescriptorV1, AdsPluginEntryV1Fn, AdsSlice, AdsValidatorOpsV1, NativeValidatorPlugin,
    validate_plugin_descriptor,
};
pub use registry::{
    RegistryIndex, RegistryModuleEntry, RegistryTrustStore, VerifiedBundle, verify_adsbundle_bytes,
    verify_adsbundle_file, verify_adsbundle_reader,
};
pub use supervisor::{
    DEFAULT_MAX_CONSECUTIVE_FAULTS, PluginState, PluginSupervisor, SupervisedBatchOutcome,
    SupervisedCustomValidator, SupervisorCallError, pool_for_kind,
};

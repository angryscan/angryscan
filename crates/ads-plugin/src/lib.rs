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
    ADS_ABI_MINOR_V1_1, ADS_ABI_V1, ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
    ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ, ADS_CONNECTOR_OPEN_RECORD_STREAM,
    ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
    ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE, ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
    ADS_LOCATOR_ARCHIVE_ENTRY, ADS_LOCATOR_DB_CELL, ADS_LOCATOR_DB_RECORD,
    ADS_LOCATOR_DOCUMENT_PAGE, ADS_LOCATOR_FILE_BYTE_RANGE, ADS_LOCATOR_JSON_PATH,
    ADS_LOCATOR_SPREADSHEET_CELL, ADS_PLUGIN_KIND_ANALYZER, ADS_PLUGIN_KIND_CONNECTOR,
    ADS_PLUGIN_KIND_ENGINE, ADS_PLUGIN_KIND_EXPORTER, ADS_PLUGIN_KIND_EXTRACTOR,
    ADS_PLUGIN_KIND_VALIDATOR, ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
    ADS_PROBE_MATCH_CONTAINER_SPECIALIZED, ADS_PROBE_MATCH_EXTENSION_ONLY, ADS_PROBE_MATCH_MAGIC,
    ADS_PROBE_MATCH_NONE, ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, AdsAnalyzerOpsV1, AdsChildStreamV1,
    AdsChunkInputV1, AdsConnectorOpsV1, AdsDiscoverCallbacksV1, AdsDiscoveredObjectV1,
    AdsEngineMatchV1, AdsEngineOpsV1, AdsExportDistinctV1, AdsExportFindingV1, AdsExportObjectV1,
    AdsExportSinkV1, AdsExporterOpsV1, AdsExtractorOpsV1, AdsExtractorSinkV1,
    AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsHostApi, AdsHostApiV1, AdsLocatorSegmentV1,
    AdsMutableSliceV1, AdsPluginDescriptorV1, AdsPluginEntryV1Fn, AdsPluginOpsV1, AdsProbeInfoV1,
    AdsRecordFieldV1, AdsRecordRowV1, AdsSlice, AdsSpanFindingV1, AdsValidatorOpsV1,
    NativeValidatorPlugin, validate_plugin_descriptor, validate_plugin_descriptor_v1_1,
};
pub use registry::{
    BUNDLE_STREAM_CHUNK_BYTES, BundleStreamLimits, DEFAULT_MAX_BUNDLE_ARTIFACT_BYTES,
    DEFAULT_MAX_BUNDLE_ENTRIES, DEFAULT_MAX_BUNDLE_TOTAL_BYTES, InstalledBundle,
    MAX_REGISTRY_INDEX_BYTES, RegistryIndex, RegistryModuleEntry, RegistryTrustStore,
    VerifiedBundle, verify_adsbundle_bytes, verify_adsbundle_file,
    verify_adsbundle_file_streaming, verify_adsbundle_reader,
};
pub use supervisor::{
    DEFAULT_MAX_CONSECUTIVE_FAULTS, PluginState, PluginSupervisor, PluginValidatorDispatcher,
    SupervisedBatchOutcome, SupervisedCustomValidator, SupervisorCallError, pool_for_kind,
};

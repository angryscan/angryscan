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
    ExecutionPolicy, FrameStatus, IsolationPolicy, NativeTrustOrigin, SHM_FRAME_HEADER_LEN,
    SHM_FRAME_MAGIC, ShmFrameCodec, ShmFrameSession, select_execution_mode,
    select_execution_mode_with_policy,
};
pub use manifest::{
    AnalyzerManifestMetadata, ConfigSchema, DEFAULT_ANALYZER_MAX_BATCH_CHUNKS,
    DEFAULT_ANALYZER_MAX_CHUNK_BYTES, ExtractorManifestMetadata, MIN_ANALYZER_CHUNK_BYTES,
    PluginAbi, PluginIsolation, PluginKind, PluginLocales, PluginManifest, UiFieldDescriptor,
    UiWidget,
};
pub use native_abi::{
    ADS_ABI_MINOR_V1_1, ADS_ABI_MINOR_V1_2, ADS_ABI_V1, ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
    ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ, ADS_CONNECTOR_OPEN_RECORD_STREAM,
    ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE, ADS_ERR_ABI_VERSION,
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_RESOURCE_LIMIT, ADS_ESCALATE_REASON_COMPLEX_LAYOUT,
    ADS_ESCALATE_REASON_CORRUPT_STRUCTURE, ADS_ESCALATE_REASON_ENCRYPTED,
    ADS_ESCALATE_REASON_FORMAT_SPECIFIC, ADS_ESCALATE_REASON_NONE,
    ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY, ADS_ESCALATE_REASON_UNMAPPABLE_FONT,
    ADS_ESCALATE_REASON_UNSUPPORTED_FILTER, ADS_ESCALATE_REASON_XFA_FORM,
    ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE, ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
    ADS_EXPORT_OBJECT_STATUS_AFFECTED, ADS_EXPORT_OBJECT_STATUS_CLEAN,
    ADS_EXPORT_OBJECT_STATUS_ERRORED, ADS_EXPORT_OBJECT_STATUS_SKIPPED,
    ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE, ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE,
    ADS_EXPORT_SINK_V1_2_STRUCT_SIZE, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
    ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
    ADS_EXTRACT_OUTCOME_COMPLETED, ADS_EXTRACT_OUTCOME_ESCALATE, ADS_EXTRACT_OUTCOME_SKIPPED,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE, ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
    ADS_HOST_API_MIN_V1_1_STRUCT_SIZE, ADS_HOST_API_V1_2_STRUCT_SIZE, ADS_LOCATOR_ARCHIVE_ENTRY,
    ADS_LOCATOR_DB_CELL, ADS_LOCATOR_DB_RECORD, ADS_LOCATOR_DOCUMENT_PAGE,
    ADS_LOCATOR_FILE_BYTE_RANGE, ADS_LOCATOR_JSON_PATH, ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
    ADS_LOCATOR_SPREADSHEET_CELL, ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES, ADS_OFFSET_MAP_IDENTITY,
    ADS_OFFSET_MAP_RUNS, ADS_OFFSET_MAP_V1_2_STRUCT_SIZE, ADS_OK, ADS_PLUGIN_KIND_ANALYZER,
    ADS_PLUGIN_KIND_CONNECTOR, ADS_PLUGIN_KIND_ENGINE, ADS_PLUGIN_KIND_EXPORTER,
    ADS_PLUGIN_KIND_EXTRACTOR, ADS_PLUGIN_KIND_VALIDATOR, ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
    ADS_PROBE_MATCH_CONTAINER_SPECIALIZED, ADS_PROBE_MATCH_EXTENSION_ONLY, ADS_PROBE_MATCH_MAGIC,
    ADS_PROBE_MATCH_NONE, ADS_READ_PLAN_FAST_SCAN, ADS_READ_PLAN_FULL,
    ADS_RECORD_FIELD_V1_2_STRUCT_SIZE, ADS_SKIP_REASON_BINARY_UNSUPPORTED,
    ADS_SKIP_REASON_ENCRYPTED, ADS_SKIP_REASON_ESCALATION_UNAVAILABLE, ADS_SKIP_REASON_NONE,
    ADS_SKIP_REASON_PRE_SCAN_FILTERED, ADS_SKIP_REASON_UNCHANGED_INCREMENTAL,
    ADS_SPAN_SIGNAL_BOOST_ONLY, ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, AdsAnalyzerOpsV1,
    AdsChildStreamV1, AdsChunkInputV1, AdsConnectorOpsV1, AdsDiscoverCallbacksV1,
    AdsDiscoveredObjectV1, AdsEngineMatchV1, AdsEngineOpsV1, AdsExportDistinctV1,
    AdsExportDistinctV1_2, AdsExportFindingV1, AdsExportFindingV1_2, AdsExportObjectV1,
    AdsExportObjectV1_2, AdsExportSinkV1, AdsExporterOpsV1, AdsExtractContextV1_2,
    AdsExtractOutcomeV1_2, AdsExtractorCapabilitiesV1_2, AdsExtractorOpsV1, AdsExtractorSinkV1,
    AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsHostApi, AdsHostApiV1, AdsLocatorSegmentV1,
    AdsLocatorSegmentV1_2, AdsMutableSliceV1, AdsOffsetMapEntryV1_2, AdsOffsetMapV1_2,
    AdsPluginDescriptorV1, AdsPluginEntryV1Fn, AdsPluginOpsV1, AdsProbeInfoV1, AdsRecordFieldV1,
    AdsRecordFieldV1_2, AdsRecordRowV1, AdsSlice, AdsSpanFindingV1, AdsValidatorOpsV1,
    NativeValidatorPlugin, decode_locator_segment_v1_2, validate_plugin_descriptor,
    validate_plugin_descriptor_v1_1, validate_plugin_descriptor_v1_2,
};
pub use registry::{
    BUNDLE_STREAM_CHUNK_BYTES, BundleStreamLimits, DEFAULT_MAX_BUNDLE_ARTIFACT_BYTES,
    DEFAULT_MAX_BUNDLE_ENTRIES, DEFAULT_MAX_BUNDLE_TOTAL_BYTES, InstalledBundle,
    MAX_REGISTRY_INDEX_BYTES, RegistryCompanionEntry, RegistryIndex, RegistryModuleEntry,
    RegistryTrustStore, VerifiedBundle, install_adsbundle_to_modules_dir, verify_adsbundle_bytes,
    verify_adsbundle_file, verify_adsbundle_file_streaming, verify_adsbundle_reader,
    verify_signed_registry_index,
};
pub use supervisor::{
    DEFAULT_MAX_CONSECUTIVE_FAULTS, PluginState, PluginSupervisor, PluginValidatorDispatcher,
    SupervisedBatchOutcome, SupervisedCustomValidator, SupervisorCallError, pool_for_kind,
};

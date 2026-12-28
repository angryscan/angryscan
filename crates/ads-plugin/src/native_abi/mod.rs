//! Native C11 Plugin ABI v1 (`ADS_ABI_V1`) definitions matching `spec/c/ads_plugin.h`
//! and quota-backed `AdsHostApi` callbacks guarded by `std::panic::catch_unwind`.

mod analyzer;
mod codec;
mod connector;
mod engine;
mod exporter;
mod extractor;
mod types;
mod validate_descriptor;
mod validator;

use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{AlignedBuffer, MemoryGovernor, PoolKind, PoolStats};

use crate::manifest::PluginKind;
use crate::supervisor::pool_for_kind;

pub use self::analyzer::{
    ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE, ADS_SPAN_SIGNAL_BOOST_ONLY, AdsAnalyzerOpsV1,
    AdsChunkInputV1, AdsSpanFindingV1,
};
pub use self::codec::decode_locator_segment_v1_2;
pub use self::connector::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_CURSOR_RESUME,
    ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN, ADS_CONNECTOR_CAP_LIST_CHILDREN,
    ADS_CONNECTOR_CAP_MULTI_ROOT, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_CONNECTOR_CAP_RECORD_STREAM,
    ADS_CONNECTOR_CAP_TEST_CONNECTION, ADS_CONNECTOR_CAP_WRITE_BACK,
    ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE, ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_CHILD_KIND_BUCKET, ADS_CONNECTOR_CHILD_KIND_COLLECTION,
    ADS_CONNECTOR_CHILD_KIND_DATABASE, ADS_CONNECTOR_CHILD_KIND_DIR, ADS_CONNECTOR_CHILD_KIND_FILE,
    ADS_CONNECTOR_CHILD_KIND_PREFIX, ADS_CONNECTOR_CHILD_KIND_SCHEMA,
    ADS_CONNECTOR_CHILD_KIND_TABLE, ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE, ADS_CONNECTOR_HAS_CHILDREN_FALSE,
    ADS_CONNECTOR_HAS_CHILDREN_TRUE, ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN,
    ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE, ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE, ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ, ADS_CONNECTOR_OPEN_RECORD_STREAM,
    ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE, ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE, ADS_RECORD_ROW_V1_4_STRUCT_SIZE,
    AdsConnectorCapabilitiesV1_4, AdsConnectorChildEntryV1_5, AdsConnectorDiscoverCtxV1_4,
    AdsConnectorListCallbacksV1_5, AdsConnectorListReqV1_5, AdsConnectorObjectMetaV1_4,
    AdsConnectorOpenOptsV1_4, AdsConnectorOpsV1, AdsConnectorWriteReqV1_4,
    AdsConnectorWriteResultV1_4, AdsDiscoverCallbacksV1, AdsDiscoveredObjectV1, AdsRecordRowV1,
    AdsRecordRowV1_4, validate_connector_ops_for_capabilities,
};
pub use self::engine::{
    ADS_ENGINE_MATCH_END_ONLY, ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE, ADS_ENGINE_RULE_STATUS_END_ONLY,
    ADS_ENGINE_RULE_STATUS_REJECTED, ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST, AdsEngineMatchV1,
    AdsEngineOpsV1, AdsEngineProgramInfoV1,
};
pub use self::exporter::{
    ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE, ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
    ADS_EXPORT_OBJECT_STATUS_AFFECTED, ADS_EXPORT_OBJECT_STATUS_CLEAN,
    ADS_EXPORT_OBJECT_STATUS_ERRORED, ADS_EXPORT_OBJECT_STATUS_SKIPPED,
    ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE, ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE,
    ADS_EXPORT_SINK_V1_2_STRUCT_SIZE, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
    ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, AdsExportDistinctV1, AdsExportDistinctV1_2,
    AdsExportFindingV1, AdsExportFindingV1_2, AdsExportObjectV1, AdsExportObjectV1_2,
    AdsExportSinkV1, AdsExporterOpsV1,
};
pub use self::extractor::{
    ADS_ESCALATE_REASON_COMPLEX_LAYOUT, ADS_ESCALATE_REASON_CORRUPT_STRUCTURE,
    ADS_ESCALATE_REASON_ENCRYPTED, ADS_ESCALATE_REASON_FORMAT_SPECIFIC, ADS_ESCALATE_REASON_NONE,
    ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY, ADS_ESCALATE_REASON_UNMAPPABLE_FONT,
    ADS_ESCALATE_REASON_UNSUPPORTED_FILTER, ADS_ESCALATE_REASON_XFA_FORM,
    ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE, ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE,
    ADS_EXTRACT_OUTCOME_COMPLETED, ADS_EXTRACT_OUTCOME_ESCALATE, ADS_EXTRACT_OUTCOME_SKIPPED,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE, ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
    ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES, ADS_PROBE_MATCH_CONTAINER_SPECIALIZED,
    ADS_PROBE_MATCH_EXTENSION_ONLY, ADS_PROBE_MATCH_MAGIC, ADS_PROBE_MATCH_NONE, AdsChildStreamV1,
    AdsExtractContextV1_2, AdsExtractOutcomeV1_2, AdsExtractorCapabilitiesV1_2, AdsExtractorOpsV1,
    AdsExtractorSinkV1, AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsProbeInfoV1,
};
pub use self::types::{
    ADS_ABI_MINOR_V1_1, ADS_ABI_MINOR_V1_2, ADS_ABI_MINOR_V1_3, ADS_ABI_MINOR_V1_4,
    ADS_ABI_MINOR_V1_5, ADS_ABI_V1, ADS_ERR_ABI_VERSION, ADS_ERR_ALREADY_EXISTS,
    ADS_ERR_AUTH_FAILED, ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID,
    ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_IO,
    ADS_ERR_LOCKED, ADS_ERR_NOT_FOUND, ADS_ERR_PERMISSION_DENIED, ADS_ERR_PRECONDITION_FAILED,
    ADS_ERR_RESOURCE_LIMIT, ADS_ERR_UNSUPPORTED, ADS_HOST_API_MIN_V1_1_STRUCT_SIZE,
    ADS_HOST_API_V1_2_STRUCT_SIZE, ADS_LOCATOR_ARCHIVE_ENTRY, ADS_LOCATOR_DB_CELL,
    ADS_LOCATOR_DB_RECORD, ADS_LOCATOR_DOCUMENT_PAGE, ADS_LOCATOR_FILE_BYTE_RANGE,
    ADS_LOCATOR_JSON_PATH, ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE, ADS_LOCATOR_SPREADSHEET_CELL,
    ADS_OFFSET_MAP_IDENTITY, ADS_OFFSET_MAP_RUNS, ADS_OFFSET_MAP_V1_2_STRUCT_SIZE, ADS_OK,
    ADS_PLUGIN_KIND_ANALYZER, ADS_PLUGIN_KIND_CONNECTOR, ADS_PLUGIN_KIND_ENGINE,
    ADS_PLUGIN_KIND_EXPORTER, ADS_PLUGIN_KIND_EXTRACTOR, ADS_PLUGIN_KIND_VALIDATOR,
    ADS_PLUGIN_MIN_V1_STRUCT_SIZE, ADS_READ_PLAN_FAST_SCAN, ADS_READ_PLAN_FULL,
    ADS_RECORD_FIELD_V1_2_STRUCT_SIZE, ADS_SKIP_REASON_BINARY_UNSUPPORTED,
    ADS_SKIP_REASON_ENCRYPTED, ADS_SKIP_REASON_ESCALATION_UNAVAILABLE, ADS_SKIP_REASON_NONE,
    ADS_SKIP_REASON_PRE_SCAN_FILTERED, ADS_SKIP_REASON_UNCHANGED_INCREMENTAL, AdsHostApiV1,
    AdsLocatorSegmentV1, AdsLocatorSegmentV1_2, AdsMutableSliceV1, AdsOffsetMapEntryV1_2,
    AdsOffsetMapV1_2, AdsPluginDescriptorV1, AdsPluginEntryV1Fn, AdsRecordFieldV1,
    AdsRecordFieldV1_2, AdsSlice,
};
pub use self::validate_descriptor::{
    AdsPluginOpsV1, validate_plugin_descriptor, validate_plugin_descriptor_v1_1,
    validate_plugin_descriptor_v1_2, validate_plugin_descriptor_v1_3,
    validate_plugin_descriptor_v1_4, validate_plugin_descriptor_v1_5,
};
pub use self::validator::{
    ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, ADS_VERDICT_FAIL, ADS_VERDICT_PASS, ADS_VERDICT_UNKNOWN,
    AdsValidatorOpsV1, NativeValidatorPlugin,
};

/// Maximum log message bytes copied from a native plugin callback.
const MAX_PLUGIN_LOG_BYTES: usize = 16 * 1024;
/// Maximum number of log entries retained per [`AdsHostApi`] instance.
const MAX_PLUGIN_LOG_ENTRIES: usize = 1024;

#[derive(Debug)]
struct AdsHostContext {
    governor: Arc<MemoryGovernor>,
    pool: PoolKind,
    module_dir: Option<String>,
    allocations: Mutex<HashMap<usize, AlignedBuffer>>,
    logs: Mutex<VecDeque<(u32, String)>>,
}

/// Quota-backed host API provider (`alloc`/`free`/`log`/`module_dir`) for native `ADS_ABI_V1` plugins.
///
/// Tracks all live allocations and releases any remaining heap buffers and `MemoryGovernor`
/// leases when dropped.
#[derive(Debug, Clone)]
pub struct AdsHostApi {
    ctx: Arc<AdsHostContext>,
}

impl AdsHostApi {
    /// Creates an [`AdsHostApi`] charging all plugin allocations to `pool` in `governor`.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>, pool: PoolKind) -> Self {
        Self {
            ctx: Arc::new(AdsHostContext {
                governor,
                pool,
                module_dir: None,
                allocations: Mutex::new(HashMap::new()),
                logs: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Creates an [`AdsHostApi`] mapped deterministically from `kind` to its `MemoryGovernor` pool.
    #[must_use]
    pub fn for_kind(governor: Arc<MemoryGovernor>, kind: PluginKind) -> Self {
        Self::new(governor, pool_for_kind(kind))
    }

    /// Attaches `<plugins_modules_dir>/<id>/` (`module_dir_utf8`) for v1.2 native modules.
    #[must_use]
    pub fn with_module_dir(mut self, dir: impl Into<String>) -> Self {
        let dir_str = dir.into();
        if let Some(ctx) = Arc::get_mut(&mut self.ctx) {
            ctx.module_dir = Some(dir_str);
            return self;
        }
        Self {
            ctx: Arc::new(AdsHostContext {
                governor: Arc::clone(&self.ctx.governor),
                pool: self.ctx.pool,
                module_dir: Some(dir_str),
                allocations: Mutex::new(HashMap::new()),
                logs: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Returns the configured `module_dir`, if set.
    #[must_use]
    pub fn module_dir(&self) -> Option<&str> {
        self.ctx.module_dir.as_deref()
    }

    /// Builds the `#[repr(C)]` [`AdsHostApiV1`] vtable backed by `self`.
    ///
    /// The returned `host_ctx` and `module_dir_utf8` pointers remain valid as long as `self`
    /// (or a clone) is alive.
    #[must_use]
    pub fn v1_table(&self) -> AdsHostApiV1 {
        let (module_dir_utf8, module_dir_len) = match self.ctx.module_dir.as_deref() {
            Some(dir) if !dir.is_empty() => (dir.as_ptr().cast::<c_char>(), dir.len()),
            Some(_) => (NonNull::<c_char>::dangling().as_ptr().cast_const(), 0),
            None => (ptr::null(), 0),
        };
        AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: ADS_HOST_API_V1_2_STRUCT_SIZE,
            host_ctx: Arc::as_ptr(&self.ctx).cast_mut().cast::<c_void>(),
            alloc: Some(host_alloc_trampoline),
            free: Some(host_free_trampoline),
            log: Some(host_log_trampoline),
            module_dir_utf8,
            module_dir_len,
        }
    }

    /// Returns the number of live plugin allocations currently tracked.
    #[must_use]
    pub fn active_allocations(&self) -> usize {
        self.ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns the total bytes currently allocated through [`AdsHostApi`].
    #[must_use]
    pub fn allocated_bytes(&self) -> u64 {
        self.ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(AlignedBuffer::bytes)
            .sum()
    }

    /// Returns current `MemoryGovernor` pool statistics for this host's pool.
    #[must_use]
    pub fn pool_stats(&self) -> PoolStats {
        self.ctx.governor.pool_stats(self.ctx.pool)
    }

    /// Returns captured `(level, message)` log entries emitted by the plugin.
    #[must_use]
    pub fn logs(&self) -> Vec<(u32, String)> {
        self.ctx
            .logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_alloc_trampoline(
    host_ctx: *mut c_void,
    size: usize,
    align: usize,
) -> *mut c_void {
    catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || size == 0 || !align.is_power_of_two() || align < 8 {
            return ptr::null_mut();
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let Ok(mut buf) = ctx
            .governor
            .try_acquire_aligned_buffer(ctx.pool, size, align)
        else {
            return ptr::null_mut();
        };
        let ptr = buf.as_mut_ptr();
        let mut guard = ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(ptr as usize, buf);
        ptr.cast::<c_void>()
    }))
    .unwrap_or(ptr::null_mut())
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_free_trampoline(
    host_ctx: *mut c_void,
    ptr: *mut c_void,
    _size: usize,
    _align: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || ptr.is_null() {
            return;
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let mut guard = ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = guard.remove(&(ptr as usize));
        drop(guard);
        drop(removed);
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_log_trampoline(
    host_ctx: *mut c_void,
    level: u32,
    msg: *const u8,
    len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || msg.is_null() || len == 0 {
            return;
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let capped = len.min(MAX_PLUGIN_LOG_BYTES);
        // SAFETY: Caller promises `[msg, msg + len)` is readable for the duration of the callback.
        let bytes = unsafe { slice::from_raw_parts(msg, capped) };
        let text = String::from_utf8_lossy(bytes).into_owned();
        let mut logs = ctx.logs.lock().unwrap_or_else(PoisonError::into_inner);
        if logs.len() >= MAX_PLUGIN_LOG_ENTRIES {
            logs.pop_front();
        }
        logs.push_back((level, text));
    }));
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use super::*;

    #[test]
    fn extract_context_v1_2_flags_layout_and_constant() {
        assert_eq!(ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE, 1 << 0);
        assert_eq!(offset_of!(AdsExtractContextV1_2, struct_size), 0);
        assert_eq!(offset_of!(AdsExtractContextV1_2, flags), 76);
        assert_eq!(offset_of!(AdsExtractContextV1_2, file_name_utf8), 80);
        assert_eq!(
            ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE as usize,
            size_of::<AdsExtractContextV1_2>()
        );
    }
}

use std::ffi::{CString, c_void};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use ads_mem::{MIB, MemoryGovernor, MemoryProfile};
use ads_plugin::native_abi::{
    ADS_ABI_MINOR_V1_1, ADS_ABI_MINOR_V1_2, ADS_ABI_MINOR_V1_3, ADS_ABI_MINOR_V1_4,
    ADS_ABI_MINOR_V1_5, ADS_ABI_V1, ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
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
    ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE, ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE,
    ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE, ADS_ENGINE_MATCH_END_ONLY,
    ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE, ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE, ADS_ENGINE_RULE_STATUS_END_ONLY,
    ADS_ENGINE_RULE_STATUS_REJECTED, ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST, ADS_ERR_ALREADY_EXISTS,
    ADS_ERR_AUTH_FAILED, ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_LOCKED, ADS_ERR_NOT_FOUND, ADS_ERR_PERMISSION_DENIED, ADS_ERR_PRECONDITION_FAILED,
    ADS_ERR_UNSUPPORTED, ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE, ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
    ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE, ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE,
    ADS_EXPORT_SINK_V1_2_STRUCT_SIZE, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
    ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE, ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE, ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE,
    ADS_HOST_API_MIN_V1_1_STRUCT_SIZE, ADS_HOST_API_V1_2_STRUCT_SIZE, ADS_LOCATOR_DB_RECORD,
    ADS_LOCATOR_DOCUMENT_PAGE, ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE, ADS_LOCATOR_SPREADSHEET_CELL,
    ADS_OFFSET_MAP_V1_2_STRUCT_SIZE, ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
    ADS_RECORD_FIELD_V1_2_STRUCT_SIZE, ADS_RECORD_ROW_V1_4_STRUCT_SIZE,
    ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, AdsAnalyzerOpsV1, AdsChildStreamV1, AdsChunkInputV1,
    AdsConnectorCapabilitiesV1_4, AdsConnectorChildEntryV1_5, AdsConnectorDiscoverCtxV1_4,
    AdsConnectorListCallbacksV1_5, AdsConnectorListReqV1_5, AdsConnectorObjectMetaV1_4,
    AdsConnectorOpenOptsV1_4, AdsConnectorOpsV1, AdsConnectorWriteReqV1_4,
    AdsConnectorWriteResultV1_4, AdsDiscoverCallbacksV1, AdsDiscoveredObjectV1, AdsEngineMatchV1,
    AdsEngineOpsV1, AdsEngineProgramInfoV1, AdsExportDistinctV1, AdsExportDistinctV1_2,
    AdsExportFindingV1, AdsExportFindingV1_2, AdsExportObjectV1, AdsExportObjectV1_2,
    AdsExportSinkV1, AdsExporterOpsV1, AdsExtractContextV1_2, AdsExtractOutcomeV1_2,
    AdsExtractorCapabilitiesV1_2, AdsExtractorOpsV1, AdsExtractorSinkV1, AdsExtractorSourceV1,
    AdsExtractorTierScoreV1, AdsHostApi, AdsHostApiV1, AdsLocatorSegmentV1, AdsLocatorSegmentV1_2,
    AdsMutableSliceV1, AdsOffsetMapEntryV1_2, AdsOffsetMapV1_2, AdsPluginDescriptorV1,
    AdsPluginEntryV1Fn, AdsPluginOpsV1, AdsProbeInfoV1, AdsRecordFieldV1, AdsRecordFieldV1_2,
    AdsRecordRowV1, AdsRecordRowV1_4, AdsSpanFindingV1, NativeValidatorPlugin,
    decode_locator_segment_v1_2, validate_connector_ops_for_capabilities,
    validate_plugin_descriptor, validate_plugin_descriptor_v1_1, validate_plugin_descriptor_v1_2,
    validate_plugin_descriptor_v1_3, validate_plugin_descriptor_v1_4,
    validate_plugin_descriptor_v1_5,
};
use ads_plugin::{PluginError, PluginKind};
use ads_types::LocatorSegment as CoreLocatorSegment;
use ads_validate::Verdict;
use tempfile::TempDir;

struct LoadedSharedLib {
    handle: *mut c_void,
}

impl LoadedSharedLib {
    fn open(path: &std::path::Path) -> Self {
        let c_path = CString::new(path.to_str().expect("utf8 path")).expect("cstr path");
        #[allow(unsafe_code)]
        // SAFETY: `c_path` is NUL-terminated and `RTLD_NOW` resolves symbols eagerly.
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "dlopen failed for {}", path.display());
        Self { handle }
    }

    fn get_entry(&self, symbol: &str) -> AdsPluginEntryV1Fn {
        let c_sym = CString::new(symbol).expect("cstr symbol");
        #[allow(unsafe_code)]
        // SAFETY: `self.handle` is a valid dlopen handle and `c_sym` is NUL-terminated.
        let ptr = unsafe { libc::dlsym(self.handle, c_sym.as_ptr()) };
        assert!(!ptr.is_null(), "dlsym failed for {symbol}");
        #[allow(unsafe_code)]
        // SAFETY: The C symbol matches `ads_plugin_entry_v1_fn` from `ads_plugin.h`.
        unsafe {
            std::mem::transmute::<*mut c_void, AdsPluginEntryV1Fn>(ptr)
        }
    }
}

impl Drop for LoadedSharedLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[allow(unsafe_code)]
            // SAFETY: `self.handle` was returned by `dlopen`.
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

const C11_TEST_PLUGIN_SOURCE: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct plugin_state_t {
    const ads_host_api_v1_t* host;
    void* scratch_buf;
    size_t scratch_size;
    uint32_t expected_magic;
} plugin_state_t;

static ads_status_t plugin_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state)
{
    (void)cfg_json;
    (void)cfg_len;
    if (!host || !host->alloc || !host->free || !out_state) {
        return ADS_ERR_INVALID_ARGUMENT;
    }

    /* Contract checks for AdsHostApi::alloc / free */
    if (host->alloc(host->host_ctx, 0, 8) != NULL) {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    if (host->alloc(host->host_ctx, 64, 4) != NULL) {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    if (host->alloc(host->host_ctx, 2u * 1024u * 1024u, 8) != NULL) {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    host->free(host->host_ctx, NULL, 0, 8);

    void* state_mem = host->alloc(host->host_ctx, sizeof(plugin_state_t), 16);
    if (!state_mem) {
        return ADS_ERR_RESOURCE_LIMIT;
    }
    plugin_state_t* st = (plugin_state_t*)state_mem;
    st->host = host;
    st->scratch_size = 512u * 1024u;
    st->scratch_buf = host->alloc(host->host_ctx, st->scratch_size, 16);
    if (!st->scratch_buf) {
        host->free(host->host_ctx, state_mem, sizeof(plugin_state_t), 16);
        return ADS_ERR_RESOURCE_LIMIT;
    }
    st->expected_magic = 0x50415353u;

    if (host->log) {
        static const uint8_t msg[] = "c11 plugin initialized";
        host->log(host->host_ctx, 1, msg, sizeof(msg) - 1);
    }

    *out_state = st;
    return ADS_OK;
}

static void plugin_shutdown(void* state) {
    if (!state) {
        return;
    }
    plugin_state_t* st = (plugin_state_t*)state;
    const ads_host_api_v1_t* host = st->host;
    if (st->scratch_buf) {
        host->free(host->host_ctx, st->scratch_buf, st->scratch_size, 16);
    }
    host->free(host->host_ctx, st, sizeof(plugin_state_t), 16);
}

static ads_status_t plugin_validate_batch(
    void* state,
    const char* detector_key_utf8,
    size_t detector_key_len,
    const ads_slice_t* items,
    size_t count,
    uint8_t* out_verdicts)
{
    (void)detector_key_utf8;
    (void)detector_key_len;
    plugin_state_t* st = (plugin_state_t*)state;
    if (!st || st->expected_magic != 0x50415353u) {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    for (size_t i = 0; i < count; i++) {
        if (items[i].len >= 4 && memcmp(items[i].ptr, "PASS", 4) == 0) {
            out_verdicts[i] = ADS_VERDICT_PASS;
        } else if (items[i].len >= 4 && memcmp(items[i].ptr, "UNKN", 4) == 0) {
            out_verdicts[i] = ADS_VERDICT_UNKNOWN;
        } else {
            out_verdicts[i] = ADS_VERDICT_FAIL;
        }
    }
    return ADS_OK;
}

static const ads_validator_ops_v1_t VALID_OPS = {
    .struct_size = (uint32_t)ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    .validate_batch = &plugin_validate_batch,
};

ads_status_t ads_plugin_entry_v1(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    if (!out_desc) {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    if (out_desc->abi_version != ADS_ABI_V1
        || out_desc->struct_size < ADS_PLUGIN_MIN_V1_STRUCT_SIZE
        || out_desc->kind != 0
        || out_desc->flags != 0
        || out_desc->id_utf8 != NULL
        || out_desc->version_utf8 != NULL
        || out_desc->init != NULL
        || out_desc->shutdown != NULL
        || out_desc->ops != NULL) {
        return ADS_ERR_INVALID_STRUCT_SIZE;
    }
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->flags = 0;
    out_desc->id_utf8 = "c11-sample-validator";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = &plugin_init;
    out_desc->shutdown = &plugin_shutdown;
    out_desc->ops = &VALID_OPS;
    return ADS_OK;
}

ads_status_t bad_struct_size_entry(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = 4;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->ops = &VALID_OPS;
    return ADS_OK;
}

ads_status_t bad_abi_version_entry(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    out_desc->abi_version = 99;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->ops = &VALID_OPS;
    return ADS_OK;
}

ads_status_t null_ops_entry(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->ops = NULL;
    return ADS_OK;
}

ads_status_t exporter_kind_entry(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_EXPORTER;
    out_desc->ops = NULL;
    return ADS_OK;
}

static const ads_validator_ops_v1_t SMALL_OPS = {
    .struct_size = 4,
    .validate_batch = &plugin_validate_batch,
};

ads_status_t small_ops_struct_size_entry(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->ops = &SMALL_OPS;
    return ADS_OK;
}
"#;

fn compile_c11_plugin(dir: &TempDir) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("../../spec/c");
    let src_path = dir.path().join("test_plugin.c");
    let so_path = dir.path().join("libtest_plugin.so");

    std::fs::write(&src_path, C11_TEST_PLUGIN_SOURCE).expect("write test_plugin.c");

    let output = Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        ])
        .arg("-I")
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "C11 compilation failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    so_path
}

fn governor_with_1mib_compute_scratch() -> Arc<MemoryGovernor> {
    // EmbeddedUdf allocates 25% to ComputeScratch: 4 MiB total -> 1 MiB ComputeScratch.
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(4 * MIB),
        },
        64 * MIB,
        None,
        1,
    ))
}

#[test]
fn c11_native_plugin_abi_v1_and_host_api_quota_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_c11_plugin(&tmp);
    let lib = LoadedSharedLib::open(&so_path);

    let governor = governor_with_1mib_compute_scratch();
    assert_eq!(
        governor
            .pool_stats(ads_mem::PoolKind::ComputeScratch)
            .capacity_bytes,
        MIB
    );

    // 1. Valid validator plugin + AdsHostApi quota checks inside init & shutdown
    {
        let entry = lib.get_entry("ads_plugin_entry_v1");
        let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator);
        #[allow(unsafe_code)]
        // SAFETY: `entry` is resolved from the compiled C11 `ADS_ABI_V1` test `.so` kept alive by `lib`.
        let plugin = unsafe {
            NativeValidatorPlugin::load_with_entry(
                entry,
                PluginKind::Validator,
                br#"{"mode":"strict"}"#,
                host,
            )
        }
        .expect("valid C11 validator plugin must load");

        assert_eq!(plugin.plugin_id(), Some("c11-sample-validator"));
        assert_eq!(plugin.plugin_version(), Some("1.0.0"));

        // ComputeScratch should now hold state + 512 KiB scratch buffer
        let stats = plugin.host().pool_stats();
        assert!(stats.used_bytes >= 512 * 1024);
        assert!(stats.used_bytes <= MIB);
        assert_eq!(plugin.host().active_allocations(), 2);
        assert_eq!(
            plugin.host().logs(),
            vec![(1, String::from("c11 plugin initialized"))]
        );

        let verdicts = plugin
            .validate_batch("demo.secret", &[b"PASS-123", b"FAIL-000", b"UNKN-999"])
            .expect("validate_batch should succeed");
        assert_eq!(
            verdicts,
            vec![Verdict::Pass, Verdict::Fail, Verdict::Unknown]
        );
    }

    // After Drop -> shutdown must have freed all allocations in ComputeScratch
    assert_eq!(
        governor
            .pool_stats(ads_mem::PoolKind::ComputeScratch)
            .used_bytes,
        0
    );
}

#[allow(unsafe_code)]
fn load_c11_expect_err(
    lib: &LoadedSharedLib,
    symbol: &str,
    kind: PluginKind,
    governor: &Arc<MemoryGovernor>,
) -> PluginError {
    let entry = lib.get_entry(symbol);
    let host = AdsHostApi::for_kind(Arc::clone(governor), kind);
    // SAFETY: Test entrypoints in `lib` conform to the `ADS_ABI_V1` C calling convention.
    unsafe { NativeValidatorPlugin::load_with_entry(entry, kind, b"{}", host) }
        .expect_err("expected plugin load failure")
}

#[test]
fn c11_native_plugin_rejects_invalid_descriptors_and_unsupported_kinds() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_c11_plugin(&tmp);
    let lib = LoadedSharedLib::open(&so_path);
    let governor = governor_with_1mib_compute_scratch();

    let err_size = load_c11_expect_err(
        &lib,
        "bad_struct_size_entry",
        PluginKind::Validator,
        &governor,
    );
    assert!(
        matches!(err_size, PluginError::InvalidStructSize { found: 4, .. }),
        "expected InvalidStructSize, got {err_size:?}"
    );

    let err_abi = load_c11_expect_err(
        &lib,
        "bad_abi_version_entry",
        PluginKind::Validator,
        &governor,
    );
    assert!(
        matches!(
            err_abi,
            PluginError::UnsupportedAbiVersion {
                found: 99,
                expected: ADS_ABI_V1
            }
        ),
        "expected UnsupportedAbiVersion, got {err_abi:?}"
    );

    let err_ops = load_c11_expect_err(&lib, "null_ops_entry", PluginKind::Validator, &governor);
    assert!(
        matches!(err_ops, PluginError::InvalidStructSize { .. }),
        "expected InvalidStructSize, got {err_ops:?}"
    );

    let err_kind = load_c11_expect_err(
        &lib,
        "exporter_kind_entry",
        PluginKind::Validator,
        &governor,
    );
    assert!(
        matches!(
            err_kind,
            PluginError::PluginKindMismatch {
                expected: PluginKind::Validator,
                found: 6
            }
        ),
        "expected PluginKindMismatch, got {err_kind:?}"
    );

    let err_unsupported =
        load_c11_expect_err(&lib, "exporter_kind_entry", PluginKind::Exporter, &governor);
    assert!(
        matches!(
            err_unsupported,
            PluginError::UnsupportedPluginKind(PluginKind::Exporter)
        ),
        "expected UnsupportedPluginKind, got {err_unsupported:?}"
    );

    let err_ops_size = load_c11_expect_err(
        &lib,
        "small_ops_struct_size_entry",
        PluginKind::Validator,
        &governor,
    );
    assert!(
        matches!(
            err_ops_size,
            PluginError::InvalidStructSize { found: 4, .. }
        ),
        "expected InvalidStructSize for ops, got {err_ops_size:?}"
    );
}

#[test]
fn host_api_direct_alloc_free_edge_cases_with_1mib_budget() {
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Validator);
    let table = host.v1_table();

    assert_eq!(table.abi_version, ADS_ABI_V1);
    assert_eq!(
        ADS_PLUGIN_MIN_V1_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsPluginDescriptorV1>()
    );
    const {
        assert!(ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE > 0);
    }

    let alloc_fn = table.alloc.expect("alloc callback");
    let free_fn = table.free.expect("free callback");

    #[allow(unsafe_code)]
    // SAFETY: Calling our own `AdsHostApiV1` callbacks with valid `host_ctx`.
    unsafe {
        assert!(alloc_fn(table.host_ctx, 0, 8).is_null());
        assert!(alloc_fn(table.host_ctx, 64, 4).is_null());
        assert!(alloc_fn(table.host_ctx, 64, 12).is_null());
        assert!(alloc_fn(table.host_ctx, 2 * 1024 * 1024, 8).is_null());

        free_fn(table.host_ctx, std::ptr::null_mut(), 0, 8);

        let ptr = alloc_fn(table.host_ctx, 512 * 1024, 16);
        assert!(!ptr.is_null());
        assert_eq!((ptr as usize) % 16, 0);
        assert_eq!(host.allocated_bytes(), 512 * 1024);

        let ptr2 = alloc_fn(table.host_ctx, 512 * 1024, 16);
        assert!(!ptr2.is_null());
        assert_eq!(host.allocated_bytes(), 1024 * 1024);
        assert!(alloc_fn(table.host_ctx, 1, 8).is_null());

        free_fn(table.host_ctx, ptr, 512 * 1024, 16);
        free_fn(table.host_ctx, ptr2, 512 * 1024, 16);
        assert_eq!(host.allocated_bytes(), 0);
    }

    // Validate descriptor helper rejects zeroed struct directly, and log ring is bounded.
    let log_fn = table.log.expect("log callback");
    #[allow(unsafe_code)]
    // SAFETY: Calling `log` callback with valid `host_ctx` and static byte slice.
    unsafe {
        for i in 0..1200u32 {
            let msg = format!("msg-{i}");
            log_fn(table.host_ctx, 1, msg.as_ptr(), msg.len());
        }
    }
    let logs = host.logs();
    assert_eq!(logs.len(), 1024);
    assert_eq!(logs.first().unwrap().1, "msg-176");
    assert_eq!(logs.last().unwrap().1, "msg-1199");

    let zero_desc = AdsPluginDescriptorV1::zeroed();
    #[allow(unsafe_code)]
    // SAFETY: `zero_desc.ops` is null so no pointer dereference occurs.
    let zero_res = unsafe { validate_plugin_descriptor(&zero_desc, PluginKind::Validator) };
    assert!(matches!(
        zero_res,
        Err(PluginError::UnsupportedAbiVersion { found: 0, .. })
    ));
}

const C11_V1_1_ALL_ROLES_SOURCE: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>

static ads_status_t noop_validate_batch(
    void* state,
    const char* detector_key_utf8,
    size_t detector_key_len,
    const ads_slice_t* items,
    size_t count,
    uint8_t* out_verdicts)
{
    (void)state;
    (void)detector_key_utf8;
    (void)detector_key_len;
    (void)items;
    (void)count;
    (void)out_verdicts;
    return ADS_OK;
}

static const ads_validator_ops_v1_t V11_VALIDATOR_OPS = {
    .struct_size = (uint32_t)ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    .validate_batch = &noop_validate_batch,
};

static ads_status_t noop_analyze_batch(
    void* state,
    const ads_chunk_input_v1_t* chunks,
    size_t chunk_count,
    ads_span_finding_v1_t** out_findings,
    size_t* out_count)
{
    (void)state;
    (void)chunks;
    (void)chunk_count;
    if (out_findings) {
        *out_findings = NULL;
    }
    if (out_count) {
        *out_count = 0;
    }
    return ADS_OK;
}

static void noop_free_findings(
    void* state,
    ads_span_finding_v1_t* findings,
    size_t count)
{
    (void)state;
    (void)findings;
    (void)count;
}

static const ads_analyzer_ops_v1_t V11_ANALYZER_OPS = {
    .struct_size = (uint32_t)ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
    .analyze_batch = &noop_analyze_batch,
    .free_findings = &noop_free_findings,
};

static ads_status_t noop_compile_rules(
    void* state,
    const ads_host_api_v1_t* host,
    const uint8_t* rules_json,
    size_t rules_len,
    void** out_prog)
{
    (void)state;
    (void)host;
    (void)rules_json;
    (void)rules_len;
    if (out_prog) {
        *out_prog = NULL;
    }
    return ADS_OK;
}

static void noop_destroy_program(void* state, void* prog) {
    (void)state;
    (void)prog;
}

static ads_status_t noop_new_scratch(void* state, const void* prog, void** out_scratch) {
    (void)state;
    (void)prog;
    if (out_scratch) {
        *out_scratch = NULL;
    }
    return ADS_OK;
}

static void noop_destroy_scratch(void* state, void* scratch) {
    (void)state;
    (void)scratch;
}

static ads_status_t noop_scan_window(
    void* state,
    const void* prog,
    void* scratch,
    const uint8_t* data,
    size_t data_len,
    ads_engine_match_v1_t* out_matches,
    size_t matches_cap,
    size_t* out_match_count)
{
    (void)state;
    (void)prog;
    (void)scratch;
    (void)data;
    (void)data_len;
    (void)out_matches;
    (void)matches_cap;
    if (out_match_count) {
        *out_match_count = 0;
    }
    return ADS_OK;
}

static const ads_engine_ops_v1_t V11_ENGINE_OPS = {
    .struct_size = (uint32_t)ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
    .compile_rules = &noop_compile_rules,
    .destroy_program = &noop_destroy_program,
    .new_scratch = &noop_new_scratch,
    .destroy_scratch = &noop_destroy_scratch,
    .scan_window = &noop_scan_window,
};

static const ads_engine_ops_v1_t V11_SMALL_ENGINE_OPS = {
    .struct_size = 4,
    .compile_rules = &noop_compile_rules,
    .destroy_program = &noop_destroy_program,
    .new_scratch = &noop_new_scratch,
    .destroy_scratch = &noop_destroy_scratch,
    .scan_window = &noop_scan_window,
};

static ads_status_t noop_probe(
    void* state,
    const ads_probe_info_v1_t* probe_info,
    ads_extractor_tier_score_v1_t* out_tier_score)
{
    (void)state;
    (void)probe_info;
    if (out_tier_score) {
        out_tier_score->supported = 1;
        out_tier_score->probe_match = ADS_PROBE_MATCH_MAGIC;
        out_tier_score->confidence = 90;
        out_tier_score->tier = 150;
        out_tier_score->priority = 100;
        out_tier_score->reserved = 0;
    }
    return ADS_OK;
}

static ads_status_t noop_extract_stream(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extractor_sink_v1_t* sink)
{
    (void)state;
    (void)host;
    (void)source;
    (void)sink;
    return ADS_OK;
}

static const ads_extractor_ops_v1_t V11_EXTRACTOR_OPS = {
    .struct_size = (uint32_t)ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
    .probe = &noop_probe,
    .extract_stream = &noop_extract_stream,
};

static ads_status_t noop_discover(
    void* state,
    const ads_discover_callbacks_v1_t* discover_cb)
{
    (void)state;
    (void)discover_cb;
    return ADS_OK;
}

static ads_status_t noop_open_object(
    void* state,
    const char* opaque_key_utf8,
    size_t opaque_key_len,
    uint32_t mode,
    void** out_handle)
{
    (void)state;
    (void)opaque_key_utf8;
    (void)opaque_key_len;
    (void)mode;
    if (out_handle) {
        *out_handle = NULL;
    }
    return ADS_OK;
}

static ads_status_t noop_next_row_batch(
    void* state,
    void* handle,
    const ads_record_row_v1_t** out_rows,
    size_t* out_row_count)
{
    (void)state;
    (void)handle;
    if (out_rows) {
        *out_rows = NULL;
    }
    if (out_row_count) {
        *out_row_count = 0;
    }
    return ADS_OK;
}

static void noop_close_object(void* state, void* handle) {
    (void)state;
    (void)handle;
}

static ads_status_t noop_fetch_locator_slice(
    void* state,
    const char* uri_utf8,
    size_t uri_len,
    const uint8_t* segments_json,
    size_t segments_json_len,
    ads_mutable_slice_v1_t* out_buf)
{
    (void)state;
    (void)uri_utf8;
    (void)uri_len;
    (void)segments_json;
    (void)segments_json_len;
    if (out_buf) {
        out_buf->len = 0;
    }
    return ADS_OK;
}

static const ads_connector_ops_v1_t V11_CONNECTOR_OPS = {
    .struct_size = (uint32_t)ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
    .discover = &noop_discover,
    .open_object = &noop_open_object,
    .next_row_batch = &noop_next_row_batch,
    .close_object = &noop_close_object,
    .fetch_locator_slice = &noop_fetch_locator_slice,
};

static ads_status_t noop_begin_export(
    void* state,
    const uint8_t* meta_json,
    size_t meta_json_len,
    const ads_export_sink_v1_t* sink_write_cb,
    void** out_export_ctx)
{
    (void)state;
    (void)meta_json;
    (void)meta_json_len;
    (void)sink_write_cb;
    if (out_export_ctx) {
        *out_export_ctx = NULL;
    }
    return ADS_OK;
}

static ads_status_t noop_write_object(
    void* state,
    void* export_ctx,
    const ads_export_object_v1_t* object)
{
    (void)state;
    (void)export_ctx;
    (void)object;
    return ADS_OK;
}

static ads_status_t noop_write_finding(
    void* state,
    void* export_ctx,
    const ads_export_finding_v1_t* finding)
{
    (void)state;
    (void)export_ctx;
    (void)finding;
    return ADS_OK;
}

static ads_status_t noop_write_distinct(
    void* state,
    void* export_ctx,
    const ads_export_distinct_v1_t* distinct)
{
    (void)state;
    (void)export_ctx;
    (void)distinct;
    return ADS_OK;
}

static ads_status_t noop_finish_export(void* state, void* export_ctx) {
    (void)state;
    (void)export_ctx;
    return ADS_OK;
}

static const ads_exporter_ops_v1_t V11_EXPORTER_OPS = {
    .struct_size = (uint32_t)ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
    .supports_streaming = 1,
    .reserved = {0, 0, 0},
    .format_id_utf8 = "parquet",
    .begin_export = &noop_begin_export,
    .write_object = &noop_write_object,
    .write_finding = &noop_write_finding,
    .write_distinct = &noop_write_distinct,
    .finish_export = &noop_finish_export,
};

static ads_status_t fill_desc(
    ads_plugin_descriptor_v1_t* out_desc,
    uint32_t kind,
    const char* id,
    const void* ops)
{
    if (!out_desc || out_desc->abi_version != ADS_ABI_V1
        || out_desc->struct_size < ADS_PLUGIN_MIN_V1_STRUCT_SIZE) {
        return ADS_ERR_INVALID_STRUCT_SIZE;
    }
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = kind;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = id;
    out_desc->version_utf8 = "1.1.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = ops;
    return ADS_OK;
}

ads_status_t entry_v11_validator(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_VALIDATOR, "v11-validator", &V11_VALIDATOR_OPS);
}

ads_status_t entry_v11_analyzer(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_ANALYZER, "v11-analyzer", &V11_ANALYZER_OPS);
}

ads_status_t entry_v11_engine(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_ENGINE, "v11-engine", &V11_ENGINE_OPS);
}

ads_status_t entry_v11_extractor(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_EXTRACTOR, "v11-extractor", &V11_EXTRACTOR_OPS);
}

ads_status_t entry_v11_connector(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_CONNECTOR, "v11-connector", &V11_CONNECTOR_OPS);
}

ads_status_t entry_v11_exporter(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_EXPORTER, "v11-exporter", &V11_EXPORTER_OPS);
}

ads_status_t entry_v11_small_engine_ops(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    return fill_desc(out_desc, ADS_PLUGIN_KIND_ENGINE, "v11-small-engine", &V11_SMALL_ENGINE_OPS);
}

size_t ads_c11_v11_struct_sizes(size_t* out_sizes, size_t cap) {
    size_t sizes[] = {
        sizeof(ads_validator_ops_v1_t),
        sizeof(ads_chunk_input_v1_t),
        sizeof(ads_span_finding_v1_t),
        sizeof(ads_analyzer_ops_v1_t),
        sizeof(ads_engine_match_v1_t),
        sizeof(ads_engine_ops_v1_t),
        sizeof(ads_probe_info_v1_t),
        sizeof(ads_extractor_tier_score_v1_t),
        sizeof(ads_locator_segment_v1_t),
        sizeof(ads_child_stream_v1_t),
        sizeof(ads_record_field_v1_t),
        sizeof(ads_extractor_source_v1_t),
        sizeof(ads_extractor_sink_v1_t),
        sizeof(ads_extractor_ops_v1_t),
        sizeof(ads_discovered_object_v1_t),
        sizeof(ads_discover_callbacks_v1_t),
        sizeof(ads_record_row_v1_t),
        sizeof(ads_mutable_slice_v1_t),
        sizeof(ads_connector_ops_v1_t),
        sizeof(ads_export_sink_v1_t),
        sizeof(ads_export_object_v1_t),
        sizeof(ads_export_finding_v1_t),
        sizeof(ads_export_distinct_v1_t),
        sizeof(ads_exporter_ops_v1_t),
    };
    size_t count = sizeof(sizes) / sizeof(sizes[0]);
    for (size_t i = 0; i < count && i < cap; i++) {
        out_sizes[i] = sizes[i];
    }
    return count;
}
"#;

fn compile_c11_v11_plugin(dir: &TempDir) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("../../spec/c");
    let src_path = dir.path().join("test_plugin_v11.c");
    let so_path = dir.path().join("libtest_plugin_v11.so");

    std::fs::write(&src_path, C11_V1_1_ALL_ROLES_SOURCE).expect("write test_plugin_v11.c");

    let output = Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        ])
        .arg("-I")
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "C11 v1.1 compilation failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    so_path
}

#[test]
fn c11_smoke_check_compiles_in_both_header_orders_under_strict_c11() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("../../spec/c");
    let smoke_c = include_dir.join("smoke_check.c");

    for (obj_name, extra_args) in [
        ("smoke_forward.o", Vec::<&str>::new()),
        ("smoke_reverse.o", vec!["-DADS_SMOKE_REVERSE_ORDER"]),
    ] {
        let obj_path = tmp.path().join(obj_name);
        let output = Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-c"])
            .args(&extra_args)
            .arg("-I")
            .arg(&include_dir)
            .arg(&smoke_c)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .expect("invoke cc for smoke_check.c");
        assert!(
            output.status.success(),
            "smoke_check.c ({obj_name}) compilation failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn c11_abi_v1_1_struct_layout_parity() {
    assert_eq!(ADS_ABI_MINOR_V1_1, 1);

    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_c11_v11_plugin(&tmp);
    let lib = LoadedSharedLib::open(&so_path);

    let c_sizes_sym = CString::new("ads_c11_v11_struct_sizes").unwrap();
    #[allow(unsafe_code)]
    let c_sizes_ptr = unsafe { libc::dlsym(lib.handle, c_sizes_sym.as_ptr()) };
    assert!(!c_sizes_ptr.is_null(), "dlsym ads_c11_v11_struct_sizes");
    #[allow(unsafe_code)]
    let c_sizes_fn: unsafe extern "C" fn(*mut usize, usize) -> usize =
        unsafe { std::mem::transmute(c_sizes_ptr) };

    let mut c_sizes = [0usize; 32];
    #[allow(unsafe_code)]
    let count = unsafe { c_sizes_fn(c_sizes.as_mut_ptr(), c_sizes.len()) };

    let rust_sizes = [
        (
            "AdsValidatorOpsV1",
            std::mem::size_of::<ads_plugin::native_abi::AdsValidatorOpsV1>(),
        ),
        ("AdsChunkInputV1", std::mem::size_of::<AdsChunkInputV1>()),
        ("AdsSpanFindingV1", std::mem::size_of::<AdsSpanFindingV1>()),
        ("AdsAnalyzerOpsV1", std::mem::size_of::<AdsAnalyzerOpsV1>()),
        ("AdsEngineMatchV1", std::mem::size_of::<AdsEngineMatchV1>()),
        ("AdsEngineOpsV1", std::mem::size_of::<AdsEngineOpsV1>()),
        ("AdsProbeInfoV1", std::mem::size_of::<AdsProbeInfoV1>()),
        (
            "AdsExtractorTierScoreV1",
            std::mem::size_of::<AdsExtractorTierScoreV1>(),
        ),
        (
            "AdsLocatorSegmentV1",
            std::mem::size_of::<AdsLocatorSegmentV1>(),
        ),
        ("AdsChildStreamV1", std::mem::size_of::<AdsChildStreamV1>()),
        ("AdsRecordFieldV1", std::mem::size_of::<AdsRecordFieldV1>()),
        (
            "AdsExtractorSourceV1",
            std::mem::size_of::<AdsExtractorSourceV1>(),
        ),
        (
            "AdsExtractorSinkV1",
            std::mem::size_of::<AdsExtractorSinkV1>(),
        ),
        (
            "AdsExtractorOpsV1",
            std::mem::size_of::<AdsExtractorOpsV1>(),
        ),
        (
            "AdsDiscoveredObjectV1",
            std::mem::size_of::<AdsDiscoveredObjectV1>(),
        ),
        (
            "AdsDiscoverCallbacksV1",
            std::mem::size_of::<AdsDiscoverCallbacksV1>(),
        ),
        ("AdsRecordRowV1", std::mem::size_of::<AdsRecordRowV1>()),
        (
            "AdsMutableSliceV1",
            std::mem::size_of::<AdsMutableSliceV1>(),
        ),
        (
            "AdsConnectorOpsV1",
            std::mem::size_of::<AdsConnectorOpsV1>(),
        ),
        ("AdsExportSinkV1", std::mem::size_of::<AdsExportSinkV1>()),
        (
            "AdsExportObjectV1",
            std::mem::size_of::<AdsExportObjectV1>(),
        ),
        (
            "AdsExportFindingV1",
            std::mem::size_of::<AdsExportFindingV1>(),
        ),
        (
            "AdsExportDistinctV1",
            std::mem::size_of::<AdsExportDistinctV1>(),
        ),
        ("AdsExporterOpsV1", std::mem::size_of::<AdsExporterOpsV1>()),
    ];
    assert_eq!(count, rust_sizes.len());
    for (idx, (name, rust_sz)) in rust_sizes.iter().enumerate() {
        assert_eq!(
            c_sizes[idx], *rust_sz,
            "ABI struct size mismatch for {name}: C={}, Rust={rust_sz}",
            c_sizes[idx]
        );
    }

    assert_eq!(
        ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsAnalyzerOpsV1>()
    );

    assert!(
        (ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE as usize) < std::mem::size_of::<AdsConnectorOpsV1>()
    );
    const {
        assert!(ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE < ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE);
    }
    assert_eq!(
        ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsConnectorOpsV1>()
    );

    assert!((ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE as usize) < std::mem::size_of::<AdsEngineOpsV1>());
    assert_eq!(
        ADS_ENGINE_OPS_V1_3_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsEngineOpsV1>()
    );

    assert!(
        (ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE as usize) <= std::mem::size_of::<AdsExtractorOpsV1>()
    );
    assert!(
        (ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE as usize) <= std::mem::size_of::<AdsExporterOpsV1>()
    );
    assert_eq!(
        ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExtractorOpsV1>()
    );
    assert_eq!(
        ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExporterOpsV1>()
    );
}

#[test]
fn c11_abi_v1_1_validates_all_six_roles_and_rejects_bad_descriptors() {
    let tmp = TempDir::new().expect("tempdir");
    let so_path = compile_c11_v11_plugin(&tmp);
    let lib = LoadedSharedLib::open(&so_path);
    let governor = governor_with_1mib_compute_scratch();

    let roles = [
        ("entry_v11_validator", PluginKind::Validator),
        ("entry_v11_analyzer", PluginKind::Analyzer),
        ("entry_v11_engine", PluginKind::Engine),
        ("entry_v11_extractor", PluginKind::Extractor),
        ("entry_v11_connector", PluginKind::Connector),
        ("entry_v11_exporter", PluginKind::Exporter),
    ];

    for (symbol, kind) in roles {
        let entry = lib.get_entry(symbol);
        let host = AdsHostApi::for_kind(Arc::clone(&governor), kind);
        let table = host.v1_table();
        let mut desc = AdsPluginDescriptorV1::pre_populated();
        #[allow(unsafe_code)]
        let status = unsafe { entry(&raw const table, &raw mut desc) };
        assert_eq!(status, 0, "{symbol} failed with {status}");

        #[allow(unsafe_code)]
        let ops = unsafe { validate_plugin_descriptor_v1_1(&desc, kind) }
            .unwrap_or_else(|e| panic!("{symbol} validation failed: {e}"));

        match (kind, ops) {
            (PluginKind::Validator, AdsPluginOpsV1::Validator(_))
            | (PluginKind::Analyzer, AdsPluginOpsV1::Analyzer(_))
            | (PluginKind::Engine, AdsPluginOpsV1::Engine(_))
            | (PluginKind::Extractor, AdsPluginOpsV1::Extractor(_))
            | (PluginKind::Connector, AdsPluginOpsV1::Connector(_)) => {}
            (PluginKind::Exporter, AdsPluginOpsV1::Exporter(exp_ops)) => {
                assert!(!exp_ops.format_id_utf8.is_null());
                #[allow(unsafe_code)]
                let fmt_id = unsafe { std::ffi::CStr::from_ptr(exp_ops.format_id_utf8) };
                assert_eq!(fmt_id.to_str().unwrap(), "parquet");
                assert_eq!(exp_ops.supports_streaming, 1);
            }
            (k, other) => panic!("unexpected ops variant {other:?} for {k:?}"),
        }

        // Legacy validate_plugin_descriptor must preserve behavior for non-Validator kinds.
        #[allow(unsafe_code)]
        let legacy_res = unsafe { validate_plugin_descriptor(&desc, kind) };
        if kind == PluginKind::Validator {
            assert!(matches!(legacy_res, Ok(Some(_))));
        } else {
            assert!(matches!(
                legacy_res,
                Err(PluginError::UnsupportedPluginKind(k)) if k == kind
            ));
        }

        // Kind mismatch check on v1.1.
        let wrong_kind = if kind == PluginKind::Validator {
            PluginKind::Engine
        } else {
            PluginKind::Validator
        };
        #[allow(unsafe_code)]
        let mismatch = unsafe { validate_plugin_descriptor_v1_1(&desc, wrong_kind) };
        assert!(
            matches!(mismatch, Err(PluginError::PluginKindMismatch { expected, .. }) if expected == wrong_kind),
            "expected PluginKindMismatch for {symbol}, got {mismatch:?}"
        );
    }

    // Too-small ads_engine_ops_v1_t::struct_size -> InvalidStructSize.
    let entry = lib.get_entry("entry_v11_small_engine_ops");
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Engine);
    let table = host.v1_table();
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let status = unsafe { entry(&raw const table, &raw mut desc) };
    assert_eq!(status, 0);
    #[allow(unsafe_code)]
    let err = unsafe { validate_plugin_descriptor_v1_1(&desc, PluginKind::Engine) }
        .expect_err("small engine ops struct_size must fail");
    assert!(
        matches!(err, PluginError::InvalidStructSize { found: 4, .. }),
        "expected InvalidStructSize {{ found: 4, .. }}, got {err:?}"
    );
}

#[test]
fn c11_abi_v1_1_rejects_bad_abi_version_descriptor_size_null_ops_and_null_fn() {
    let mut bad_abi = AdsPluginDescriptorV1::pre_populated();
    bad_abi.abi_version = 99;
    bad_abi.kind = PluginKind::Analyzer.as_c_u32();
    #[allow(unsafe_code)]
    let err_abi = unsafe { validate_plugin_descriptor_v1_1(&bad_abi, PluginKind::Analyzer) };
    assert!(matches!(
        err_abi,
        Err(PluginError::UnsupportedAbiVersion {
            found: 99,
            expected: ADS_ABI_V1
        })
    ));

    let mut bad_desc_size = AdsPluginDescriptorV1::pre_populated();
    bad_desc_size.struct_size = 4;
    bad_desc_size.kind = PluginKind::Connector.as_c_u32();
    #[allow(unsafe_code)]
    let err_desc_size =
        unsafe { validate_plugin_descriptor_v1_1(&bad_desc_size, PluginKind::Connector) };
    assert!(matches!(
        err_desc_size,
        Err(PluginError::InvalidStructSize { found: 4, .. })
    ));

    for kind in PluginKind::ALL {
        let mut null_ops = AdsPluginDescriptorV1::pre_populated();
        null_ops.kind = kind.as_c_u32();
        null_ops.ops = std::ptr::null();
        #[allow(unsafe_code)]
        let err_null = unsafe { validate_plugin_descriptor_v1_1(&null_ops, kind) };
        assert!(
            matches!(
                err_null,
                Err(PluginError::InvalidStructSize { found: 0, .. })
            ),
            "expected InvalidStructSize for null ops on {kind:?}, got {err_null:?}"
        );
    }

    let analyzer_missing_fn = AdsAnalyzerOpsV1 {
        struct_size: ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
        analyze_batch: None,
        free_findings: None,
    };
    let mut desc_missing_fn = AdsPluginDescriptorV1::pre_populated();
    desc_missing_fn.kind = PluginKind::Analyzer.as_c_u32();
    desc_missing_fn.ops = (&raw const analyzer_missing_fn).cast::<c_void>();
    #[allow(unsafe_code)]
    let err_missing_fn =
        unsafe { validate_plugin_descriptor_v1_1(&desc_missing_fn, PluginKind::Analyzer) };
    assert!(matches!(
        err_missing_fn,
        Err(PluginError::InvalidStructSize { found: 0, .. })
    ));
}

const C11_V1_2_LAYOUT_AND_DESCRIPTORS_SOURCE: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>

static ads_status_t v12_probe(
    void* state,
    const ads_probe_info_v1_t* probe_info,
    ads_extractor_tier_score_v1_t* out_tier_score)
{
    (void)state;
    (void)probe_info;
    (void)out_tier_score;
    return ADS_OK;
}

static ads_status_t v12_get_caps(
    void* state,
    ads_extractor_capabilities_v1_2_t* out_caps)
{
    (void)state;
    out_caps->struct_size = (uint32_t)ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE;
    out_caps->format_name_utf8 = "rar";
    out_caps->format_name_len = 3;
    out_caps->supported_formats_utf8 = "rar;cab;iso";
    out_caps->supported_formats_len = 11;
    out_caps->is_container = 1;
    out_caps->requires_random_access = 1;
    out_caps->supports_reveal_resolve = 1;
    return ADS_OK;
}

static ads_status_t v12_extract_stream_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extract_context_v1_2_t* ctx,
    const ads_extractor_sink_v1_t* sink,
    ads_extract_outcome_v1_2_t* out_outcome)
{
    (void)state;
    (void)host;
    (void)source;
    (void)ctx;
    (void)sink;
    out_outcome->struct_size = (uint32_t)ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE;
    out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
    return ADS_OK;
}

static ads_status_t v12_resolve_locator_text(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_locator_segment_v1_2_t* segments,
    size_t segment_count,
    ads_mutable_slice_v1_t* out_json_buf)
{
    (void)state;
    (void)host;
    (void)source;
    (void)segments;
    (void)segment_count;
    (void)out_json_buf;
    return ADS_OK;
}

static ads_status_t v12_resolve_archive_entry(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const char* entry_path_utf8,
    size_t entry_path_len,
    const ads_child_stream_v1_t* out_child_stream)
{
    (void)state;
    (void)host;
    (void)source;
    (void)entry_path_utf8;
    (void)entry_path_len;
    (void)out_child_stream;
    return ADS_OK;
}

static const ads_extractor_ops_v1_t V12_EXTRACTOR_OPS = {
    .struct_size = (uint32_t)ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    .probe = &v12_probe,
    .extract_stream = NULL,
    .get_capabilities = &v12_get_caps,
    .extract_stream_v2 = &v12_extract_stream_v2,
    .resolve_locator_text = &v12_resolve_locator_text,
    .resolve_archive_entry = &v12_resolve_archive_entry,
};

ads_status_t entry_v12_extractor(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_EXTRACTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_2;
    out_desc->id_utf8 = "v12-extractor";
    out_desc->version_utf8 = "1.2.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = &V12_EXTRACTOR_OPS;
    return ADS_OK;
}

size_t ads_c11_v12_struct_sizes(size_t* out_sizes, size_t cap) {
    size_t sizes[] = {
        sizeof(ads_host_api_v1_t),
        ADS_HOST_API_MIN_V1_1_STRUCT_SIZE,
        sizeof(ads_offset_map_entry_v1_2_t),
        sizeof(ads_offset_map_v1_2_t),
        sizeof(ads_locator_segment_v1_2_t),
        sizeof(ads_record_field_v1_2_t),
        sizeof(ads_extractor_capabilities_v1_2_t),
        sizeof(ads_extract_context_v1_2_t),
        sizeof(ads_extract_outcome_v1_2_t),
        sizeof(ads_extractor_sink_v1_t),
        ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE,
        sizeof(ads_extractor_ops_v1_t),
        ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        sizeof(ads_export_sink_v1_t),
        ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE,
        sizeof(ads_export_object_v1_2_t),
        sizeof(ads_export_finding_v1_2_t),
        sizeof(ads_export_distinct_v1_2_t),
        sizeof(ads_exporter_ops_v1_t),
        ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
    };
    size_t count = sizeof(sizes) / sizeof(sizes[0]);
    for (size_t i = 0; i < count && i < cap; i++) {
        out_sizes[i] = sizes[i];
    }
    return count;
}
"#;

#[test]
#[allow(clippy::too_many_lines)]
fn c11_abi_v1_2_struct_layout_parity_descriptors_and_64bit_locators() {
    assert_eq!(ADS_ABI_MINOR_V1_2, 2);

    let tmp = TempDir::new().expect("tempdir");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("../../spec/c");
    let src_path = tmp.path().join("test_plugin_v12.c");
    let so_path = tmp.path().join("libtest_plugin_v12.so");
    std::fs::write(&src_path, C11_V1_2_LAYOUT_AND_DESCRIPTORS_SOURCE).expect("write v12.c");

    let output = Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        ])
        .arg("-I")
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "C11 v1.2 compilation failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let lib = LoadedSharedLib::open(&so_path);
    let c_sizes_sym = CString::new("ads_c11_v12_struct_sizes").unwrap();
    #[allow(unsafe_code)]
    let c_sizes_ptr = unsafe { libc::dlsym(lib.handle, c_sizes_sym.as_ptr()) };
    assert!(!c_sizes_ptr.is_null());
    #[allow(unsafe_code)]
    let c_sizes_fn: unsafe extern "C" fn(*mut usize, usize) -> usize =
        unsafe { std::mem::transmute(c_sizes_ptr) };

    let mut c_sizes = [0usize; 32];
    #[allow(unsafe_code)]
    let count = unsafe { c_sizes_fn(c_sizes.as_mut_ptr(), c_sizes.len()) };

    let rust_sizes = [
        ("AdsHostApiV1", std::mem::size_of::<AdsHostApiV1>()),
        (
            "ADS_HOST_API_MIN_V1_1_STRUCT_SIZE",
            ADS_HOST_API_MIN_V1_1_STRUCT_SIZE as usize,
        ),
        (
            "AdsOffsetMapEntryV1_2",
            std::mem::size_of::<AdsOffsetMapEntryV1_2>(),
        ),
        ("AdsOffsetMapV1_2", std::mem::size_of::<AdsOffsetMapV1_2>()),
        (
            "AdsLocatorSegmentV1_2",
            std::mem::size_of::<AdsLocatorSegmentV1_2>(),
        ),
        (
            "AdsRecordFieldV1_2",
            std::mem::size_of::<AdsRecordFieldV1_2>(),
        ),
        (
            "AdsExtractorCapabilitiesV1_2",
            std::mem::size_of::<AdsExtractorCapabilitiesV1_2>(),
        ),
        (
            "AdsExtractContextV1_2",
            std::mem::size_of::<AdsExtractContextV1_2>(),
        ),
        (
            "AdsExtractOutcomeV1_2",
            std::mem::size_of::<AdsExtractOutcomeV1_2>(),
        ),
        (
            "AdsExtractorSinkV1",
            std::mem::size_of::<AdsExtractorSinkV1>(),
        ),
        (
            "ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE",
            ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE as usize,
        ),
        (
            "AdsExtractorOpsV1",
            std::mem::size_of::<AdsExtractorOpsV1>(),
        ),
        (
            "ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE as usize,
        ),
        ("AdsExportSinkV1", std::mem::size_of::<AdsExportSinkV1>()),
        (
            "ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE",
            ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE as usize,
        ),
        (
            "AdsExportObjectV1_2",
            std::mem::size_of::<AdsExportObjectV1_2>(),
        ),
        (
            "AdsExportFindingV1_2",
            std::mem::size_of::<AdsExportFindingV1_2>(),
        ),
        (
            "AdsExportDistinctV1_2",
            std::mem::size_of::<AdsExportDistinctV1_2>(),
        ),
        ("AdsExporterOpsV1", std::mem::size_of::<AdsExporterOpsV1>()),
        (
            "ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE",
            ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE as usize,
        ),
    ];
    assert_eq!(count, rust_sizes.len());
    for (idx, (name, rust_sz)) in rust_sizes.iter().enumerate() {
        assert_eq!(
            c_sizes[idx], *rust_sz,
            "v1.2 ABI struct size mismatch for {name}: C={}, Rust={rust_sz}",
            c_sizes[idx]
        );
    }

    assert_eq!(
        ADS_HOST_API_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsHostApiV1>()
    );
    assert_eq!(
        ADS_OFFSET_MAP_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsOffsetMapV1_2>()
    );
    assert_eq!(
        ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsLocatorSegmentV1_2>()
    );
    assert_eq!(
        ADS_RECORD_FIELD_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsRecordFieldV1_2>()
    );
    assert_eq!(
        ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExtractorCapabilitiesV1_2>()
    );
    assert_eq!(
        ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExtractContextV1_2>()
    );
    assert_eq!(
        ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExtractOutcomeV1_2>()
    );
    assert_eq!(
        ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExtractorSinkV1>()
    );
    assert_eq!(
        ADS_EXPORT_SINK_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExportSinkV1>()
    );
    assert_eq!(
        ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExportObjectV1_2>()
    );
    assert_eq!(
        ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExportFindingV1_2>()
    );
    assert_eq!(
        ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE as usize,
        std::mem::size_of::<AdsExportDistinctV1_2>()
    );

    // Host API carries module_dir_utf8 cleanly.
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(Arc::clone(&governor), PluginKind::Extractor)
        .with_module_dir("/opt/ads/plugins/modules/ads-extractor-pdfium");
    let table = host.v1_table();
    assert_eq!(table.struct_size, ADS_HOST_API_V1_2_STRUCT_SIZE);
    assert!(!table.module_dir_utf8.is_null());
    #[allow(unsafe_code)]
    let dir_bytes = unsafe {
        std::slice::from_raw_parts(table.module_dir_utf8.cast::<u8>(), table.module_dir_len)
    };
    assert_eq!(
        std::str::from_utf8(dir_bytes).unwrap(),
        "/opt/ads/plugins/modules/ads-extractor-pdfium"
    );

    // validate_plugin_descriptor_v1_2 accepts v1.2 extractor descriptor.
    let entry = lib.get_entry("entry_v12_extractor");
    let mut desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { entry(&raw const table, &raw mut desc) };
    assert_eq!(st, 0);
    #[allow(unsafe_code)]
    let ops = unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }
        .expect("v1.2 extractor descriptor must validate");
    assert!(matches!(ops, AdsPluginOpsV1::Extractor(e) if e.extract_stream_v2.is_some()));

    // validate_plugin_descriptor_v1_2 also accepts v1.1 descriptors!
    let v11_so = compile_c11_v11_plugin(&tmp);
    let v11_lib = LoadedSharedLib::open(&v11_so);
    let v11_entry = v11_lib.get_entry("entry_v11_extractor");
    let mut v11_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let v11_status = unsafe { v11_entry(&raw const table, &raw mut v11_desc) };
    assert_eq!(v11_status, 0);
    #[allow(unsafe_code)]
    let v11_ops = unsafe { validate_plugin_descriptor_v1_2(&v11_desc, PluginKind::Extractor) }
        .expect("v1.2 validator must remain backwards-compatible with v1.1 extractor");
    assert!(matches!(
        v11_ops,
        AdsPluginOpsV1::Extractor(e) if e.extract_stream.is_some() && e.extract_stream_v2.is_none()
    ));

    // 64-bit DbRecord row_locator > 2^32 preserved without truncation; DocumentPage/SpreadsheetCell overflow -> ADS_ERR_INVALID_ARGUMENT.
    let table_name = b"records";
    let row_loc = b"rg=12:row=5000000000";
    let col_name = b"ssn";
    let db_seg = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: ADS_LOCATOR_DB_RECORD,
        page_or_row: 5_000_000_000,
        col: 0,
        has_byte_range: 0,
        reserved: [0; 7],
        start: 0,
        end: 0,
        primary_utf8: table_name.as_ptr().cast(),
        primary_len: table_name.len(),
        secondary_utf8: row_loc.as_ptr().cast(),
        secondary_len: row_loc.len(),
        schema_utf8: std::ptr::null(),
        schema_len: 0,
        column_utf8: col_name.as_ptr().cast(),
        column_len: col_name.len(),
        pk_hash: [0; 16],
    };
    #[allow(unsafe_code)]
    let decoded_db = unsafe { decode_locator_segment_v1_2(&db_seg) }
        .expect("DbRecord 64-bit row_locator must decode cleanly");
    assert_eq!(
        decoded_db,
        CoreLocatorSegment::DbRecord {
            schema: None,
            table: String::from("records"),
            row_locator: String::from("rg=12:row=5000000000"),
            column: String::from("ssn"),
            byte_range: None,
        }
    );

    let overflow_page = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: ADS_LOCATOR_DOCUMENT_PAGE,
        page_or_row: u64::from(u32::MAX) + 1,
        col: 0,
        has_byte_range: 0,
        reserved: [0; 7],
        start: 0,
        end: 0,
        primary_utf8: std::ptr::null(),
        primary_len: 0,
        secondary_utf8: std::ptr::null(),
        secondary_len: 0,
        schema_utf8: std::ptr::null(),
        schema_len: 0,
        column_utf8: std::ptr::null(),
        column_len: 0,
        pk_hash: [0; 16],
    };
    #[allow(unsafe_code)]
    let page_err = unsafe { decode_locator_segment_v1_2(&overflow_page) }
        .expect_err("DocumentPage > u32::MAX must return ADS_ERR_INVALID_ARGUMENT");
    assert_eq!(page_err, ADS_ERR_INVALID_ARGUMENT);

    let sheet = b"Sheet1";
    let overflow_cell = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: ADS_LOCATOR_SPREADSHEET_CELL,
        page_or_row: 1,
        col: u64::from(u32::MAX) + 1,
        has_byte_range: 0,
        reserved: [0; 7],
        start: 0,
        end: 0,
        primary_utf8: sheet.as_ptr().cast(),
        primary_len: sheet.len(),
        secondary_utf8: std::ptr::null(),
        secondary_len: 0,
        schema_utf8: std::ptr::null(),
        schema_len: 0,
        column_utf8: std::ptr::null(),
        column_len: 0,
        pk_hash: [0; 16],
    };
    #[allow(unsafe_code)]
    let cell_err = unsafe { decode_locator_segment_v1_2(&overflow_cell) }
        .expect_err("SpreadsheetCell col > u32::MAX must return ADS_ERR_INVALID_ARGUMENT");
    assert_eq!(cell_err, ADS_ERR_INVALID_ARGUMENT);
}

#[test]
fn descriptor_v12_intermediate_ops_struct_size_does_not_copy_torn_tail_pointer() {
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_probe(
        _state: *mut c_void,
        _probe_info: *const AdsProbeInfoV1,
        _out_tier_score: *mut AdsExtractorTierScoreV1,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_extract_stream(
        _state: *mut c_void,
        _host: *const AdsHostApiV1,
        _source: *const AdsExtractorSourceV1,
        _sink: *const AdsExtractorSinkV1,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_init(
        _host: *const AdsHostApiV1,
        _cfg_json: *const u8,
        _cfg_len: usize,
        _out_state: *mut *mut c_void,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_shutdown(_state: *mut c_void) {}

    let v11_end = ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE as usize;
    let intermediate_size = ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE + 4;
    let mut raw_ops = AdsExtractorOpsV1 {
        struct_size: intermediate_size,
        probe: Some(dummy_probe),
        extract_stream: Some(dummy_extract_stream),
        get_capabilities: None,
        extract_stream_v2: None,
        resolve_locator_text: None,
        resolve_archive_entry: None,
    };
    #[allow(unsafe_code)]
    let raw_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&raw mut raw_ops).cast::<u8>(),
            std::mem::size_of::<AdsExtractorOpsV1>(),
        )
    };
    raw_bytes[v11_end..v11_end + 4].fill(0xAA);

    let desc = AdsPluginDescriptorV1 {
        abi_version: ADS_ABI_V1,
        struct_size: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
        kind: PluginKind::Extractor.as_c_u32(),
        flags: 0,
        id_utf8: c"test.intermediate.ops".as_ptr(),
        version_utf8: c"1.0.0".as_ptr(),
        init: Some(dummy_init),
        shutdown: Some(dummy_shutdown),
        ops: (&raw const raw_ops).cast(),
    };

    #[allow(unsafe_code)]
    let ops = unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }
        .expect("intermediate ops struct_size >= min_v1 should validate as v1.1 ops");
    assert!(matches!(
        ops,
        AdsPluginOpsV1::Extractor(e)
            if e.struct_size == ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE + 4
                && e.probe.is_some()
                && e.extract_stream.is_some()
                && e.get_capabilities.is_none()
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn validate_plugin_descriptor_v1_2_rejects_null_required_v1_2_ops() {
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_init(
        _host: *const AdsHostApiV1,
        _cfg_json: *const u8,
        _cfg_len: usize,
        _out_state: *mut *mut c_void,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_shutdown(_state: *mut c_void) {}
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_probe(
        _state: *mut c_void,
        _probe_info: *const AdsProbeInfoV1,
        _out_tier_score: *mut AdsExtractorTierScoreV1,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_get_capabilities(
        _state: *mut c_void,
        _out_caps: *mut AdsExtractorCapabilitiesV1_2,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_extract_stream_v2(
        _state: *mut c_void,
        _host: *const AdsHostApiV1,
        _source: *const AdsExtractorSourceV1,
        _ctx: *const AdsExtractContextV1_2,
        _sink: *const AdsExtractorSinkV1,
        _out_outcome: *mut AdsExtractOutcomeV1_2,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_finish_export(_state: *mut c_void, _export_ctx: *mut c_void) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_begin_export_v2(
        _state: *mut c_void,
        _host: *const AdsHostApiV1,
        _meta_json: *const u8,
        _meta_len: usize,
        _sink: *const AdsExportSinkV1,
        _out_export_ctx: *mut *mut c_void,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_write_object_v2(
        _state: *mut c_void,
        _export_ctx: *mut c_void,
        _object: *const AdsExportObjectV1_2,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_write_finding_v2(
        _state: *mut c_void,
        _export_ctx: *mut c_void,
        _finding: *const AdsExportFindingV1_2,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_write_distinct_v2(
        _state: *mut c_void,
        _export_ctx: *mut c_void,
        _distinct: *const AdsExportDistinctV1_2,
    ) -> i32 {
        0
    }
    #[allow(unsafe_code)]
    unsafe extern "C" fn dummy_abort_export(_state: *mut c_void, _export_ctx: *mut c_void) {}

    let make_desc = |kind: PluginKind, ops_ptr: *const c_void| AdsPluginDescriptorV1 {
        abi_version: ADS_ABI_V1,
        struct_size: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
        kind: kind.as_c_u32(),
        flags: ADS_ABI_MINOR_V1_2,
        id_utf8: c"test.v12.null.ops".as_ptr(),
        version_utf8: c"1.2.0".as_ptr(),
        init: Some(dummy_init),
        shutdown: Some(dummy_shutdown),
        ops: ops_ptr,
    };

    // 1. Extractor v1.2 ops: NULL `get_capabilities` -> InvalidStructSize
    let ext_missing_caps = AdsExtractorOpsV1 {
        struct_size: ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
        probe: Some(dummy_probe),
        extract_stream: None,
        get_capabilities: None,
        extract_stream_v2: Some(dummy_extract_stream_v2),
        resolve_locator_text: None,
        resolve_archive_entry: None,
    };
    let desc = make_desc(PluginKind::Extractor, (&raw const ext_missing_caps).cast());
    #[allow(unsafe_code)]
    let err = unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }
        .expect_err("NULL get_capabilities must be rejected");
    assert!(matches!(
        err,
        PluginError::InvalidStructSize {
            component: "ads_extractor_ops_v1_t.get_capabilities",
            found: 0,
            min: ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
        }
    ));

    // 2. Extractor v1.2 ops: NULL `extract_stream_v2` -> InvalidStructSize
    let ext_missing_v2 = AdsExtractorOpsV1 {
        struct_size: ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
        probe: Some(dummy_probe),
        extract_stream: None,
        get_capabilities: Some(dummy_get_capabilities),
        extract_stream_v2: None,
        resolve_locator_text: None,
        resolve_archive_entry: None,
    };
    let desc = make_desc(PluginKind::Extractor, (&raw const ext_missing_v2).cast());
    #[allow(unsafe_code)]
    let err = unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Extractor) }
        .expect_err("NULL extract_stream_v2 must be rejected");
    assert!(matches!(
        err,
        PluginError::InvalidStructSize {
            component: "ads_extractor_ops_v1_t.extract_stream_v2",
            found: 0,
            min: ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
        }
    ));

    // 3. Exporter v1.2 ops: NULL `begin_export_v2` -> InvalidStructSize
    let base_exp_ops = AdsExporterOpsV1 {
        struct_size: ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
        supports_streaming: 1,
        reserved: [0; 3],
        format_id_utf8: c"parquet".as_ptr(),
        begin_export: None,
        write_object: None,
        write_finding: None,
        write_distinct: None,
        finish_export: Some(dummy_finish_export),
        begin_export_v2: Some(dummy_begin_export_v2),
        write_object_v2: Some(dummy_write_object_v2),
        write_finding_v2: Some(dummy_write_finding_v2),
        write_distinct_v2: Some(dummy_write_distinct_v2),
        abort_export: Some(dummy_abort_export),
    };

    let exp_missing_begin = AdsExporterOpsV1 {
        begin_export_v2: None,
        ..base_exp_ops
    };
    let desc = make_desc(PluginKind::Exporter, (&raw const exp_missing_begin).cast());
    #[allow(unsafe_code)]
    let err = unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Exporter) }
        .expect_err("NULL begin_export_v2 must be rejected");
    assert!(matches!(
        err,
        PluginError::InvalidStructSize {
            component: "ads_exporter_ops_v1_t.begin_export_v2",
            found: 0,
            min: ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
        }
    ));

    // 4. Exporter v1.2 ops: NULL `abort_export` -> InvalidStructSize
    let exp_missing_abort = AdsExporterOpsV1 {
        abort_export: None,
        ..base_exp_ops
    };
    let desc = make_desc(PluginKind::Exporter, (&raw const exp_missing_abort).cast());
    #[allow(unsafe_code)]
    let err = unsafe { validate_plugin_descriptor_v1_2(&desc, PluginKind::Exporter) }
        .expect_err("NULL abort_export must be rejected");
    assert!(matches!(
        err,
        PluginError::InvalidStructSize {
            component: "ads_exporter_ops_v1_t.abort_export",
            found: 0,
            min: ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
        }
    ));
}

#[test]
fn ads_span_finding_v1_signal_flags_layout_invariants() {
    use std::mem::{align_of, offset_of, size_of};

    assert_eq!(ads_plugin::ADS_SPAN_SIGNAL_BOOST_ONLY, 1u8 << 0);
    if size_of::<usize>() == 8 {
        assert_eq!(size_of::<AdsSpanFindingV1>(), 48);
        assert_eq!(align_of::<AdsSpanFindingV1>(), 8);
    }
    assert_eq!(
        offset_of!(AdsSpanFindingV1, signal_flags),
        offset_of!(AdsSpanFindingV1, has_external_llr) + 1
    );
    assert_eq!(
        offset_of!(AdsSpanFindingV1, reserved),
        offset_of!(AdsSpanFindingV1, signal_flags) + 1
    );
    assert_eq!(
        offset_of!(AdsSpanFindingV1, external_llr) + size_of::<f64>(),
        size_of::<AdsSpanFindingV1>()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn c11_abi_v1_3_engine_layout_and_descriptor_validation() {
    use std::mem::{align_of, offset_of, size_of};

    assert_eq!(ADS_ABI_MINOR_V1_3, 3);
    assert_eq!(ADS_ERR_UNSUPPORTED, 15);
    assert_eq!(ADS_ENGINE_MATCH_END_ONLY, 1u8 << 0);
    assert_eq!(ADS_ENGINE_RULE_STATUS_REJECTED, 0);
    assert_eq!(ADS_ENGINE_RULE_STATUS_END_ONLY, 1);
    assert_eq!(ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST, 2);

    // AdsEngineMatchV1 layout invariants (reuse reserved without changing size/align).
    if size_of::<usize>() == 8 {
        assert_eq!(size_of::<AdsEngineMatchV1>(), 24);
        assert_eq!(align_of::<AdsEngineMatchV1>(), 8);
    }
    assert_eq!(offset_of!(AdsEngineMatchV1, rule_index), 0);
    assert_eq!(offset_of!(AdsEngineMatchV1, match_flags), 4);
    assert_eq!(offset_of!(AdsEngineMatchV1, reserved), 5);

    // AdsEngineProgramInfoV1 layout invariants.
    assert_eq!(size_of::<AdsEngineProgramInfoV1>(), 40);
    assert_eq!(ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE, 40);
    assert_eq!(offset_of!(AdsEngineProgramInfoV1, struct_size), 0);
    assert_eq!(offset_of!(AdsEngineProgramInfoV1, database_bytes), 24);
    assert_eq!(offset_of!(AdsEngineProgramInfoV1, scratch_bytes), 32);

    // AdsEngineOpsV1 v1.1 vs v1.3 struct_size invariants.
    const {
        assert!(ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE < ADS_ENGINE_OPS_V1_3_STRUCT_SIZE);
    }
    assert_eq!(
        ADS_ENGINE_OPS_V1_3_STRUCT_SIZE as usize,
        size_of::<AdsEngineOpsV1>()
    );
    assert_eq!(offset_of!(AdsEngineOpsV1, struct_size), 0);

    // PluginError::EngineAbiTooOld displays cleanly and is distinct from InvalidStructSize.
    let err_old = PluginError::EngineAbiTooOld {
        plugin_id: String::from("legacy-engine"),
        found_struct_size: ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
        required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    };
    let msg = err_old.to_string();
    assert!(msg.contains("legacy-engine"));
    assert!(msg.contains(&ADS_ENGINE_OPS_V1_3_STRUCT_SIZE.to_string()));

    // Compile a C11 v1.3 engine snippet alongside v1.1 engine and verify layout parity + validation.
    let c_src = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>

static ads_status_t v13_compile_rules(
    void* state, const ads_host_api_v1_t* host,
    const uint8_t* rules_json, size_t rules_len, void** out_prog)
{
    (void)state; (void)host; (void)rules_json; (void)rules_len;
    if (out_prog) { *out_prog = NULL; }
    return ADS_OK;
}
static void v13_destroy_program(void* state, void* prog) { (void)state; (void)prog; }
static ads_status_t v13_new_scratch(void* state, const void* prog, void** out_scratch) {
    (void)state; (void)prog;
    if (out_scratch) { *out_scratch = NULL; }
    return ADS_OK;
}
static void v13_destroy_scratch(void* state, void* scratch) { (void)state; (void)scratch; }
static ads_status_t v13_scan_window(
    void* state, const void* prog, void* scratch,
    const uint8_t* data, size_t data_len,
    ads_engine_match_v1_t* out_matches, size_t matches_cap, size_t* out_match_count)
{
    (void)state; (void)prog; (void)scratch; (void)data; (void)data_len;
    (void)out_matches; (void)matches_cap;
    if (out_match_count) { *out_match_count = 0; }
    return ADS_OK;
}
static ads_status_t v13_probe_platform(void* state) {
    (void)state;
    return ADS_OK;
}
static ads_status_t v13_get_program_info(
    void* state, const void* prog, ads_engine_program_info_v1_t* out_info,
    uint8_t* out_rule_statuses, size_t rule_statuses_cap, size_t* out_rule_status_count)
{
    (void)state; (void)prog; (void)out_info; (void)out_rule_statuses; (void)rule_statuses_cap;
    if (out_rule_status_count) { *out_rule_status_count = 0; }
    return ADS_ERR_UNSUPPORTED;
}

static const ads_engine_ops_v1_t V13_ENGINE_OPS = {
    .struct_size = (uint32_t)ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    .compile_rules = &v13_compile_rules,
    .destroy_program = &v13_destroy_program,
    .new_scratch = &v13_new_scratch,
    .destroy_scratch = &v13_destroy_scratch,
    .scan_window = &v13_scan_window,
    .probe_platform = &v13_probe_platform,
    .get_program_info = &v13_get_program_info,
};

ads_status_t entry_v13_engine(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc)
{
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_3;
    out_desc->id_utf8 = "c11-v13-engine";
    out_desc->version_utf8 = "1.3.0";
    out_desc->ops = &V13_ENGINE_OPS;
    return ADS_OK;
}

size_t ads_c11_v13_sizes(size_t* out, size_t cap) {
    const size_t vals[] = {
        sizeof(ads_engine_match_v1_t),
        sizeof(ads_engine_program_info_v1_t),
        ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
        ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
        sizeof(ads_engine_ops_v1_t),
    };
    size_t n = sizeof(vals) / sizeof(vals[0]);
    for (size_t i = 0; i < n && i < cap; i++) {
        out[i] = vals[i];
    }
    return n;
}
"#;
    let tmp = TempDir::new().expect("tempdir");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let include_dir = manifest_dir.join("../../spec/c");
    let src_path = tmp.path().join("test_v13_engine.c");
    let so_path = tmp.path().join("libtest_v13_engine.so");
    std::fs::write(&src_path, c_src).expect("write v13.c");

    let output = Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        ])
        .arg("-I")
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "C11 v1.3 compilation failed:\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lib = LoadedSharedLib::open(&so_path);
    let sym = CString::new("ads_c11_v13_sizes").unwrap();
    #[allow(unsafe_code)]
    let ptr = unsafe { libc::dlsym(lib.handle, sym.as_ptr()) };
    assert!(!ptr.is_null());
    #[allow(unsafe_code)]
    let sizes_fn: unsafe extern "C" fn(*mut usize, usize) -> usize =
        unsafe { std::mem::transmute(ptr) };
    let mut c_sizes = [0usize; 8];
    #[allow(unsafe_code)]
    let n = unsafe { sizes_fn(c_sizes.as_mut_ptr(), c_sizes.len()) };
    assert_eq!(n, 5);
    assert_eq!(c_sizes[0], size_of::<AdsEngineMatchV1>());
    assert_eq!(c_sizes[1], size_of::<AdsEngineProgramInfoV1>());
    assert_eq!(c_sizes[2], ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[3], ADS_ENGINE_OPS_V1_3_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[4], size_of::<AdsEngineOpsV1>());

    // Validate v1.3 engine descriptor via validate_plugin_descriptor_v1_3.
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Engine);
    let table = host.v1_table();

    let v13_entry = lib.get_entry("entry_v13_engine");
    let mut v13_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { v13_entry(&raw const table, &raw mut v13_desc) };
    assert_eq!(st, 0);
    #[allow(unsafe_code)]
    let v13_ops = unsafe { validate_plugin_descriptor_v1_3(&v13_desc, PluginKind::Engine) }
        .expect("v1.3 engine descriptor must validate");
    assert!(matches!(
        v13_ops,
        AdsPluginOpsV1::Engine(e)
            if e.struct_size == ADS_ENGINE_OPS_V1_3_STRUCT_SIZE
                && e.probe_platform.is_some()
                && e.get_program_info.is_some()
    ));

    // Validate v1.1 5-callback engine descriptor via validate_plugin_descriptor_v1_3 ->
    // v1.3 tail fields must be zeroed (None).
    let v11_so = compile_c11_v11_plugin(&tmp);
    let v11_lib = LoadedSharedLib::open(&v11_so);
    let v11_entry = v11_lib.get_entry("entry_v11_engine");
    let mut v11_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let v11_status = unsafe { v11_entry(&raw const table, &raw mut v11_desc) };
    assert_eq!(v11_status, 0);
    #[allow(unsafe_code)]
    let v11_ops = unsafe { validate_plugin_descriptor_v1_3(&v11_desc, PluginKind::Engine) }
        .expect("v1.1 engine descriptor must validate in v1.3 validator");
    assert!(matches!(
        v11_ops,
        AdsPluginOpsV1::Engine(e)
            if e.struct_size == ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE
                && e.probe_platform.is_none()
                && e.get_program_info.is_none()
    ));

    // Reject too-small ops struct_size.
    let bad_size_entry = v11_lib.get_entry("entry_v11_small_engine_ops");
    let mut bad_size_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let _ = unsafe { bad_size_entry(&raw const table, &raw mut bad_size_desc) };
    #[allow(unsafe_code)]
    let err_small = unsafe { validate_plugin_descriptor_v1_3(&bad_size_desc, PluginKind::Engine) }
        .expect_err("too-small engine ops struct_size must be rejected");
    assert!(matches!(
        err_small,
        PluginError::InvalidStructSize { found: 4, .. }
    ));

    // Reject invalid abi_minor (flags == 0 or flags > ADS_ABI_MINOR_V1_3).
    let mut bad_minor_zero = v13_desc;
    bad_minor_zero.flags = 0;
    #[allow(unsafe_code)]
    let err_minor_zero =
        unsafe { validate_plugin_descriptor_v1_3(&bad_minor_zero, PluginKind::Engine) }
            .expect_err("abi_minor == 0 must be rejected by v1.3 validator");
    assert!(matches!(
        err_minor_zero,
        PluginError::UnsupportedAbiVersion {
            found: 0,
            expected: ADS_ABI_MINOR_V1_3,
        }
    ));

    let mut bad_minor_future = v13_desc;
    bad_minor_future.flags = 99;
    #[allow(unsafe_code)]
    let err_minor_future =
        unsafe { validate_plugin_descriptor_v1_3(&bad_minor_future, PluginKind::Engine) }
            .expect_err("abi_minor > 3 must be rejected by v1.3 validator");
    assert!(matches!(
        err_minor_future,
        PluginError::UnsupportedAbiVersion {
            found: 99,
            expected: ADS_ABI_MINOR_V1_3,
        }
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn c11_abi_v1_4_connector_layout_constants_and_descriptor_validation() {
    use std::mem::{offset_of, size_of};
    type OpsMutator = fn(&mut AdsConnectorOpsV1);

    assert_eq!(ADS_ABI_MINOR_V1_4, 4);
    assert_eq!(ADS_ERR_PRECONDITION_FAILED, 16);
    assert_eq!(ADS_ERR_PERMISSION_DENIED, 17);
    assert_eq!(ADS_ERR_CANCELLED, 18);
    assert_eq!(ADS_ERR_NOT_FOUND, 19);
    assert_eq!(ADS_ERR_AUTH_FAILED, 20);
    assert_eq!(ADS_ERR_LOCKED, 21);
    assert_eq!(ADS_ERR_ALREADY_EXISTS, 22);
    assert_eq!(ADS_ERR_CURSOR_INVALID, 23);

    assert_eq!(ADS_CONNECTOR_CAP_RECORD_STREAM, 1 << 0);
    assert_eq!(ADS_CONNECTOR_CAP_BYTE_READ, 1 << 1);
    assert_eq!(ADS_CONNECTOR_CAP_RANDOM_ACCESS, 1 << 2);
    assert_eq!(ADS_CONNECTOR_CAP_WRITE_BACK, 1 << 3);
    assert_eq!(ADS_CONNECTOR_CAP_CURSOR_RESUME, 1 << 4);
    assert_eq!(ADS_CONNECTOR_CAP_TEST_CONNECTION, 1 << 5);
    assert_eq!(ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN, 1 << 6);

    // Zero implicit padding and struct_size at offset 0 for all v1.4 structs.
    assert_eq!(offset_of!(AdsConnectorCapabilitiesV1_4, struct_size), 0);
    assert_eq!(
        offset_of!(AdsConnectorCapabilitiesV1_4, uri_schemes_utf8),
        16
    );
    assert_eq!(
        ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE as usize,
        size_of::<AdsConnectorCapabilitiesV1_4>()
    );

    assert_eq!(offset_of!(AdsConnectorDiscoverCtxV1_4, struct_size), 0);
    assert_eq!(
        offset_of!(AdsConnectorDiscoverCtxV1_4, max_file_size_bytes),
        8
    );
    const {
        assert!(
            ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE
                < ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE
        );
    }
    assert_eq!(
        ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE as usize,
        size_of::<AdsConnectorDiscoverCtxV1_4>()
    );

    assert_eq!(offset_of!(AdsConnectorOpenOptsV1_4, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorOpenOptsV1_4, fast_scan_max_rows), 16);
    assert_eq!(
        ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE as usize,
        size_of::<AdsConnectorOpenOptsV1_4>()
    );

    assert_eq!(offset_of!(AdsConnectorObjectMetaV1_4, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorObjectMetaV1_4, total_len), 8);
    assert_eq!(
        ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE as usize,
        size_of::<AdsConnectorObjectMetaV1_4>()
    );

    assert_eq!(offset_of!(AdsRecordRowV1_4, struct_size), 0);
    assert_eq!(offset_of!(AdsRecordRowV1_4, fields), 8);
    assert_eq!(
        ADS_RECORD_ROW_V1_4_STRUCT_SIZE as usize,
        size_of::<AdsRecordRowV1_4>()
    );

    assert_eq!(offset_of!(AdsConnectorWriteReqV1_4, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorWriteReqV1_4, total_bytes), 16);
    assert_eq!(offset_of!(AdsConnectorWriteReqV1_4, content_sha256), 40);
    assert_eq!(offset_of!(AdsConnectorWriteReqV1_4, opaque_key_utf8), 72);
    assert_eq!(
        ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE as usize,
        size_of::<AdsConnectorWriteReqV1_4>()
    );

    assert_eq!(offset_of!(AdsConnectorWriteResultV1_4, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorWriteResultV1_4, new_size_bytes), 8);
    assert_eq!(offset_of!(AdsConnectorWriteResultV1_4, new_etag_buf), 24);
    assert_eq!(
        offset_of!(AdsConnectorWriteResultV1_4, backup_uri_buf),
        24 + size_of::<AdsMutableSliceV1>()
    );
    assert_eq!(
        offset_of!(AdsConnectorWriteResultV1_4, new_content_sha256),
        24 + 2 * size_of::<AdsMutableSliceV1>()
    );
    assert_eq!(ads_plugin::ADS_ERR_IO, 11);
    assert_eq!(
        ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE as usize,
        size_of::<AdsConnectorWriteResultV1_4>()
    );

    // Compile a C11 shared library to verify exact C vs Rust sizeof parity for all v1.4 structs
    // and exercise v1.4 connector descriptor validation.
    let tmp = TempDir::new().expect("tempdir");
    let c_src = tmp.path().join("v14_connector_test.c");
    let so_path = tmp.path().join("libv14_connector_test.so");

    let source = r#"
#include "ads_plugin.h"
#include <stddef.h>

size_t ads_c11_v14_sizes(size_t* out, size_t cap) {
    size_t vals[] = {
        sizeof(ads_connector_capabilities_v1_4_t),
        sizeof(ads_connector_discover_ctx_v1_4_t),
        sizeof(ads_connector_open_opts_v1_4_t),
        sizeof(ads_connector_object_meta_v1_4_t),
        sizeof(ads_record_row_v1_4_t),
        sizeof(ads_connector_write_req_v1_4_t),
        sizeof(ads_connector_write_result_v1_4_t),
        ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
        ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        sizeof(ads_connector_ops_v1_t)
    };
    size_t n = sizeof(vals) / sizeof(vals[0]);
    for (size_t i = 0; i < n && i < cap; ++i) {
        out[i] = vals[i];
    }
    return n;
}

static void stub_close_object(void* s, void* h) { (void)s; (void)h; }
static ads_status_t stub_get_caps(void* s, ads_connector_capabilities_v1_4_t* c) { (void)s; (void)c; return ADS_OK; }
static ads_status_t stub_test_conn(void* s, const ads_host_api_v1_t* h, void* cc, uint8_t (*chk)(void*), ads_mutable_slice_v1_t* d) {
    (void)s; (void)h; (void)cc; (void)chk; (void)d; return ADS_OK;
}
static ads_status_t stub_discover_v2(void* s, const ads_host_api_v1_t* h, const ads_connector_discover_ctx_v1_4_t* ctx, const ads_discover_callbacks_v1_t* cb) {
    (void)s; (void)h; (void)ctx; (void)cb; return ADS_OK;
}
static ads_status_t stub_open_v2(void* s, const ads_host_api_v1_t* h, const char* k, size_t kl, const ads_connector_open_opts_v1_4_t* o, void** oh) {
    (void)s; (void)h; (void)k; (void)kl; (void)o; (void)oh; return ADS_OK;
}
static ads_status_t stub_get_meta(void* s, void* h, ads_connector_object_meta_v1_4_t* m) { (void)s; (void)h; (void)m; return ADS_OK; }
static ads_status_t stub_read_bytes(void* s, void* h, uint8_t* b, size_t m, size_t* r) { (void)s; (void)h; (void)b; (void)m; (void)r; return ADS_OK; }
static ads_status_t stub_read_bytes_at(void* s, void* h, uint64_t o, uint8_t* b, size_t m, size_t* r) { (void)s; (void)h; (void)o; (void)b; (void)m; (void)r; return ADS_OK; }
static ads_status_t stub_next_batch_v2(void* s, void* h, const ads_record_row_v1_4_t** r, size_t* rc, const char** c, size_t* cl) {
    (void)s; (void)h; (void)r; (void)rc; (void)c; (void)cl; return ADS_OK;
}
static ads_status_t stub_write_obj(void* s, const ads_host_api_v1_t* h, const ads_connector_write_req_v1_4_t* q, ads_connector_write_result_v1_4_t* res) {
    (void)s; (void)h; (void)q; (void)res; return ADS_OK;
}
static ads_status_t stub_resolve_uri(void* s, const char* u, size_t ul, ads_mutable_slice_v1_t* k) {
    (void)s; (void)u; (void)ul; (void)k; return ADS_OK;
}

static const ads_connector_ops_v1_t V14_CONNECTOR_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .close_object = stub_close_object,
    .get_capabilities = stub_get_caps,
    .test_connection = stub_test_conn,
    .discover_v2 = stub_discover_v2,
    .open_object_v2 = stub_open_v2,
    .get_object_meta = stub_get_meta,
    .read_bytes = stub_read_bytes,
    .read_bytes_at = stub_read_bytes_at,
    .next_row_batch_v2 = stub_next_batch_v2,
    .write_object = stub_write_obj,
    .resolve_uri_to_key = stub_resolve_uri
};

ads_status_t entry_v14_connector(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "test.v14.connector";
    out_desc->version_utf8 = "1.4.0";
    out_desc->ops = &V14_CONNECTOR_OPS;
    return ADS_OK;
}
"#;

    std::fs::write(&c_src, source).expect("write v14 C source");
    let spec_inc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/c");
    let output = Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        ])
        .arg(format!("-I{}", spec_inc.display()))
        .arg(&c_src)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "C11 v1.4 compilation failed:\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lib = LoadedSharedLib::open(&so_path);
    let sym = CString::new("ads_c11_v14_sizes").unwrap();
    #[allow(unsafe_code)]
    let ptr = unsafe { libc::dlsym(lib.handle, sym.as_ptr()) };
    assert!(!ptr.is_null());
    #[allow(unsafe_code)]
    let sizes_fn: unsafe extern "C" fn(*mut usize, usize) -> usize =
        unsafe { std::mem::transmute(ptr) };
    let mut c_sizes = [0usize; 12];
    #[allow(unsafe_code)]
    let n = unsafe { sizes_fn(c_sizes.as_mut_ptr(), c_sizes.len()) };
    assert_eq!(n, 10);
    assert_eq!(c_sizes[0], size_of::<AdsConnectorCapabilitiesV1_4>());
    assert_eq!(c_sizes[1], size_of::<AdsConnectorDiscoverCtxV1_4>());
    assert_eq!(c_sizes[2], size_of::<AdsConnectorOpenOptsV1_4>());
    assert_eq!(c_sizes[3], size_of::<AdsConnectorObjectMetaV1_4>());
    assert_eq!(c_sizes[4], size_of::<AdsRecordRowV1_4>());
    assert_eq!(c_sizes[5], size_of::<AdsConnectorWriteReqV1_4>());
    assert_eq!(c_sizes[6], size_of::<AdsConnectorWriteResultV1_4>());
    assert_eq!(c_sizes[7], ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[8], ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[9], size_of::<AdsConnectorOpsV1>());

    // Validate v1.4 connector descriptor.
    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Connector);
    let table = host.v1_table();

    let v14_entry = lib.get_entry("entry_v14_connector");
    let mut v14_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { v14_entry(&raw const table, &raw mut v14_desc) };
    assert_eq!(st, 0);
    #[allow(unsafe_code)]
    let v14_ops = unsafe { validate_plugin_descriptor_v1_4(&v14_desc, PluginKind::Connector) }
        .expect("v1.4 connector descriptor must validate");
    let AdsPluginOpsV1::Connector(full_ops) = v14_ops else {
        panic!("expected Connector ops");
    };
    assert_eq!(full_ops.struct_size, ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE);

    // v1.1 connector must fail with ConnectorAbiTooOld under validate_plugin_descriptor_v1_4.
    let v11_so = compile_c11_v11_plugin(&tmp);
    let v11_lib = LoadedSharedLib::open(&v11_so);
    let v11_conn_entry = v11_lib.get_entry("entry_v11_connector");
    let mut v11_conn_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let _ = unsafe { v11_conn_entry(&raw const table, &raw mut v11_conn_desc) };
    #[allow(unsafe_code)]
    let err_old = unsafe { validate_plugin_descriptor_v1_4(&v11_conn_desc, PluginKind::Connector) }
        .expect_err("v1.1 connector must be rejected as ConnectorAbiTooOld");
    assert!(
        matches!(
            &err_old,
            PluginError::ConnectorAbiTooOld {
                found_struct_size,
                required_struct_size,
                ..
            } if *found_struct_size == ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE
                && *required_struct_size == ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE
        ),
        "expected ConnectorAbiTooOld, got {err_old:?}"
    );
    assert!(err_old.to_string().contains("ABI is too old"));

    // Backward compatibility: v1.1, v1.2, and v1.3 roles other than Connector still validate
    // under validate_plugin_descriptor_v1_4.
    for (sym_name, kind, minor_flag) in [
        (
            "entry_v11_validator",
            PluginKind::Validator,
            ADS_ABI_MINOR_V1_1,
        ),
        (
            "entry_v11_analyzer",
            PluginKind::Analyzer,
            ADS_ABI_MINOR_V1_2,
        ),
        ("entry_v11_engine", PluginKind::Engine, ADS_ABI_MINOR_V1_3),
        (
            "entry_v11_extractor",
            PluginKind::Extractor,
            ADS_ABI_MINOR_V1_2,
        ),
        (
            "entry_v11_exporter",
            PluginKind::Exporter,
            ADS_ABI_MINOR_V1_2,
        ),
    ] {
        let entry = v11_lib.get_entry(sym_name);
        let mut desc = AdsPluginDescriptorV1::pre_populated();
        #[allow(unsafe_code)]
        let rc = unsafe { entry(&raw const table, &raw mut desc) };
        assert_eq!(rc, 0);
        desc.flags = minor_flag;
        #[allow(unsafe_code)]
        let res = unsafe { validate_plugin_descriptor_v1_4(&desc, kind) };
        assert!(
            res.is_ok(),
            "v1.{minor_flag} {kind:?} must remain compatible with validate_plugin_descriptor_v1_4: {res:?}"
        );
    }

    // Reject missing always-required callbacks on v1.4 connector -> InvalidDescriptor.
    let required_null_mutations: [(&str, OpsMutator); 6] = [
        ("close_object", |o| o.close_object = None),
        ("get_capabilities", |o| o.get_capabilities = None),
        ("discover_v2", |o| o.discover_v2 = None),
        ("open_object_v2", |o| o.open_object_v2 = None),
        ("get_object_meta", |o| o.get_object_meta = None),
        ("resolve_uri_to_key", |o| o.resolve_uri_to_key = None),
    ];
    for (field_name, mutate) in required_null_mutations {
        let mut bad_ops = full_ops;
        mutate(&mut bad_ops);
        let mut bad_desc = v14_desc;
        bad_desc.ops = (&raw const bad_ops).cast();
        #[allow(unsafe_code)]
        let err = unsafe { validate_plugin_descriptor_v1_4(&bad_desc, PluginKind::Connector) }
            .expect_err(&format!("missing {field_name} must fail"));
        assert!(
            matches!(&err, PluginError::InvalidDescriptor(msg) if msg.contains(field_name)),
            "expected InvalidDescriptor mentioning {field_name}, got {err:?}"
        );
    }

    // Optional callbacks may be null when their cap_flags bit is unset, and must be non-null when set.
    let mut minimal_ops = full_ops;
    minimal_ops.test_connection = None;
    minimal_ops.read_bytes = None;
    minimal_ops.read_bytes_at = None;
    minimal_ops.next_row_batch_v2 = None;
    minimal_ops.write_object = None;

    let mut minimal_desc = v14_desc;
    minimal_desc.ops = (&raw const minimal_ops).cast();
    #[allow(unsafe_code)]
    unsafe { validate_plugin_descriptor_v1_4(&minimal_desc, PluginKind::Connector) }
        .expect("v1.4 connector with only required callbacks must pass pre-init validation");
    validate_connector_ops_for_capabilities(&minimal_ops, 0)
        .expect("zero cap_flags allows all optional callbacks to be null");
    validate_connector_ops_for_capabilities(
        &full_ops,
        ADS_CONNECTOR_CAP_RECORD_STREAM
            | ADS_CONNECTOR_CAP_BYTE_READ
            | ADS_CONNECTOR_CAP_RANDOM_ACCESS
            | ADS_CONNECTOR_CAP_WRITE_BACK
            | ADS_CONNECTOR_CAP_CURSOR_RESUME
            | ADS_CONNECTOR_CAP_TEST_CONNECTION
            | ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN,
    )
    .expect("full ops satisfies all cap_flags");

    for (flag, callback_name) in [
        (ADS_CONNECTOR_CAP_TEST_CONNECTION, "test_connection"),
        (ADS_CONNECTOR_CAP_BYTE_READ, "read_bytes"),
        (ADS_CONNECTOR_CAP_RANDOM_ACCESS, "read_bytes_at"),
        (ADS_CONNECTOR_CAP_RECORD_STREAM, "next_row_batch_v2"),
        (ADS_CONNECTOR_CAP_WRITE_BACK, "write_object"),
    ] {
        let err = validate_connector_ops_for_capabilities(&minimal_ops, flag).expect_err(&format!(
            "cap flag for {callback_name} with null op must fail"
        ));
        assert!(
            matches!(&err, PluginError::InvalidDescriptor(msg) if msg.contains(callback_name)),
            "expected InvalidDescriptor mentioning {callback_name}, got {err:?}"
        );
    }

    // Reject invalid abi_minor (flags == 0 and flags > 4) in v1.4 validator.
    let mut bad_minor_zero = v14_desc;
    bad_minor_zero.flags = 0;
    #[allow(unsafe_code)]
    let err_minor_zero =
        unsafe { validate_plugin_descriptor_v1_4(&bad_minor_zero, PluginKind::Connector) }
            .expect_err("abi_minor == 0 must be rejected");
    assert!(matches!(
        err_minor_zero,
        PluginError::UnsupportedAbiVersion {
            found: 0,
            expected: ADS_ABI_MINOR_V1_4,
        }
    ));

    let mut bad_minor = v14_desc;
    bad_minor.flags = 5;
    #[allow(unsafe_code)]
    let err_minor = unsafe { validate_plugin_descriptor_v1_4(&bad_minor, PluginKind::Connector) }
        .expect_err("abi_minor > 4 must be rejected");
    assert!(matches!(
        err_minor,
        PluginError::UnsupportedAbiVersion {
            found: 5,
            expected: ADS_ABI_MINOR_V1_4,
        }
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn c11_abi_v1_5_connector_layout_v1_4_compat_and_descriptor_validation() {
    use std::mem::{offset_of, size_of};

    assert_eq!(ADS_ABI_MINOR_V1_5, 5);
    assert_eq!(ADS_CONNECTOR_CAP_LIST_CHILDREN, 1 << 7);
    assert_eq!(ADS_CONNECTOR_CAP_MULTI_ROOT, 1 << 8);

    assert_eq!(ADS_CONNECTOR_CHILD_KIND_DIR, 1);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_PREFIX, 2);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_BUCKET, 3);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_SCHEMA, 4);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_TABLE, 5);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_COLLECTION, 6);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_FILE, 7);
    assert_eq!(ADS_CONNECTOR_CHILD_KIND_DATABASE, 8);
    assert_eq!(ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN, 0);
    assert_eq!(ADS_CONNECTOR_HAS_CHILDREN_FALSE, 1);
    assert_eq!(ADS_CONNECTOR_HAS_CHILDREN_TRUE, 2);

    // Zero implicit padding and exact 64-bit offsets/sizes for v1.5 structs and extended discover_ctx.
    assert_eq!(
        offset_of!(AdsConnectorDiscoverCtxV1_4, selected_roots_json_utf8),
        ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE as usize
    );
    assert_eq!(
        offset_of!(AdsConnectorDiscoverCtxV1_4, selected_roots_json_len) + size_of::<usize>(),
        size_of::<AdsConnectorDiscoverCtxV1_4>()
    );
    if size_of::<usize>() == 8 {
        assert_eq!(ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE, 48);
        assert_eq!(ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE, 64);
    }

    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, entry_kind), 4);
    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, has_children_hint), 8);
    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, _reserved1), 12);
    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, item_count_hint), 16);
    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, size_bytes), 24);
    assert_eq!(offset_of!(AdsConnectorChildEntryV1_5, opaque_key_utf8), 32);
    assert_eq!(
        ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE as usize,
        size_of::<AdsConnectorChildEntryV1_5>()
    );
    if size_of::<usize>() == 8 {
        assert_eq!(size_of::<AdsConnectorChildEntryV1_5>(), 64);
    }

    assert_eq!(offset_of!(AdsConnectorListReqV1_5, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorListReqV1_5, page_size), 4);
    assert_eq!(offset_of!(AdsConnectorListReqV1_5, parent_key_utf8), 8);
    assert_eq!(
        ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE as usize,
        size_of::<AdsConnectorListReqV1_5>()
    );
    if size_of::<usize>() == 8 {
        assert_eq!(size_of::<AdsConnectorListReqV1_5>(), 72);
    }

    assert_eq!(offset_of!(AdsConnectorListCallbacksV1_5, struct_size), 0);
    assert_eq!(offset_of!(AdsConnectorListCallbacksV1_5, _reserved), 4);
    assert_eq!(offset_of!(AdsConnectorListCallbacksV1_5, ctx), 8);
    assert_eq!(
        ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE as usize,
        size_of::<AdsConnectorListCallbacksV1_5>()
    );
    if size_of::<usize>() == 8 {
        assert_eq!(size_of::<AdsConnectorListCallbacksV1_5>(), 32);
    }

    const {
        assert!(ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE < ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE);
        assert!(ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE < ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE);
    }
    assert_eq!(
        ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE as usize,
        size_of::<AdsConnectorOpsV1>()
    );

    // Compile a C11 shared library with both a v1.5 connector AND a strict v1.4-sized connector
    // (whose vtable buffer is strictly ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE bytes without a v1.5 tail).
    let tmp = TempDir::new().expect("tempdir");
    let c_src = tmp.path().join("v15_connector_test.c");
    let so_path = tmp.path().join("libv15_connector_test.so");

    let source = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>

size_t ads_c11_v15_sizes(size_t* out, size_t cap) {
    size_t vals[] = {
        ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE,
        ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE,
        sizeof(ads_connector_discover_ctx_v1_4_t),
        ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
        sizeof(ads_connector_child_entry_v1_5_t),
        ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE,
        sizeof(ads_connector_list_req_v1_5_t),
        ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE,
        sizeof(ads_connector_list_callbacks_v1_5_t),
        ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
        ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
        sizeof(ads_connector_ops_v1_t)
    };
    size_t n = sizeof(vals) / sizeof(vals[0]);
    for (size_t i = 0; i < n && i < cap; ++i) {
        out[i] = vals[i];
    }
    return n;
}

static void stub_close_object(void* s, void* h) { (void)s; (void)h; }
static ads_status_t stub_get_caps(void* s, ads_connector_capabilities_v1_4_t* c) { (void)s; (void)c; return ADS_OK; }
static ads_status_t stub_test_conn(void* s, const ads_host_api_v1_t* h, void* cc, uint8_t (*chk)(void*), ads_mutable_slice_v1_t* d) {
    (void)s; (void)h; (void)cc; (void)chk; (void)d; return ADS_OK;
}
static ads_status_t stub_discover_v2(void* s, const ads_host_api_v1_t* h, const ads_connector_discover_ctx_v1_4_t* ctx, const ads_discover_callbacks_v1_t* cb) {
    (void)s; (void)h; (void)ctx; (void)cb; return ADS_OK;
}
static ads_status_t stub_open_v2(void* s, const ads_host_api_v1_t* h, const char* k, size_t kl, const ads_connector_open_opts_v1_4_t* o, void** oh) {
    (void)s; (void)h; (void)k; (void)kl; (void)o; (void)oh; return ADS_OK;
}
static ads_status_t stub_get_meta(void* s, void* h, ads_connector_object_meta_v1_4_t* m) { (void)s; (void)h; (void)m; return ADS_OK; }
static ads_status_t stub_read_bytes(void* s, void* h, uint8_t* b, size_t m, size_t* r) { (void)s; (void)h; (void)b; (void)m; (void)r; return ADS_OK; }
static ads_status_t stub_read_bytes_at(void* s, void* h, uint64_t o, uint8_t* b, size_t m, size_t* r) { (void)s; (void)h; (void)o; (void)b; (void)m; (void)r; return ADS_OK; }
static ads_status_t stub_next_batch_v2(void* s, void* h, const ads_record_row_v1_4_t** r, size_t* rc, const char** c, size_t* cl) {
    (void)s; (void)h; (void)r; (void)rc; (void)c; (void)cl; return ADS_OK;
}
static ads_status_t stub_write_obj(void* s, const ads_host_api_v1_t* h, const ads_connector_write_req_v1_4_t* q, ads_connector_write_result_v1_4_t* res) {
    (void)s; (void)h; (void)q; (void)res; return ADS_OK;
}
static ads_status_t stub_resolve_uri(void* s, const char* u, size_t ul, ads_mutable_slice_v1_t* k) {
    (void)s; (void)u; (void)ul; (void)k; return ADS_OK;
}
static ads_status_t stub_list_children(
    void* s,
    const ads_host_api_v1_t* h,
    const ads_connector_list_req_v1_5_t* req,
    const ads_connector_list_callbacks_v1_5_t* cb)
{
    (void)s; (void)h; (void)req; (void)cb; return ADS_OK;
}

/* Exact v1.4-sized legacy connector ops layout (no v1.5 list_children tail). */
typedef struct legacy_v14_connector_ops_t {
    uint32_t struct_size;
    ads_status_t (*discover)(void*, const ads_discover_callbacks_v1_t*);
    ads_status_t (*open_object)(void*, const char*, size_t, uint32_t, void**);
    ads_status_t (*next_row_batch)(void*, void*, const ads_record_row_v1_t**, size_t*);
    void (*close_object)(void*, void*);
    ads_status_t (*fetch_locator_slice)(void*, const char*, size_t, const uint8_t*, size_t, ads_mutable_slice_v1_t*);
    ads_status_t (*get_capabilities)(void*, ads_connector_capabilities_v1_4_t*);
    ads_status_t (*test_connection)(void*, const ads_host_api_v1_t*, void*, uint8_t (*)(void*), ads_mutable_slice_v1_t*);
    ads_status_t (*discover_v2)(void*, const ads_host_api_v1_t*, const ads_connector_discover_ctx_v1_4_t*, const ads_discover_callbacks_v1_t*);
    ads_status_t (*open_object_v2)(void*, const ads_host_api_v1_t*, const char*, size_t, const ads_connector_open_opts_v1_4_t*, void**);
    ads_status_t (*get_object_meta)(void*, void*, ads_connector_object_meta_v1_4_t*);
    ads_status_t (*read_bytes)(void*, void*, uint8_t*, size_t, size_t*);
    ads_status_t (*read_bytes_at)(void*, void*, uint64_t, uint8_t*, size_t, size_t*);
    ads_status_t (*next_row_batch_v2)(void*, void*, const ads_record_row_v1_4_t**, size_t*, const char**, size_t*);
    ads_status_t (*write_object)(void*, const ads_host_api_v1_t*, const ads_connector_write_req_v1_4_t*, ads_connector_write_result_v1_4_t*);
    ads_status_t (*resolve_uri_to_key)(void*, const char*, size_t, ads_mutable_slice_v1_t*);
} legacy_v14_connector_ops_t;

_Static_assert(sizeof(legacy_v14_connector_ops_t) == ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE, "legacy v1.4 ops size mismatch");

static const legacy_v14_connector_ops_t STRICT_V14_OPS = {
    .struct_size = (uint32_t)ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .close_object = stub_close_object,
    .get_capabilities = stub_get_caps,
    .test_connection = stub_test_conn,
    .discover_v2 = stub_discover_v2,
    .open_object_v2 = stub_open_v2,
    .get_object_meta = stub_get_meta,
    .read_bytes = stub_read_bytes,
    .read_bytes_at = stub_read_bytes_at,
    .next_row_batch_v2 = stub_next_batch_v2,
    .write_object = stub_write_obj,
    .resolve_uri_to_key = stub_resolve_uri
};

static const ads_connector_ops_v1_t V15_CONNECTOR_OPS = {
    .struct_size = (uint32_t)ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
    .close_object = stub_close_object,
    .get_capabilities = stub_get_caps,
    .test_connection = stub_test_conn,
    .discover_v2 = stub_discover_v2,
    .open_object_v2 = stub_open_v2,
    .get_object_meta = stub_get_meta,
    .read_bytes = stub_read_bytes,
    .read_bytes_at = stub_read_bytes_at,
    .next_row_batch_v2 = stub_next_batch_v2,
    .write_object = stub_write_obj,
    .resolve_uri_to_key = stub_resolve_uri,
    .list_children = stub_list_children
};

ads_status_t entry_strict_v14_connector(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "test.strict.v14.connector";
    out_desc->version_utf8 = "1.4.0";
    out_desc->ops = &STRICT_V14_OPS;
    return ADS_OK;
}

ads_status_t entry_v15_connector(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = (uint32_t)ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_5;
    out_desc->id_utf8 = "test.v15.connector";
    out_desc->version_utf8 = "1.5.0";
    out_desc->ops = &V15_CONNECTOR_OPS;
    return ADS_OK;
}
"#;

    std::fs::write(&c_src, source).expect("write v15 C source");
    let spec_inc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/c");
    let output = Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        ])
        .arg(format!("-I{}", spec_inc.display()))
        .arg(&c_src)
        .arg("-o")
        .arg(&so_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "C11 v1.5 compilation failed:\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let lib = LoadedSharedLib::open(&so_path);
    let sym = CString::new("ads_c11_v15_sizes").unwrap();
    #[allow(unsafe_code)]
    let ptr = unsafe { libc::dlsym(lib.handle, sym.as_ptr()) };
    assert!(!ptr.is_null());
    #[allow(unsafe_code)]
    let sizes_fn: unsafe extern "C" fn(*mut usize, usize) -> usize =
        unsafe { std::mem::transmute(ptr) };
    let mut c_sizes = [0usize; 16];
    #[allow(unsafe_code)]
    let n = unsafe { sizes_fn(c_sizes.as_mut_ptr(), c_sizes.len()) };
    assert_eq!(n, 13);
    assert_eq!(
        c_sizes[0],
        ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE as usize
    );
    assert_eq!(
        c_sizes[1],
        ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE as usize
    );
    assert_eq!(c_sizes[2], size_of::<AdsConnectorDiscoverCtxV1_4>());
    assert_eq!(
        c_sizes[3],
        ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE as usize
    );
    assert_eq!(c_sizes[4], size_of::<AdsConnectorChildEntryV1_5>());
    assert_eq!(c_sizes[5], ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[6], size_of::<AdsConnectorListReqV1_5>());
    assert_eq!(
        c_sizes[7],
        ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE as usize
    );
    assert_eq!(c_sizes[8], size_of::<AdsConnectorListCallbacksV1_5>());
    assert_eq!(c_sizes[9], ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[10], ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[11], ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE as usize);
    assert_eq!(c_sizes[12], size_of::<AdsConnectorOpsV1>());

    let governor = governor_with_1mib_compute_scratch();
    let host = AdsHostApi::for_kind(governor, PluginKind::Connector);
    let table = host.v1_table();

    // 1. Strict v1.4 connector (buffer strictly ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE bytes, no v1.5 tail):
    //    validate_plugin_descriptor_v1_5 accepts it, preserves all 10 v1.4 callbacks, and leaves list_children == None.
    let v14_entry = lib.get_entry("entry_strict_v14_connector");
    let mut v14_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { v14_entry(&raw const table, &raw mut v14_desc) };
    assert_eq!(st, 0);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(v14_ops) =
        (unsafe { validate_plugin_descriptor_v1_5(&v14_desc, PluginKind::Connector) })
            .expect("strict v1.4 connector must validate under validate_plugin_descriptor_v1_5")
    else {
        panic!("expected Connector ops");
    };
    assert_eq!(v14_ops.struct_size, ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE);
    assert!(v14_ops.close_object.is_some());
    assert!(v14_ops.get_capabilities.is_some());
    assert!(v14_ops.test_connection.is_some());
    assert!(v14_ops.discover_v2.is_some());
    assert!(v14_ops.open_object_v2.is_some());
    assert!(v14_ops.get_object_meta.is_some());
    assert!(v14_ops.read_bytes.is_some());
    assert!(v14_ops.read_bytes_at.is_some());
    assert!(v14_ops.next_row_batch_v2.is_some());
    assert!(v14_ops.write_object.is_some());
    assert!(v14_ops.resolve_uri_to_key.is_some());
    assert!(v14_ops.list_children.is_none());

    // v1.4 connector must fail capability check if it claims ADS_CONNECTOR_CAP_LIST_CHILDREN.
    let err_missing_list =
        validate_connector_ops_for_capabilities(&v14_ops, ADS_CONNECTOR_CAP_LIST_CHILDREN)
            .expect_err("CAP_LIST_CHILDREN with list_children == None must fail");
    assert!(
        matches!(&err_missing_list, PluginError::InvalidDescriptor(msg) if msg.contains("list_children")),
        "expected InvalidDescriptor mentioning list_children, got {err_missing_list:?}"
    );
    // ADS_CONNECTOR_CAP_MULTI_ROOT alone does not require list_children.
    validate_connector_ops_for_capabilities(&v14_ops, ADS_CONNECTOR_CAP_MULTI_ROOT)
        .expect("CAP_MULTI_ROOT does not require list_children");

    // 2. Full v1.5 connector: list_children populated and passes capability check.
    let v15_entry = lib.get_entry("entry_v15_connector");
    let mut v15_desc = AdsPluginDescriptorV1::pre_populated();
    #[allow(unsafe_code)]
    let st = unsafe { v15_entry(&raw const table, &raw mut v15_desc) };
    assert_eq!(st, 0);
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(v15_ops) =
        (unsafe { validate_plugin_descriptor_v1_5(&v15_desc, PluginKind::Connector) })
            .expect("v1.5 connector must validate under validate_plugin_descriptor_v1_5")
    else {
        panic!("expected Connector ops");
    };
    assert_eq!(v15_ops.struct_size, ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE);
    assert!(v15_ops.list_children.is_some());
    validate_connector_ops_for_capabilities(
        &v15_ops,
        ADS_CONNECTOR_CAP_LIST_CHILDREN | ADS_CONNECTOR_CAP_MULTI_ROOT,
    )
    .expect("v1.5 connector with list_children satisfies CAP_LIST_CHILDREN | CAP_MULTI_ROOT");

    // 3. Truncated/torn ops_size strictly between V1_4 and V1_5:
    //    stepped copy must NOT copy the torn tail; all 10 v1.4 callbacks stay intact,
    //    list_children stays None (not torn 0xAA bytes), and CAP_LIST_CHILDREN is rejected.
    let v14_end = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE as usize;
    let torn_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE + 4;
    assert!(torn_size < ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE);
    let mut torn_ops = v15_ops;
    torn_ops.struct_size = torn_size;
    #[allow(unsafe_code)]
    let torn_bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&raw mut torn_ops).cast::<u8>(),
            size_of::<AdsConnectorOpsV1>(),
        )
    };
    torn_bytes[v14_end..v14_end + 4].fill(0xAA);

    let mut torn_desc = v15_desc;
    torn_desc.ops = (&raw const torn_ops).cast();
    #[allow(unsafe_code)]
    let AdsPluginOpsV1::Connector(read_torn_ops) =
        (unsafe { validate_plugin_descriptor_v1_5(&torn_desc, PluginKind::Connector) })
            .expect("torn ops_size between V1_4 and V1_5 must fall back to V1_4 boundary")
    else {
        panic!("expected Connector ops");
    };
    assert_eq!(read_torn_ops.struct_size, torn_size);
    assert!(read_torn_ops.resolve_uri_to_key.is_some());
    assert!(
        read_torn_ops.list_children.is_none(),
        "stepped copy must not copy torn tail bytes into list_children"
    );
    let err_torn_cap =
        validate_connector_ops_for_capabilities(&read_torn_ops, ADS_CONNECTOR_CAP_LIST_CHILDREN)
            .expect_err("torn v1.5 tail cannot satisfy CAP_LIST_CHILDREN");
    assert!(
        matches!(&err_torn_cap, PluginError::InvalidDescriptor(msg) if msg.contains("list_children"))
    );

    // 4. Reject invalid abi_minor (flags == 0 and flags == 6) in v1.5 validator.
    let mut bad_minor_zero = v15_desc;
    bad_minor_zero.flags = 0;
    #[allow(unsafe_code)]
    let err_zero =
        unsafe { validate_plugin_descriptor_v1_5(&bad_minor_zero, PluginKind::Connector) }
            .expect_err("abi_minor == 0 must be rejected");
    assert!(matches!(
        err_zero,
        PluginError::UnsupportedAbiVersion {
            found: 0,
            expected: ADS_ABI_MINOR_V1_5,
        }
    ));

    let mut bad_minor_future = v15_desc;
    bad_minor_future.flags = 6;
    #[allow(unsafe_code)]
    let err_future =
        unsafe { validate_plugin_descriptor_v1_5(&bad_minor_future, PluginKind::Connector) }
            .expect_err("abi_minor == 6 must be rejected");
    assert!(matches!(
        err_future,
        PluginError::UnsupportedAbiVersion {
            found: 6,
            expected: ADS_ABI_MINOR_V1_5,
        }
    ));
}

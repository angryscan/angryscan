use std::ffi::{CString, c_void};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use ads_mem::{MIB, MemoryGovernor, MemoryProfile};
use ads_plugin::native_abi::{
    ADS_ABI_V1, ADS_PLUGIN_MIN_V1_STRUCT_SIZE, ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE, AdsHostApi,
    AdsPluginDescriptorV1, AdsPluginEntryV1Fn, NativeValidatorPlugin, validate_plugin_descriptor,
};
use ads_plugin::{PluginError, PluginKind};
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

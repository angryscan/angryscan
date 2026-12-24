#![allow(clippy::too_many_lines, clippy::items_after_statements)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use ads_app::{
    AppError, CustomValidator, FsDiscoveryConfig, InMemoryKeystoreBackend, IsolationOverride,
    MemoryProfile, PluginLoadWarning, PluginService, ResumeScanOptions, ScanLifecycleState,
    ScanSource, StartScanOptions, Verdict, Workspace, WorkspaceOpenOptions, WorkspaceStore,
    compute_profile_plan_fingerprint, resume_scan, start_scan,
};
use ads_config::{PluginStateConfig, TrustConfig};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin::{BundleError, PluginError};
use ads_plugin_runtime::current_native_target_triple;
use ads_types::{FindingFlags, PluginFaultSummary};
use ads_validate::ValidatorSpec;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Fixture compilation helpers (C cdylib + WASM component + ads-plugin-host)
// ---------------------------------------------------------------------------

struct CompiledValidatorFixtures {
    _dir: TempDir,
    native_so_bytes: Vec<u8>,
    native_so_filename: String,
    faulting_so_bytes: Vec<u8>,
    faulting_so_filename: String,
    wasm_component_bytes: Vec<u8>,
}

static VALIDATOR_FIXTURES: OnceLock<CompiledValidatorFixtures> = OnceLock::new();
static PLUGIN_HOST_BUILT: OnceLock<()> = OnceLock::new();

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn ensure_plugin_host_binary() {
    PLUGIN_HOST_BUILT.get_or_init(|| {
        let bin_name = if cfg!(windows) {
            "ads-plugin-host.exe"
        } else {
            "ads-plugin-host"
        };
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
            && let Some(parent) = dir.parent()
            && parent.join(bin_name).is_file()
        {
            return;
        }
        let status = Command::new("cargo")
            .args(["build", "--bin", "ads-plugin-host", "--offline"])
            .current_dir(repo_root())
            .status()
            .expect("build ads-plugin-host");
        assert!(status.success(), "cargo build --bin ads-plugin-host failed");
    });
}

fn compile_c_cdylib(dir: &Path, name: &str, source: &str) -> (String, Vec<u8>) {
    let src_path = dir.join(format!("{name}.c"));
    fs::write(&src_path, source).expect("write c fixture");

    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else if cfg!(windows) {
        "dll"
    } else {
        "so"
    };
    let filename = format!("lib{name}.{ext}");
    let out_path = dir.join(&filename);
    let include_dir = repo_root().join("spec").join("c");

    let output = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-shared", "-fPIC", "-I"])
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .expect("invoke cc to compile C validator fixture");
    assert!(
        output.status.success(),
        "cc failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (filename, fs::read(&out_path).expect("read compiled cdylib"))
}

fn compile_wasm_validator(dir: &Path) -> Vec<u8> {
    let rs_path = dir.join("test_wasm_val.rs");
    let core_wasm = dir.join("test_wasm_val.core.wasm");
    let embedded_wasm = dir.join("test_wasm_val.embed.wasm");
    let comp_wasm = dir.join("test_wasm_val.component.wasm");

    fs::write(&rs_path, VALIDATOR_WASM_RS).expect("write wasm validator .rs");

    let out = Command::new("rustc")
        .args([
            "--edition=2024",
            "--crate-type=cdylib",
            "--target=wasm32-unknown-unknown",
            "-C",
            "opt-level=s",
            "-o",
        ])
        .arg(&core_wasm)
        .arg(&rs_path)
        .output()
        .expect("invoke rustc for wasm32-unknown-unknown");
    assert!(
        out.status.success(),
        "rustc wasm32 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let wit_dir = repo_root().join("spec").join("wit-v1_2");
    let embed = Command::new("wasm-tools")
        .args(["component", "embed", "--world", "validator-plugin"])
        .arg(&wit_dir)
        .arg(&core_wasm)
        .arg("-o")
        .arg(&embedded_wasm)
        .output()
        .expect("invoke wasm-tools component embed");
    assert!(
        embed.status.success(),
        "wasm-tools component embed failed:\nstderr: {}",
        String::from_utf8_lossy(&embed.stderr)
    );

    let comp = Command::new("wasm-tools")
        .args(["component", "new"])
        .arg(&embedded_wasm)
        .arg("-o")
        .arg(&comp_wasm)
        .output()
        .expect("invoke wasm-tools component new");
    assert!(
        comp.status.success(),
        "wasm-tools component new failed:\nstderr: {}",
        String::from_utf8_lossy(&comp.stderr)
    );

    fs::read(&comp_wasm).expect("read compiled wasm component")
}

fn validator_fixtures() -> &'static CompiledValidatorFixtures {
    VALIDATOR_FIXTURES.get_or_init(|| {
        let dir = TempDir::new().expect("tempdir for validator fixtures");
        let (native_so_filename, native_so_bytes) =
            compile_c_cdylib(dir.path(), "ads_test_val_ok", NATIVE_VALIDATOR_C);
        let (faulting_so_filename, faulting_so_bytes) =
            compile_c_cdylib(dir.path(), "ads_test_val_fault", FAULTING_VALIDATOR_C);
        let wasm_component_bytes = compile_wasm_validator(dir.path());
        CompiledValidatorFixtures {
            _dir: dir,
            native_so_bytes,
            native_so_filename,
            faulting_so_bytes,
            faulting_so_filename,
            wasm_component_bytes,
        }
    })
}

/// Native C validator: PASS on candidates starting with `"VAL-1"`, FAIL otherwise.
const NATIVE_VALIDATOR_C: &str = r#"
#include "ads_plugin.h"
#include <string.h>

static ads_status_t val_validate(
    void* state,
    const char* key_utf8,
    size_t key_len,
    const ads_slice_t* items,
    size_t count,
    uint8_t* out_verdicts
) {
    (void)state; (void)key_utf8; (void)key_len;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].len >= 5 && memcmp(items[i].ptr, "VAL-1", 5) == 0) {
            out_verdicts[i] = ADS_VERDICT_PASS;
        } else {
            out_verdicts[i] = ADS_VERDICT_FAIL;
        }
    }
    return ADS_OK;
}

static const ads_validator_ops_v1_t VAL_OPS = {
    .struct_size = ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    .validate_batch = val_validate,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "val.native";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = &VAL_OPS;
    return ADS_OK;
}
"#;

/// Native C validator that returns `ADS_ERR_INTERNAL_PANIC` for `"VAL-9*"` candidates,
/// and `ADS_VERDICT_PASS` for `"VAL-1*"` candidates.
const FAULTING_VALIDATOR_C: &str = r#"
#include "ads_plugin.h"
#include <string.h>

static ads_status_t val_validate_fault(
    void* state,
    const char* key_utf8,
    size_t key_len,
    const ads_slice_t* items,
    size_t count,
    uint8_t* out_verdicts
) {
    (void)state; (void)key_utf8; (void)key_len;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].len >= 5 && memcmp(items[i].ptr, "VAL-9", 5) == 0) {
            return ADS_ERR_INTERNAL_PANIC;
        }
        if (items[i].len >= 5 && memcmp(items[i].ptr, "VAL-1", 5) == 0) {
            out_verdicts[i] = ADS_VERDICT_PASS;
        } else {
            out_verdicts[i] = ADS_VERDICT_FAIL;
        }
    }
    return ADS_OK;
}

static const ads_validator_ops_v1_t VAL_OPS = {
    .struct_size = ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    .validate_batch = val_validate_fault,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_VALIDATOR;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "val.fault";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = NULL;
    out_desc->shutdown = NULL;
    out_desc->ops = &VAL_OPS;
    return ADS_OK;
}
"#;

/// WASM component validator: PASS on `"VAL-1*"`, FAIL otherwise.
const VALIDATOR_WASM_RS: &str = r#"
use std::alloc::{Layout, alloc, dealloc};
use std::slice;

#[unsafe(no_mangle)]
pub extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_len: usize,
    align: usize,
    new_len: usize,
) -> *mut u8 {
    if new_len == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align(new_len, align.max(1)).unwrap();
    let new_ptr = unsafe { alloc(layout) };
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_len > 0 {
        let copy_len = old_len.min(new_len);
        unsafe {
            core::ptr::copy_nonoverlapping(old_ptr, new_ptr, copy_len);
            let old_layout = Layout::from_size_align(old_len, align.max(1)).unwrap();
            dealloc(old_ptr, old_layout);
        }
    }
    new_ptr
}

#[repr(C)]
struct RetArea([u32; 8]);
static mut RET_AREA: RetArea = RetArea([0; 8]);

#[unsafe(export_name = "ads:plugin/lifecycle@1.2.0#configure")]
pub extern "C" fn configure(_ptr: *const u8, _len: usize) -> *mut u8 {
    unsafe {
        let ret = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u32;
        *ret.add(0) = 0;
        ret as *mut u8
    }
}

#[unsafe(export_name = "ads:plugin/validator@1.2.0#validate-batch")]
pub extern "C" fn validate_batch(list_ptr: *const u32, list_len: usize) -> *mut u8 {
    let mut verdicts = Vec::with_capacity(list_len);
    for i in 0..list_len {
        let item = unsafe { list_ptr.add(i * 4) };
        let bytes_ptr = unsafe { *item.add(2) } as *const u8;
        let bytes_len = unsafe { *item.add(3) } as usize;
        let data = if bytes_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(bytes_ptr, bytes_len) }
        };
        if data.len() >= 5 && &data[..5] == b"VAL-1" {
            verdicts.push(0u8); // verdict::pass
        } else {
            verdicts.push(1u8); // verdict::fail
        }
    }
    let out_len = verdicts.len();
    let out_ptr = verdicts.as_mut_ptr();
    core::mem::forget(verdicts);
    unsafe {
        let ret = core::ptr::addr_of_mut!(RET_AREA.0) as *mut u32;
        *ret.add(0) = 0; // Ok
        *ret.add(1) = out_ptr as u32;
        *ret.add(2) = out_len as u32;
        ret as *mut u8
    }
}
"#;

// ---------------------------------------------------------------------------
// Bundle & Pack helpers
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_signed_bundle(sk: &SigningKey, index_json: &[u8], artifacts: &[(&str, &[u8])]) -> Vec<u8> {
    let sig = sk.sign(index_json);
    let mut builder = tar::Builder::new(Vec::new());
    let mut append = |path: &str, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, Cursor::new(data))
            .expect("append tar entry");
    };
    append("index.json", index_json);
    append("index.sig", &sig.to_bytes());
    for (name, bytes) in artifacts {
        append(&format!("artifacts/{name}"), bytes);
    }
    builder.into_inner().expect("finish tar")
}

fn build_validator_bundle(
    sk: &SigningKey,
    plugin_id: &str,
    abi: &str,
    target_triple: &str,
    isolation: &str,
    filename: &str,
    artifact_bytes: &[u8],
) -> Vec<u8> {
    let manifest = format!(
        r#"
id = "{plugin_id}"
version = "1.0.0"
kind = "validator"
abi = "{abi}"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["validator:custom"]
isolation = "{isolation}"
description = "Test validator {plugin_id}"
"#
    );
    let manifest_bytes = manifest.as_bytes();
    let manifest_fname = format!("{plugin_id}.manifest.toml");

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": plugin_id,
                "version": "1.0.0",
                "kind": "validator",
                "abi": abi,
                "target_triple": target_triple,
                "filename": filename,
                "sha256_hex": sha256_hex(artifact_bytes),
                "size_bytes": artifact_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": manifest_fname,
                        "sha256_hex": sha256_hex(manifest_bytes),
                        "size_bytes": manifest_bytes.len(),
                        "install_relpath": "manifest.toml"
                    }
                ]
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    build_signed_bundle(
        sk,
        &index_bytes,
        &[
            (filename, artifact_bytes),
            (&manifest_fname, manifest_bytes),
        ],
    )
}

fn write_unsigned_validator_module_dir(
    store: &WorkspaceStore,
    plugin_id: &str,
    isolation: &str,
    filename: &str,
    artifact_bytes: &[u8],
    write_bad_sig: bool,
) {
    let mod_dir = store.paths().plugins_modules_dir().join(plugin_id);
    fs::create_dir_all(&mod_dir).expect("create module dir");

    let manifest = format!(
        r#"
id = "{plugin_id}"
version = "1.0.0"
kind = "validator"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["validator:custom"]
isolation = "{isolation}"
"#
    );
    let manifest_bytes = manifest.as_bytes();
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": plugin_id,
                "version": "1.0.0",
                "kind": "validator",
                "abi": "native-c-abi",
                "target_triple": current_native_target_triple(),
                "filename": filename,
                "sha256_hex": sha256_hex(artifact_bytes),
                "size_bytes": artifact_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": "manifest.toml",
                        "sha256_hex": sha256_hex(manifest_bytes),
                        "size_bytes": manifest_bytes.len(),
                        "install_relpath": "manifest.toml"
                    }
                ]
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    fs::write(mod_dir.join("bundle-index.json"), &index_bytes).expect("write index");
    fs::write(mod_dir.join("manifest.toml"), manifest_bytes).expect("write manifest");
    fs::write(mod_dir.join(filename), artifact_bytes).expect("write artifact");
    if write_bad_sig {
        fs::write(mod_dir.join("bundle-index.sig"), [0xAAu8; 64]).expect("write bad sig");
    }
}

fn build_pack_with_custom_validator(sk: &SigningKey, plugin_id: &str) -> Vec<u8> {
    let mut det = cbor!({
        "key" => "corp.val_token",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => r"VAL-[0-9]{5}",
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "Alnum", "right" => "Alnum" },
        "normalizer" => "Raw",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 3.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "PreserveFormat",
            "keep_first" => 2,
            "keep_last" => 2,
            "mask_char" => '*'
        }
    })
    .expect("detector cbor");
    {
        let map = det.as_map_mut().expect("map");
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("validators"))
            .expect("validators");
        map[idx].1 = ciborium::Value::serialized(&vec![ValidatorSpec::CustomValidator {
            plugin_id: plugin_id.to_owned(),
        }])
        .expect("serialize validators");
    }
    let locales: BTreeMap<&str, &str> = BTreeMap::new();
    let payload = cbor!({
        "pack_id" => "pack.test.validator",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1,
        "detectors" => vec![det],
        "dictionaries" => {
            "bin_tables" => {},
            "fst_sets" => {}
        },
        "locales" => locales
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let key_id = compute_pack_key_id(sk.verifying_key().as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&compressed);
    out
}

fn setup_workspace_with_pack(ws_dir: &Path, sk: &SigningKey, plugin_id: &str) -> WorkspaceStore {
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init_dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save pack trust");
    let pack_bytes = build_pack_with_custom_validator(sk, plugin_id);
    fs::write(store.paths().packs_dir().join("val.adspack"), pack_bytes).expect("write pack");
    store
}

fn base_open_opts(ws_dir: &Path) -> WorkspaceOpenOptions {
    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts
}

fn install_and_enable_bundle(
    store: &WorkspaceStore,
    sk: &SigningKey,
    bundle_bytes: &[u8],
    plugin_id: &str,
) {
    let tmp_bundle = store
        .paths()
        .config_dir()
        .join(format!("{plugin_id}.adsbundle"));
    fs::write(&tmp_bundle, bundle_bytes).expect("write bundle");
    let svc = PluginService::new(store);
    svc.trust_add(&hex::encode(sk.verifying_key().as_bytes()))
        .expect("trust plugin key");
    svc.install_bundle(&tmp_bundle, &[], false)
        .expect("install bundle");
    svc.enable(plugin_id).expect("enable validator");
}

// ---------------------------------------------------------------------------
// 1. Signed NativeInProcess validator autoload
// ---------------------------------------------------------------------------

#[test]
fn autoload_signed_native_in_process_validator_affects_verdicts() {
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(
        data_dir.join("sample.txt"),
        "pass=VAL-12345 fail=VAL-22345\n",
    )
    .expect("write sample");

    let sk = signing_key(41);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.inproc");
    let bundle = build_validator_bundle(
        &sk,
        "val.inproc",
        "native-c-abi",
        current_native_target_triple(),
        "auto",
        &fix.native_so_filename,
        &fix.native_so_bytes,
    );
    install_and_enable_bundle(&store, &sk, &bundle, "val.inproc");

    let ws = Workspace::open_with_keystore(
        base_open_opts(&ws_dir),
        Box::new(InMemoryKeystoreBackend::new()),
    )
    .expect("open workspace");

    assert!(
        !ws.plugin_warnings()
            .iter()
            .any(|w| matches!(w, PluginLoadWarning::UnsupportedPluginKindSkipped { .. })),
        "must not emit UnsupportedPluginKindSkipped: {:?}",
        ws.plugin_warnings()
    );
    assert!(ws.custom_validator().is_some());
    assert_eq!(ws.active_validators().len(), 1);
    assert_eq!(ws.active_validators()[0].plugin_id, "val.inproc");

    let outcome = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan")
    .wait()
    .expect("wait");

    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    // Only VAL-12345 passes the validator; VAL-22345 fails and is filtered out.
    assert_eq!(outcome.report.findings_emitted, 1);
}

// ---------------------------------------------------------------------------
// 2. Signed NativeOutOfProcess validator autoload
// ---------------------------------------------------------------------------

#[test]
fn autoload_signed_native_out_of_process_validator_affects_verdicts() {
    ensure_plugin_host_binary();
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(data_dir.join("sample.txt"), "ok=VAL-19999 bad=VAL-29999\n").expect("write sample");

    let sk = signing_key(42);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.oop");
    let bundle = build_validator_bundle(
        &sk,
        "val.oop",
        "native-c-abi",
        current_native_target_triple(),
        "out-of-process",
        &fix.native_so_filename,
        &fix.native_so_bytes,
    );
    install_and_enable_bundle(&store, &sk, &bundle, "val.oop");

    let ws = Workspace::open_with_keystore(
        base_open_opts(&ws_dir),
        Box::new(InMemoryKeystoreBackend::new()),
    )
    .expect("open workspace with OOP validator");

    let outcome = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan")
    .wait()
    .expect("wait");

    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.report.findings_emitted, 1);
}

// ---------------------------------------------------------------------------
// 3. Signed WasmSandbox validator autoload
// ---------------------------------------------------------------------------

#[test]
fn autoload_wasm_sandbox_validator_affects_verdicts() {
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(
        data_dir.join("sample.txt"),
        "wasm_ok=VAL-10001 wasm_fail=VAL-30001\n",
    )
    .expect("write sample");

    let sk = signing_key(43);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.wasm");
    let bundle = build_validator_bundle(
        &sk,
        "val.wasm",
        "wasm-wit",
        "wasm32-wasip2",
        "auto",
        "val_wasm.wasm",
        &fix.wasm_component_bytes,
    );
    install_and_enable_bundle(&store, &sk, &bundle, "val.wasm");

    let ws = Workspace::open_with_keystore(
        base_open_opts(&ws_dir),
        Box::new(InMemoryKeystoreBackend::new()),
    )
    .expect("open workspace with WASM validator");

    let outcome = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan")
    .wait()
    .expect("wait");

    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.report.findings_emitted, 1);
}

// ---------------------------------------------------------------------------
// 4. Fail-closed InvalidRegistrySignature on unsigned Validator (missing & bad .sig)
// ---------------------------------------------------------------------------

#[test]
fn fail_closed_invalid_registry_signature_on_unsigned_validator_by_default() {
    let fix = validator_fixtures();
    for write_bad_sig in [false, true] {
        let tmp = TempDir::new().expect("tempdir");
        let ws_dir = tmp.path().join("ws");
        let sk = signing_key(44);
        let store = setup_workspace_with_pack(&ws_dir, &sk, "val.unsigned");
        write_unsigned_validator_module_dir(
            &store,
            "val.unsigned",
            "auto",
            &fix.native_so_filename,
            &fix.native_so_bytes,
            write_bad_sig,
        );
        store
            .save_plugin_state(&PluginStateConfig {
                schema_version: 1,
                enabled: vec![String::from("val.unsigned")],
                ..PluginStateConfig::default()
            })
            .expect("save state");

        let err = Workspace::open_with_keystore(
            base_open_opts(&ws_dir),
            Box::new(InMemoryKeystoreBackend::new()),
        )
        .expect_err("unsigned validator must fail closed by default");
        assert!(
            matches!(err, AppError::Bundle(BundleError::InvalidRegistrySignature)),
            "expected InvalidRegistrySignature (write_bad_sig={write_bad_sig}), got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Unsigned NativeCAbi Validator with allow_unsigned_plugins_for_test = true
//    -> strictly OutOfProcessPool + warning, and IsolationPolicyViolation on InProcess
// ---------------------------------------------------------------------------

#[test]
fn unsigned_native_validator_test_opt_in_enforces_oop_and_rejects_in_process() {
    ensure_plugin_host_binary();
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(data_dir.join("sample.txt"), "ok=VAL-11111 bad=VAL-44444\n").expect("write");

    let sk = signing_key(45);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.unsigned.oop");
    write_unsigned_validator_module_dir(
        &store,
        "val.unsigned.oop",
        "auto",
        &fix.native_so_filename,
        &fix.native_so_bytes,
        false, // missing bundle-index.sig
    );
    store
        .save_plugin_state(&PluginStateConfig {
            schema_version: 1,
            enabled: vec![String::from("val.unsigned.oop")],
            ..PluginStateConfig::default()
        })
        .expect("save state");

    let mut opts = base_open_opts(&ws_dir);
    opts.allow_unsigned_plugins_for_test = true;
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("unsigned native validator must load in OOP with test opt-in");

    assert!(
        ws.plugin_warnings().iter().any(|w| matches!(
            w,
            PluginLoadWarning::UnsignedPluginSignatureCheckBypassedForTest { plugin_id }
                if plugin_id == "val.unsigned.oop"
        )),
        "expected UnsignedPluginSignatureCheckBypassedForTest warning, got: {:?}",
        ws.plugin_warnings()
    );

    let outcome = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan")
    .wait()
    .expect("wait");
    assert_eq!(outcome.report.findings_emitted, 1);

    // Untrusted + IsolationOverride::InProcess must fail fast with IsolationPolicyViolation.
    let mut iso_overrides = BTreeMap::new();
    iso_overrides.insert(
        String::from("val.unsigned.oop"),
        IsolationOverride::InProcess,
    );
    store
        .save_plugin_state(&PluginStateConfig {
            schema_version: 1,
            enabled: vec![String::from("val.unsigned.oop")],
            isolation_overrides: iso_overrides,
            ..PluginStateConfig::default()
        })
        .expect("save in-process override");

    let mut opts_inproc = base_open_opts(&ws_dir);
    opts_inproc.allow_unsigned_plugins_for_test = true;
    let err = Workspace::open_with_keystore(opts_inproc, Box::new(InMemoryKeystoreBackend::new()))
        .expect_err("Untrusted + InProcess must fail fast");
    assert!(
        matches!(
            err,
            AppError::Plugin(PluginError::IsolationPolicyViolation(_))
        ),
        "expected IsolationPolicyViolation, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 6. DisabledFaulted after 3 consecutive faults with fail-open UNVERIFIED_PLUGIN_ERROR
//    including Quiet and EmbeddedUdf profiles (no PoolExhausted)
// ---------------------------------------------------------------------------

#[test]
fn validator_trips_disabled_faulted_after_three_faults_in_quiet_and_embedded_udf() {
    let fix = validator_fixtures();
    for profile in [
        MemoryProfile::Quiet,
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: None,
        },
    ] {
        let tmp = TempDir::new().expect("tempdir");
        let ws_dir = tmp.path().join("ws");
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&data_dir).expect("mkdir data");
        // First a healthy file (must NOT hit PoolExhausted in Quiet/EmbeddedUdf),
        // then 4 faulting files to trip DisabledFaulted after 3 consecutive faults.
        fs::write(data_dir.join("00_ok.txt"), "VAL-10101\n").expect("write ok");
        for i in 1..=4 {
            fs::write(
                data_dir.join(format!("0{i}_fault.txt")),
                format!("VAL-9000{i}\n"),
            )
            .expect("write fault");
        }

        let sk = signing_key(46);
        let store = setup_workspace_with_pack(&ws_dir, &sk, "val.faulting");
        let bundle = build_validator_bundle(
            &sk,
            "val.faulting",
            "native-c-abi",
            current_native_target_triple(),
            "auto",
            &fix.faulting_so_filename,
            &fix.faulting_so_bytes,
        );
        install_and_enable_bundle(&store, &sk, &bundle, "val.faulting");

        let mut opts = base_open_opts(&ws_dir);
        opts.memory_profile_override = Some(profile);
        let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
            .expect("open workspace");

        let outcome = start_scan(
            &ws,
            ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
            StartScanOptions {
                memory_profile: Some(profile),
                io_threads: Some(1),
                cpu_threads: Some(1),
                ..StartScanOptions::default()
            },
        )
        .expect("start_scan")
        .wait()
        .expect("wait");

        assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
        // 1 normal PASS + 4 fail-open UNVERIFIED_PLUGIN_ERROR findings = 5 findings.
        assert_eq!(
            outcome.report.findings_emitted, 5,
            "profile={profile:?} should emit 1 pass + 4 fail-open findings"
        );

        let cv = ws.custom_validator().expect("validator present");
        let summary = cv
            .fault_summary("val.faulting")
            .expect("fault_summary for val.faulting");
        assert!(
            summary.disabled_faulted,
            "validator must be DisabledFaulted after 3 consecutive faults (profile={profile:?}): {summary:?}"
        );
        assert_eq!(summary.fault_count, 3);
        assert!(
            summary
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("panic:")),
            "expected panic error message, got {:?}",
            summary.last_error
        );

        // Verify stored findings carry FindingFlags::UNVERIFIED_PLUGIN_ERROR on faulted files.
        let scan_ulid = outcome.scan_ulid.expect("scan_ulid");
        let store_dir = ws.paths().scan_dir(&scan_ulid).expect("scan_dir");
        let scan_store = ads_store::ScanStore::open_readonly(&store_dir).expect("open store");
        let mut unverified_count = 0usize;
        let page = scan_store.query_objects(&ads_store::ObjectPageRequest {
            limit: 100,
            ..ads_store::ObjectPageRequest::default()
        });
        for obj in &page.rows {
            for f in scan_store
                .read_object_findings(obj.object_id)
                .expect("read object findings")
            {
                if f.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR) {
                    unverified_count += 1;
                }
            }
        }
        assert_eq!(
            unverified_count, 4,
            "all 4 faulted/post-fault findings must carry UNVERIFIED_PLUGIN_ERROR"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. CompositeCustomValidator: explicit > autoloaded, ValidatorShadowedByExplicit, fault_summary
// ---------------------------------------------------------------------------

struct SelectiveExplicitValidator {
    handled_id: &'static str,
    calls: AtomicUsize,
}

impl CustomValidator for SelectiveExplicitValidator {
    fn handles_plugin(&self, plugin_id: &str) -> bool {
        plugin_id == self.handled_id
    }

    fn validate_batch(
        &self,
        plugin_id: &str,
        _detector_key: &str,
        _candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        if plugin_id != self.handled_id {
            out_verdicts.fill(Verdict::Unknown);
            return;
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        // Always PASS (opposite of autoloaded native fixture which fails VAL-2*).
        out_verdicts.fill(Verdict::Pass);
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        (plugin_id == self.handled_id).then(|| PluginFaultSummary {
            plugin_id: plugin_id.to_owned(),
            fault_count: 7,
            disabled_faulted: false,
            last_error: Some(String::from("explicit-diagnostic")),
        })
    }
}

#[test]
fn composite_custom_validator_enforces_explicit_priority_warning_and_fault_summary() {
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");

    let sk = signing_key(47);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.shadowed");

    // Install two autoloaded validators: `val.shadowed` and `val.other`.
    let b1 = build_validator_bundle(
        &sk,
        "val.shadowed",
        "native-c-abi",
        current_native_target_triple(),
        "auto",
        &fix.native_so_filename,
        &fix.native_so_bytes,
    );
    let b2 = build_validator_bundle(
        &sk,
        "val.other",
        "native-c-abi",
        current_native_target_triple(),
        "auto",
        &fix.native_so_filename,
        &fix.native_so_bytes,
    );
    install_and_enable_bundle(&store, &sk, &b1, "val.shadowed");
    install_and_enable_bundle(&store, &sk, &b2, "val.other");

    let explicit = Arc::new(SelectiveExplicitValidator {
        handled_id: "val.shadowed",
        calls: AtomicUsize::new(0),
    });

    let mut opts = base_open_opts(&ws_dir);
    opts.custom_validator = Some(Arc::clone(&explicit) as Arc<dyn CustomValidator + Send + Sync>);

    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    assert!(
        ws.plugin_warnings().iter().any(|w| matches!(
            w,
            PluginLoadWarning::ValidatorShadowedByExplicit { plugin_id }
                if plugin_id == "val.shadowed"
        )),
        "expected ValidatorShadowedByExplicit for val.shadowed, got {:?}",
        ws.plugin_warnings()
    );
    assert!(
        !ws.plugin_warnings().iter().any(|w| matches!(
            w,
            PluginLoadWarning::ValidatorShadowedByExplicit { plugin_id }
                if plugin_id == "val.other"
        )),
        "val.other must not be marked shadowed"
    );

    // Only unshadowed autoloaded validators belong to active_validators fingerprint metadata.
    assert_eq!(ws.active_validators().len(), 1);
    assert_eq!(ws.active_validators()[0].plugin_id, "val.other");

    let cv = ws.custom_validator().expect("composite custom validator");
    assert!(cv.handles_plugin("val.shadowed"));
    assert!(cv.handles_plugin("val.other"));
    assert!(!cv.handles_plugin("val.unknown"));

    // `val.shadowed` routes to explicit (PASS on VAL-20000, whereas autoloaded would FAIL).
    let mut v_shadow = [Verdict::Unknown; 1];
    cv.validate_batch(
        "val.shadowed",
        "corp.val_token",
        &[b"VAL-20000"],
        &mut v_shadow,
    );
    assert_eq!(v_shadow, [Verdict::Pass]);
    assert_eq!(explicit.calls.load(Ordering::Relaxed), 1);

    // `fault_summary` routes to explicit for shadowed id and to autoloaded for unshadowed id.
    let explicit_summary = cv
        .fault_summary("val.shadowed")
        .expect("explicit fault summary");
    assert_eq!(explicit_summary.fault_count, 7);
    assert_eq!(
        explicit_summary.last_error.as_deref(),
        Some("explicit-diagnostic")
    );

    // `val.other` passes through to autoloaded native validator (PASS on VAL-1*, FAIL on VAL-2*).
    let mut v_other = [Verdict::Unknown; 2];
    cv.validate_batch(
        "val.other",
        "corp.val_token",
        &[b"VAL-10000", b"VAL-20000"],
        &mut v_other,
    );
    assert_eq!(v_other, [Verdict::Pass, Verdict::Fail]);
    let other_summary = cv
        .fault_summary("val.other")
        .expect("autoloaded fault summary");
    assert_eq!(other_summary.fault_count, 0);
}

// ---------------------------------------------------------------------------
// 8. disable_validators = true skips only autoloaded validators, preserving explicit
// ---------------------------------------------------------------------------

#[test]
fn disable_validators_skips_autoload_without_touching_explicit_validator() {
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");

    let sk = signing_key(48);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.disabled");
    let bundle = build_validator_bundle(
        &sk,
        "val.disabled",
        "native-c-abi",
        current_native_target_triple(),
        "auto",
        &fix.native_so_filename,
        &fix.native_so_bytes,
    );
    install_and_enable_bundle(&store, &sk, &bundle, "val.disabled");
    // Write intentionally invalid TOML into plugins/config/val.disabled.toml to prove
    // disable_validators performs an early continue before reading config.
    let cfg_dir = store.paths().plugins_module_config_dir();
    fs::create_dir_all(&cfg_dir).expect("mkdir plugins/config");
    fs::write(cfg_dir.join("val.disabled.toml"), "invalid = [toml").expect("write bad toml");

    let explicit = Arc::new(SelectiveExplicitValidator {
        handled_id: "val.explicit_only",
        calls: AtomicUsize::new(0),
    });

    let mut opts = base_open_opts(&ws_dir);
    opts.disable_validators = true;
    opts.custom_validator = Some(Arc::clone(&explicit) as Arc<dyn CustomValidator + Send + Sync>);

    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with disable_validators=true must skip autoloaded validator");

    assert_eq!(ws.active_validators(), []);
    let cv = ws
        .custom_validator()
        .expect("explicit custom_validator must be preserved");
    assert!(cv.handles_plugin("val.explicit_only"));
    assert!(!cv.handles_plugin("val.disabled"));
}

// ---------------------------------------------------------------------------
// 9. plan_fingerprint & resume_scan invalidation for active validators
// ---------------------------------------------------------------------------

#[test]
fn plan_fingerprint_and_resume_invalidation_for_active_validators() {
    let fix = validator_fixtures();
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(data_dir.join("a.txt"), "VAL-12345\n").expect("write file");

    let sk = signing_key(49);
    let store = setup_workspace_with_pack(&ws_dir, &sk, "val.fp");

    // Baseline: no autoloaded validators -> exact parity with compute_profile_plan_fingerprint.
    let ws_base = Workspace::open_with_keystore(
        base_open_opts(&ws_dir),
        Box::new(InMemoryKeystoreBackend::new()),
    )
    .expect("open baseline ws");
    assert_eq!(ws_base.active_validators(), []);
    let base_state = ws_base.plan_state();
    let expected_legacy_fp = compute_profile_plan_fingerprint(
        &base_state.plan,
        &base_state.plan_options,
        &base_state.profile,
    );
    assert_eq!(
        ws_base.plan_fingerprint(),
        expected_legacy_fp,
        "empty active_validators must produce 0 bytes change in plan_fingerprint preimage"
    );

    // Install and enable validator -> fingerprint changes.
    let bundle = build_validator_bundle(
        &sk,
        "val.fp",
        "native-c-abi",
        current_native_target_triple(),
        "auto",
        &fix.native_so_filename,
        &fix.native_so_bytes,
    );
    install_and_enable_bundle(&store, &sk, &bundle, "val.fp");

    let ws_enabled = Workspace::open_with_keystore(
        base_open_opts(&ws_dir),
        Box::new(InMemoryKeystoreBackend::new()),
    )
    .expect("open ws with enabled validator");
    let fp_enabled = ws_enabled.plan_fingerprint();
    assert_ne!(fp_enabled, expected_legacy_fp);

    // Run a scan and store its ULID, then try resuming after config change & disable_validators.
    let scan_outcome = start_scan(
        &ws_enabled,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan")
    .wait()
    .expect("wait");
    let scan_ulid = scan_outcome.scan_ulid.expect("scan_ulid");

    // Mutate validator config -> fingerprint changes and resume_scan rejects mismatch.
    store
        .save_plugin_config_raw("val.fp", "mode = \"strict\"\n")
        .expect("save updated plugin config");

    let ws_reconfigured = Workspace::open_with_keystore(
        base_open_opts(&ws_dir),
        Box::new(InMemoryKeystoreBackend::new()),
    )
    .expect("open ws with updated config");
    let fp_reconfigured = ws_reconfigured.plan_fingerprint();
    assert_ne!(fp_reconfigured, fp_enabled);
    assert_ne!(fp_reconfigured, expected_legacy_fp);

    let resume_err = resume_scan(&ws_reconfigured, &scan_ulid, ResumeScanOptions::default())
        .expect_err("resume_scan must fail when validator config changed");
    assert!(
        resume_err.to_string().contains("plan fingerprint changed"),
        "unexpected resume error: {resume_err}"
    );

    // disable_validators = true -> restores baseline fingerprint and also rejects resume of enabled scan.
    let mut disabled_opts = base_open_opts(&ws_dir);
    disabled_opts.disable_validators = true;
    let ws_disabled =
        Workspace::open_with_keystore(disabled_opts, Box::new(InMemoryKeystoreBackend::new()))
            .expect("open ws with disable_validators=true");
    assert_eq!(ws_disabled.plan_fingerprint(), expected_legacy_fp);

    let resume_disabled_err = resume_scan(&ws_disabled, &scan_ulid, ResumeScanOptions::default())
        .expect_err("resume_scan must fail when validator was disabled");
    assert!(
        resume_disabled_err
            .to_string()
            .contains("plan fingerprint changed"),
        "unexpected resume error: {resume_disabled_err}"
    );

    // Session-level `options.custom_validator = Some(...)` must exclude workspace active_validators
    // from the session plan_fingerprint in both `start_scan` and `resume_scan`.
    let session_override = Arc::new(SelectiveExplicitValidator {
        handled_id: "val.fp",
        calls: AtomicUsize::new(0),
    });
    let override_outcome = start_scan(
        &ws_enabled,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: Some(
                Arc::clone(&session_override) as Arc<dyn CustomValidator + Send + Sync>
            ),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan with session custom_validator override")
    .wait()
    .expect("wait override scan");
    let override_ulid = override_outcome.scan_ulid.expect("override scan_ulid");
    let override_meta = ads_store::ScanMeta::read(
        &ws_enabled
            .paths()
            .scan_dir(&override_ulid)
            .expect("override scan_dir"),
    )
    .expect("read override scan meta");
    assert_eq!(
        override_meta.plan_fingerprint, expected_legacy_fp,
        "session-level custom_validator override must omit workspace active_validators from plan_fingerprint"
    );
    // Resuming that override scan WITHOUT a session override fails (workspace fp includes val.fp),
    // while resuming WITH a session override matches the stored fingerprint.
    let resume_without_override =
        resume_scan(&ws_enabled, &override_ulid, ResumeScanOptions::default())
            .expect_err("resume without session override must mismatch fingerprint");
    assert!(
        resume_without_override
            .to_string()
            .contains("plan fingerprint changed"),
        "unexpected error: {resume_without_override}"
    );
    let resume_with_override_err = resume_scan(
        &ws_enabled,
        &override_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: Some(session_override as Arc<dyn CustomValidator + Send + Sync>),
            ..ResumeScanOptions::default()
        },
    )
    .expect_err(
        "completed scan passes fingerprint check and stops at Completed -> Resumed transition",
    );
    assert!(
        matches!(resume_with_override_err, AppError::Sink(_)),
        "expected Sink(InvalidStateTransition) after passing fingerprint check, got: {resume_with_override_err:?}"
    );
}

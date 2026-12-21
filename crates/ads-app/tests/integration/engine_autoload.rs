#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ads_app::{
    BackendEngineMeta, CandidateBackend, CandidateCompileWarning, CandidateProgram, CandidateRule,
    InMemoryKeystoreBackend, MemoryGovernor, MemoryProfile, PackDiscoveryOptions,
    PluginLoadWarning, PluginService, ScanOutputTarget, ScanSource, ScratchBudget,
    StartScanOptions, Workspace, WorkspaceMode, WorkspaceOpenOptions, WorkspaceStore, start_scan,
};
use ads_config::{IsolationOverride, PluginStateConfig, TrustConfig};
use ads_detect::{CandidateCompileOutput, DetectError};
use ads_mask::MaskConfig;
use ads_pack::{ADSPACK_MAGIC, RecognizerSpec, ScoringConfig, compute_pack_key_id};
use ads_plugin_runtime::current_native_target_triple;
use ads_store::ScanStore;
use ads_types::Normalizer;
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn compile_c_cdylib(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src_path = dir.join(format!("{name}.c"));
    let lib_name = if cfg!(target_os = "macos") {
        format!("lib{name}.dylib")
    } else if cfg!(target_os = "windows") {
        format!("{name}.dll")
    } else {
        format!("lib{name}.so")
    };
    let out_path = dir.join(lib_name);
    fs::write(&src_path, source).expect("write C source");

    let spec_c_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/c");
    let mut cmd = Command::new("cc");
    cmd.arg("-std=c11")
        .arg("-shared")
        .arg("-fPIC")
        .arg("-I")
        .arg(&spec_c_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path);
    let output = cmd.output().expect("invoke cc to build test cdylib");
    assert!(
        output.status.success(),
        "cc failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    out_path
}

fn build_signed_bundle(
    signing_key: &SigningKey,
    index_json: &[u8],
    artifacts: &[(&str, &[u8])],
) -> Vec<u8> {
    let sig = signing_key.sign(index_json);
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

fn build_engine_bundle(
    signing_key: &SigningKey,
    plugin_id: &str,
    version: &str,
    so_filename: &str,
    so_bytes: &[u8],
    isolation: &str,
    estimated_db_mib: Option<u32>,
) -> Vec<u8> {
    let target = current_native_target_triple();
    let est_line = estimated_db_mib
        .map(|m| format!("estimated_db_mib = {m}\n"))
        .unwrap_or_default();
    let manifest_str = format!(
        "id = \"{plugin_id}\"\n\
         version = \"{version}\"\n\
         kind = \"engine\"\n\
         abi = \"native-c-abi\"\n\
         license = \"Apache-2.0\"\n\
         requires_core = \">=0.1.0\"\n\
         capabilities = [\"vectorscan\"]\n\
         isolation = \"{isolation}\"\n\
         \n\
         [engine]\n\
         dialect = \"vectorscan\"\n\
         {est_line}"
    );
    let manifest_bytes = manifest_str.as_bytes();
    let manifest_artifact = format!("{plugin_id}.manifest.toml");

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": plugin_id,
                "version": version,
                "kind": "engine",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": so_filename,
                "sha256_hex": sha256_hex(so_bytes),
                "size_bytes": so_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": manifest_artifact,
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
        signing_key,
        &index_bytes,
        &[
            (so_filename, so_bytes),
            (manifest_artifact.as_str(), manifest_bytes),
        ],
    )
}

fn build_signed_token_pack(signing_key: &SigningKey, out_path: &Path) {
    let scoring = ScoringConfig {
        prior: -1.0,
        report_threshold: 0.7,
        pattern_llr: 3.0,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 16,
        right_ctx: 16,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    };
    let dets = [cbor!({
        "key" => "sec.api_token",
        "version" => "1.0.0",
        "severity" => "critical",
        "category" => "secret",
        "jurisdiction" => "global",
        "pattern" => r"TOK-[A-Z0-9]{8}",
        "capabilities_required" => [],
        "boundary" => { "left" => "WordAscii", "right" => "WordAscii" },
        "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
        "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
    })
    .unwrap()];
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "test.tokens",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => dets,
        "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
        "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
    })
    .unwrap();
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
    let vk = signing_key.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
    let mut sign_input = Vec::with_capacity(header.len() + compressed.len());
    sign_input.extend_from_slice(&header);
    sign_input.extend_from_slice(&compressed);
    let sig = signing_key.sign(&sign_input);
    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&compressed);
    fs::write(out_path, out).expect("write signed pack");
}

/// Minimal valid v1.3 native engine plugin matching `TOK-[A-Z0-9]{8}` for rule 0.
const ENGINE_V1_3_OK_C: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static ads_status_t eng_init(const ads_host_api_v1_t* host, const uint8_t* cfg, size_t len, void** out_state) {
    (void)host; (void)cfg; (void)len;
    *out_state = (void*)1;
    return ADS_OK;
}
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) {
    (void)st; (void)h; (void)j; (void)l;
    *o = (void*)1;
    return ADS_OK;
}
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) {
    (void)st; (void)p;
    *o = (void*)1;
    return ADS_OK;
}
static void eng_destroy_scratch(void* st, void* s) { (void)st; (void)s; }
static int is_alnum_upper(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}
static ads_status_t eng_scan(void* st, const void* p, void* s, const uint8_t* d, size_t l, ads_engine_match_v1_t* o, size_t c, size_t* n) {
    (void)st; (void)p; (void)s;
    size_t count = 0;
    if (d && l >= 12) {
        for (size_t i = 0; i + 12 <= l; ++i) {
            if (d[i] == 'T' && d[i+1] == 'O' && d[i+2] == 'K' && d[i+3] == '-') {
                int ok = 1;
                for (size_t k = 4; k < 12; ++k) {
                    if (!is_alnum_upper(d[i + k])) { ok = 0; break; }
                }
                if (ok) {
                    if (count < c) {
                        o[count].rule_index = 0;
                        o[count].start = i;
                        o[count].end = i + 12;
                        o[count].match_flags = 0;
                        o[count].reserved[0] = 0;
                        o[count].reserved[1] = 0;
                        o[count].reserved[2] = 0;
                    }
                    count++;
                }
            }
        }
    }
    *n = count;
    if (count > c) return ADS_ERR_BUFFER_TOO_SMALL;
    return ADS_OK;
}
static ads_status_t eng_probe(void* st) { (void)st; return ADS_OK; }
static ads_status_t eng_info(void* st, const void* p, ads_engine_program_info_v1_t* info, uint8_t* statuses, size_t cap, size_t* out_count) {
    (void)st; (void)p;
    info->database_bytes = 2048;
    info->scratch_bytes = 256;
    info->compiled_rule_count = 1;
    info->som_rule_count = 1;
    info->end_only_rule_count = 0;
    info->rejected_rule_count = 0;
    *out_count = 1;
    if (cap < 1) return ADS_ERR_BUFFER_TOO_SMALL;
    statuses[0] = ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST;
    return ADS_OK;
}

static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    .compile_rules = eng_compile,
    .destroy_program = eng_destroy_prog,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan,
    .probe_platform = eng_probe,
    .get_program_info = eng_info,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_3;
    out_desc->id_utf8 = "ads-engine-vectorscan";
    out_desc->version_utf8 = "1.3.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

/// Pre-v1.3 native engine plugin (ops `struct_size` == `ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE`).
const ENGINE_PRE_V1_3_C: &str = r#"
#include "ads_plugin.h"
static ads_status_t eng_init(const ads_host_api_v1_t* h, const uint8_t* c, size_t l, void** o) { (void)h; (void)c; (void)l; *o = NULL; return ADS_OK; }
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) { (void)st; (void)h; (void)j; (void)l; *o = (void*)1; return ADS_OK; }
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) { (void)st; (void)p; *o = (void*)1; return ADS_OK; }
static void eng_destroy_scratch(void* st, void* s) { (void)st; (void)s; }
static ads_status_t eng_scan(void* st, const void* p, void* s, const uint8_t* d, size_t l, ads_engine_match_v1_t* o, size_t c, size_t* n) { (void)st; (void)p; (void)s; (void)d; (void)l; (void)o; (void)c; *n = 0; return ADS_OK; }
static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
    .compile_rules = eng_compile,
    .destroy_program = eng_destroy_prog,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan,
    .probe_platform = NULL,
    .get_program_info = NULL,
};
ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "ads-engine-old";
    out_desc->version_utf8 = "1.1.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

/// v1.3 native engine plugin whose `probe_platform()` returns `ADS_ERR_UNSUPPORTED` (15).
const ENGINE_UNSUPPORTED_PLATFORM_C: &str = r#"
#include "ads_plugin.h"
static ads_status_t eng_init(const ads_host_api_v1_t* h, const uint8_t* c, size_t l, void** o) { (void)h; (void)c; (void)l; *o = NULL; return ADS_OK; }
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) { (void)st; (void)h; (void)j; (void)l; *o = (void*)1; return ADS_OK; }
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) { (void)st; (void)p; *o = (void*)1; return ADS_OK; }
static void eng_destroy_scratch(void* st, void* s) { (void)st; (void)s; }
static ads_status_t eng_scan(void* st, const void* p, void* s, const uint8_t* d, size_t l, ads_engine_match_v1_t* o, size_t c, size_t* n) { (void)st; (void)p; (void)s; (void)d; (void)l; (void)o; (void)c; *n = 0; return ADS_OK; }
static ads_status_t eng_probe(void* st) { (void)st; return ADS_ERR_UNSUPPORTED; }
static ads_status_t eng_info(void* st, const void* p, ads_engine_program_info_v1_t* i, uint8_t* s, size_t c, size_t* n) { (void)st; (void)p; (void)i; (void)s; (void)c; *n = 0; return ADS_OK; }
static const ads_engine_ops_v1_t ENG_OPS = {
    .struct_size = ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
    .compile_rules = eng_compile,
    .destroy_program = eng_destroy_prog,
    .new_scratch = eng_new_scratch,
    .destroy_scratch = eng_destroy_scratch,
    .scan_window = eng_scan,
    .probe_platform = eng_probe,
    .get_program_info = eng_info,
};
ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ENGINE;
    out_desc->flags = ADS_ABI_MINOR_V1_3;
    out_desc->id_utf8 = "ads-engine-nosse";
    out_desc->version_utf8 = "1.3.0";
    out_desc->init = eng_init;
    out_desc->shutdown = eng_shutdown;
    out_desc->ops = &ENG_OPS;
    return ADS_OK;
}
"#;

#[test]
fn engine_autoload_active_metas_scan_meta_disable_engines_and_fingerprint_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());

    let pack_path = ws_root.join("packs/tokens.adspack");
    build_signed_token_pack(&sk, &pack_path);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![pk_hex.clone()],
        })
        .expect("save trust");

    let so_path = compile_c_cdylib(tmp.path(), "ads_engine_ok", ENGINE_V1_3_OK_C);
    let so_bytes = fs::read(&so_path).expect("read so");
    let so_name = so_path.file_name().unwrap().to_str().unwrap();
    let bundle_bytes = build_engine_bundle(
        &sk,
        "ads-engine-vectorscan",
        "1.3.0",
        so_name,
        &so_bytes,
        "auto",
        Some(4),
    );
    let bundle_path = tmp.path().join("engine_ok.adsbundle");
    fs::write(&bundle_path, bundle_bytes).expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install engine bundle");
    svc.enable("ads-engine-vectorscan").expect("enable engine");

    let gov_balanced = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        512 * 1024 * 1024,
        None,
        2,
    ));

    // 1. Open workspace with engine autoload enabled
    let ws_with_engine = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(MemoryProfile::Balanced),
        governor_override: Some(Arc::clone(&gov_balanced)),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open workspace with engine");

    assert_eq!(ws_with_engine.plugin_warnings(), Vec::new());
    assert_eq!(ws_with_engine.candidate_backends().len(), 1);
    let metas = ws_with_engine.active_engine_metas();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].plugin_id, "ads-engine-vectorscan");
    assert_eq!(metas[0].version, "1.3.0");
    assert_eq!(metas[0].backend_id, "vectorscan");
    assert_eq!(metas[0].rules_claimed, 1);
    assert_eq!(metas[0].som_rules, 1);
    assert_eq!(metas[0].end_only_rules, 0);
    assert_eq!(metas[0].fallback_rules, 0);

    // Check plan_diagnostics with default and small scratch budget
    let diag_default = ws_with_engine.plan_diagnostics(None);
    assert_eq!(diag_default.active_backends.len(), 1);
    assert_eq!(diag_default.active_backends[0].backend_id, "vectorscan");
    assert!(!diag_default.active_backends[0].compact_fallback_active);

    let diag_small = ws_with_engine.plan_diagnostics(Some(ScratchBudget::new(4096).unwrap()));
    assert_eq!(diag_small.active_backends.len(), 1);
    assert!(diag_small.active_backends[0].compact_fallback_active);

    // Start a scan and confirm ScanMeta.active_engines is populated
    let target_dir = tmp.path().join("corpus");
    fs::create_dir_all(&target_dir).expect("mkdir corpus");
    fs::write(target_dir.join("a.txt"), "secret TOK-A1B2C3D4 here\n").expect("write doc");

    let outcome_engine = start_scan(
        &ws_with_engine,
        ScanSource::fs_paths(vec![target_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start scan with engine")
    .wait()
    .expect("wait scan with engine");
    assert_eq!(outcome_engine.summary.total_occurrences, 1);
    let scan_dir = outcome_engine.scan_dir.expect("scan_dir");
    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.meta().active_engines, metas);

    // 2. Open workspace with disable_engines: true (even with an explicit candidate_backend!)
    let ws_no_engines = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        disable_engines: true,
        candidate_backends: ws_with_engine.candidate_backends().to_vec(),
        memory_profile_override: Some(MemoryProfile::Balanced),
        governor_override: Some(Arc::clone(&gov_balanced)),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open workspace with disable_engines");

    assert!(ws_no_engines.candidate_backends().is_empty());
    assert_eq!(ws_no_engines.active_engine_metas(), Vec::new());
    assert_eq!(ws_no_engines.plugin_warnings(), Vec::new());
    // plan_fingerprint MUST be bit-for-bit identical!
    assert_eq!(
        ws_with_engine.plan_fingerprint(),
        ws_no_engines.plan_fingerprint()
    );

    let outcome_rust = start_scan(
        &ws_no_engines,
        ScanSource::fs_paths(vec![target_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start scan without engines")
    .wait()
    .expect("wait scan without engines");
    assert_eq!(
        outcome_rust.summary.total_occurrences,
        outcome_engine.summary.total_occurrences
    );
    let ro_rust = ScanStore::open_readonly(outcome_rust.scan_dir.unwrap()).expect("open_readonly");
    assert_eq!(ro_rust.meta().active_engines, Vec::new());
}

#[test]
fn engine_autoload_emits_typed_warnings_for_isolation_old_abi_platform_and_memory_budget() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let pack_path = ws_root.join("packs/tokens.adspack");
    build_signed_token_pack(&sk, &pack_path);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![pk_hex.clone()],
        })
        .expect("save trust");

    let svc = PluginService::new(&store);

    // 1. Out-of-process isolation engine
    let ok_so = compile_c_cdylib(tmp.path(), "ads_engine_iso", ENGINE_V1_3_OK_C);
    let ok_bytes = fs::read(&ok_so).expect("read ok so");
    let ok_name = ok_so.file_name().unwrap().to_str().unwrap();
    let iso_bundle = tmp.path().join("iso.adsbundle");
    fs::write(
        &iso_bundle,
        build_engine_bundle(
            &sk,
            "ads-engine-oop",
            "1.3.0",
            ok_name,
            &ok_bytes,
            "out-of-process",
            Some(4),
        ),
    )
    .unwrap();
    svc.install_bundle(&iso_bundle, std::slice::from_ref(&pk_hex), true)
        .unwrap();
    svc.enable("ads-engine-oop").unwrap();

    // 2. Pre-v1.3 engine
    let old_so = compile_c_cdylib(tmp.path(), "ads_engine_old", ENGINE_PRE_V1_3_C);
    let old_bytes = fs::read(&old_so).expect("read old so");
    let old_name = old_so.file_name().unwrap().to_str().unwrap();
    let old_bundle = tmp.path().join("old.adsbundle");
    fs::write(
        &old_bundle,
        build_engine_bundle(
            &sk,
            "ads-engine-old",
            "1.1.0",
            old_name,
            &old_bytes,
            "auto",
            Some(4),
        ),
    )
    .unwrap();
    svc.install_bundle(&old_bundle, std::slice::from_ref(&pk_hex), false)
        .unwrap();
    svc.enable("ads-engine-old").unwrap();

    // 3. Unsupported platform engine
    let nosse_so = compile_c_cdylib(
        tmp.path(),
        "ads_engine_nosse",
        ENGINE_UNSUPPORTED_PLATFORM_C,
    );
    let nosse_bytes = fs::read(&nosse_so).expect("read nosse so");
    let nosse_name = nosse_so.file_name().unwrap().to_str().unwrap();
    let nosse_bundle = tmp.path().join("nosse.adsbundle");
    fs::write(
        &nosse_bundle,
        build_engine_bundle(
            &sk,
            "ads-engine-nosse",
            "1.3.0",
            nosse_name,
            &nosse_bytes,
            "auto",
            Some(4),
        ),
    )
    .unwrap();
    svc.install_bundle(&nosse_bundle, std::slice::from_ref(&pk_hex), false)
        .unwrap();
    svc.enable("ads-engine-nosse").unwrap();

    // Open with Balanced budget -> all 3 skipped with distinct typed warnings, Workspace::open succeeds!
    let gov_balanced = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        512 * 1024 * 1024,
        None,
        2,
    ));
    let ws = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(MemoryProfile::Balanced),
        governor_override: Some(gov_balanced),
        ..WorkspaceOpenOptions::default()
    })
    .expect("workspace open must fail closed to rust without error");

    assert!(ws.candidate_backends().is_empty());
    let warnings = ws.plugin_warnings();
    assert!(
        warnings.contains(&PluginLoadWarning::UnsupportedEngineIsolation {
            plugin_id: String::from("ads-engine-oop"),
        }),
        "expected UnsupportedEngineIsolation, got {warnings:?}"
    );
    assert!(
        warnings.contains(&PluginLoadWarning::EngineAbiTooOld {
            plugin_id: String::from("ads-engine-old"),
        }),
        "expected EngineAbiTooOld, got {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            PluginLoadWarning::EnginePlatformUnsupported { plugin_id, .. }
            if plugin_id == "ads-engine-nosse"
        )),
        "expected EnginePlatformUnsupported, got {warnings:?}"
    );

    // 4. EmbeddedUdf budget (<= 16 MiB => budget_mib <= 2 < 4) -> EngineSkippedMemoryBudget
    let ok_bundle = tmp.path().join("ok_budget.adsbundle");
    fs::write(
        &ok_bundle,
        build_engine_bundle(
            &sk,
            "ads-engine-vectorscan",
            "1.3.0",
            ok_name,
            &ok_bytes,
            "auto",
            None, // default 4 MiB
        ),
    )
    .unwrap();
    svc.install_bundle(&ok_bundle, std::slice::from_ref(&pk_hex), false)
        .unwrap();
    store
        .save_plugin_state(&PluginStateConfig {
            enabled: vec![String::from("ads-engine-vectorscan")],
            isolation_overrides: BTreeMap::new(),
            ..PluginStateConfig::default()
        })
        .unwrap();

    let udf_profile = MemoryProfile::EmbeddedUdf {
        explicit_budget_bytes: None,
    };
    let gov_udf = Arc::new(MemoryGovernor::new(udf_profile, 16 * 1024 * 1024, None, 1));
    let expected_budget_mib = (gov_udf.plan().total_budget_bytes / (1024 * 1024)) / 8;
    assert!(expected_budget_mib <= 2);

    let ws_udf = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(udf_profile),
        governor_override: Some(gov_udf),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open with EmbeddedUdf");
    assert!(ws_udf.candidate_backends().is_empty());
    assert!(
        ws_udf
            .plugin_warnings()
            .contains(&PluginLoadWarning::EngineSkippedMemoryBudget {
                plugin_id: String::from("ads-engine-vectorscan"),
                estimated_db_mib: 4,
                budget_mib: expected_budget_mib,
            })
    );

    // 5. isolation_overrides = OutOfProcess on an otherwise "auto" engine -> UnsupportedEngineIsolation
    let mut iso_overrides = BTreeMap::new();
    iso_overrides.insert(
        String::from("ads-engine-vectorscan"),
        IsolationOverride::OutOfProcess,
    );
    store
        .save_plugin_state(&PluginStateConfig {
            enabled: vec![String::from("ads-engine-vectorscan")],
            isolation_overrides: iso_overrides,
            ..PluginStateConfig::default()
        })
        .unwrap();
    let ws_override_oop = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable { root: ws_root },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        memory_profile_override: Some(MemoryProfile::Balanced),
        governor_override: Some(Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            512 * 1024 * 1024,
            None,
            2,
        ))),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open with isolation_overrides oop");
    assert!(ws_override_oop.candidate_backends().is_empty());
    assert!(ws_override_oop.plugin_warnings().contains(
        &PluginLoadWarning::UnsupportedEngineIsolation {
            plugin_id: String::from("ads-engine-vectorscan"),
        }
    ));
}

struct PostCompileWarningBackend {
    emit_budget_warning: Arc<AtomicBool>,
}

impl CandidateBackend for PostCompileWarningBackend {
    fn backend_id(&self) -> &'static str {
        "vectorscan"
    }

    fn supported_capabilities(&self) -> &[&str] {
        &["vectorscan"]
    }

    fn engine_meta(&self) -> Option<BackendEngineMeta> {
        Some(BackendEngineMeta {
            plugin_id: String::from("ads-engine-mock-budget"),
            version: String::from("1.3.0"),
        })
    }

    fn claim_rule(&self, _rule: CandidateRule<'_>) -> bool {
        true
    }

    fn compile(
        &self,
        _rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        unreachable!("compile_with_fallback is used")
    }

    fn compile_with_fallback(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<CandidateCompileOutput, DetectError> {
        if self.emit_budget_warning.load(Ordering::Acquire) {
            // 4.77 MiB (5_001_707 bytes) vs 4.75 MiB (4_980_736 bytes) -> div_ceil = 5 MiB, budget = 4 MiB
            Ok(CandidateCompileOutput {
                program: None,
                rejected_indices: (0..rules.len()).collect(),
                warnings: vec![CandidateCompileWarning::EngineSkippedMemoryBudget {
                    backend_id: String::from("vectorscan"),
                    plugin_id: String::from("ads-engine-mock-budget"),
                    version: String::from("1.3.0"),
                    database_bytes: 5_001_707,
                    budget_bytes: 4_980_736,
                }],
            })
        } else {
            Ok(CandidateCompileOutput {
                program: None,
                rejected_indices: (0..rules.len()).collect(),
                warnings: vec![CandidateCompileWarning::EngineProgramInfoUnsupported {
                    backend_id: String::from("vectorscan"),
                    plugin_id: String::from("ads-engine-mock-budget"),
                    version: String::from("1.3.0"),
                }],
            })
        }
    }
}

#[test]
fn post_compile_engine_warnings_surface_after_reload_with_div_ceil_rounding() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let pack_path = ws_root.join("packs/tokens.adspack");
    build_signed_token_pack(&sk, &pack_path);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![pk_hex],
        })
        .expect("save trust");

    let emit_budget = Arc::new(AtomicBool::new(false));
    let backend: Arc<dyn CandidateBackend> = Arc::new(PostCompileWarningBackend {
        emit_budget_warning: Arc::clone(&emit_budget),
    });

    let ws = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable { root: ws_root },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        candidate_backends: vec![backend],
        pack_discovery: PackDiscoveryOptions::default(),
        ..WorkspaceOpenOptions::default()
    })
    .expect("open workspace");

    // Initially emits EngineProgramInfoUnsupported -> PluginLoadWarning::EngineAbiTooOld
    assert_eq!(
        ws.plugin_warnings(),
        vec![PluginLoadWarning::EngineAbiTooOld {
            plugin_id: String::from("ads-engine-mock-budget"),
        }]
    );

    // Flip flag and reload_packs() -> post-compile EngineSkippedMemoryBudget with div_ceil(1 MiB) = 5 > 4
    emit_budget.store(true, Ordering::Release);
    ws.reload_packs().expect("reload_packs");
    let warnings = ws.plugin_warnings();
    assert_eq!(
        warnings,
        vec![PluginLoadWarning::EngineSkippedMemoryBudget {
            plugin_id: String::from("ads-engine-mock-budget"),
            estimated_db_mib: 5,
            budget_mib: 4,
        }]
    );
    assert!(
        warnings[0]
            .to_string()
            .contains("5 MiB exceeds engine memory budget 4 MiB"),
        "unexpected display: {}",
        warnings[0]
    );
}

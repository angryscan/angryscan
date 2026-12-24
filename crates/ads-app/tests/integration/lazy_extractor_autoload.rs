#![allow(clippy::too_many_lines)]

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use ads_app::{
    InMemoryKeystoreBackend, PluginService, Workspace, WorkspaceMode, WorkspaceOpenOptions,
};
use ads_config::WorkspaceStore;
use ads_extract::{
    ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractRouteOutcome, ExtractSink,
    ProbeInfo, ProbeMatch,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin_runtime::current_native_target_triple;
use ads_sink::ErrorKind;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn compile_c_extractor_cdylib(dir: &Path, name: &str) -> (String, Vec<u8>) {
    let src_path = dir.join(format!("{name}.c"));
    fs::write(&src_path, MINIMAL_OCR_EXTRACTOR_C).expect("write c extractor fixture");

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
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-shared")
        .arg("-fPIC")
        .arg("-I")
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .expect("invoke cc");
    assert!(
        output.status.success(),
        "cc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = fs::read(&out_path).expect("read compiled extractor");
    (filename, bytes)
}

const MINIMAL_OCR_EXTRACTOR_C: &str = r#"
#include "ads_plugin.h"
#include <stdlib.h>
#include <string.h>

static ads_status_t ext_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host; (void)cfg_json; (void)cfg_len;
    *out_state = (void*)1;
    return ADS_OK;
}

static void ext_shutdown(void* state) { (void)state; }

static ads_status_t ext_get_caps(void* state, ads_extractor_capabilities_v1_2_t* out_caps) {
    (void)state;
    if (!out_caps) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->struct_size = ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE;
    out_caps->supports_reveal_resolve = 1;
    out_caps->format_name_utf8 = "ocr";
    out_caps->format_name_len = 3;
    out_caps->supported_formats_utf8 = "ocr;png;pdf";
    out_caps->supported_formats_len = 11;
    return ADS_OK;
}

static ads_status_t ext_probe(
    void* state,
    const ads_probe_info_v1_t* info,
    ads_extractor_tier_score_v1_t* out_score
) {
    (void)state;
    if (!info || !out_score) return ADS_ERR_INVALID_ARGUMENT;
    memset(out_score, 0, sizeof(*out_score));
    out_score->tier = 150;
    out_score->priority = 200;
    if (info->head.len >= 8 && memcmp(info->head.ptr, "\x89PNG\r\n\x1a\n", 8) == 0) {
        out_score->supported = 1;
        out_score->probe_match = ADS_PROBE_MATCH_MAGIC;
        out_score->confidence = 100;
    }
    return ADS_OK;
}

static ads_status_t ext_extract_v1(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extractor_sink_v1_t* sink
) {
    (void)state; (void)host; (void)source;
    const char* txt = "ocr-v1";
    return sink->emit_chunk(sink->sink_ctx, (const uint8_t*)txt, strlen(txt), 0, 1, "utf-8", 5);
}

static ads_status_t ext_extract_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_extract_context_v1_2_t* ctx,
    const ads_extractor_sink_v1_t* sink,
    ads_extract_outcome_v1_2_t* out_outcome
) {
    (void)state; (void)host; (void)source; (void)ctx;
    memset(out_outcome, 0, sizeof(*out_outcome));
    out_outcome->struct_size = ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE;
    const char* txt = "ocr-extracted-text";
    ads_status_t rc = sink->emit_chunk_v2(
        sink->sink_ctx, (const uint8_t*)txt, strlen(txt), 0, 1, "utf-8", 5, NULL);
    if (rc != ADS_OK) return rc;
    out_outcome->kind = ADS_EXTRACT_OUTCOME_COMPLETED;
    return ADS_OK;
}

static ads_status_t ext_resolve_locator_text(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_extractor_source_v1_t* source,
    const ads_locator_segment_v1_2_t* segments,
    size_t segment_count,
    ads_mutable_slice_v1_t* out_json_buf
) {
    (void)state; (void)host; (void)source; (void)segments; (void)segment_count;
    const char* json = "{\"text\":\"ocr-resolved\",\"format\":\"ocr\"}";
    size_t n = strlen(json);
    out_json_buf->len = n;
    if (out_json_buf->cap < n) return ADS_ERR_BUFFER_TOO_SMALL;
    memcpy(out_json_buf->ptr, json, n);
    return ADS_OK;
}

static const ads_extractor_ops_v1_t EXT_OPS = {
    .struct_size = ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
    .probe = ext_probe,
    .extract_stream = ext_extract_v1,
    .get_capabilities = ext_get_caps,
    .extract_stream_v2 = ext_extract_v2,
    .resolve_locator_text = ext_resolve_locator_text,
    .resolve_archive_entry = NULL,
};

ads_status_t ads_plugin_entry_v1(
    const ads_host_api_v1_t* host,
    ads_plugin_descriptor_v1_t* out_desc
) {
    (void)host;
    if (!out_desc) return ADS_ERR_INVALID_ARGUMENT;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_EXTRACTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_2;
    out_desc->id_utf8 = "ads-extractor-ocr";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = ext_init;
    out_desc->shutdown = ext_shutdown;
    out_desc->ops = &EXT_OPS;
    return ADS_OK;
}
"#;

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

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<String>,
}

impl ExtractSink for CapturingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        if let ExtractEvent::TextChunk { text, .. } = event {
            self.chunks.push(text.into_owned());
        }
        Ok(())
    }
}

#[test]
fn lazy_ocr_extractor_autoload_defers_4mib_companion_and_trips_shared_supervisor_on_tamper() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init dirs");

    let (lib_name, lib_bytes) = compile_c_extractor_cdylib(tmp.path(), "ads_extractor_ocr_lazy");
    let big_companion = vec![0x5Au8; 4 * 1024 * 1024 + 64 * 1024];
    let manifest_toml = br#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:ocr"]
isolation = "out-of-process"
description = "Lazy OCR extractor"

[extractor]
format_name = "ocr"
additional_formats = ["png", "pdf"]
extensions = ["png", "jpg", "pdf"]
mime_types = ["image/png", "application/pdf"]
priority = 200
supports_ocr = true
lazy_init = true
supports_reveal_resolve = true
max_oop_workers = 1
frame_deadline_ms = 15000
init_deadline_ms = 20000
"#;

    let target = current_native_target_triple();
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-extractor-ocr",
            "version": "1.0.0",
            "kind": "extractor",
            "abi": "native-c-abi",
            "target_triple": target,
            "filename": lib_name,
            "sha256_hex": sha256_hex(&lib_bytes),
            "size_bytes": lib_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "ocr_weights.bin",
                    "sha256_hex": sha256_hex(&big_companion),
                    "size_bytes": big_companion.len()
                },
                {
                    "filename": "ocr.manifest.toml",
                    "sha256_hex": sha256_hex(manifest_toml),
                    "size_bytes": manifest_toml.len(),
                    "install_relpath": "manifest.toml"
                }
            ]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let bundle_bytes = build_signed_bundle(
        &signing_key,
        &index_bytes,
        &[
            (&lib_name, &lib_bytes),
            ("ocr_weights.bin", &big_companion),
            ("ocr.manifest.toml", manifest_toml),
        ],
    );
    let bundle_path = tmp.path().join("ocr.adsbundle");
    fs::write(&bundle_path, &bundle_bytes).expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pubkey_hex), true)
        .expect("install ocr bundle");
    svc.enable("ads-extractor-ocr").expect("enable ocr");

    // Tamper the >4 MiB companion BEFORE Workspace::open!
    // Workspace::open MUST succeed without hashing the >4 MiB companion or spawning ads-plugin-host.
    let companion_path = store
        .paths()
        .plugins_modules_dir()
        .join("ads-extractor-ocr")
        .join("ocr_weights.bin");
    let mut tampered = big_companion;
    tampered[0] ^= 0xFF;
    fs::write(&companion_path, &tampered).expect("tamper >4MiB companion");

    let ws = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        ..WorkspaceOpenOptions::default()
    })
    .expect("Workspace::open must defer >4MiB companion verification and worker spawn");

    let reg = ws.extractor_registry().expect("extractor_registry present");
    let observer = ws.attempt_observer().expect("attempt_observer present");
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body";
    let png_probe = ProbeInfo::new(png_bytes).with_file_name("scan.png");
    let ocr_candidate = reg
        .route_candidates(&png_probe)
        .into_iter()
        .find(|c| c.capabilities.id == "ads-extractor-ocr")
        .expect("ads-extractor-ocr registered and matches PNG magic");
    assert!(ocr_candidate.capabilities.supports_ocr);
    assert_eq!(ocr_candidate.probe_match, ProbeMatch::Magic);
    let ocr_ext = Arc::clone(ocr_candidate.extractor());

    // Locator delegate must also be registered.
    let delegate = ws
        .locator_delegates()
        .iter()
        .find(|d| d.delegate_name() == "ads-extractor-ocr")
        .expect("ocr locator delegate registered");
    assert_eq!(delegate.delegate_name(), "ads-extractor-ocr");

    // Non-matching files (.txt, HTML containing "%PDF-1.4", fake .png) MUST NOT trigger OCR plugin!
    let gov = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let ctx = ExtractContext::new(gov);

    for (name, bytes, expected_id) in [
        ("notes.txt", b"hello plain text".as_slice(), "builtin.text"),
        (
            "page.html",
            b"<html><body>%PDF-1.4</body></html>".as_slice(),
            "builtin.html",
        ),
        (
            "fake.png",
            b"not a real png just text".as_slice(),
            "builtin.text",
        ),
    ] {
        let probe = ProbeInfo::new(bytes).with_file_name(name);
        assert_eq!(
            ocr_ext.probe(&probe),
            ProbeMatch::None,
            "OCR must not match {name}"
        );
        let mut sink = CapturingSink::default();
        let out = reg
            .extract_with_escalation_observed(
                &probe,
                &mut ExtractInput::from_slice(bytes),
                &ctx,
                &mut sink,
                observer.as_ref(),
            )
            .expect("non-OCR file routes cleanly");
        assert!(
            matches!(&out, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == expected_id),
            "expected {expected_id} for {name}, got {out:?}"
        );
    }

    // Scanning a real PNG triggers lazy verification -> fails with Aborted(PluginError) on tampered companion,
    // and trips the shared PluginSupervisor into DisabledFaulted after EXACTLY 3 attempts (no double-counting!).
    for attempt in 1..=3 {
        assert!(
            observer.before_attempt(&ocr_ext.capabilities()),
            "supervisor must still be Active before attempt {attempt}"
        );
        let mut sink = CapturingSink::default();
        let err = reg
            .extract_with_escalation_observed(
                &png_probe,
                &mut ExtractInput::from_slice(png_bytes),
                &ctx,
                &mut sink,
                observer.as_ref(),
            )
            .expect_err("tampered companion must fail PNG extraction");
        assert_eq!(err, ExtractError::Aborted(ErrorKind::PluginError));
    }

    // Shared supervisor must now be DisabledFaulted -> observer.before_attempt returns false
    // and subsequent routing bypasses the disabled extractor cleanly.
    assert!(
        !observer.before_attempt(&ocr_ext.capabilities()),
        "shared supervisor must be DisabledFaulted after tampered companion failures"
    );
    let mut sink = CapturingSink::default();
    let bypassed = reg
        .extract_with_escalation_observed(
            &png_probe,
            &mut ExtractInput::from_slice(png_bytes),
            &ctx,
            &mut sink,
            observer.as_ref(),
        )
        .expect("bypassed disabled extractor returns EscalationUnavailable");
    assert!(
        matches!(
            bypassed,
            ExtractRouteOutcome::Skipped(ads_sink::SkipReason::EscalationUnavailable { ref reason, .. })
                if reason == "all_extractors_disabled"
        ),
        "expected EscalationUnavailable(all_extractors_disabled), got {bypassed:?}"
    );

    // Even in DisabledFaulted, unnamed "attachment.bin" with PNG magic preserves ProbeMatch::Magic!
    assert_eq!(
        ocr_ext.probe(&ProbeInfo::new(png_bytes).with_file_name("attachment.bin")),
        ProbeMatch::Magic
    );
}

#[test]
fn eager_ocr_extractor_autoload_propagates_supports_ocr_to_registry_and_delegate() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_root);
    store.init_dirs().expect("init dirs");

    let (lib_name, lib_bytes) = compile_c_extractor_cdylib(tmp.path(), "ads_extractor_ocr_eager");
    let manifest_toml = br#"
id = "ads-extractor-ocr"
version = "1.0.0"
kind = "extractor"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:ocr"]
isolation = "auto"
description = "Eager OCR extractor"

[extractor]
format_name = "ocr"
extensions = ["png"]
mime_types = ["image/png"]
priority = 200
supports_ocr = true
lazy_init = false
supports_reveal_resolve = true
"#;

    let target = current_native_target_triple();
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-extractor-ocr",
            "version": "1.0.0",
            "kind": "extractor",
            "abi": "native-c-abi",
            "target_triple": target,
            "filename": lib_name,
            "sha256_hex": sha256_hex(&lib_bytes),
            "size_bytes": lib_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "ocr.manifest.toml",
                    "sha256_hex": sha256_hex(manifest_toml),
                    "size_bytes": manifest_toml.len(),
                    "install_relpath": "manifest.toml"
                }
            ]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");
    let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let bundle_bytes = build_signed_bundle(
        &signing_key,
        &index_bytes,
        &[
            (&lib_name, &lib_bytes),
            ("ocr.manifest.toml", manifest_toml),
        ],
    );
    let bundle_path = tmp.path().join("ocr_eager.adsbundle");
    fs::write(&bundle_path, &bundle_bytes).expect("write bundle");

    let svc = PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pubkey_hex), true)
        .expect("install eager ocr bundle");
    svc.enable("ads-extractor-ocr").expect("enable eager ocr");

    let ws = Workspace::open(WorkspaceOpenOptions {
        mode: WorkspaceMode::Portable {
            root: ws_root.clone(),
        },
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        ..WorkspaceOpenOptions::default()
    })
    .expect("Workspace::open succeeds for eager OCR extractor");

    let reg = ws.extractor_registry().expect("extractor_registry present");
    let png_probe = ProbeInfo::new(b"\x89PNG\r\n\x1a\nimg").with_file_name("scan.png");
    let ocr_candidate = reg
        .route_candidates(&png_probe)
        .into_iter()
        .find(|c| c.capabilities.id == "ads-extractor-ocr")
        .expect("eager ads-extractor-ocr registered");
    assert!(
        ocr_candidate.capabilities.supports_ocr,
        "eager extractor must propagate supports_ocr = true into ExtractorCapabilities"
    );

    let delegate = ws
        .locator_delegates()
        .iter()
        .find(|d| d.delegate_name() == "ads-extractor-ocr")
        .expect("eager ocr locator delegate registered");
    assert_eq!(delegate.delegate_name(), "ads-extractor-ocr");
}

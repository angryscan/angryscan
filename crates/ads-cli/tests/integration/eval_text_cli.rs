#![allow(clippy::too_many_lines)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ads_plugin_runtime::current_native_target_triple;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn angryscan_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_angryscan"))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn build_test_pack(dir: &Path, signing_key: &SigningKey) -> PathBuf {
    let pack_src = dir.join("pack_src");
    let det_dir = pack_src.join("detectors");
    let locales_dir = pack_src.join("locales");
    fs::create_dir_all(&det_dir).expect("mkdir detectors");
    fs::create_dir_all(&locales_dir).expect("mkdir locales");
    fs::write(
        pack_src.join("pack.toml"),
        r#"
pack_id = "eval-test-pack"
pack_version = "1.0.0"
min_engine_abi = 2
"#,
    )
    .expect("write pack.toml");
    fs::write(
        locales_dir.join("en.ftl"),
        "detector-ru-full-name-name = Full Name\ndetector-ru-full-name-description = Person full name\n",
    )
    .expect("write en.ftl");
    fs::write(
        locales_dir.join("ru.ftl"),
        "detector-ru-full-name-name = ФИО\ndetector-ru-full-name-description = Полное имя\n",
    )
    .expect("write ru.ftl");
    fs::write(
        det_dir.join("test_person.yaml"),
        r#"
key: "ru.full_name"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "RU"
pattern: 'PERSON-\d{4}'
max_match_bytes: 64
boundary:
  left: "WordUnicode"
  right: "WordUnicode"
normalizer: "Raw"
normalizer_version: 1
scoring:
  prior: -2.0
  pattern_llr: 4.0
  report_threshold: 0.70
  high_recall_threshold: 0.40
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
  external_llr_weight: 1.0
external:
  allow_standalone: true
  standalone_threshold_override: 0.60
  standalone_validator_strength: "StructuralOrDictionary"
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "PERSON-1234"
  fp:
    - text: "hello world"
"#,
    )
    .expect("write detector yaml");

    let packs_dir = dir.join("packs");
    fs::create_dir_all(&packs_dir).expect("mkdir packs");
    let out_pack = packs_dir.join("eval-test-pack.adspack");
    let sk_path = dir.join("pack.key");
    let pk_out_path = dir.join("pack.pub");
    fs::write(&sk_path, hex::encode(signing_key.to_bytes())).expect("write pack.key");

    let output = Command::new(angryscan_bin())
        .args([
            "pack",
            "build",
            "--dir",
            pack_src.to_str().unwrap(),
            "--out",
            out_pack.to_str().unwrap(),
            "--signing-key",
            sk_path.to_str().unwrap(),
            "--pubkey-out",
            pk_out_path.to_str().unwrap(),
        ])
        .output()
        .expect("run pack build");
    assert!(
        output.status.success(),
        "pack build failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    packs_dir
}

const EVAL_ANALYZER_C: &str = r#"
#include "ads_plugin.h"
#include <stdlib.h>
#include <string.h>

static ads_status_t ana_analyze(
    void* state,
    const ads_chunk_input_v1_t* chunks,
    size_t chunk_count,
    ads_span_finding_v1_t** out_findings,
    size_t* out_count
) {
    (void)state;
    ads_span_finding_v1_t* arr = (ads_span_finding_v1_t*)calloc(chunk_count ? chunk_count : 1, sizeof(ads_span_finding_v1_t));
    size_t found = 0;
    for (size_t i = 0; i < chunk_count; ++i) {
        const uint8_t* data = chunks[i].data.ptr;
        size_t len = chunks[i].data.len;
        const char* needle = "MLNAME";
        size_t nlen = 6;
        for (size_t pos = 0; pos + nlen <= len; ++pos) {
            if (memcmp(data + pos, needle, nlen) == 0) {
                arr[found].chunk_id = chunks[i].chunk_id;
                arr[found].detector_key_utf8 = "ru.full_name";
                arr[found].detector_key_len = 12;
                arr[found].start = (uint32_t)pos;
                arr[found].end = (uint32_t)(pos + nlen);
                arr[found].confidence_bp = 9500;
                arr[found].has_external_llr = 1;
                arr[found].signal_flags = 0;
                arr[found].external_llr = 6.0;
                found++;
                break;
            }
        }
    }
    *out_findings = arr;
    *out_count = found;
    return ADS_OK;
}

static void ana_free(void* state, ads_span_finding_v1_t* findings, size_t count) {
    (void)state; (void)count;
    free(findings);
}

static ads_status_t ana_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host; (void)cfg_json; (void)cfg_len;
    *out_state = NULL;
    return ADS_OK;
}

static void ana_shutdown(void* state) { (void)state; }

static const ads_analyzer_ops_v1_t ANA_OPS = {
    .struct_size = ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
    .analyze_batch = ana_analyze,
    .free_findings = ana_free,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_ANALYZER;
    out_desc->flags = ADS_ABI_MINOR_V1_1;
    out_desc->id_utf8 = "eval-test-ner";
    out_desc->version_utf8 = "1.0.0";
    out_desc->init = ana_init;
    out_desc->shutdown = ana_shutdown;
    out_desc->ops = &ANA_OPS;
    return ADS_OK;
}
"#;

fn build_signed_c_analyzer_module_dir(dir: &Path, signing_key: &SigningKey) -> PathBuf {
    let module_dir = dir.join("eval-test-ner");
    fs::create_dir_all(&module_dir).expect("mkdir module_dir");

    let c_src = dir.join("eval_analyzer.c");
    fs::write(&c_src, EVAL_ANALYZER_C).expect("write C source");

    let lib_name = if cfg!(target_os = "macos") {
        "libeval_test_ner.dylib"
    } else if cfg!(target_os = "windows") {
        "eval_test_ner.dll"
    } else {
        "libeval_test_ner.so"
    };
    let lib_path = module_dir.join(lib_name);
    let spec_c_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("spec/c");

    let status = Command::new("cc")
        .args([
            "-std=c11",
            "-shared",
            "-fPIC",
            "-O2",
            "-I",
            spec_c_dir.to_str().unwrap(),
            c_src.to_str().unwrap(),
            "-o",
            lib_path.to_str().unwrap(),
        ])
        .status()
        .expect("invoke cc");
    assert!(
        status.success(),
        "cc failed to compile test analyzer cdylib"
    );

    let lib_bytes = fs::read(&lib_path).expect("read cdylib");
    let manifest_toml = r#"
id = "eval-test-ner"
version = "1.0.0"
kind = "analyzer"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["analyzer:ner"]
isolation = "auto"
description = "Test C-ABI analyzer for eval-text"

[analyzer]
target_detectors = ["ru.full_name"]
max_chunk_bytes = 8192
max_batch_chunks = 4
supports_field_names = true
estimated_rss_mib = 64
"#;
    let schema_json = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "org_mode": { "type": "string", "enum": ["boost", "standalone", "off"] }
        },
        "additionalProperties": false
    }))
    .expect("schema json");

    fs::write(module_dir.join("manifest.toml"), manifest_toml).expect("write manifest");
    fs::write(module_dir.join("config.schema.json"), &schema_json).expect("write schema");

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": "eval-test-ner",
                "version": "1.0.0",
                "kind": "analyzer",
                "abi": "native-c-abi",
                "target_triple": current_native_target_triple(),
                "filename": lib_name,
                "sha256_hex": sha256_hex(&lib_bytes),
                "size_bytes": lib_bytes.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": "manifest.toml",
                        "sha256_hex": sha256_hex(manifest_toml.as_bytes()),
                        "size_bytes": manifest_toml.len()
                    },
                    {
                        "filename": "config.schema.json",
                        "sha256_hex": sha256_hex(&schema_json),
                        "size_bytes": schema_json.len()
                    }
                ]
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("index json");
    let sig = signing_key.sign(&index_bytes);
    fs::write(module_dir.join("bundle-index.json"), &index_bytes).expect("write index");
    fs::write(module_dir.join("bundle-index.sig"), sig.to_bytes()).expect("write sig");

    module_dir
}

fn run_eval_text(cwd: &Path, args: &[&str], stdin_jsonl: &str) -> std::process::Output {
    let mut child = Command::new(angryscan_bin())
        .current_dir(cwd)
        .arg("eval-text")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn eval-text");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(stdin_jsonl.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait eval-text")
}

#[test]
fn eval_text_is_hidden_ephemeral_and_supports_text_record_scores_and_security_gates() {
    // 0. Hidden from top-level --help.
    let help = Command::new(angryscan_bin())
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(
        !help_text.contains("eval-text"),
        "eval-text must be hidden from --help"
    );

    let tmp = TempDir::new().expect("tempdir");
    let clean_cwd = tmp.path().join("clean_cwd");
    fs::create_dir_all(&clean_cwd).expect("mkdir clean_cwd");

    let pack_sk = SigningKey::from_bytes(&[0x11; 32]);
    let pack_pk_hex = hex::encode(pack_sk.verifying_key().to_bytes());
    let packs_dir = build_test_pack(tmp.path(), &pack_sk);

    let plugin_sk = SigningKey::from_bytes(&[0x22; 32]);
    let plugin_pk_hex = hex::encode(plugin_sk.verifying_key().to_bytes());
    let wrong_plugin_pk_hex = hex::encode(
        SigningKey::from_bytes(&[0x33; 32])
            .verifying_key()
            .to_bytes(),
    );
    let module_dir = build_signed_c_analyzer_module_dir(tmp.path(), &plugin_sk);

    let input_jsonl = concat!(
        r#"{"doc_id":"d1","mode":"text","text":"Regex PERSON-1234 and ML MLNAME here"}"#,
        "\n",
        r#"{"doc_id":"d2","mode":"record","fields":[{"name":"full_name","value":"MLNAME"},{"name":"note","value":"PERSON-5678"}]}"#,
        "\n"
    );

    // 1. Valid signed plugin + --profile both --scores + valid --plugin-config in clean cwd (no .angryscan).
    let out = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            module_dir.to_str().unwrap(),
            "--plugin-pubkey",
            &plugin_pk_hex,
            "--plugin-config",
            r#"eval-test-ner={"org_mode":"boost"}"#,
            "--profile",
            "both",
            "--scores",
        ],
        input_jsonl,
    );
    assert!(
        out.status.success(),
        "eval-text failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !clean_cwd.join(".angryscan").exists() && !clean_cwd.join("data").exists(),
        "eval-text must remain strictly ephemeral and create no workspace dirs"
    );

    let stdout_str = String::from_utf8(out.stdout).expect("utf8 stdout");
    let lines: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonl line"))
        .collect();
    assert_eq!(lines.len(), 3, "2 doc lines + 1 summary line");

    // Check doc 1 (text mode)
    assert_eq!(lines[0]["doc_id"], "d1");
    assert!(lines[0]["scan_ns"].as_u64().is_some());
    assert_eq!(lines[0]["chunk_fallback"], false);
    assert_eq!(lines[0]["resource_limit"], false);
    let d1_bal_findings = lines[0]["balanced"]["findings"].as_array().unwrap();
    assert_eq!(
        d1_bal_findings.len(),
        2,
        "expected both regex PERSON-1234 and ML MLNAME findings"
    );
    let d1_bal_cands = lines[0]["balanced"]["candidates"].as_array().unwrap();
    assert!(d1_bal_cands.len() >= 2);
    for cand in d1_bal_cands {
        assert_eq!(cand["detector_key"], "ru.full_name");
        assert!(cand["raw_logit"].as_f64().is_some());
        assert!(cand["passed_threshold"].as_bool().is_some());
        assert!(cand["survived_arbitration"].as_bool().is_some());
    }
    assert!(lines[0]["high_recall"]["candidates"].is_array());

    // Check doc 2 (record mode)
    assert_eq!(lines[1]["doc_id"], "d2");
    let d2_bal_findings = lines[1]["balanced"]["findings"].as_array().unwrap();
    assert_eq!(d2_bal_findings.len(), 2);
    assert!(d2_bal_findings.iter().any(|f| f["field_index"] == 0));
    assert!(d2_bal_findings.iter().any(|f| f["field_index"] == 1));

    // Check summary line
    assert_eq!(lines[2]["type"], "summary");
    assert_eq!(lines[2]["docs"], 2);
    assert!(lines[2]["ru_maxrss_kib"].as_u64().is_some());

    // 2. --no-analyzers skips plugin even when --plugin-dir is passed -> only regex findings!
    let out_no_ml = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            module_dir.to_str().unwrap(),
            "--no-analyzers",
            "--profile",
            "balanced",
            "--scores",
        ],
        input_jsonl,
    );
    assert!(
        out_no_ml.status.success(),
        "eval-text --no-analyzers failed: stderr={}",
        String::from_utf8_lossy(&out_no_ml.stderr)
    );
    let no_ml_lines: Vec<Value> = String::from_utf8(out_no_ml.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        no_ml_lines[0]["balanced"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        no_ml_lines[1]["balanced"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(no_ml_lines[0].get("high_recall").is_none());

    // 3. Missing --plugin-pubkey with --plugin-dir -> exit code 1.
    let out_no_pk = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            module_dir.to_str().unwrap(),
        ],
        input_jsonl,
    );
    assert_eq!(out_no_pk.status.code(), Some(1));

    // 4. Wrong --plugin-pubkey -> exit code 1.
    let out_wrong_pk = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            module_dir.to_str().unwrap(),
            "--plugin-pubkey",
            &wrong_plugin_pk_hex,
        ],
        input_jsonl,
    );
    assert_eq!(out_wrong_pk.status.code(), Some(1));

    // 5. Broken JSON in --plugin-config -> exit code 1.
    let out_bad_json = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            module_dir.to_str().unwrap(),
            "--plugin-pubkey",
            &plugin_pk_hex,
            "--plugin-config",
            "eval-test-ner={not_valid_json}",
        ],
        input_jsonl,
    );
    assert_eq!(out_bad_json.status.code(), Some(1));

    // 6. Schema violation in --plugin-config -> exit code 1.
    let out_bad_schema = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            module_dir.to_str().unwrap(),
            "--plugin-pubkey",
            &plugin_pk_hex,
            "--plugin-config",
            r#"eval-test-ner={"org_mode":"invalid_enum"}"#,
        ],
        input_jsonl,
    );
    assert_eq!(out_bad_schema.status.code(), Some(1));

    // 7. Missing pack --pubkey without --allow-untrusted-packs -> exit code 1.
    let out_no_pack_pk = run_eval_text(
        &clean_cwd,
        &["--packs-dir", packs_dir.to_str().unwrap(), "--no-analyzers"],
        input_jsonl,
    );
    assert_eq!(out_no_pack_pk.status.code(), Some(1));
}

#[test]
fn eval_text_flushes_each_line_persistently_handles_chunk_fallback_and_multitarget_dedup() {
    use std::io::{BufRead, BufReader};

    let tmp = TempDir::new().expect("tempdir");
    let clean_cwd = tmp.path().join("clean_cwd");
    fs::create_dir_all(&clean_cwd).expect("mkdir clean_cwd");

    let pack_sk = SigningKey::from_bytes(&[0x44; 32]);
    let pack_pk_hex = hex::encode(pack_sk.verifying_key().to_bytes());
    let packs_dir = build_test_pack(tmp.path(), &pack_sk);

    // 1. Multi-target bundle-index.json (4 targets, same id) unpacked in an arbitrarily named dir
    //    + duplicate --plugin-dir passed twice -> must infer id, load once, and not duplicate ML findings.
    let plugin_sk = SigningKey::from_bytes(&[0x55; 32]);
    let plugin_pk_hex = hex::encode(plugin_sk.verifying_key().to_bytes());
    let base_mod_dir = build_signed_c_analyzer_module_dir(tmp.path(), &plugin_sk);
    let custom_dir = tmp.path().join("unpacked-ner-custom-name");
    fs::create_dir_all(&custom_dir).expect("mkdir custom_dir");
    for entry in fs::read_dir(&base_mod_dir).expect("read_dir") {
        let p = entry.unwrap().path();
        fs::copy(&p, custom_dir.join(p.file_name().unwrap())).expect("copy module file");
    }
    // Rewrite bundle-index.json with 4 platform targets sharing id "eval-test-ner".
    let orig_index: Value =
        serde_json::from_slice(&fs::read(custom_dir.join("bundle-index.json")).unwrap()).unwrap();
    let native_entry = orig_index["modules"][0].clone();
    let mut dummy_targets = Vec::new();
    for (triple, fname) in [
        ("aarch64-apple-darwin", "libeval_test_ner_arm64.dylib"),
        ("x86_64-pc-windows-msvc", "eval_test_ner_x64.dll"),
        ("aarch64-unknown-linux-gnu", "libeval_test_ner_arm64.so"),
    ] {
        if triple != current_native_target_triple() {
            let mut e = native_entry.clone();
            e["target_triple"] = Value::String(triple.to_owned());
            e["filename"] = Value::String(fname.to_owned());
            e["companions"] = json!([]);
            dummy_targets.push(e);
        }
    }
    let mut modules = vec![native_entry];
    modules.extend(dummy_targets);
    let multi_index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": modules
    });
    let multi_index_bytes = serde_json::to_vec(&multi_index).unwrap();
    let multi_sig = plugin_sk.sign(&multi_index_bytes);
    fs::write(custom_dir.join("bundle-index.json"), &multi_index_bytes).unwrap();
    fs::write(custom_dir.join("bundle-index.sig"), multi_sig.to_bytes()).unwrap();

    // 2. Persistent line-by-line JSONL exchange (stdin stays open while reading each response line).
    let mut child = Command::new(angryscan_bin())
        .current_dir(&clean_cwd)
        .args([
            "eval-text",
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--plugin-dir",
            custom_dir.to_str().unwrap(),
            "--plugin-dir",
            custom_dir.to_str().unwrap(),
            "--plugin-pubkey",
            &plugin_pk_hex,
            "--profile",
            "balanced",
            "--scores",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn persistent eval-text");

    let mut child_stdin = child.stdin.take().expect("stdin");
    let mut child_stdout = BufReader::new(child.stdout.take().expect("stdout"));

    writeln!(
        child_stdin,
        r#"{{"doc_id":"p1","mode":"text","text":"MLNAME"}}"#
    )
    .unwrap();
    child_stdin.flush().unwrap();

    // Read response for p1 BEFORE closing stdin (proves per-line flush, zero deadlock).
    let mut resp1 = String::new();
    let n1 = child_stdout.read_line(&mut resp1).unwrap();
    if n1 == 0 {
        let out = child.wait_with_output().unwrap();
        panic!(
            "persistent eval-text exited early: status={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let v1: Value = serde_json::from_str(resp1.trim()).expect("valid jsonl p1");
    assert_eq!(v1["doc_id"], "p1");
    assert_eq!(
        v1["balanced"]["findings"].as_array().unwrap().len(),
        1,
        "duplicate --plugin-dir must be deduplicated"
    );

    writeln!(
        child_stdin,
        r#"{{"doc_id":"p2","mode":"text","text":"PERSON-9999"}}"#
    )
    .unwrap();
    child_stdin.flush().unwrap();
    let mut resp2 = String::new();
    child_stdout.read_line(&mut resp2).unwrap();
    let v2: Value = serde_json::from_str(resp2.trim()).expect("valid jsonl p2");
    assert_eq!(v2["doc_id"], "p2");
    assert_eq!(v2["balanced"]["findings"].as_array().unwrap().len(), 1);

    drop(child_stdin);
    let mut summary_line = String::new();
    child_stdout.read_line(&mut summary_line).unwrap();
    let summary_val: Value = serde_json::from_str(summary_line.trim()).expect("valid summary");
    assert_eq!(summary_val["type"], "summary");
    assert_eq!(summary_val["docs"], 2);
    let status = child.wait().expect("wait persistent child");
    assert!(status.success());

    // 3. Chunk fallback on ScratchLimitExceeded (`--max-scratch-bytes 65536` with many matches)
    //    must set `chunk_fallback: true`, `resource_limit: false`, and preserve findings + candidates.
    let mut big_text = String::new();
    for i in 0..800 {
        use std::fmt::Write as _;
        let _ = write!(big_text, "entry {i:04} PERSON-{:04} ", 1000 + (i % 9000));
    }
    let big_doc = json!({
        "doc_id": "big1",
        "mode": "text",
        "text": big_text
    });
    let big_input = format!("{big_doc}\n");
    let out_chunk = run_eval_text(
        &clean_cwd,
        &[
            "--packs-dir",
            packs_dir.to_str().unwrap(),
            "--pubkey",
            &pack_pk_hex,
            "--no-analyzers",
            "--profile",
            "balanced",
            "--scores",
            "--max-scratch-bytes",
            "65536",
        ],
        &big_input,
    );
    assert!(
        out_chunk.status.success(),
        "eval-text chunk fallback failed: stderr={}",
        String::from_utf8_lossy(&out_chunk.stderr)
    );
    let chunk_lines: Vec<Value> = String::from_utf8(out_chunk.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(chunk_lines.len(), 2);
    assert_eq!(chunk_lines[0]["doc_id"], "big1");
    assert_eq!(chunk_lines[0]["chunk_fallback"], true);
    assert_eq!(chunk_lines[0]["resource_limit"], false);
    assert_eq!(
        chunk_lines[0]["balanced"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        800,
        "chunk fallback must preserve all 800 findings"
    );
    assert_eq!(
        chunk_lines[0]["balanced"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        800,
        "chunk fallback must preserve all 800 candidates"
    );
}

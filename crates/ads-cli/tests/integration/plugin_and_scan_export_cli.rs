#![allow(clippy::too_many_lines)]

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use ads_app::{JobConfig, WorkspaceConfig, WorkspaceStore};
use ads_config::KeyProviderSetting;
use ads_reveal::ResolvedContextMeta;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn angryscan_bin() -> &'static str {
    env!("CARGO_BIN_EXE_angryscan")
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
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

fn build_test_plugin_bundle(signing_key: &SigningKey) -> Vec<u8> {
    let main_bin = b"fake-plugin-binary";
    let manifest = br#"
id = "ads-extractor-demo"
version = "1.2.3"
kind = "extractor"
abi = "wasm-wit"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["extractor:demo"]
description = "Demo plugin"
"#;
    let schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "max_depth": { "type": "integer", "minimum": 1 },
            "strict": { "type": "boolean" }
        },
        "additionalProperties": false
    }))
    .expect("schema");

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-extractor-demo",
            "version": "1.2.3",
            "kind": "extractor",
            "abi": "wasm-wit",
            "target_triple": "wasm32-wasip2",
            "filename": "demo.wasm",
            "sha256_hex": sha256_hex(main_bin),
            "size_bytes": main_bin.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "demo.manifest.toml",
                    "sha256_hex": sha256_hex(manifest),
                    "size_bytes": manifest.len(),
                    "install_relpath": "manifest.toml"
                },
                {
                    "filename": "demo.config.schema.json",
                    "sha256_hex": sha256_hex(&schema),
                    "size_bytes": schema.len(),
                    "install_relpath": "config.schema.json"
                }
            ]
        }]
    });
    let index_bytes = serde_json::to_vec(&index).expect("index json");
    build_signed_bundle(
        signing_key,
        &index_bytes,
        &[
            ("demo.wasm", main_bin),
            ("demo.manifest.toml", manifest),
            ("demo.config.schema.json", &schema),
        ],
    )
}

fn compile_minimal_pack(tmp_dir: &Path, signing_key: &SigningKey) -> std::path::PathBuf {
    let pack_src = tmp_dir.join("pack_src");
    fs::create_dir_all(pack_src.join("detectors")).expect("mkdir detectors");
    fs::create_dir_all(pack_src.join("locales")).expect("mkdir locales");
    fs::write(
        pack_src.join("pack.toml"),
        "pack_id = \"test.pack\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    )
    .expect("write pack.toml");
    fs::write(
        pack_src.join("detectors").join("token.yaml"),
        r#"key: "test.secret_token"
version: "1.0.0"
severity: "high"
category: "secret"
jurisdiction: "global"
tags: ["token"]
pattern: 'SECRET-[0-9]{6}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators: []
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "PreserveFormat"
  keep_first: 4
  keep_last: 2
  mask_char: "*"
tests:
  tp:
    - text: "SECRET-123456"
  fp:
    - text: "PUBLIC-123456"
"#,
    )
    .expect("write detector");
    let ftl = "detector-test-secret-token-name = Test Token\ndetector-test-secret-token-description = Test token\n";
    fs::write(pack_src.join("locales").join("en.ftl"), ftl).expect("write en.ftl");
    fs::write(pack_src.join("locales").join("ru.ftl"), ftl).expect("write ru.ftl");

    let key_file = tmp_dir.join("signing.key");
    fs::write(&key_file, hex::encode(signing_key.to_bytes())).expect("write signing key");
    let out_pack = tmp_dir.join("test.adspack");
    let out = Command::new(angryscan_bin())
        .args([
            "pack",
            "build",
            "--dir",
            pack_src.to_str().unwrap(),
            "--out",
            out_pack.to_str().unwrap(),
            "--signing-key",
            key_file.to_str().unwrap(),
        ])
        .output()
        .expect("run pack build");
    assert!(
        out.status.success(),
        "pack build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out_pack
}

#[test]
fn cli_plugin_commands_work_keyless_without_packs() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            locale: String::from("en"),
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save config");

    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let bundle_path = tmp.path().join("demo.adsbundle");
    fs::write(&bundle_path, build_test_plugin_bundle(&sk)).expect("write bundle");

    // plugin verify --pubkey <hex> --json
    let verify_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "verify",
            bundle_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
        ])
        .output()
        .expect("run plugin verify");
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verify_json["modules"][0]["id"], json!("ads-extractor-demo"));

    // plugin install --pubkey <hex> --trust --json
    let install_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "install",
            bundle_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--trust",
        ])
        .output()
        .expect("run plugin install");
    assert!(
        install_out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // plugin trust list --json
    let trust_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "trust",
            "list",
        ])
        .output()
        .expect("run trust list");
    assert!(trust_out.status.success());
    let trust_json: Value = serde_json::from_slice(&trust_out.stdout).expect("trust json");
    assert_eq!(trust_json["trusted_pubkeys"], json!([pk_hex]));

    // plugin list --json
    let list_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "list",
        ])
        .output()
        .expect("run plugin list");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("list json");
    assert_eq!(list_json[0]["id"], json!("ads-extractor-demo"));
    assert_eq!(list_json[0]["enabled"], json!(false));

    // plugin config --set max_depth=8 --set strict=true --json
    let cfg_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "config",
            "ads-extractor-demo",
            "--set",
            "max_depth=8",
            "--set",
            "strict=true",
        ])
        .output()
        .expect("run plugin config");
    assert!(
        cfg_out.status.success(),
        "config failed: {}",
        String::from_utf8_lossy(&cfg_out.stderr)
    );
    let cfg_json: Value = serde_json::from_slice(&cfg_out.stdout).expect("cfg json");
    assert_eq!(cfg_json["max_depth"], json!(8));
    assert_eq!(cfg_json["strict"], json!(true));

    // plugin trust remove <hex>
    let rm_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "plugin",
            "trust",
            "remove",
            &pk_hex,
        ])
        .output()
        .expect("run trust remove");
    assert!(rm_out.status.success());

    // plugin trust add <hex>
    let add_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "trust",
            "add",
            &pk_hex,
        ])
        .output()
        .expect("run trust add");
    assert!(
        add_out.status.success(),
        "trust add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_json: Value = serde_json::from_slice(&add_out.stdout).expect("trust add json");
    assert_eq!(add_json["added"], json!([pk_hex]));
}

#[test]
fn cli_scan_export_modes_and_conflict_exit_codes() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let pack_path = compile_minimal_pack(tmp.path(), &sk);

    let input_dir = tmp.path().join("input");
    fs::create_dir_all(&input_dir).expect("mkdir input");
    fs::write(input_dir.join("data.txt"), "token SECRET-123456 here\n").expect("write data");

    // 1. --export jsonl --export-out <path> --include-value-hmac
    let export_file = tmp.path().join("out.jsonl");
    let ok_file = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--export",
            "jsonl",
            "--export-out",
            export_file.to_str().unwrap(),
            "--include-value-hmac",
        ])
        .output()
        .expect("run scan --export file");
    assert!(
        ok_file.status.success(),
        "scan --export file failed: {}",
        String::from_utf8_lossy(&ok_file.stderr)
    );
    let content = fs::read_to_string(&export_file).expect("read out.jsonl");
    assert!(
        content.contains("value_hmac"),
        "expected value_hmac in export: {content}"
    );

    // 2. Streaming --export jsonl to stdout (no --export-out): pure JSONL, NO print_scan_outcome
    let ok_stdout = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--export",
            "jsonl",
        ])
        .output()
        .expect("run scan --export stdout");
    assert!(
        ok_stdout.status.success(),
        "scan --export stdout failed: {}",
        String::from_utf8_lossy(&ok_stdout.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&ok_stdout.stdout);
    assert!(!stdout_str.is_empty());
    for line in stdout_str.lines() {
        let _: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("stdout line is not pure JSONL ({e}): {line}"));
    }

    // 3. --export with --no-store -> exit 1
    let no_store_err = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--no-store",
            "--export",
            "jsonl",
        ])
        .output()
        .expect("run --no-store --export");
    assert_eq!(no_store_err.status.code(), Some(1));

    // 4. --export with --stream-out without --save-store -> exit 1
    let stream_err = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--stream-out",
            "csv",
            "--export",
            "jsonl",
        ])
        .output()
        .expect("run --stream-out --export");
    assert_eq!(stream_err.status.code(), Some(1));

    // 5. Dual stdout conflict: --stream-out csv --save-store --export jsonl -> exit 1
    let dual_stdout_err = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--stream-out",
            "csv",
            "--save-store",
            "--export",
            "jsonl",
        ])
        .output()
        .expect("run dual stdout conflict");
    assert_eq!(dual_stdout_err.status.code(), Some(1));

    // 6. --json + streaming --export jsonl to stdout -> exit 1
    let json_stdout_err = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--export",
            "jsonl",
        ])
        .output()
        .expect("run --json --export stdout conflict");
    assert_eq!(json_stdout_err.status.code(), Some(1));

    // 7. Non-streaming format (xlsx) from JobConfig without export_out -> exit 1
    store
        .save_job(&JobConfig {
            id: String::from("xlsx_no_out"),
            targets: vec![input_dir.clone()],
            export_format: Some(String::from("xlsx")),
            export_out: None,
            ..JobConfig::default()
        })
        .expect("save job");
    let job_err = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            "--job",
            "xlsx_no_out",
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
        ])
        .output()
        .expect("run job non-streaming without export_out");
    assert_eq!(job_err.status.code(), Some(1));

    // 8. --export-out without --export -> exit 1
    let orphan_out = tmp.path().join("orphan.jsonl");
    let orphan_err = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            input_dir.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--export-out",
            orphan_out.to_str().unwrap(),
        ])
        .output()
        .expect("run --export-out without --export");
    assert_eq!(orphan_err.status.code(), Some(1));
    assert!(!orphan_out.exists());
}

#[test]
fn reveal_metadata_json_serializes_schema_table_row_locator() {
    let meta = ResolvedContextMeta {
        format: Some(String::from("sqlite")),
        schema: Some(String::from("main")),
        table: Some(String::from("users")),
        row_locator: Some(String::from("rowid=42")),
        column_name: Some(String::from("email")),
        ..ResolvedContextMeta::default()
    };
    let val = serde_json::to_value(ads_cli::commands::reveal::RevealMetadataJson::from(&meta))
        .expect("serialize RevealMetadataJson");
    assert_eq!(val["schema"], json!("main"));
    assert_eq!(val["table"], json!("users"));
    assert_eq!(val["row_locator"], json!("rowid=42"));
    assert_eq!(val["column_name"], json!("email"));
}

#[cfg(unix)]
#[test]
fn cli_scan_export_skips_post_export_on_sigint_paused() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws);
    store.init_dirs().expect("init_dirs");

    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let pack_path = compile_minimal_pack(tmp.path(), &sk);

    let corpus = tmp.path().join("slow_corpus");
    fs::create_dir_all(&corpus).expect("mkdir corpus");
    let padding = "lorem ipsum dolor sit amet ".repeat(4000);
    for idx in 0..64 {
        fs::write(
            corpus.join(format!("doc_{idx:03}.txt")),
            format!("{padding}\nSECRET-123456\n"),
        )
        .expect("write corpus file");
    }

    let export_out = tmp.path().join("should_not_exist.jsonl");
    let child = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--quiet",
            "scan",
            corpus.to_str().unwrap(),
            "--packs",
            pack_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--threads",
            "1",
            "--memory-profile",
            "quiet",
            "--export",
            "jsonl",
            "--export-out",
            export_out.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn scan");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_running = false;
    while Instant::now() < deadline {
        if let Ok(entries) = store.list_scans()
            && entries.iter().any(|e| {
                matches!(
                    e.status,
                    ads_app::ScanLifecycleState::Running
                        | ads_app::ScanLifecycleState::Resumed { .. }
                )
            })
        {
            saw_running = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_running, "scan never entered Running state");

    let kill_status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(kill_status.success());

    let output = child.wait_with_output().expect("wait child");
    assert_eq!(output.status.code(), Some(130));
    assert!(
        !export_out.exists(),
        "--export must not write export_out when scan is interrupted/Paused"
    );
}

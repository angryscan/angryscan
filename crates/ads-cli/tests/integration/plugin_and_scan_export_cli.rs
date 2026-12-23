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

#[test]
fn cli_plugin_info_ui_fields_json_returns_localized_descriptors_keylessly() {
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

    let sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let main_bin = b"fake-connector-bin";
    let manifest = br#"
id = "ads-connector-ui-cli"
version = "1.0.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["connector:s3"]
isolation = "auto"
description = "UI fields CLI test connector"

[connector]
category = "file_object"
uri_schemes = ["s3"]
"#;
    let schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "host": {
                "type": "string",
                "x-ads-i18n-key": "field-host",
                "x-ads-order": 1
            },
            "access_secret": {
                "type": "string",
                "x-ads-widget": "secret",
                "x-ads-i18n-key": "field-secret",
                "x-ads-order": 2
            }
        },
        "required": ["host"]
    }))
    .expect("schema json");
    let en_ftl = b"field-host = Server Host\nfield-secret = Secret Key\n";
    let ru_ftl = b"field-host = \xd0\xa5\xd0\xbe\xd1\x81\xd1\x82\nfield-secret = \xd0\xa1\xd0\xb5\xd0\xba\xd1\x80\xd0\xb5\xd1\x82\n";

    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-connector-ui-cli",
            "version": "1.0.0",
            "kind": "connector",
            "abi": "native-c-abi",
            "target_triple": ads_plugin_runtime::current_native_target_triple(),
            "filename": "libads_connector_ui_cli.so",
            "sha256_hex": sha256_hex(main_bin),
            "size_bytes": main_bin.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "ui.manifest.toml",
                    "sha256_hex": sha256_hex(manifest),
                    "size_bytes": manifest.len(),
                    "install_relpath": "manifest.toml"
                },
                {
                    "filename": "ui.config.schema.json",
                    "sha256_hex": sha256_hex(&schema),
                    "size_bytes": schema.len(),
                    "install_relpath": "config.schema.json"
                },
                {
                    "filename": "en.ftl",
                    "sha256_hex": sha256_hex(en_ftl),
                    "size_bytes": en_ftl.len(),
                    "install_relpath": "locales/en.ftl"
                },
                {
                    "filename": "ru.ftl",
                    "sha256_hex": sha256_hex(ru_ftl),
                    "size_bytes": ru_ftl.len(),
                    "install_relpath": "locales/ru.ftl"
                }
            ]
        }]
    });
    let bundle_path = tmp.path().join("ui-cli.adsbundle");
    fs::write(
        &bundle_path,
        build_signed_bundle(
            &sk,
            &serde_json::to_vec(&index).unwrap(),
            &[
                ("libads_connector_ui_cli.so", main_bin),
                ("ui.manifest.toml", manifest),
                ("ui.config.schema.json", &schema),
                ("en.ftl", en_ftl),
                ("ru.ftl", ru_ftl),
            ],
        ),
    )
    .expect("write bundle");

    let install_out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "plugin",
            "install",
            bundle_path.to_str().unwrap(),
            "--pubkey",
            &pk_hex,
            "--trust",
        ])
        .env_remove("ADS_PASSPHRASE")
        .output()
        .expect("run plugin install");
    assert!(
        install_out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    let ui_en = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--lang",
            "en",
            "--json",
            "plugin",
            "info",
            "ads-connector-ui-cli",
            "--ui-fields",
        ])
        .env_remove("ADS_PASSPHRASE")
        .output()
        .expect("run plugin info --ui-fields --json");
    assert!(
        ui_en.status.success(),
        "plugin info --ui-fields failed: {}",
        String::from_utf8_lossy(&ui_en.stderr)
    );
    let parsed_en: Value = serde_json::from_slice(&ui_en.stdout).expect("valid JSON array");
    let arr = parsed_en.as_array().expect("UiFieldDescriptor JSON array");
    assert_eq!(arr.len(), 2);
    let host_en = arr.iter().find(|f| f["key"] == "host").expect("host field");
    assert_eq!(host_en["label"], "Server Host");
    assert_eq!(host_en["required"], true);
    let secret_en = arr
        .iter()
        .find(|f| f["key"] == "access_secret")
        .expect("access_secret field");
    assert_eq!(secret_en["label"], "Secret Key");
    assert_eq!(secret_en["widget"], "secret");

    let ui_ru = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "plugin",
            "info",
            "ads-connector-ui-cli",
            "--ui-fields",
            "--locale",
            "ru",
        ])
        .env_remove("ADS_PASSPHRASE")
        .output()
        .expect("run plugin info --ui-fields --locale ru --json");
    assert!(ui_ru.status.success());
    let parsed_ru: Value = serde_json::from_slice(&ui_ru.stdout).expect("valid JSON array");
    let arr_ru = parsed_ru.as_array().expect("ru JSON array");
    let host_ru = arr_ru
        .iter()
        .find(|f| f["key"] == "host")
        .expect("host ru field");
    let secret_ru = arr_ru
        .iter()
        .find(|f| f["key"] == "access_secret")
        .expect("secret ru field");
    assert_eq!(host_ru["label"], "Хост");
    assert_eq!(secret_ru["label"], "Секрет");
}

#[test]
fn cli_scan_connection_conflicts_and_pre_open_connector_not_installed() {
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

    let conn = ads_app::ConnectionConfig {
        schema_version: ads_config::CONFIG_SCHEMA_VERSION,
        id: String::from("s3_uninstalled"),
        plugin_id: String::from("org.angryscan.s3"),
        ..ads_app::ConnectionConfig::default()
    };
    ads_app::ConnectionService::new(&store)
        .create(&conn)
        .expect("create connection");

    // 1. Pre-open ConnectorNotInstalled without packs or passphrase (exit code 1)
    let out = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--lang",
            "en",
            "scan",
            "--connection",
            "s3_uninstalled",
        ])
        .env_remove("ADS_PASSPHRASE")
        .output()
        .expect("run scan --connection");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "Connector 'org.angryscan.s3' required by connection 's3_uninstalled' is not installed."
        ),
        "unexpected stderr: {stderr}"
    );

    // 2. Mutual exclusivity with PATHS, --stdin, --resume, --job
    for conflicting in [
        vec!["scan", "--connection", "s3_uninstalled", "/tmp/some-path"],
        vec!["scan", "--connection", "s3_uninstalled", "--stdin"],
        vec![
            "scan",
            "--connection",
            "s3_uninstalled",
            "--resume",
            "01TEST00000000000000000000",
        ],
        vec!["scan", "--connection", "s3_uninstalled", "--job", "my_job"],
    ] {
        let mut cmd = Command::new(angryscan_bin());
        cmd.args(["--workspace", ws.to_str().unwrap(), "--lang", "en"])
            .args(&conflicting)
            .env_remove("ADS_PASSPHRASE");
        let res = cmd.output().expect("run conflicting scan args");
        assert!(
            !res.status.success(),
            "conflicting args {conflicting:?} must be rejected"
        );
    }

    // 3. `connection test` without installed plugin also fails packlessly & keylessly
    //    (even when the connection declares `vault:` secrets and ADS_PASSPHRASE is unset!)
    let vault_uninstalled: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": ads_config::CONFIG_SCHEMA_VERSION,
        "id": "s3_vault_uninstalled",
        "plugin_id": "org.angryscan.s3",
        "config": {},
        "secrets": { "access_key": "vault:missing_key" }
    }))
    .expect("vault uninstalled conn");
    ads_app::ConnectionService::new(&store)
        .create(&vault_uninstalled)
        .expect("create vault uninstalled conn");

    for conn_id in ["s3_uninstalled", "s3_vault_uninstalled"] {
        let test_out = Command::new(angryscan_bin())
            .args([
                "--workspace",
                ws.to_str().unwrap(),
                "--lang",
                "en",
                "connection",
                "test",
                conn_id,
            ])
            .env_remove("ADS_PASSPHRASE")
            .output()
            .expect("run connection test");
        assert_eq!(test_out.status.code(), Some(1));
        let test_stderr = String::from_utf8_lossy(&test_out.stderr);
        assert!(
            test_stderr.contains("is not installed"),
            "expected ConnectorNotInstalled for '{conn_id}', got: {test_stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_connection_test_packless_keyless_and_with_vault_secret() {
    const TEST_CONN_C: &str = r#"
#include "ads_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int should_fail;
    int saw_expected_secret;
} conn_test_state_t;

static ads_status_t ct_init(
    const ads_host_api_v1_t* host,
    const uint8_t* cfg_json,
    size_t cfg_len,
    void** out_state
) {
    (void)host;
    conn_test_state_t* st = (conn_test_state_t*)calloc(1, sizeof(conn_test_state_t));
    if (!st) return ADS_ERR_RESOURCE_LIMIT;
    if (cfg_json && cfg_len > 0 && cfg_len < 4096) {
        char buf[4096];
        memcpy(buf, cfg_json, cfg_len);
        buf[cfg_len] = '\0';
        if (strstr(buf, "\"mode\":\"fail\"")) st->should_fail = 1;
        if (strstr(buf, "vault-cli-secret-xyz")) st->saw_expected_secret = 1;
    }
    *out_state = st;
    return ADS_OK;
}

static void ct_shutdown(void* state) { free(state); }

static ads_status_t ct_get_caps(void* state, ads_connector_capabilities_v1_4_t* out_caps) {
    (void)state;
    out_caps->struct_size = ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE;
    out_caps->cap_flags = ADS_CONNECTOR_CAP_TEST_CONNECTION;
    out_caps->max_concurrent_opens = 1;
    out_caps->reserved = 0;
    out_caps->uri_schemes_utf8 = "clitest";
    out_caps->uri_schemes_len = 7;
    return ADS_OK;
}

static ads_status_t ct_test_connection(
    void* state,
    const ads_host_api_v1_t* host,
    void* cancel_ctx,
    uint8_t (*check_cancelled)(void*),
    ads_mutable_slice_v1_t* out_detail
) {
    (void)host; (void)cancel_ctx; (void)check_cancelled;
    conn_test_state_t* st = (conn_test_state_t*)state;
    if (st->should_fail) {
        return ADS_ERR_AUTH_FAILED;
    }
    const char* msg = st->saw_expected_secret
        ? "ok via postgres://svc:vault-cli-secret-xyz@db.internal:5432/app"
        : "ok keyless";
    size_t len = strlen(msg);
    if (out_detail->cap < len) {
        out_detail->len = len;
        return ADS_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_detail->ptr, msg, len);
    out_detail->len = len;
    return ADS_OK;
}

static ads_status_t ct_discover_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const ads_connector_discover_ctx_v1_4_t* ctx,
    const ads_discover_callbacks_v1_t* cb
) {
    (void)state; (void)host; (void)ctx; (void)cb;
    return ADS_OK;
}

static ads_status_t ct_open_v2(
    void* state,
    const ads_host_api_v1_t* host,
    const char* opaque_key,
    size_t opaque_key_len,
    const ads_connector_open_opts_v1_4_t* opts,
    void** out_handle
) {
    (void)state; (void)host; (void)opaque_key; (void)opaque_key_len; (void)opts; (void)out_handle;
    return ADS_ERR_UNSUPPORTED;
}

static void ct_close(void* state, void* handle) { (void)state; (void)handle; }

static ads_status_t ct_get_meta(void* state, void* handle, ads_connector_object_meta_v1_4_t* out_meta) {
    (void)state; (void)handle; (void)out_meta;
    return ADS_ERR_UNSUPPORTED;
}

static ads_status_t ct_resolve_uri(
    void* state,
    const char* uri,
    size_t uri_len,
    ads_mutable_slice_v1_t* out_key
) {
    (void)state; (void)uri; (void)uri_len; (void)out_key;
    return ADS_ERR_NOT_FOUND;
}

static const ads_connector_ops_v1_t CT_OPS = {
    .struct_size = ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
    .discover = NULL,
    .open_object = NULL,
    .next_row_batch = NULL,
    .close_object = ct_close,
    .fetch_locator_slice = NULL,
    .get_capabilities = ct_get_caps,
    .test_connection = ct_test_connection,
    .discover_v2 = ct_discover_v2,
    .open_object_v2 = ct_open_v2,
    .get_object_meta = ct_get_meta,
    .read_bytes = NULL,
    .read_bytes_at = NULL,
    .next_row_batch_v2 = NULL,
    .write_object = NULL,
    .resolve_uri_to_key = ct_resolve_uri,
};

ads_status_t ads_plugin_entry_v1(const ads_host_api_v1_t* host, ads_plugin_descriptor_v1_t* out_desc) {
    (void)host;
    out_desc->abi_version = ADS_ABI_V1;
    out_desc->struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
    out_desc->kind = ADS_PLUGIN_KIND_CONNECTOR;
    out_desc->flags = ADS_ABI_MINOR_V1_4;
    out_desc->id_utf8 = "ads-connector-cli-test";
    out_desc->version_utf8 = "1.4.0";
    out_desc->init = ct_init;
    out_desc->shutdown = ct_shutdown;
    out_desc->ops = &CT_OPS;
    return ADS_OK;
}
"#;

    let tmp = TempDir::new().expect("tempdir");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root");
    let include_dir = repo_root.join("spec").join("c");

    let src_path = tmp.path().join("cli_test_connector.c");
    fs::write(&src_path, TEST_CONN_C).expect("write C fixture");
    let lib_ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let lib_name = format!("libads_connector_cli_test.{lib_ext}");
    let lib_path = tmp.path().join(&lib_name);
    let cc_out = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-shared", "-fPIC", "-I"])
        .arg(&include_dir)
        .arg(&src_path)
        .arg("-o")
        .arg(&lib_path)
        .output()
        .expect("invoke cc");
    assert!(
        cc_out.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let lib_bytes = fs::read(&lib_path).expect("read cdylib");

    let manifest = br#"
id = "ads-connector-cli-test"
version = "1.4.0"
kind = "connector"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["connector:clitest"]
isolation = "auto"

[connector]
category = "file_object"
uri_schemes = ["clitest"]
supports_test_connection = true
"#;
    let schema = serde_json::to_vec(&json!({
        "type": "object",
        "properties": {
            "mode": { "type": "string" },
            "token": { "type": "string", "x-ads-widget": "secret" }
        },
        "additionalProperties": false
    }))
    .expect("schema");

    let sk = SigningKey::from_bytes(&[0x74u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let index = json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-connector-cli-test",
            "version": "1.4.0",
            "kind": "connector",
            "abi": "native-c-abi",
            "target_triple": ads_plugin_runtime::current_native_target_triple(),
            "filename": lib_name,
            "sha256_hex": sha256_hex(&lib_bytes),
            "size_bytes": lib_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [
                {
                    "filename": "ct.manifest.toml",
                    "sha256_hex": sha256_hex(manifest),
                    "size_bytes": manifest.len(),
                    "install_relpath": "manifest.toml"
                },
                {
                    "filename": "ct.config.schema.json",
                    "sha256_hex": sha256_hex(&schema),
                    "size_bytes": schema.len(),
                    "install_relpath": "config.schema.json"
                }
            ]
        }]
    });
    let bundle_path = tmp.path().join("cli-test.adsbundle");
    fs::write(
        &bundle_path,
        build_signed_bundle(
            &sk,
            &serde_json::to_vec(&index).unwrap(),
            &[
                (&lib_name, &lib_bytes),
                ("ct.manifest.toml", manifest),
                ("ct.config.schema.json", &schema),
            ],
        ),
    )
    .expect("write bundle");

    // Passphrase workspace with NO .adspack files!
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

    let plugin_svc = ads_app::PluginService::new(&store);
    plugin_svc
        .install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .expect("install");
    plugin_svc.enable("ads-connector-cli-test").expect("enable");

    // 1. Keyless connection (NO vault: secrets) succeeds WITHOUT ADS_PASSPHRASE and WITHOUT .adspack!
    let keyless_conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": ads_config::CONFIG_SCHEMA_VERSION,
        "id": "keyless_conn",
        "plugin_id": "ads-connector-cli-test",
        "config": { "mode": "ok" },
        "secrets": {}
    }))
    .expect("keyless conn");
    ads_app::ConnectionService::new(&store)
        .create(&keyless_conn)
        .expect("create keyless conn");

    let out_keyless = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "connection",
            "test",
            "keyless_conn",
        ])
        .env_remove("ADS_PASSPHRASE")
        .output()
        .expect("run keyless connection test");
    assert!(
        out_keyless.status.success(),
        "keyless connection test failed: {}",
        String::from_utf8_lossy(&out_keyless.stderr)
    );
    let json_keyless: Value = serde_json::from_slice(&out_keyless.stdout).expect("valid JSON");
    assert_eq!(json_keyless["ok"], true);
    assert_eq!(json_keyless["connection_id"], "keyless_conn");
    assert_eq!(json_keyless["plugin_id"], "ads-connector-cli-test");
    assert_eq!(json_keyless["detail"], "ok keyless");
    assert!(json_keyless["latency_ms"].is_u64());

    // 2. Vault-backed connection opens key lazily, resolves secret, and sanitizes detail (zero leak!)
    let key_handle =
        ads_app::open_workspace_key(&store, Some("test-passphrase-123"), None).expect("open key");
    ads_app::SecretVaultService::from_key_handle(&store, &key_handle)
        .set("cli_conn_tok", "vault-cli-secret-xyz")
        .expect("set vault secret");

    let vault_conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": ads_config::CONFIG_SCHEMA_VERSION,
        "id": "vault_conn",
        "plugin_id": "ads-connector-cli-test",
        "config": { "mode": "ok" },
        "secrets": { "token": "vault:cli_conn_tok" }
    }))
    .expect("vault conn");
    ads_app::ConnectionService::new(&store)
        .create(&vault_conn)
        .expect("create vault conn");

    let out_vault = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "connection",
            "test",
            "vault_conn",
        ])
        .env("ADS_PASSPHRASE", "test-passphrase-123")
        .output()
        .expect("run vault connection test");
    assert!(
        out_vault.status.success(),
        "vault connection test failed: {}",
        String::from_utf8_lossy(&out_vault.stderr)
    );
    let stdout_vault = String::from_utf8_lossy(&out_vault.stdout);
    let stderr_vault = String::from_utf8_lossy(&out_vault.stderr);
    assert!(
        !stdout_vault.contains("vault-cli-secret-xyz")
            && !stderr_vault.contains("vault-cli-secret-xyz"),
        "connection test leaked vault secret!\nstdout: {stdout_vault}\nstderr: {stderr_vault}"
    );
    let json_vault: Value = serde_json::from_slice(&out_vault.stdout).expect("valid JSON");
    assert_eq!(json_vault["ok"], true);
    assert!(
        json_vault["detail"]
            .as_str()
            .unwrap()
            .contains("postgres://db.internal:5432/app")
    );

    // 3. Failing connection test returns non-zero exit code and JSON { ok: false, error: ... }
    let fail_conn: ads_app::ConnectionConfig = serde_json::from_value(json!({
        "schema_version": ads_config::CONFIG_SCHEMA_VERSION,
        "id": "fail_conn",
        "plugin_id": "ads-connector-cli-test",
        "config": { "mode": "fail" },
        "secrets": { "token": "vault:cli_conn_tok" }
    }))
    .expect("fail conn");
    ads_app::ConnectionService::new(&store)
        .create(&fail_conn)
        .expect("create fail conn");

    let out_fail = Command::new(angryscan_bin())
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "connection",
            "test",
            "fail_conn",
        ])
        .env("ADS_PASSPHRASE", "test-passphrase-123")
        .output()
        .expect("run failing connection test");
    assert_eq!(out_fail.status.code(), Some(1));
    let json_fail: Value = serde_json::from_slice(&out_fail.stdout).expect("valid failure JSON");
    assert_eq!(json_fail["ok"], false);
    assert!(json_fail["error"].is_string());
    assert!(
        !String::from_utf8_lossy(&out_fail.stdout).contains("vault-cli-secret-xyz")
            && !String::from_utf8_lossy(&out_fail.stderr).contains("vault-cli-secret-xyz")
    );
}

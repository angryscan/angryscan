#![allow(clippy::too_many_lines)]

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ads_app::{
    MemoryProfile, ScanLifecycleState, ScanOutputTarget, ScanSource, StartScanOptions, TrustConfig,
    Workspace, WorkspaceOpenOptions, WorkspaceStore, start_scan,
};
use ads_cli::commands::Cli;
use ads_extract::ZipWriter;
use ads_pack::{compute_pack_key_id, parse_pubkey_hex};
use ads_store::{ScanStore, WalRecord, replay_wal_readonly};
use clap::{CommandFactory, Parser};
use serde_json::Value;
use tempfile::TempDir;

fn open_portable_isolated(ws: &Path) -> Workspace {
    Workspace::open_with_keystore(
        WorkspaceOpenOptions::portable(ws),
        Box::new(ads_app::InMemoryKeystoreBackend::unavailable()),
    )
    .unwrap()
}

fn run_cli(args: &[&str]) -> Output {
    crate::angryscan_cmd()
        .args(args)
        .output()
        .expect("failed to execute angryscan binary")
}

fn run_cli_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = crate::angryscan_cmd();
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to execute angryscan binary")
}

fn run_cli_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = crate::angryscan_cmd()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn angryscan binary");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("wait child")
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

const INN_YAML: &str = r#"key: "ru.inn.12"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "ru"
tags: ["tax", "id"]
pattern: '\d{12}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - WeightedMod:
      weights: [7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 10
  - WeightedMod:
      weights: [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 11
scoring:
  prior: -1.5
  report_threshold: 0.70
  high_recall_threshold: 0.35
  pattern_llr: 1.0
  full_cell_llr: 3.8
  field_weights:
    inn: 4.5
  field_token_weights:
    inn: 4.5
    timestamp: -6.0
  context_weights:
    инн: 4.5
  left_ctx: 48
  right_ctx: 48
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "500100732259"
      field: "inn"
    - text: "инн 500100732259"
  fp:
    - text: "500100732250"
    - text: "500100732259"
      field: "order_timestamp"
"#;

const TOKEN_YAML: &str = r#"key: "sec.api_token"
version: "1.0.0"
severity: "critical"
category: "secret"
jurisdiction: "global"
tags: ["token"]
pattern: 'TOK-[A-Z0-9]{8}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators:
  - ShannonEntropy:
      min_bits_per_char: 2.5
scoring:
  prior: -1.0
  report_threshold: 0.7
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
    - text: "TOK-A1B2C3D4"
  fp:
    - text: "TOK-11111111"
"#;

fn create_pack_src(dir: &Path, pack_id: &str, detector_yaml: &str, det_key: &str) {
    write_file(
        &dir.join("pack.toml"),
        format!("pack_id = \"{pack_id}\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n")
            .as_bytes(),
    );
    write_file(&dir.join("detectors/det.yaml"), detector_yaml.as_bytes());
    let slug = det_key.replace(['.', '_'], "-");
    let en = format!(
        "detector-{slug}-name = Test {det_key}\ndetector-{slug}-description = Test detector {det_key}\n"
    );
    let ru = format!(
        "detector-{slug}-name = Тест {det_key}\ndetector-{slug}-description = Тестовый детектор {det_key}\n"
    );
    write_file(&dir.join("locales/en.ftl"), en.as_bytes());
    write_file(&dir.join("locales/ru.ftl"), ru.as_bytes());
}

struct PackFixture {
    pack_path: PathBuf,
    pubkey_path: PathBuf,
    pubkey_hex: String,
    key_id_hex: String,
}

fn build_pack_fixture(tmp: &Path, name: &str, pack_id: &str, yaml: &str, key: &str) -> PackFixture {
    let src_dir = tmp.join(format!("src_{name}"));
    create_pack_src(&src_dir, pack_id, yaml, key);

    let sk_path = tmp.join(format!("{name}.key"));
    let pk_path = tmp.join(format!("{name}.pub"));
    let keygen = run_cli(&[
        "pack",
        "keygen",
        "--signing-key-out",
        sk_path.to_str().unwrap(),
        "--pubkey-out",
        pk_path.to_str().unwrap(),
    ]);
    assert!(
        keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen.stderr)
    );

    let pack_path = tmp.join(format!("{name}.adspack"));
    let build = run_cli(&[
        "pack",
        "build",
        "--dir",
        src_dir.to_str().unwrap(),
        "--out",
        pack_path.to_str().unwrap(),
        "--signing-key",
        sk_path.to_str().unwrap(),
    ]);
    assert!(
        build.status.success(),
        "pack build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let pubkey_hex = fs::read_to_string(&pk_path).unwrap().trim().to_owned();
    let pk = parse_pubkey_hex(&pubkey_hex).unwrap();
    let key_id_hex = hex::encode(compute_pack_key_id(&pk));

    PackFixture {
        pack_path,
        pubkey_path: pk_path,
        pubkey_hex,
        key_id_hex,
    }
}

fn setup_workspace_with_packs(tmp: &Path, fixtures: &[(&str, &PackFixture)]) -> PathBuf {
    let ws = tmp.join("ws");
    let init = run_cli(&["--workspace", ws.to_str().unwrap(), "config", "init"]);
    assert!(
        init.status.success(),
        "config init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let mut trusted_pubkeys = Vec::new();
    for (filename, fix) in fixtures {
        fs::copy(&fix.pack_path, ws.join("packs").join(filename)).unwrap();
        if !trusted_pubkeys.contains(&fix.pubkey_hex) {
            trusted_pubkeys.push(fix.pubkey_hex.clone());
        }
    }

    let store = WorkspaceStore::portable(&ws);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys,
        })
        .unwrap();

    ws
}

fn build_signed_docx_bytes(inn_text: &str) -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/>
</Types>"#;

    let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/>
</Relationships>"#;

    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>{inn_text}</w:t></w:r></w:p>
  </w:body>
</w:document>"#
    );

    let sig_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/>"#;
    let origin_sigs = "";

    let entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", doc_xml.as_bytes()),
        ("_xmlsignatures/origin.sigs", origin_sigs.as_bytes()),
        ("_xmlsignatures/sig1.xml", sig_xml.as_bytes()),
    ];

    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    for (name, bytes) in entries {
        writer
            .write_deflated_entry(name, None, &mut Cursor::new(bytes))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn clap_command_tree_debug_assert_and_mask_constraints() {
    Cli::command().debug_assert();

    // `mask` without mode (--dry-run | --out | --in-place) must fail clap parsing
    let no_mode =
        Cli::try_parse_from(["angryscan", "mask", "--scan", "01J00000000000000000000000"]);
    assert!(no_mode.is_err(), "mask without mode must fail clap parsing");

    // `mask` with multiple modes must fail clap parsing
    let two_modes = Cli::try_parse_from([
        "angryscan",
        "mask",
        "--scan",
        "01J00000000000000000000000",
        "--dry-run",
        "--in-place",
    ]);
    assert!(two_modes.is_err(), "mask with two modes must fail clap");

    // `--backup-ext` with `--dry-run` or `--out` must fail clap parsing
    let bak_dry = Cli::try_parse_from([
        "angryscan",
        "mask",
        "--scan",
        "01J00000000000000000000000",
        "--dry-run",
        "--backup-ext",
        ".bak",
    ]);
    assert!(
        bak_dry.is_err(),
        "--backup-ext with --dry-run must be rejected by clap"
    );

    let bak_out = Cli::try_parse_from([
        "angryscan",
        "mask",
        "--scan",
        "01J00000000000000000000000",
        "--out",
        "/tmp/out",
        "--backup-ext",
        ".bak",
    ]);
    assert!(
        bak_out.is_err(),
        "--backup-ext with --out must be rejected by clap"
    );

    let bak_inplace = Cli::try_parse_from([
        "angryscan",
        "mask",
        "--scan",
        "01J00000000000000000000000",
        "--in-place",
        "--backup-ext",
        ".bak",
    ]);
    assert!(
        bak_inplace.is_ok(),
        "--backup-ext with --in-place must parse: {bak_inplace:?}"
    );
}

#[test]
fn config_profile_and_job_commands_work_by_id_and_external_path() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws_cfg");

    // config init --portable
    let init = run_cli(&[
        "config",
        "init",
        "--portable",
        ws.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        init.status.success(),
        "config init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(init_json["initialized"], true);
    assert!(ws.join("config.toml").is_file());
    assert!(ws.join("packs/trust.toml").is_file());

    // config show & validate (via ADS_WORKSPACE env var)
    let show = run_cli_with_env(
        &["config", "show", "--json"],
        &[("ADS_WORKSPACE", ws.to_str().unwrap())],
    );
    assert!(show.status.success());
    let show_json: Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(show_json["config"]["schema_version"], 1);

    let validate = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "config",
        "validate",
        "--json",
    ]);
    assert!(validate.status.success());
    let val_json: Value = serde_json::from_slice(&validate.stdout).unwrap();
    assert_eq!(val_json["valid"], true);

    // profile create / list / show (by ID and by arbitrary .toml path)
    let p_create = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "profile",
        "create",
        "strict_pii",
        "--scan-profile",
        "high-recall",
        "--read-plan",
        "fast-scan",
        "--enable",
        "ru.inn.12",
        "--disable",
        "sec.api_token",
        "--min-severity",
        "high",
        "--json",
    ]);
    assert!(
        p_create.status.success(),
        "profile create failed: {}",
        String::from_utf8_lossy(&p_create.stderr)
    );

    let p_list = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "profile",
        "list",
        "--json",
    ]);
    assert!(p_list.status.success());
    let p_list_json: Value = serde_json::from_slice(&p_list.stdout).unwrap();
    assert_eq!(p_list_json.as_array().unwrap().len(), 1);
    assert_eq!(p_list_json[0]["id"], "strict_pii");

    let p_show_id = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "profile",
        "show",
        "strict_pii",
        "--json",
    ]);
    assert!(p_show_id.status.success());
    let p_show_json: Value = serde_json::from_slice(&p_show_id.stdout).unwrap();
    assert_eq!(p_show_json["scan_profile"], "high_recall");
    assert_eq!(p_show_json["read_plan"], "fast_scan");

    let ext_profile_path = tmp.path().join("external-profile.toml");
    fs::copy(ws.join("profiles/strict_pii.toml"), &ext_profile_path).unwrap();
    let p_show_path = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "profile",
        "show",
        ext_profile_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(p_show_path.status.success());

    // job create / list / show (by ID and by arbitrary .toml path)
    let data_dir = tmp.path().join("scan_data");
    fs::create_dir_all(&data_dir).unwrap();
    let j_create = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "job",
        "create",
        "nightly",
        "--path",
        data_dir.to_str().unwrap(),
        "--profile",
        "strict_pii",
        "--memory-profile",
        "quiet",
        "--json",
    ]);
    assert!(
        j_create.status.success(),
        "job create failed: {}",
        String::from_utf8_lossy(&j_create.stderr)
    );

    let j_list = run_cli(&["--workspace", ws.to_str().unwrap(), "job", "list", "--json"]);
    assert!(j_list.status.success());
    let j_list_json: Value = serde_json::from_slice(&j_list.stdout).unwrap();
    assert_eq!(j_list_json.as_array().unwrap().len(), 1);
    assert_eq!(j_list_json[0]["id"], "nightly");

    let j_show_id = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "job",
        "show",
        "nightly",
        "--json",
    ]);
    assert!(j_show_id.status.success());

    let ext_job_path = tmp.path().join("custom-job.toml");
    fs::copy(ws.join("jobs/nightly.toml"), &ext_job_path).unwrap();
    let j_show_path = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "job",
        "show",
        ext_job_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(j_show_path.status.success());

    // config validate rejects invalid TOML
    write_file(
        &ws.join("config.toml"),
        b"schema_version = 1\nunknown_field = 42\n",
    );
    let bad_val = run_cli(&["--workspace", ws.to_str().unwrap(), "config", "validate"]);
    assert!(!bad_val.status.success());
}

#[test]
fn scan_modes_jobs_profiles_streaming_untrusted_and_incremental() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let tok_fix = build_pack_fixture(tmp.path(), "tok", "ads.tok", TOKEN_YAML, "sec.api_token");
    let ws = setup_workspace_with_packs(
        tmp.path(),
        &[("inn.adspack", &inn_fix), ("tok.adspack", &tok_fix)],
    );

    let corpus = tmp.path().join("docs");
    write_file(&corpus.join("a.txt"), "ИНН 500100732259\n".as_bytes());
    write_file(&corpus.join("b.txt"), "secret TOK-A1B2C3D4\n".as_bytes());
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    for p in [corpus.join("a.txt"), corpus.join("b.txt")] {
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(past)
            .unwrap();
    }

    // 1. Directory scan with --store-context 24 + --json
    let scan1 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        corpus.to_str().unwrap(),
        "--store-context",
        "24",
    ]);
    assert!(
        scan1.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan1.stderr)
    );
    let scan1_stdout = String::from_utf8_lossy(&scan1.stdout);
    assert!(!scan1_stdout.contains("value_hmac"));
    let scan1_json: Value = serde_json::from_str(&scan1_stdout).unwrap();
    let ulid1 = scan1_json["scan_ulid"].as_str().unwrap().to_owned();
    assert_eq!(scan1_json["affected_objects"], 2);
    assert_eq!(scan1_json["total_occurrences"], 2);

    // 2. External --job /tmp/.../custom-job.toml + --profile
    let prof_path = tmp.path().join("only_inn_prof.toml");
    write_file(
        &prof_path,
        b"schema_version = 1\nid = \"only_inn\"\nenabled_detectors = [\"ru.inn.12\"]\n",
    );
    let job_path = tmp.path().join("custom-job.toml");
    write_file(
        &job_path,
        format!(
            "schema_version = 1\nid = \"ext_job\"\ntargets = [\"{}\"]\nprofile = \"{}\"\n",
            corpus.display(),
            prof_path.display()
        )
        .as_bytes(),
    );
    let scan_job = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--job",
        job_path.to_str().unwrap(),
    ]);
    assert!(
        scan_job.status.success(),
        "scan --job failed: {}",
        String::from_utf8_lossy(&scan_job.stderr)
    );
    let scan_job_json: Value = serde_json::from_slice(&scan_job.stdout).unwrap();
    assert_eq!(scan_job_json["affected_objects"], 1);
    assert_eq!(scan_job_json["total_occurrences"], 1);

    // 3. --stream-out jsonl | csv | sarif (no store pollution) + reject html/xlsx
    let stream_jsonl = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scan",
        corpus.to_str().unwrap(),
        "--stream-out",
        "jsonl",
    ]);
    assert!(stream_jsonl.status.success());
    let jsonl_str = String::from_utf8_lossy(&stream_jsonl.stdout);
    assert!(jsonl_str.contains("ru.inn.12"));
    assert!(!jsonl_str.contains("value_hmac"));

    let stream_csv_path = tmp.path().join("stream.csv");
    let stream_csv = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scan",
        corpus.to_str().unwrap(),
        "--stream-out",
        "csv",
        "--excel-bom",
        "--out",
        stream_csv_path.to_str().unwrap(),
    ]);
    assert!(stream_csv.status.success());
    let csv_bytes = fs::read(&stream_csv_path).unwrap();
    assert!(csv_bytes.starts_with(b"\xEF\xBB\xBF"), "missing UTF-8 BOM");

    let stream_sarif = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scan",
        corpus.to_str().unwrap(),
        "--stream-out",
        "sarif",
    ]);
    assert!(stream_sarif.status.success());
    let sarif_json: Value = serde_json::from_slice(&stream_sarif.stdout).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");

    for bad_fmt in ["html", "xlsx"] {
        let bad = run_cli(&[
            "--workspace",
            ws.to_str().unwrap(),
            "--lang",
            "en",
            "scan",
            corpus.to_str().unwrap(),
            "--stream-out",
            bad_fmt,
        ]);
        assert!(!bad.status.success(), "--stream-out {bad_fmt} must fail");
        let stderr = String::from_utf8_lossy(&bad.stderr);
        assert!(
            stderr.contains("angryscan export"),
            "expected post-scan export hint for {bad_fmt}, got: {stderr}"
        );
    }

    // 4. --fast-scan + --stall-timeout + --threads + --memory-profile
    let fast = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        corpus.to_str().unwrap(),
        "--fast-scan",
        "--stall-timeout",
        "0",
        "--threads",
        "1",
        "--memory-profile",
        "quiet",
    ]);
    assert!(
        fast.status.success(),
        "fast scan failed: {}",
        String::from_utf8_lossy(&fast.stderr)
    );

    // 5. --incremental and --incremental-from skip unchanged objects from baseline
    let inc_latest = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        corpus.to_str().unwrap(),
        "--incremental",
    ]);
    assert!(
        inc_latest.status.success(),
        "incremental (--incremental) scan failed: {}",
        String::from_utf8_lossy(&inc_latest.stderr)
    );
    let inc_latest_json: Value = serde_json::from_slice(&inc_latest.stdout).unwrap();
    assert_eq!(inc_latest_json["skipped_pre_scan"], 2);
    assert_eq!(inc_latest_json["affected_objects"], 0);

    let inc = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        corpus.to_str().unwrap(),
        "--incremental-from",
        &ulid1,
    ]);
    assert!(
        inc.status.success(),
        "incremental scan failed: {}",
        String::from_utf8_lossy(&inc.stderr)
    );
    let inc_json: Value = serde_json::from_slice(&inc.stdout).unwrap();
    assert_eq!(inc_json["skipped_pre_scan"], 2);
    assert_eq!(inc_json["affected_objects"], 0);

    // 6. --allow-untrusted-packs: rejected without flag, warns to stderr + writes meta.json with flag
    let untrusted_ws = tmp.path().join("ws_untrusted");
    let untrusted_init = run_cli(&[
        "--workspace",
        untrusted_ws.to_str().unwrap(),
        "config",
        "init",
    ]);
    assert!(untrusted_init.status.success());
    let empty_trust = WorkspaceStore::portable(&untrusted_ws);
    empty_trust
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: Vec::new(),
        })
        .unwrap();

    let rejected = run_cli(&[
        "--workspace",
        untrusted_ws.to_str().unwrap(),
        "--lang",
        "en",
        "scan",
        corpus.to_str().unwrap(),
        "--packs",
        inn_fix.pack_path.to_str().unwrap(),
    ]);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("--allow-untrusted-packs"),
        "stderr: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );

    let allowed = run_cli(&[
        "--workspace",
        untrusted_ws.to_str().unwrap(),
        "--lang",
        "en",
        "--allow-untrusted-packs",
        "--json",
        "scan",
        corpus.to_str().unwrap(),
        "--packs",
        inn_fix.pack_path.to_str().unwrap(),
    ]);
    assert!(
        allowed.status.success(),
        "scan --allow-untrusted-packs failed: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );

    // Explicit --packs + --pubkey override passes without --allow-untrusted-packs
    let trusted_override = run_cli(&[
        "--workspace",
        untrusted_ws.to_str().unwrap(),
        "--json",
        "scan",
        corpus.to_str().unwrap(),
        "--packs",
        inn_fix.pack_path.to_str().unwrap(),
        "--pubkey",
        inn_fix.pubkey_path.to_str().unwrap(),
    ]);
    assert!(
        trusted_override.status.success(),
        "scan with explicit --packs + --pubkey failed: {}",
        String::from_utf8_lossy(&trusted_override.stderr)
    );
    let allowed_stderr = String::from_utf8_lossy(&allowed.stderr);
    assert!(
        allowed_stderr.contains(&inn_fix.key_id_hex) && allowed_stderr.contains("untrusted"),
        "expected cli-warning-untrusted-pack in stderr, got: {allowed_stderr}"
    );
    let allowed_json: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    let untrusted_ulid = allowed_json["scan_ulid"].as_str().unwrap();
    let meta_str = fs::read_to_string(
        untrusted_ws
            .join("scans")
            .join(untrusted_ulid)
            .join("meta.json"),
    )
    .unwrap();
    let meta_json: Value = serde_json::from_str(&meta_str).unwrap();
    assert_eq!(meta_json["untrusted_packs_allowed"], true);
    assert_eq!(meta_json["untrusted_pack_ids"][0], "ads.inn");

    // 7. --stdin scan
    let stdin_scan = run_cli_with_stdin(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "scan",
            "--stdin",
        ],
        "ИНН 500100732259\n".as_bytes(),
    );
    assert!(
        stdin_scan.status.success(),
        "stdin scan failed: {}",
        String::from_utf8_lossy(&stdin_scan.stderr)
    );
    let stdin_json: Value = serde_json::from_slice(&stdin_scan.stdout).unwrap();
    assert_eq!(stdin_json["total_occurrences"], 1);
}

#[test]
fn scan_ci_exit_codes_fail_on_and_strict_errors() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let dir = tmp.path().join("ci_data");
    let hit_file = dir.join("hit.txt");
    write_file(&hit_file, "ИНН 500100732259\n".as_bytes());

    // --fail-on high triggers exit code 2
    let code2 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--quiet",
        "--json",
        "scan",
        dir.to_str().unwrap(),
        "--fail-on",
        "high",
    ]);
    assert_eq!(code2.status.code(), Some(2));

    // --fail-on critical with only high finding returns 0
    let code0 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--quiet",
        "scan",
        dir.to_str().unwrap(),
        "--fail-on",
        "critical",
    ]);
    assert_eq!(code0.status.code(), Some(0));

    // Unreadable file (chmod 000 on unix when non-root) for --strict-errors test
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let only_err_dir = tmp.path().join("only_err");
        let unreadable = only_err_dir.join("locked.txt");
        write_file(&unreadable, b"secret");
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let is_readable_anyway = fs::read(&unreadable).is_ok();
        if !is_readable_anyway {
            let strict_3 = run_cli(&[
                "--workspace",
                ws.to_str().unwrap(),
                "--quiet",
                "scan",
                only_err_dir.to_str().unwrap(),
                "--strict-errors",
            ]);
            assert_eq!(strict_3.status.code(), Some(3));

            let no_strict_0 = run_cli(&[
                "--workspace",
                ws.to_str().unwrap(),
                "--quiet",
                "scan",
                only_err_dir.to_str().unwrap(),
            ]);
            assert_eq!(no_strict_0.status.code(), Some(0));

            // Precedence 2 > 3 when both finding >= fail-on and errored file exist
            write_file(
                &only_err_dir.join("hit.txt"),
                "ИНН 500100732259\n".as_bytes(),
            );
            let both_2 = run_cli(&[
                "--workspace",
                ws.to_str().unwrap(),
                "--quiet",
                "--json",
                "scan",
                only_err_dir.to_str().unwrap(),
                "--fail-on",
                "high",
                "--strict-errors",
            ]);
            assert_eq!(both_2.status.code(), Some(2));
        }

        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
    }
}

#[test]
fn scans_list_show_diff_delete_never_serialize_value_hmac() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let tok_fix = build_pack_fixture(tmp.path(), "tok", "ads.tok", TOKEN_YAML, "sec.api_token");
    let ws = setup_workspace_with_packs(
        tmp.path(),
        &[("inn.adspack", &inn_fix), ("tok.adspack", &tok_fix)],
    );

    let data = tmp.path().join("diff_data");
    write_file(&data.join("f1.txt"), "ИНН 500100732259\n".as_bytes());

    let s1 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(s1.status.success());
    let u1 = serde_json::from_slice::<Value>(&s1.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    write_file(&data.join("f2.txt"), "TOK-A1B2C3D4\n".as_bytes());
    let s2 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(s2.status.success());
    let u2 = serde_json::from_slice::<Value>(&s2.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // list (text & json)
    let list_txt = run_cli(&["--workspace", ws.to_str().unwrap(), "scans", "list"]);
    assert!(list_txt.status.success());
    assert!(String::from_utf8_lossy(&list_txt.stdout).contains(&u1));
    assert!(String::from_utf8_lossy(&list_txt.stdout).contains(&u2));

    let list_json = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scans",
        "list",
        "--json",
    ]);
    assert!(list_json.status.success());
    let list_str = String::from_utf8_lossy(&list_json.stdout);
    assert!(!list_str.contains("value_hmac"));

    // show (text & json)
    let show_txt = run_cli(&["--workspace", ws.to_str().unwrap(), "scans", "show", &u2]);
    assert!(show_txt.status.success());
    let show_json = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scans",
        "show",
        &u2,
        "--json",
    ]);
    assert!(show_json.status.success());
    let show_str = String::from_utf8_lossy(&show_json.stdout);
    assert!(!show_str.contains("value_hmac"));
    let show_val: Value = serde_json::from_str(&show_str).unwrap();
    assert_eq!(show_val["summary"]["affected_objects"], 2);

    // diff (text & json)
    let diff_txt = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scans",
        "diff",
        &u1,
        &u2,
    ]);
    assert!(diff_txt.status.success());
    let diff_json = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scans",
        "diff",
        &u1,
        &u2,
        "--json",
    ]);
    assert!(diff_json.status.success());
    let diff_str = String::from_utf8_lossy(&diff_json.stdout);
    assert!(
        !diff_str.contains("value_hmac"),
        "scans diff JSON must NEVER serialize value_hmac: {diff_str}"
    );
    let diff_val: Value = serde_json::from_str(&diff_str).unwrap();
    assert_eq!(
        diff_val["path_diff"]["added_paths"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        diff_val["value_diff"]["new_leaks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // delete
    let del = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scans",
        "delete",
        &u1,
        "--json",
    ]);
    assert!(del.status.success());
    let show_deleted = run_cli(&["--workspace", ws.to_str().unwrap(), "scans", "show", &u1]);
    assert!(!show_deleted.status.success());
}

#[test]
fn export_all_five_formats_group_by_reveal_and_paused_hint() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let data = tmp.path().join("exp_data");
    write_file(
        &data.join("doc.csv"),
        "inn,name\n500100732259,Alice\n".as_bytes(),
    );

    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. jsonl (stdout & --group-by value)
    let jsonl = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "--format",
        "jsonl",
        "--group-by",
        "value",
    ]);
    assert!(
        jsonl.status.success(),
        "jsonl export failed: {}",
        String::from_utf8_lossy(&jsonl.stderr)
    );
    let jsonl_str = String::from_utf8_lossy(&jsonl.stdout);
    assert!(!jsonl_str.contains("500100732259"));
    assert!(!jsonl_str.contains("value_hmac"));

    // 2. csv --excel-bom
    let csv_out = tmp.path().join("report.csv");
    let csv = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "-f",
        "csv",
        "--excel-bom",
        "-o",
        csv_out.to_str().unwrap(),
    ]);
    assert!(csv.status.success());
    assert!(fs::read(&csv_out).unwrap().starts_with(b"\xEF\xBB\xBF"));

    // 3. sarif
    let sarif = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "-f",
        "sarif",
    ]);
    assert!(sarif.status.success());
    let sarif_val: Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");

    // 4. html
    let html_out = tmp.path().join("report.html");
    let html = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "-f",
        "html",
        "-o",
        html_out.to_str().unwrap(),
    ]);
    assert!(html.status.success());
    let html_str = fs::read_to_string(&html_out).unwrap();
    assert!(html_str.contains("<html"));

    // 5. xlsx (requires --out; succeeds with --out)
    let xlsx_no_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "-f",
        "xlsx",
    ]);
    assert!(!xlsx_no_out.status.success());

    let xlsx_out = tmp.path().join("report.xlsx");
    let xlsx = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "-f",
        "xlsx",
        "-o",
        xlsx_out.to_str().unwrap(),
    ]);
    assert!(xlsx.status.success());
    assert!(fs::read(&xlsx_out).unwrap().starts_with(b"PK\x03\x04"));

    // 6. --include-raw-values without --reveal-on-export fails with localized hint
    let raw_fail = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--lang",
        "en",
        "export",
        &ulid,
        "-f",
        "jsonl",
        "--include-raw-values",
    ]);
    assert!(!raw_fail.status.success());
    assert!(
        String::from_utf8_lossy(&raw_fail.stderr).contains("--reveal-on-export"),
        "stderr: {}",
        String::from_utf8_lossy(&raw_fail.stderr)
    );

    // 7. --include-raw-values --reveal-on-export succeeds and outputs raw value
    let raw_ok = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "-f",
        "jsonl",
        "--include-raw-values",
        "--reveal-on-export",
    ]);
    assert!(
        raw_ok.status.success(),
        "reveal-on-export failed: {}",
        String::from_utf8_lossy(&raw_ok.stderr)
    );
    let raw_ok_stdout = String::from_utf8_lossy(&raw_ok.stdout);
    assert!(
        raw_ok_stdout.contains("500100732259"),
        "expected raw value in stdout, got: {raw_ok_stdout} (stderr: {})",
        String::from_utf8_lossy(&raw_ok.stderr)
    );

    // 8. Paused scan export --group-by value fails with cli-hint-resume-scan
    let facade_ws = open_portable_isolated(&ws);
    let big_file = data.join("big.txt");
    write_file(&big_file, &"ИНН 500100732259\n".repeat(4096).into_bytes());
    let session = start_scan(
        &facade_ws,
        ScanSource::fs_paths(vec![big_file]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            memory_profile: Some(MemoryProfile::Quiet),
            ..StartScanOptions::default()
        },
    )
    .unwrap();
    session.pause();
    let paused_out = session.wait().unwrap();
    let paused_ulid = paused_out.scan_ulid.unwrap();
    // Ensure it's marked Paused for deterministic test even if fast machine completed it
    if !matches!(paused_out.final_state, ScanLifecycleState::Paused { .. }) {
        let paused_dir = ws.join("scans").join(&paused_ulid);
        let mut meta = ads_store::ScanMeta::read(&paused_dir).unwrap();
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&paused_dir, &meta).unwrap();
        let _ = fs::remove_file(paused_dir.join("distinct/index.bin"));
        for idx in 0..64 {
            let _ = fs::remove_file(paused_dir.join(format!("distinct/p{idx:02}.seg")));
        }
    }
    let paused_export = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--lang",
        "en",
        "export",
        &paused_ulid,
        "-f",
        "jsonl",
        "--group-by",
        "value",
    ]);
    assert!(!paused_export.status.success());
    assert!(
        String::from_utf8_lossy(&paused_export.stderr).contains("--resume"),
        "expected cli-hint-resume-scan, got: {}",
        String::from_utf8_lossy(&paused_export.stderr)
    );
}

#[test]
fn reveal_masks_neighboring_pii_by_default_and_supports_raw_mode() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let tok_fix = build_pack_fixture(tmp.path(), "tok", "ads.tok", TOKEN_YAML, "sec.api_token");
    let ws = setup_workspace_with_packs(
        tmp.path(),
        &[("inn.adspack", &inn_fix), ("tok.adspack", &tok_fix)],
    );

    let data = tmp.path().join("rev_data");
    write_file(
        &data.join("pair.txt"),
        "Клиент ИНН 500100732259 ключ TOK-A1B2C3D4 конец.\n".as_bytes(),
    );

    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // Default --context uses MaskAllFindings -> hides neighboring PII too!
    let ctx_safe = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--object",
        "1",
        "--finding",
        "0",
        "--context",
        "--radius",
        "64",
    ]);
    assert!(
        ctx_safe.status.success(),
        "reveal --context failed: {}",
        String::from_utf8_lossy(&ctx_safe.stderr)
    );
    let safe_str = String::from_utf8_lossy(&ctx_safe.stdout);
    assert!(!safe_str.contains("value_hmac"));
    assert!(
        !safe_str.contains("500100732259"),
        "safe context leaked target INN: {safe_str}"
    );
    assert!(
        !safe_str.contains("TOK-A1B2C3D4"),
        "safe context leaked neighboring token: {safe_str}"
    );
    let safe_json: Value = serde_json::from_str(&safe_str).unwrap();
    assert_eq!(safe_json["findings"][0]["mode"], "mask-all");
    assert!(safe_json["findings"][0]["matched_value"].is_null());

    // --context --context-mode raw reveals raw target and context
    let ctx_raw = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--object",
        "1",
        "--finding",
        "0",
        "--context",
        "--context-mode",
        "raw",
    ]);
    assert!(ctx_raw.status.success());
    let raw_str = String::from_utf8_lossy(&ctx_raw.stdout);
    assert!(!raw_str.contains("value_hmac"));
    let raw_json: Value = serde_json::from_str(&raw_str).unwrap();
    assert_eq!(raw_json["findings"][0]["mode"], "raw");
    assert!(raw_json["findings"][0]["matched_value"].as_str().is_some());

    // reveal without --context defaults to Raw value reveal (radius=0)
    let val_only = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--object",
        "1",
    ]);
    assert!(val_only.status.success());
    let val_json: Value = serde_json::from_slice(&val_only.stdout).unwrap();
    assert_eq!(val_json["findings"].as_array().unwrap().len(), 2);

    // Regression (F1): --radius without --context or --context-mode must still default to MaskAllFindings
    let radius_only = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--object",
        "1",
        "--finding",
        "0",
        "--radius",
        "32",
    ]);
    assert!(radius_only.status.success());
    let radius_only_str = String::from_utf8_lossy(&radius_only.stdout);
    assert!(!radius_only_str.contains("500100732259"));
    assert!(!radius_only_str.contains("TOK-A1B2C3D4"));
    let radius_only_json: Value = serde_json::from_str(&radius_only_str).unwrap();
    assert_eq!(radius_only_json["findings"][0]["mode"], "mask-all");
    assert!(radius_only_json["findings"][0]["matched_value"].is_null());

    // Regression (F1): --context-mode raw --radius 32 in text mode must print context line
    let raw_text_radius = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "reveal",
        "--scan",
        &ulid,
        "--object",
        "1",
        "--finding",
        "0",
        "--context-mode",
        "raw",
        "--radius",
        "32",
    ]);
    assert!(raw_text_radius.status.success());
    let raw_text_stdout = String::from_utf8_lossy(&raw_text_radius.stdout);
    assert!(
        raw_text_stdout.contains("  context: "),
        "expected context line in text output, got: {raw_text_stdout}"
    );
    assert!(raw_text_stdout.contains("500100732259"));
}

#[test]
fn mask_dry_run_single_out_multi_root_out_signed_docx_and_in_place_wal() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let root_a = tmp.path().join("root_a");
    let root_b = tmp.path().join("root_b");
    let file_a = root_a.join("shared.csv");
    let file_b = root_b.join("shared.csv");
    let orig_a = b"inn,name\n500100732259,Alice\n";
    let orig_b = b"inn,name\n500100732259,Bob\n";
    write_file(&file_a, orig_a);
    write_file(&file_b, orig_b);

    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        root_a.to_str().unwrap(),
        root_b.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let scan_ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. --dry-run does not modify a single byte or write RemediationEvent
    let dry = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &scan_ulid,
        "--dry-run",
    ]);
    assert!(dry.status.success());
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["masked_objects"], 2);
    assert_eq!(dry_json["remediation_events_recorded"], 0);
    assert_eq!(fs::read(&file_a).unwrap(), orig_a);
    assert_eq!(fs::read(&file_b).unwrap(), orig_b);

    let wal_path = ws.join("scans").join(&scan_ulid).join("ledger/wal.seg");
    let count_remediations = |wal: &Path| -> usize {
        replay_wal_readonly(wal)
            .unwrap()
            .records
            .iter()
            .filter(|rec| matches!(rec, WalRecord::RemediationEvent { .. }))
            .count()
    };
    assert_eq!(count_remediations(&wal_path), 0);

    // 2. Single-object --out /tmp/.../cleaned.csv writes exact file; --out /tmp/.../dir/ writes inside dir
    let exact_csv = tmp.path().join("cleaned.csv");
    let single_exact = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "mask",
        "--scan",
        &scan_ulid,
        "--object",
        "1",
        "--out",
        exact_csv.to_str().unwrap(),
    ]);
    assert!(
        single_exact.status.success(),
        "single exact --out failed: {}",
        String::from_utf8_lossy(&single_exact.stderr)
    );
    assert!(exact_csv.is_file());
    assert!(
        !fs::read_to_string(&exact_csv)
            .unwrap()
            .contains("500100732259")
    );

    let dir_slash = format!("{}/", tmp.path().join("single_dir").display());
    let single_dir = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "mask",
        "--scan",
        &scan_ulid,
        "--object",
        "1",
        "--out",
        &dir_slash,
    ]);
    assert!(single_dir.status.success());
    assert!(tmp.path().join("single_dir/shared.csv").is_file());

    // 3. Multi-root batch --out <dir> prevents collisions; repeat without --force fails; with --force succeeds
    let batch_dir = tmp.path().join("batch_out");
    let batch_1 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &scan_ulid,
        "--out",
        batch_dir.to_str().unwrap(),
    ]);
    assert!(
        batch_1.status.success(),
        "batch --out failed: {}",
        String::from_utf8_lossy(&batch_1.stderr)
    );
    let batch_1_json: Value = serde_json::from_slice(&batch_1.stdout).unwrap();
    assert_eq!(batch_1_json["masked_objects"], 2);
    assert_eq!(batch_1_json["remediation_events_recorded"], 0);
    let out_0 = PathBuf::from(batch_1_json["objects"][0]["output_path"].as_str().unwrap());
    let out_1 = PathBuf::from(batch_1_json["objects"][1]["output_path"].as_str().unwrap());
    assert_ne!(out_0, out_1);
    assert!(out_0.is_file() && out_1.is_file());

    let batch_noclobber = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &scan_ulid,
        "--out",
        batch_dir.to_str().unwrap(),
    ]);
    assert_eq!(batch_noclobber.status.code(), Some(1));
    let noclobber_json: Value = serde_json::from_slice(&batch_noclobber.stdout).unwrap();
    assert_eq!(noclobber_json["aborted_objects"], 2);

    let batch_force = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &scan_ulid,
        "--out",
        batch_dir.to_str().unwrap(),
        "--force",
    ]);
    assert!(batch_force.status.success());

    // 4. Signed DOCX rejected even with --force (without --allow-break-signatures),
    //    and masked + signature stripped + stderr warning with --allow-break-signatures
    let docx_path = tmp.path().join("signed.docx");
    write_file(&docx_path, &build_signed_docx_bytes("ИНН 500100732259"));
    let docx_scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        docx_path.to_str().unwrap(),
    ]);
    assert!(docx_scan.status.success());
    let docx_ulid = serde_json::from_slice::<Value>(&docx_scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    let docx_out = tmp.path().join("signed_masked.docx");
    let docx_rejected = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--lang",
        "en",
        "--json",
        "mask",
        "--scan",
        &docx_ulid,
        "--object",
        "1",
        "--out",
        docx_out.to_str().unwrap(),
        "--force",
    ]);
    assert_eq!(docx_rejected.status.code(), Some(1));
    assert!(!docx_out.exists());
    let rej_json: Value = serde_json::from_slice(&docx_rejected.stdout).unwrap();
    assert_eq!(rej_json["objects"][0]["status"], "aborted_digitally_signed");
    assert!(
        String::from_utf8_lossy(&docx_rejected.stderr).contains("--allow-break-signatures"),
        "expected cli-hint-allow-break-signatures, got: {}",
        String::from_utf8_lossy(&docx_rejected.stderr)
    );

    let docx_allowed = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &docx_ulid,
        "--object",
        "1",
        "--out",
        docx_out.to_str().unwrap(),
        "--force",
        "--allow-break-signatures",
    ]);
    assert!(
        docx_allowed.status.success(),
        "signed docx mask failed: {}",
        String::from_utf8_lossy(&docx_allowed.stderr)
    );
    assert!(docx_out.is_file());
    assert!(
        String::from_utf8_lossy(&docx_allowed.stderr).contains("DigitalSignatureStripped"),
        "stderr: {}",
        String::from_utf8_lossy(&docx_allowed.stderr)
    );

    // 5. --in-place --backup-ext .bak masks file, creates .bak, warns about PII in backup, and appends RemediationEvent
    let inplace = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &scan_ulid,
        "--object",
        "1",
        "--in-place",
        "--backup-ext",
        ".bak",
    ]);
    assert!(
        inplace.status.success(),
        "in-place mask failed: {}",
        String::from_utf8_lossy(&inplace.stderr)
    );
    let inplace_stderr = String::from_utf8_lossy(&inplace.stderr);
    assert!(inplace_stderr.contains("PII"), "stderr: {inplace_stderr}");
    let inplace_json: Value = serde_json::from_slice(&inplace.stdout).unwrap();
    assert_eq!(inplace_json["masked_objects"], 1);
    assert_eq!(inplace_json["remediation_events_recorded"], 1);

    let bak_path = root_a.join("shared.csv.bak");
    assert_eq!(fs::read(&bak_path).unwrap(), orig_a);
    assert!(
        !fs::read_to_string(&file_a)
            .unwrap()
            .contains("500100732259")
    );
    assert_eq!(count_remediations(&wal_path), 1);
    // ScanStore::open_readonly still succeeds with intact Stage A index
    let store_ro = ScanStore::open_readonly(ws.join("scans").join(&scan_ulid)).unwrap();
    assert_eq!(store_ro.scan_summary().affected_objects, 2);
}

#[test]
fn facade_resume_and_cli_resume_completes_paused_scan() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let data = tmp.path().join("resume_data");
    write_file(&data.join("a.txt"), "ИНН 500100732259\n".as_bytes());

    let facade_ws = open_portable_isolated(&ws);
    let big_file = data.join("big.txt");
    write_file(&big_file, &"ИНН 500100732259\n".repeat(4096).into_bytes());
    let session = start_scan(
        &facade_ws,
        ScanSource::fs_paths(vec![big_file]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            memory_profile: Some(MemoryProfile::Quiet),
            ..StartScanOptions::default()
        },
    )
    .unwrap();
    session.pause();
    let paused = session.wait().unwrap();
    let ulid = paused.scan_ulid.unwrap();
    let scan_dir = ws.join("scans").join(&ulid);
    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir).unwrap();
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir, &meta).unwrap();
    }

    let resumed = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--resume",
        &ulid,
        "--retry-errors",
    ]);
    assert!(
        resumed.status.success(),
        "resume failed: {}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let resumed_json: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resumed_json["scan_ulid"], ulid);
    assert_eq!(resumed_json["status"], "Completed");
}

const CARD_PAN_YAML: &str = r#"key: "card.pan"
version: "1.0.0"
severity: "critical"
category: "finance"
jurisdiction: "global"
tags: ["pci", "card"]
pattern: '\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - "Luhn"
scoring:
  prior: -0.5
  report_threshold: 0.70
  pattern_llr: 1.5
  field_weights:
    pan: 3.0
  context_weights:
    card: 1.5
  left_ctx: 48
  right_ctx: 48
mask_default:
  strategy: "PreserveFormat"
  keep_first: 4
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "card 4276 3800 1234 5679 here"
      field: "pan"
  fp:
    - text: "not valid 4276 3800 1234 5670"
"#;

#[test]
fn scan_stall_timeout_zero_canonical_status_and_job_trigger() {
    let help = run_cli(&["scan", "--help"]);
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_stdout.contains("0 disables stall watchdog"),
        "expected stall-timeout help to mention '0 disables stall watchdog', got: {help_stdout}"
    );

    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let corpus = tmp.path().join("stall_corpus");
    write_file(&corpus.join("a.txt"), "ИНН 500100732259\n".as_bytes());

    let prof_path = tmp.path().join("stall_60_prof.toml");
    write_file(
        &prof_path,
        b"schema_version = 1\nid = \"stall_60\"\nstall_timeout_secs = 60\n",
    );
    let job_path = tmp.path().join("nightly_stall.toml");
    write_file(
        &job_path,
        format!(
            "schema_version = 1\nid = \"nightly_job\"\ntargets = [\"{}\"]\nprofile = \"{}\"\n",
            corpus.display(),
            prof_path.display()
        )
        .as_bytes(),
    );

    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--job",
        job_path.to_str().unwrap(),
        "--stall-timeout",
        "0",
    ]);
    assert!(
        scan.status.success(),
        "scan with --stall-timeout 0 failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan_json: Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(scan_json["status"], "Completed");
    assert!(
        scan_json["distinct_values"].is_u64(),
        "expected distinct_values in scan summary JSON: {scan_json}"
    );

    let ulid = scan_json["scan_ulid"].as_str().unwrap();
    let spec_raw = fs::read_to_string(ws.join("scans").join(ulid).join("scan_spec.json")).unwrap();
    let spec_json: Value = serde_json::from_str(&spec_raw).unwrap();
    assert_eq!(spec_json["object_stall_timeout_secs"], 0);
    assert_eq!(spec_json["job_id"], "nightly_job");
    assert_eq!(spec_json["trigger"], "Cli");

    // Canonical serde JSON for Paused state (`{"Paused":{"epoch":0}}`)
    #[cfg(unix)]
    {
        // Keep the single-threaded scan in `Running` for several seconds (many files
        // with repeated INN matches exercising detection + SQLite writes) so `SIGINT`
        // reliably lands before completion under any CPU speed, while keeping disk
        // footprint modest (~15 MiB) and pausing quickly between files once signalled.
        let slow_corpus = tmp.path().join("slow_pause_corpus");
        let matches_block = "ИНН 500100732259\n".repeat(250);
        let filler =
            "normal non-sensitive corporate log line without identifiers 12345\n".repeat(600);
        let content = format!("{matches_block}{filler}");
        for idx in 0..320 {
            write_file(
                &slow_corpus.join(format!("doc_{idx:03}.txt")),
                content.as_bytes(),
            );
        }

        let child = crate::angryscan_cmd()
            .args([
                "--workspace",
                ws.to_str().unwrap(),
                "--json",
                "scan",
                slow_corpus.to_str().unwrap(),
                "--threads",
                "1",
                "--memory-profile",
                "quiet",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scan");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut entered_running = false;
        while std::time::Instant::now() < deadline {
            if let Ok(entries) = fs::read_dir(ws.join("scans")) {
                for entry in entries.flatten() {
                    let meta_path = entry.path().join("meta.json");
                    if let Ok(raw) = fs::read_to_string(&meta_path)
                        && let Ok(val) = serde_json::from_str::<Value>(&raw)
                        && val["status"] == "Running"
                    {
                        entered_running = true;
                        break;
                    }
                }
            }
            if entered_running {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(entered_running, "scan never entered Running state");

        let kill_status = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(kill_status.success());

        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(130));
        let paused_json: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            paused_json["status"],
            serde_json::json!({ "Paused": { "epoch": 0 } }),
            "expected canonical serde Paused status, got: {paused_json}"
        );
    }
}

#[test]
fn scans_lightweight_without_passphrase_and_reconciles_crashed_running() {
    let tmp = TempDir::new().unwrap();

    // 1. Empty workspace without `scans/` directory must not fail `scans list`
    let empty_ws = tmp.path().join("empty_ws");
    fs::create_dir_all(&empty_ws).unwrap();
    let empty_list = run_cli(&[
        "--workspace",
        empty_ws.to_str().unwrap(),
        "scans",
        "list",
        "--json",
    ]);
    assert!(
        empty_list.status.success(),
        "scans list on empty workspace failed: {}",
        String::from_utf8_lossy(&empty_list.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&empty_list.stdout).unwrap(),
        serde_json::json!([])
    );

    // 2. Populated workspace switched to `key_provider = "passphrase"` (without ADS_PASSPHRASE)
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);
    let data = tmp.path().join("scan_data");
    write_file(&data.join("a.txt"), "ИНН 500100732259\n".as_bytes());

    let s1 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(s1.status.success());
    let u1 = serde_json::from_slice::<Value>(&s1.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    write_file(&data.join("b.txt"), "ИНН 500100732259\n".as_bytes());
    let s2 = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(s2.status.success());
    let u2 = serde_json::from_slice::<Value>(&s2.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // Create a crashed Running scan (lock released) and a terminal Failed scan
    let facade_ws = open_portable_isolated(&ws);
    let crashed_ulid = "01ARZ3NDEKTSV4RRFFQ69CRASH1";
    let crashed_store = ScanStore::create(
        facade_ws.paths().data_dir(),
        ads_store::ScanStoreConfig {
            scan_ulid: Some(String::from(crashed_ulid)),
            started_at_ns: 1_700_000_000,
            key_id: facade_ws.active_key_id_opt().expect("active key"),
            plan_fingerprint: facade_ws.plan_fingerprint(),
            read_plan: ads_app::ReadPlan::Full,
            scan_profile: facade_ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: ads_app::detector_manifest_from_plan(&facade_ws.plan()),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![data.display().to_string()],
            job_id: None,
            trigger: ads_app::ScanTrigger::Cli,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        std::sync::Arc::clone(facade_ws.governor()),
    )
    .unwrap();
    drop(crashed_store);

    let failed_ulid = "01ARZ3NDEKTSV4RRFFQ69FAILD1";
    let failed_store = ScanStore::create(
        facade_ws.paths().data_dir(),
        ads_store::ScanStoreConfig {
            scan_ulid: Some(String::from(failed_ulid)),
            started_at_ns: 1_700_000_001,
            key_id: facade_ws.active_key_id_opt().expect("active key"),
            plan_fingerprint: facade_ws.plan_fingerprint(),
            read_plan: ads_app::ReadPlan::Full,
            scan_profile: facade_ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: ads_app::detector_manifest_from_plan(&facade_ws.plan()),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![data.display().to_string()],
            job_id: None,
            trigger: ads_app::ScanTrigger::Cli,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        std::sync::Arc::clone(facade_ws.governor()),
    )
    .unwrap();
    failed_store
        .record_state_transition_at(ScanLifecycleState::Failed, 1_700_000_002)
        .unwrap();
    drop(failed_store);
    drop(facade_ws);

    // Force index rebuild + reconciliation and switch workspace to passphrase mode
    let _ = fs::remove_file(ws.join("scans/index.json"));
    let store = WorkspaceStore::portable(&ws);
    let mut cfg = store.load_or_default_config().unwrap();
    cfg.key_provider = ads_config::KeyProviderSetting::Passphrase { meta_path: None };
    store.save_config(&cfg).unwrap();

    // Ensure ADS_PASSPHRASE is not set
    let list = run_cli_with_env(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "scans",
            "list",
            "--json",
        ],
        &[("ADS_PASSPHRASE", "")],
    );
    assert!(
        list.status.success(),
        "scans list with passphrase provider must not prompt/fail: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let entries: Vec<Value> = serde_json::from_slice(&list.stdout).unwrap();
    let crashed_entry = entries
        .iter()
        .find(|e| e["scan_ulid"] == crashed_ulid)
        .expect("crashed entry present");
    assert_eq!(
        crashed_entry["status"],
        serde_json::json!({ "Interrupted": { "epoch": 0 } })
    );
    let failed_entry = entries
        .iter()
        .find(|e| e["scan_ulid"] == failed_ulid)
        .expect("failed entry present");
    assert_eq!(failed_entry["status"], "Failed");

    let show = run_cli_with_env(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "scans",
            "show",
            &u1,
            "--json",
        ],
        &[("ADS_PASSPHRASE", "")],
    );
    assert!(
        show.status.success(),
        "scans show failed: {}",
        String::from_utf8_lossy(&show.stderr)
    );

    let diff = run_cli_with_env(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "scans",
            "diff",
            &u1,
            &u2,
            "--json",
        ],
        &[("ADS_PASSPHRASE", "")],
    );
    assert!(
        diff.status.success(),
        "scans diff failed: {}",
        String::from_utf8_lossy(&diff.stderr)
    );

    let del = run_cli_with_env(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "scans",
            "delete",
            crashed_ulid,
            "--json",
        ],
        &[("ADS_PASSPHRASE", "")],
    );
    assert!(
        del.status.success(),
        "scans delete failed: {}",
        String::from_utf8_lossy(&del.stderr)
    );
    let del_missing = run_cli_with_env(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "scans",
            "delete",
            crashed_ulid,
        ],
        &[("ADS_PASSPHRASE", "")],
    );
    assert_eq!(del_missing.status.code(), Some(1));
}

#[test]
fn reveal_symmetric_object_and_uri_and_not_found_errors() {
    assert!(
        Cli::try_parse_from([
            "angryscan",
            "reveal",
            "--scan",
            "01J00000000000000000000000"
        ])
        .is_err(),
        "reveal without --object or --uri must fail clap"
    );
    assert!(
        Cli::try_parse_from([
            "angryscan",
            "reveal",
            "--scan",
            "01J00000000000000000000000",
            "--object",
            "1",
            "--uri",
            "file:///tmp/a.txt"
        ])
        .is_err(),
        "reveal with both --object and --uri must fail clap"
    );

    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let data = tmp.path().join("rev_sym");
    let target_file = data.join("pair.txt");
    let prefix_sibling_file = data.join("pair.txt.bak");
    write_file(&target_file, "ИНН 500100732259\n".as_bytes());
    write_file(&prefix_sibling_file, "ИНН 500100732259\n".as_bytes());

    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. --uri file:///... resolves exact URI (does not confuse pair.txt with pair.txt.bak)
    let abs_target = std::path::absolute(&target_file).unwrap();
    let file_uri = format!("file://{}", abs_target.to_string_lossy().replace('\\', "/"));
    let abs_sibling = std::path::absolute(&prefix_sibling_file).unwrap();
    let sibling_uri = format!(
        "file://{}",
        abs_sibling.to_string_lossy().replace('\\', "/")
    );

    let by_uri = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--uri",
        &file_uri,
    ]);
    assert!(
        by_uri.status.success(),
        "reveal --uri failed: {}",
        String::from_utf8_lossy(&by_uri.stderr)
    );
    let by_uri_json: Value = serde_json::from_slice(&by_uri.stdout).unwrap();
    let target_id = by_uri_json["object_id"].as_u64().unwrap();
    assert_eq!(by_uri_json["findings"][0]["matched_value"], "500100732259");

    let by_sibling_uri = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--uri",
        &sibling_uri,
    ]);
    assert!(
        by_sibling_uri.status.success(),
        "reveal --uri sibling failed: {}",
        String::from_utf8_lossy(&by_sibling_uri.stderr)
    );
    let by_sibling_json: Value = serde_json::from_slice(&by_sibling_uri.stdout).unwrap();
    let sibling_id = by_sibling_json["object_id"].as_u64().unwrap();
    assert_ne!(
        target_id, sibling_id,
        "exact URI lookup must distinguish pair.txt from pair.txt.bak"
    );

    // 2. --object <target_id> succeeds with identical result
    let target_id_str = target_id.to_string();
    let by_id = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--object",
        &target_id_str,
    ]);
    assert!(
        by_id.status.success(),
        "reveal --object failed: {}",
        String::from_utf8_lossy(&by_id.stderr)
    );
    let by_id_json: Value = serde_json::from_slice(&by_id.stdout).unwrap();
    assert_eq!(by_id_json["object_id"], target_id);
    assert_eq!(by_id_json["findings"][0]["matched_value"], "500100732259");

    // 3. --uri with bare path (without file://) also matches canonical URI
    let by_bare = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &ulid,
        "--uri",
        abs_target.to_str().unwrap(),
    ]);
    assert!(
        by_bare.status.success(),
        "reveal --uri bare path failed: {}",
        String::from_utf8_lossy(&by_bare.stderr)
    );
    let by_bare_json: Value = serde_json::from_slice(&by_bare.stdout).unwrap();
    assert_eq!(by_bare_json["object_id"], target_id);

    // 4. Nonexistent --object 999999 returns exit code 1 (ObjectNotFound)
    let missing_obj = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "reveal",
        "--scan",
        &ulid,
        "--object",
        "999999",
    ]);
    assert_eq!(missing_obj.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing_obj.stderr).contains("not found"),
        "stderr: {}",
        String::from_utf8_lossy(&missing_obj.stderr)
    );

    // 5. Nonexistent --uri file:///no/such/file and empty --uri "" return exit code 1 (ObjectNotFound)
    let missing_uri = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "reveal",
        "--scan",
        &ulid,
        "--uri",
        "file:///no/such/file",
    ]);
    assert_eq!(missing_uri.status.code(), Some(1));
    let missing_uri_stderr = String::from_utf8_lossy(&missing_uri.stderr);
    assert!(
        missing_uri_stderr.contains("not found"),
        "stderr: {missing_uri_stderr}"
    );
    assert!(
        missing_uri_stderr.contains("file:///no/such/file"),
        "expected missing URI in stderr, got: {missing_uri_stderr}"
    );

    let empty_uri = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "reveal",
        "--scan",
        &ulid,
        "--uri",
        "",
    ]);
    assert_eq!(empty_uri.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&empty_uri.stderr).contains("not found"),
        "stderr: {}",
        String::from_utf8_lossy(&empty_uri.stderr)
    );
}

#[test]
fn mask_dry_run_hardlink_mask_char_preserve_format_and_redact_label() {
    let tmp = TempDir::new().unwrap();
    let card_fix = build_pack_fixture(tmp.path(), "card", "ads.card", CARD_PAN_YAML, "card.pan");
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(
        tmp.path(),
        &[("card.adspack", &card_fix), ("inn.adspack", &inn_fix)],
    );

    // 1. Hardlink test: --in-place rejects nlink > 1, while --dry-run succeeds without touching file or WAL
    let hl_dir = tmp.path().join("hl_data");
    let hl_orig = hl_dir.join("orig.txt");
    let hl_link_dir = tmp.path().join("hl_links");
    fs::create_dir_all(&hl_link_dir).unwrap();
    let hl_link = hl_link_dir.join("link.txt");
    let hl_bytes = b"card 4276 3800 1234 5679 here\n";
    write_file(&hl_orig, hl_bytes);
    fs::hard_link(&hl_orig, &hl_link).unwrap();

    let hl_scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        hl_orig.to_str().unwrap(),
    ]);
    assert!(hl_scan.status.success());
    let hl_ulid = serde_json::from_slice::<Value>(&hl_scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    let hl_inplace = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &hl_ulid,
        "--in-place",
    ]);
    assert_eq!(hl_inplace.status.code(), Some(1));
    let hl_inplace_json: Value = serde_json::from_slice(&hl_inplace.stdout).unwrap();
    assert_eq!(
        hl_inplace_json["objects"][0]["status"],
        "aborted_multiply_linked"
    );

    let hl_dry = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &hl_ulid,
        "--dry-run",
    ]);
    assert!(
        hl_dry.status.success(),
        "mask --dry-run on hardlinked file failed: {}",
        String::from_utf8_lossy(&hl_dry.stderr)
    );
    let hl_dry_json: Value = serde_json::from_slice(&hl_dry.stdout).unwrap();
    assert_eq!(hl_dry_json["masked_objects"], 1);
    assert_eq!(hl_dry_json["remediation_events_recorded"], 0);
    assert_eq!(fs::read(&hl_orig).unwrap(), hl_bytes);

    let wal_path = ws.join("scans").join(&hl_ulid).join("ledger/wal.seg");
    let remediation_count = replay_wal_readonly(&wal_path)
        .unwrap()
        .records
        .iter()
        .filter(|rec| matches!(rec, WalRecord::RemediationEvent { .. }))
        .count();
    assert_eq!(remediation_count, 0);

    // 2. --mask-char '#' without --mask-strategy preserves PreserveFormat on card.pan
    let data = tmp.path().join("mask_opts_data");
    let src_file = data.join("mixed.txt");
    write_file(
        &src_file,
        "card 4276 3800 1234 5679 and ИНН 500100732259\n".as_bytes(),
    );
    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        src_file.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    let dry_hash = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &ulid,
        "--dry-run",
        "--mask-char",
        "#",
    ]);
    assert!(dry_hash.status.success());
    let dry_hash_json: Value = serde_json::from_slice(&dry_hash.stdout).unwrap();
    assert_eq!(dry_hash_json["masked_objects"], 1);
    assert_eq!(dry_hash_json["total_replaced"], 2);

    let out_hash = tmp.path().join("masked_hash.txt");
    let mask_hash = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &ulid,
        "--object",
        "1",
        "--out",
        out_hash.to_str().unwrap(),
        "--mask-char",
        "#",
    ]);
    assert!(
        mask_hash.status.success(),
        "mask --out --mask-char '#' failed: {}",
        String::from_utf8_lossy(&mask_hash.stderr)
    );
    let out_hash_str = fs::read_to_string(&out_hash).unwrap();
    assert_eq!(
        out_hash_str,
        "card 4276 #### #### 5679 and ИНН ########2259\n"
    );

    // 3. --mask-strategy redact-label replaces card.pan with [CARD_PAN] and ru.inn.12 with [RU_INN_12]
    let out_label = tmp.path().join("masked_label.txt");
    let mask_label = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        &ulid,
        "--object",
        "1",
        "--out",
        out_label.to_str().unwrap(),
        "--mask-strategy",
        "redact-label",
    ]);
    assert!(
        mask_label.status.success(),
        "mask --out --mask-strategy redact-label failed: {}",
        String::from_utf8_lossy(&mask_label.stderr)
    );
    let out_label_str = fs::read_to_string(&out_label).unwrap();
    assert_eq!(out_label_str, "card [CARD_PAN] and ИНН [RU_INN_12]\n");
}

#[test]
fn cli_reveal_and_mask_handle_mixed_file_and_postgres_scan_without_invalid_file_uri() {
    use ads_app::{
        FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ReadPlan, ResultSink,
        ScanLifecycleState, Severity,
    };
    use ads_store::{ScanStore, ScanStoreConfig};
    use ads_types::{
        DetectorId, FindingFlags, Locator, LocatorSegment, MaskedPreview, NORMALIZER_VERSION_V1,
        Normalizer,
    };

    let tmp = TempDir::new().unwrap();
    let card_fix = build_pack_fixture(tmp.path(), "card", "pack.card", CARD_PAN_YAML, "card.pan");
    let ws_dir = setup_workspace_with_packs(tmp.path(), &[("card.adspack", &card_fix)]);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let a_path = data_dir.join("a.txt");
    let a_text = "card 4276 3800 1234 5679 ok\n";
    fs::write(&a_path, a_text.as_bytes()).unwrap();

    let ws = open_portable_isolated(&ws_dir);
    let key = ws.try_active_key().expect("active key");
    let key_id = *key.key_id();
    let plan = ws.plan();
    let det_id = plan.find_detector("card.pan").unwrap_or(DetectorId(0));
    let hmac = key.compute_value_hmac("card.pan", NORMALIZER_VERSION_V1, b"4276380012345679");

    let a_uri = format!("file://{}", a_path.display());
    let a_start = a_text.find("4276 3800 1234 5679").unwrap() as u64;
    let a_end = a_start + "4276 3800 1234 5679".len() as u64;

    let pg_uri = "postgres://db/app#public.users";
    let scan_ulid = "01JCLIMIXEDNONFS0000000001";
    let store = ScanStore::create(
        ws.paths().data_dir(),
        ScanStoreConfig {
            scan_ulid: Some(String::from(scan_ulid)),
            started_at_ns: 1_700_000_000,
            key_id,
            plan_fingerprint: ws.plan_fingerprint(),
            read_plan: ReadPlan::Full,
            scan_profile: ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: ads_app::detector_manifest_from_plan(&plan),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![data_dir.display().to_string(), String::from(pg_uri)],
            job_id: None,
            trigger: ads_app::ScanTrigger::Cli,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        std::sync::Arc::clone(ws.governor()),
    )
    .unwrap();
    let mut writer = store.open_worker_writer(0).unwrap();

    let make_card_finding = |object_id: u64, locator: Locator| FindingRecord {
        object_id,
        detector_id: det_id,
        severity: Severity::High,
        flags: FindingFlags::default(),
        value_hmac: hmac,
        masked_preview: MaskedPreview::from("4276 **** **** 5679"),
        locator,
        confidence_bp: 10_000,
        detector_key: String::from("card.pan"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: None,
        sanitized_context: None,
    };

    let mut s1 = ObjectScanSummary::new(1, &a_uri, ObjectStatus::Affected);
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    let f1 = make_card_finding(1, Locator::file_byte_range(&a_uri, a_start, a_end));

    let mut s2 = ObjectScanSummary::new(2, pg_uri, ObjectStatus::Affected);
    s2.occurrence_count = 2;
    s2.distinct_value_count = 1;
    let f2a = make_card_finding(
        2,
        Locator::new(
            pg_uri,
            vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("pan"),
                byte_range: Some((0, 19)),
            }],
        ),
    );
    let f2b = make_card_finding(
        2,
        Locator::new(
            pg_uri,
            vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=2"),
                column: String::from("pan"),
                byte_range: Some((0, 19)),
            }],
        ),
    );
    writer
        .emit_batch(FindingBatch::new(
            vec![f1, f2a, f2b],
            vec![s1, s2],
            Vec::new(),
        ))
        .unwrap();
    writer.flush().unwrap();
    store
        .record_state_transition(ScanLifecycleState::Completed)
        .unwrap();
    store.finalize().unwrap();
    drop(store);
    drop(ws);

    // 1. `angryscan reveal --scan <ID> --object 2 --json` (targets.len() > 1) must NOT fail with InvalidFileUri
    let rev = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        scan_ulid,
        "--object",
        "2",
    ]);
    assert_eq!(rev.status.code(), Some(1));
    let rev_stderr = String::from_utf8_lossy(&rev.stderr);
    assert!(
        !rev_stderr.contains("invalid file:// URI") && !rev_stderr.contains("InvalidFileUri"),
        "reveal must not fail with InvalidFileUri on postgres://: {rev_stderr}"
    );
    let rev_json: Value = serde_json::from_slice(&rev.stdout).expect("valid reveal json");
    let rev_findings = rev_json["findings"].as_array().unwrap();
    assert_eq!(rev_findings.len(), 2);
    assert_eq!(rev_findings[0]["outcome"], "unsupported_locator");
    assert_eq!(rev_findings[1]["outcome"], "unsupported_locator");

    // 2. `angryscan mask --scan <ID> --dry-run --json` masks file:// and reports unsupported_sources == 1
    let mask_json_out = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        scan_ulid,
        "--dry-run",
    ]);
    assert!(
        mask_json_out.status.success(),
        "mask --dry-run failed: {}",
        String::from_utf8_lossy(&mask_json_out.stderr)
    );
    let mask_json: Value = serde_json::from_slice(&mask_json_out.stdout).unwrap();
    assert_eq!(mask_json["masked_objects"], 1);
    assert_eq!(mask_json["aborted_objects"], 0);
    assert_eq!(mask_json["unsupported_sources"], 1);
    let objs = mask_json["objects"].as_array().unwrap();
    assert_eq!(objs[1]["source_uri"], pg_uri);
    assert_eq!(objs[1]["source_path"], "");
    assert_eq!(objs[1]["status"], "unsupported_source");

    // 3. Text output prints source_uri when source_path is empty
    let mask_text_out = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "mask",
        "--scan",
        scan_ulid,
        "--dry-run",
    ]);
    assert!(mask_text_out.status.success());
    let text_stdout = String::from_utf8_lossy(&mask_text_out.stdout);
    assert!(
        text_stdout.contains(pg_uri),
        "text output must print source_uri fallback for empty source_path: {text_stdout}"
    );
    assert!(text_stdout.contains("unsupported_sources=1"));
}

#[test]
fn export_unknown_format_returns_exit_code_1_with_available_formats() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let data = tmp.path().join("exp_unknown_data");
    write_file(&data.join("doc.txt"), b"INN 500100732259");

    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    let unknown = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "--format",
        "unknownfmt",
    ]);
    assert_eq!(
        unknown.status.code(),
        Some(1),
        "unknown export format must exit with code 1 (not clap code 2); stderr: {}",
        String::from_utf8_lossy(&unknown.stderr)
    );
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr.contains("unknownfmt"), "stderr: {stderr}");
    for expected in ["jsonl", "csv", "sarif", "html", "xlsx"] {
        assert!(
            stderr.contains(expected),
            "expected '{expected}' in stderr: {stderr}"
        );
    }

    // Built-in formats remain case-insensitive via ExportFormatSelector
    let jsonl_upper = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "export",
        &ulid,
        "--format",
        "JSONL",
    ]);
    assert!(
        jsonl_upper.status.success(),
        "uppercase JSONL export failed: {}",
        String::from_utf8_lossy(&jsonl_upper.stderr)
    );
}

#[test]
fn scan_json_includes_skipped_by_reason_and_writes_object_telemetry() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let data = tmp.path().join("telem_data");
    write_file(&data.join("clean.txt"), b"hello world clean file");
    {
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let off1 = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let off2 = pdf.len();
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
        let off3 = pdf.len();
        pdf.extend_from_slice(
            b"3 0 obj\n<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>\nendobj\n",
        );
        let xref_off = pdf.len();
        let xref = format!(
            "xref\n0 4\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n{off3:010} 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
        );
        pdf.extend_from_slice(xref.as_bytes());
        write_file(&data.join("locked.pdf"), &pdf);
    }

    // Create an encrypted ZIP (general purpose bit 0 set).
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .write_deflated_entry("secret.txt", None, &mut Cursor::new(b"encrypted-payload"))
        .unwrap();
    let mut zip_buf = writer.finish().unwrap().into_inner();
    // Set GP bit 0 in local file header (offset 6) and central directory header ("PK\x01\x02" + 8).
    zip_buf[6] |= 0x01;
    if let Some(cd_pos) = zip_buf.windows(4).position(|w| w == b"PK\x01\x02") {
        zip_buf[cd_pos + 8] |= 0x01;
    }
    write_file(&data.join("enc.zip"), &zip_buf);

    let telem_path = tmp.path().join("telem.jsonl");
    let out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--no-store",
        "--object-telemetry",
        telem_path.to_str().unwrap(),
        data.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let summary_json: Value = serde_json::from_slice(&out.stdout).expect("valid scan --json");
    assert_eq!(summary_json["skipped_objects"], 2);
    let by_reason = summary_json["skipped_by_reason"]
        .as_object()
        .expect("skipped_by_reason object");
    assert_eq!(by_reason.get("encrypted").and_then(Value::as_u64), Some(1));
    assert_eq!(
        by_reason
            .get("escalation_unavailable:pdf:encrypted")
            .and_then(Value::as_u64),
        Some(1)
    );

    let telem_str = fs::read_to_string(&telem_path).expect("telem.jsonl created");
    assert!(!telem_str.contains("error_message"));
    let lines: Vec<Value> = telem_str
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonl"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert!(
        lines
            .iter()
            .any(|v| v["status"] == "Skipped" && v["skip_reason"] == "encrypted")
    );
    assert!(lines.iter().any(|v| {
        v["status"] == "Skipped" && v["skip_reason"] == "escalation_unavailable:pdf:encrypted"
    }));
    assert!(lines.iter().any(|v| v["status"] == "Clean"));
}

#[test]
fn cli_include_value_hmac_opt_in_for_stream_out_and_post_scan_export() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let ws = setup_workspace_with_packs(tmp.path(), &[("inn.adspack", &inn_fix)]);

    let data = tmp.path().join("hmac_data");
    write_file(&data.join("doc.txt"), "ИНН 500100732259\n".as_bytes());

    // 1. Streaming JSONL with --include-value-hmac (and without --include-raw-values)
    let stream_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "scan",
        "--no-store",
        "--stream-out",
        "jsonl",
        "--include-value-hmac",
        data.to_str().unwrap(),
    ]);
    assert!(
        stream_out.status.success(),
        "stream scan failed: {}",
        String::from_utf8_lossy(&stream_out.stderr)
    );
    let stream_stdout = String::from_utf8_lossy(&stream_out.stdout);
    let stream_dto: Value =
        serde_json::from_str(stream_stdout.lines().next().unwrap()).expect("valid stream jsonl");
    let expected_hmac = stream_dto["value_hmac"]
        .as_str()
        .expect("value_hmac present when --include-value-hmac passed");
    assert_eq!(expected_hmac.len(), 64);
    assert!(expected_hmac.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(stream_dto.get("raw_value").is_none());

    // 2. Stored scan (default: no value_hmac in stdout)
    let scan = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        data.to_str().unwrap(),
    ]);
    assert!(scan.status.success());
    let scan_stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(!scan_stdout.contains("value_hmac"));
    assert!(!scan_stdout.contains(expected_hmac));
    let ulid = serde_json::from_slice::<Value>(&scan.stdout).unwrap()["scan_ulid"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Export CSV (default off vs --include-value-hmac --group-by value)
    let csv_default = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--lang",
        "en",
        "export",
        &ulid,
        "--format",
        "csv",
    ]);
    assert!(csv_default.status.success());
    let csv_default_str = String::from_utf8_lossy(&csv_default.stdout);
    assert!(!csv_default_str.contains("Value HMAC"));
    assert!(!csv_default_str.contains(expected_hmac));

    let csv_hmac = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--lang",
        "en",
        "export",
        &ulid,
        "--format",
        "csv",
        "--group-by",
        "value",
        "--include-value-hmac",
    ]);
    assert!(csv_hmac.status.success());
    let csv_hmac_str = String::from_utf8_lossy(&csv_hmac.stdout);
    let mut csv_lines = csv_hmac_str.lines();
    assert_eq!(
        csv_lines.next().unwrap().split(',').next_back(),
        Some("Value HMAC")
    );
    assert_eq!(
        csv_lines.next().unwrap().split(',').next_back(),
        Some(expected_hmac)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_reveal_multi_target_projects_ml_ledger_and_handles_unverifiable_and_fail_closed() {
    use ads_app::{
        ContextDisplayMode, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ReadPlan,
        ResultSink, RevealContextOptions, RevealContextOutcome, ScanLifecycleState, Severity,
    };
    use ads_reveal::CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE;
    use ads_store::{ActiveAnalyzerMeta, ScanStore, ScanStoreConfig};
    use ads_types::{
        FindingFlags, Locator, MaskedPreview, NORMALIZER_VERSION_V1, Normalizer, ObjectFlags,
    };

    let tmp = TempDir::new().unwrap();
    let card_fix = build_pack_fixture(tmp.path(), "card", "pack.card", CARD_PAN_YAML, "card.pan");
    let ws_dir = setup_workspace_with_packs(tmp.path(), &[("card.adspack", &card_fix)]);

    let line = "Семён Ёлкин перевёл 4276-3800-1234-5679 Джон Смиту";
    let card_num = "4276-3800-1234-5679";
    let pan_start = line.find(card_num).unwrap() as u64;
    let pan_end = pan_start + card_num.len() as u64;
    let john = "Джон Смиту";
    let john_start = line.find(john).unwrap() as u64;
    let john_end = john_start + john.len() as u64;

    let txt_path = tmp.path().join("transfer.txt");
    fs::write(&txt_path, line).unwrap();
    let file_uri = format!("file://{}", txt_path.display());

    let ws = open_portable_isolated(&ws_dir);
    let plan = ws.plan();
    let det_id = plan.find_detector("card.pan").unwrap();
    let key = ws.try_active_key().expect("active key");

    let pan_hmac = key.compute_value_hmac("card.pan", NORMALIZER_VERSION_V1, b"4276380012345679");
    let john_hmac = key.compute_value_hmac(
        "card.pan",
        NORMALIZER_VERSION_V1,
        Normalizer::DigitsOnly.normalize(john).as_bytes(),
    );

    let scan_ulid = "01JMLREVEALMULTI0000000001";
    let store = ScanStore::create(
        ws.paths().data_dir(),
        ScanStoreConfig {
            scan_ulid: Some(String::from(scan_ulid)),
            started_at_ns: 1_700_000_000,
            key_id: *key.key_id(),
            plan_fingerprint: ws.plan_fingerprint(),
            read_plan: ReadPlan::Full,
            scan_profile: ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: ads_app::detector_manifest_from_plan(&plan),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![file_uri.clone()],
            job_id: None,
            trigger: ads_app::ScanTrigger::Cli,
            active_analyzers: vec![ActiveAnalyzerMeta {
                plugin_id: String::from("ads-analyzer-onnx-ner"),
                version: String::from("0.1.0"),
                config_sha256: String::from(
                    "1111111111111111111111111111111111111111111111111111111111111111",
                ),
                companion_digest_sha256: String::from(
                    "2222222222222222222222222222222222222222222222222222222222222222",
                ),
            }],
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        std::sync::Arc::clone(ws.governor()),
    )
    .unwrap();
    let mut writer = store.open_worker_writer(0).unwrap();

    let make_finding = |object_id: u64,
                        flags: FindingFlags,
                        value_hmac: ads_types::Hmac256,
                        locator: Locator| FindingRecord {
        object_id,
        detector_id: det_id,
        severity: Severity::High,
        flags,
        value_hmac,
        masked_preview: MaskedPreview::from("4276-****-****-5679"),
        locator,
        confidence_bp: 9500,
        detector_key: String::from("card.pan"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: None,
        sanitized_context: None,
    };

    // Object 1: normal ML scan with 2 findings (PAN + ML "Джон Смиту") -> targets.len() == 2!
    let f1_pan = make_finding(
        1,
        FindingFlags::EMPTY,
        pan_hmac,
        Locator::file_byte_range(&file_uri, pan_start, pan_end),
    );
    let f1_ml = make_finding(
        1,
        FindingFlags::EXTERNAL_ANALYZER,
        john_hmac,
        Locator::file_byte_range(&file_uri, john_start, john_end),
    );
    let mut s1 = ObjectScanSummary::new(1, &file_uri, ObjectStatus::Affected);
    s1.occurrence_count = 2;
    s1.detector_ids = vec![det_id];

    // Object 2: ML scan with ObjectFlags::LOCATORS_TRUNCATED -> fail-closed & AbortedUnverifiable
    let mut f2_ml = f1_ml.clone();
    f2_ml.object_id = 2;
    let mut s2 = ObjectScanSummary::new(2, &file_uri, ObjectStatus::Affected);
    s2.occurrence_count = 1;
    s2.detector_ids = vec![det_id];
    s2.object_flags = ObjectFlags::LOCATORS_TRUNCATED;

    // Object 3: ML finding with out-of-bounds offset -> verify_status == "unverifiable"
    let f3_bad = make_finding(
        3,
        FindingFlags::EXTERNAL_ANALYZER,
        john_hmac,
        Locator::file_byte_range(&file_uri, 999, 1020),
    );
    let mut s3 = ObjectScanSummary::new(3, &file_uri, ObjectStatus::Affected);
    s3.occurrence_count = 1;
    s3.detector_ids = vec![det_id];

    writer
        .emit_batch(FindingBatch::new(
            vec![f1_pan.clone(), f1_ml.clone(), f2_ml.clone(), f3_bad],
            vec![s1, s2, s3],
            Vec::new(),
        ))
        .unwrap();
    writer.flush().unwrap();
    drop(writer);
    store
        .record_state_transition(ScanLifecycleState::Completed)
        .unwrap();
    store.finalize().unwrap();
    drop(store);

    // Direct reveal_finding_for_source / reveal_finding_at_path without ScanStore (EXTERNAL_ANALYZER)
    // must infer scan_had_analyzers = true and fail-close to CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE.
    let reveal_svc = ws.reveal_service();
    let direct_opts = RevealContextOptions {
        mode: ContextDisplayMode::MaskAllFindings,
        context_radius_chars: 64,
        ..RevealContextOptions::default()
    };
    match reveal_svc
        .reveal_finding_for_source(&file_uri, &f1_ml, *key.key_id(), None, &direct_opts)
        .unwrap()
    {
        RevealContextOutcome::Revealed { snippet, .. } => {
            assert_eq!(snippet.as_str(), CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE);
        }
        other => panic!("expected fail-closed Revealed, got {other:?}"),
    }
    match reveal_svc
        .reveal_finding_at_path(&txt_path, &f1_ml, *key.key_id(), None, &direct_opts)
        .unwrap()
    {
        RevealContextOutcome::Revealed { snippet, .. } => {
            assert_eq!(snippet.as_str(), CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE);
        }
        other => panic!("expected fail-closed Revealed, got {other:?}"),
    }
    drop(ws);

    // 1. CLI `angryscan reveal --scan <ID> --object 1 --context --json` (targets.len() == 2)
    //    must load ledger & active_analyzers and mask sibling "Джон Смиту" in finding #0!
    let rev1 = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        scan_ulid,
        "--object",
        "1",
        "--context",
    ]);
    assert!(
        rev1.status.success(),
        "cli reveal obj 1 failed: {}",
        String::from_utf8_lossy(&rev1.stderr)
    );
    let rev1_json: Value = serde_json::from_slice(&rev1.stdout).unwrap();
    let findings1 = rev1_json["findings"].as_array().unwrap();
    assert_eq!(findings1.len(), 2);
    let pan_snippet = findings1[0]["snippet"].as_str().unwrap();
    assert!(
        !pan_snippet.contains("Джон Смиту"),
        "multi-target CLI reveal must mask sibling ML span via ledger projection: {pan_snippet}"
    );

    // 2. CLI `angryscan reveal --scan <ID> --object 2 --context --json` (LOCATORS_TRUNCATED)
    //    must deterministically emit "[CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE]"
    let rev2 = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        scan_ulid,
        "--object",
        "2",
        "--context",
    ]);
    assert!(rev2.status.success());
    let rev2_json: Value = serde_json::from_slice(&rev2.stdout).unwrap();
    assert_eq!(
        rev2_json["findings"][0]["snippet"].as_str(),
        Some(CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE)
    );

    // 3. CLI `angryscan reveal --scan <ID> --object 3 --json` -> verify_status == "unverifiable"
    let rev3 = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        scan_ulid,
        "--object",
        "3",
    ]);
    assert!(rev3.status.success());
    let rev3_json: Value = serde_json::from_slice(&rev3.stdout).unwrap();
    assert_eq!(
        rev3_json["findings"][0]["verify_status"].as_str(),
        Some("unverifiable")
    );

    // 4. CLI `angryscan mask --scan <ID> --object 2 --dry-run --json` -> status == "aborted_unverifiable"
    let mask2 = run_cli(&[
        "--workspace",
        ws_dir.to_str().unwrap(),
        "--json",
        "mask",
        "--scan",
        scan_ulid,
        "--object",
        "2",
        "--dry-run",
    ]);
    assert_eq!(mask2.status.code(), Some(1));
    let mask2_json: Value = serde_json::from_slice(&mask2.stdout).unwrap();
    assert_eq!(
        mask2_json["objects"][0]["status"].as_str(),
        Some("aborted_unverifiable")
    );
    assert_eq!(fs::read_to_string(&txt_path).unwrap(), line);
}

#[test]
fn scan_no_engines_json_emits_engine_diagnostics_and_hybrid_gave_up_count() {
    let tmp = TempDir::new().unwrap();
    let tok_fix = build_pack_fixture(
        tmp.path(),
        "tok",
        "ads.secrets",
        TOKEN_YAML,
        "sec.api_token",
    );
    let ws = setup_workspace_with_packs(tmp.path(), &[("tokens.adspack", &tok_fix)]);

    let corpus = tmp.path().join("corpus");
    write_file(&corpus.join("doc.txt"), b"api key TOK-A1B2C3D4 found\n");

    let out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--no-engines",
        corpus.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "scan --no-engines failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid scan summary JSON");
    assert_eq!(json["total_occurrences"].as_u64(), Some(1));
    assert!(json["hybrid_gave_up_count"].as_u64().is_some());
    assert!(json["engine_diagnostics"]["rust_tier"].is_string());
    assert_eq!(json["engine_diagnostics"]["total_rules"].as_u64(), Some(1));
    assert_eq!(
        json["engine_diagnostics"]["active_backends"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
}

#[test]
fn profile_show_backward_compat_and_keyless_diagnose_with_passphrase_workspace() {
    let tmp = TempDir::new().unwrap();
    let tok_fix = build_pack_fixture(
        tmp.path(),
        "tok",
        "ads.secrets",
        TOKEN_YAML,
        "sec.api_token",
    );
    let ws = setup_workspace_with_packs(tmp.path(), &[("tokens.adspack", &tok_fix)]);

    // Configure passphrase key_provider WITHOUT supplying ADS_PASSPHRASE
    let store = WorkspaceStore::portable(&ws);
    store
        .save_config(&ads_config::WorkspaceConfig {
            key_provider: ads_config::KeyProviderSetting::Passphrase { meta_path: None },
            ..ads_config::WorkspaceConfig::default()
        })
        .unwrap();

    // Save a profile with a UserRegexConfig
    let profile = ads_app::ScanProfileConfig {
        id: String::from("diag-prof"),
        description: Some(String::from("Diagnostic profile")),
        user_regexes: vec![ads_app::UserRegexConfig {
            key: String::from("user.custom_ticket"),
            pattern: String::from(r"TKT-[0-9]{6}"),
            severity: ads_app::Severity::Medium,
            boundary_mode: ads_config::UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: ads_app::MaskConfig::default(),
            enabled: true,
        }],
        ..ads_app::ScanProfileConfig::default()
    };
    store.save_profile(&profile).unwrap();

    // 1. `profile show <id> --json` WITHOUT `--diagnose` MUST return raw ScanProfileConfig
    let raw_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "profile",
        "show",
        "diag-prof",
    ]);
    assert!(
        raw_out.status.success(),
        "profile show --json failed: {}",
        String::from_utf8_lossy(&raw_out.stderr)
    );
    let raw_json: Value = serde_json::from_slice(&raw_out.stdout).expect("raw profile json");
    assert_eq!(raw_json["id"].as_str(), Some("diag-prof"));
    assert!(raw_json.get("scan_profile").is_some());
    assert!(raw_json.get("engine_diagnostics").is_none());
    assert!(raw_json.get("profile").is_none());

    // 2. `profile show <id> --diagnose --no-engines --json` works keylessly (even with passphrase)
    let diag_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "profile",
        "show",
        "diag-prof",
        "--diagnose",
        "--no-engines",
    ]);
    assert!(
        diag_out.status.success(),
        "profile show --diagnose failed: {}",
        String::from_utf8_lossy(&diag_out.stderr)
    );
    let diag_json: Value = serde_json::from_slice(&diag_out.stdout).expect("diagnose json");
    assert_eq!(diag_json["profile"]["id"].as_str(), Some("diag-prof"));
    assert_eq!(
        diag_json["engine_diagnostics"]["total_rules"].as_u64(),
        Some(2)
    );
    let ur_diags = diag_json["engine_diagnostics"]["user_regex_diagnostics"]
        .as_array()
        .expect("user_regex_diagnostics array");
    assert_eq!(ur_diags.len(), 1);
    assert_eq!(ur_diags[0]["key"].as_str(), Some("user.custom_ticket"));
    assert_eq!(
        diag_json["plugin_warnings"].as_array().map(Vec::len),
        Some(0)
    );
}

#[test]
fn pack_bench_json_multithreaded_stripe_bytes_and_peak_rss() {
    let tmp = TempDir::new().unwrap();
    let tok_fix = build_pack_fixture(
        tmp.path(),
        "tok",
        "ads.secrets",
        TOKEN_YAML,
        "sec.api_token",
    );
    let input_path = tmp.path().join("bench_input.txt");
    let content = "prefix TOK-A1B2C3D4 suffix\n".repeat(128);
    let input_len = content.len() as u64;
    write_file(&input_path, content.as_bytes());

    let out = run_cli(&[
        "pack",
        "bench",
        "--packs",
        tok_fix.pack_path.to_str().unwrap(),
        "--pubkey",
        tok_fix.pubkey_path.to_str().unwrap(),
        "--input",
        input_path.to_str().unwrap(),
        "--iterations",
        "2",
        "--threads",
        "4",
        "--stripe-bytes",
        "262144",
        "--no-engines",
        "--format",
        "json",
    ]);
    assert!(
        out.status.success(),
        "pack bench failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let json: Value = serde_json::from_slice(&out.stdout).expect("valid pack bench JSON");
    assert_eq!(json["threads"].as_u64(), Some(4));
    assert_eq!(json["stripe_bytes"].as_u64(), Some(262_144));
    assert_eq!(json["aggregate_bytes"].as_u64(), Some(4 * input_len));
    assert_eq!(json["iterations"].as_u64(), Some(2));
    assert_eq!(json["warmup"].as_u64(), Some(1));
    assert_eq!(json["findings"].as_u64(), Some(128));
    assert!(json["hybrid_gave_up_count"].as_u64().is_some());
    assert_eq!(json["engine_diagnostics"]["total_rules"].as_u64(), Some(1));
    assert!(json["plugin_warnings"].is_array());
    #[cfg(target_os = "linux")]
    {
        let rss = json["peak_rss_bytes"]
            .as_u64()
            .expect("peak_rss_bytes must be Some on Linux");
        assert!(rss > 0);
    }
}

#[test]
fn eval_text_no_engines_summary_includes_hybrid_gave_up_count_and_engine_diagnostics() {
    let tmp = TempDir::new().unwrap();
    let tok_fix = build_pack_fixture(
        tmp.path(),
        "tok",
        "ads.secrets",
        TOKEN_YAML,
        "sec.api_token",
    );

    let stdin_jsonl = "{\"doc_id\":\"d1\",\"mode\":\"text\",\"text\":\"token TOK-A1B2C3D4\"}\n";
    let out = run_cli_with_stdin(
        &[
            "eval-text",
            "--packs-dir",
            tok_fix.pack_path.to_str().unwrap(),
            "--pubkey",
            tok_fix.pubkey_path.to_str().unwrap(),
            "--no-engines",
        ],
        stdin_jsonl.as_bytes(),
    );
    assert!(
        out.status.success(),
        "eval-text --no-engines failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8(out.stdout).expect("utf8 stdout");
    let lines: Vec<&str> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 2, "expected 1 doc line + 1 summary line");

    let doc_json: Value = serde_json::from_str(lines[0]).expect("doc json");
    assert_eq!(doc_json["doc_id"].as_str(), Some("d1"));
    assert_eq!(
        doc_json["balanced"]["findings"].as_array().map(Vec::len),
        Some(1)
    );

    let summary_json: Value = serde_json::from_str(lines[1]).expect("summary json");
    assert_eq!(summary_json["type"].as_str(), Some("summary"));
    assert_eq!(summary_json["docs"].as_u64(), Some(1));
    assert!(summary_json["hybrid_gave_up_count"].as_u64().is_some());
    assert_eq!(
        summary_json["engine_diagnostics"]["total_rules"].as_u64(),
        Some(1)
    );
    assert_eq!(
        summary_json["engine_diagnostics"]["active_backends"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
}

const CLI_ENGINE_V1_3_C: &str = r#"
#include "ads_plugin.h"
#include <stddef.h>
#include <stdint.h>

static ads_status_t eng_init(const ads_host_api_v1_t* h, const uint8_t* c, size_t l, void** o) {
    (void)h; (void)c; (void)l; *o = (void*)1; return ADS_OK;
}
static void eng_shutdown(void* st) { (void)st; }
static ads_status_t eng_compile(const void* st_unused, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) {
    (void)st_unused; (void)h; (void)j; (void)l; *o = (void*)1; return ADS_OK;
}
static ads_status_t eng_compile_v1(void* st, const ads_host_api_v1_t* h, const uint8_t* j, size_t l, void** o) {
    return eng_compile(st, h, j, l, o);
}
static void eng_destroy_prog(void* st, void* p) { (void)st; (void)p; }
static ads_status_t eng_new_scratch(void* st, const void* p, void** o) {
    (void)st; (void)p; *o = (void*)1; return ADS_OK;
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
    .compile_rules = eng_compile_v1,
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

#[test]
fn cli_loads_signed_v1_3_engine_in_profile_diagnose_eval_text_and_pack_bench() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let tmp = TempDir::new().unwrap();
    let tok_fix = build_pack_fixture(
        tmp.path(),
        "tok",
        "ads.secrets",
        TOKEN_YAML,
        "sec.api_token",
    );
    let ws = setup_workspace_with_packs(tmp.path(), &[("tokens.adspack", &tok_fix)]);

    // Compile minimal C11 v1.3 engine cdylib
    let src_c = tmp.path().join("cli_engine.c");
    let lib_name = if cfg!(target_os = "macos") {
        "libcli_engine.dylib"
    } else if cfg!(target_os = "windows") {
        "cli_engine.dll"
    } else {
        "libcli_engine.so"
    };
    let so_path = tmp.path().join(lib_name);
    fs::write(&src_c, CLI_ENGINE_V1_3_C).unwrap();
    let spec_c_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/c");
    let cc_out = Command::new("cc")
        .args([
            "-std=c11",
            "-shared",
            "-fPIC",
            "-I",
            spec_c_dir.to_str().unwrap(),
            src_c.to_str().unwrap(),
            "-o",
            so_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke cc");
    assert!(
        cc_out.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let so_bytes = fs::read(&so_path).unwrap();

    // Package signed .adsbundle and install/enable in workspace
    let sk = SigningKey::from_bytes(&[0x71u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let manifest_bytes = br#"id = "ads-engine-vectorscan"
version = "1.3.0"
kind = "engine"
abi = "native-c-abi"
license = "Apache-2.0"
requires_core = ">=0.1.0"
capabilities = ["vectorscan"]
isolation = "auto"

[engine]
dialect = "vectorscan"
estimated_db_mib = 4
"#;
    let index_json = serde_json::to_vec(&serde_json::json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [{
            "id": "ads-engine-vectorscan",
            "version": "1.3.0",
            "kind": "engine",
            "abi": "native-c-abi",
            "target_triple": ads_plugin_runtime::current_native_target_triple(),
            "filename": lib_name,
            "sha256_hex": hex::encode(Sha256::digest(&so_bytes)),
            "size_bytes": so_bytes.len(),
            "requires_core": ">=0.1.0",
            "companions": [{
                "filename": "engine.manifest.toml",
                "sha256_hex": hex::encode(Sha256::digest(manifest_bytes)),
                "size_bytes": manifest_bytes.len(),
                "install_relpath": "manifest.toml"
            }]
        }]
    }))
    .unwrap();
    let sig = sk.sign(&index_json);
    let mut tar_builder = tar::Builder::new(Vec::new());
    for (entry_path, data) in [
        ("index.json", index_json.as_slice()),
        ("index.sig", sig.to_bytes().as_slice()),
        (&format!("artifacts/{lib_name}"), so_bytes.as_slice()),
        ("artifacts/engine.manifest.toml", manifest_bytes.as_slice()),
    ] {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar_builder
            .append_data(&mut hdr, entry_path, Cursor::new(data))
            .unwrap();
    }
    let bundle_path = tmp.path().join("engine.adsbundle");
    fs::write(&bundle_path, tar_builder.into_inner().unwrap()).unwrap();

    let store = WorkspaceStore::portable(&ws);
    let svc = ads_app::PluginService::new(&store);
    svc.install_bundle(&bundle_path, std::slice::from_ref(&pk_hex), true)
        .unwrap();
    svc.enable("ads-engine-vectorscan").unwrap();

    // Configure passphrase mode WITHOUT setting ADS_PASSPHRASE
    store
        .save_config(&ads_config::WorkspaceConfig {
            key_provider: ads_config::KeyProviderSetting::Passphrase { meta_path: None },
            ..ads_config::WorkspaceConfig::default()
        })
        .unwrap();
    store
        .save_profile(&ads_app::ScanProfileConfig {
            id: String::from("eng-prof"),
            ..ads_app::ScanProfileConfig::default()
        })
        .unwrap();

    // 1. `profile show --diagnose --json` (WITHOUT --no-engines, WITHOUT passphrase)
    let diag_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "profile",
        "show",
        "eng-prof",
        "--diagnose",
    ]);
    assert!(
        diag_out.status.success(),
        "profile show --diagnose with engine failed: {}",
        String::from_utf8_lossy(&diag_out.stderr)
    );
    let diag_json: Value = serde_json::from_slice(&diag_out.stdout).unwrap();
    let backends = diag_json["engine_diagnostics"]["active_backends"]
        .as_array()
        .expect("active_backends array");
    assert_eq!(backends.len(), 1);
    assert_eq!(backends[0]["backend_id"].as_str(), Some("vectorscan"));
    assert_eq!(backends[0]["claimed_rule_count"].as_u64(), Some(1));
    assert_eq!(backends[0]["som_rule_count"].as_u64(), Some(1));
    assert_eq!(
        diag_json["plugin_warnings"].as_array().map(Vec::len),
        Some(0)
    );

    let module_dir = ws.join("plugins/modules/ads-engine-vectorscan");

    // 2. `eval-text --plugin-dir ... --plugin-pubkey ... --no-analyzers`
    let eval_out = run_cli_with_stdin(
        &[
            "eval-text",
            "--packs-dir",
            tok_fix.pack_path.to_str().unwrap(),
            "--pubkey",
            tok_fix.pubkey_path.to_str().unwrap(),
            "--plugin-dir",
            module_dir.to_str().unwrap(),
            "--plugin-pubkey",
            &pk_hex,
            "--no-analyzers",
        ],
        b"{\"doc_id\":\"e1\",\"mode\":\"text\",\"text\":\"key TOK-A1B2C3D4 ok\"}\n",
    );
    assert!(
        eval_out.status.success(),
        "eval-text with engine failed: {}",
        String::from_utf8_lossy(&eval_out.stderr)
    );
    let eval_stdout = String::from_utf8(eval_out.stdout).unwrap();
    let eval_lines: Vec<&str> = eval_stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(eval_lines.len(), 2);
    let eval_doc: Value = serde_json::from_str(eval_lines[0]).unwrap();
    assert_eq!(
        eval_doc["balanced"]["findings"].as_array().map(Vec::len),
        Some(1)
    );
    let eval_summary: Value = serde_json::from_str(eval_lines[1]).unwrap();
    assert_eq!(
        eval_summary["engine_diagnostics"]["active_backends"][0]["backend_id"].as_str(),
        Some("vectorscan")
    );

    // 3. `pack bench --plugin-dir ... --plugin-pubkey ... --threads 2 --format json`
    let bench_input = tmp.path().join("eng_bench.txt");
    write_file(&bench_input, b"one TOK-A1B2C3D4 two TOK-Z9Y8X7W6\n");
    let bench_out = run_cli(&[
        "pack",
        "bench",
        "--packs",
        tok_fix.pack_path.to_str().unwrap(),
        "--pubkey",
        tok_fix.pubkey_path.to_str().unwrap(),
        "--input",
        bench_input.to_str().unwrap(),
        "--plugin-dir",
        module_dir.to_str().unwrap(),
        "--plugin-pubkey",
        &pk_hex,
        "--iterations",
        "2",
        "--threads",
        "2",
        "--format",
        "json",
    ]);
    assert!(
        bench_out.status.success(),
        "pack bench with engine failed: {}",
        String::from_utf8_lossy(&bench_out.stderr)
    );
    let bench_json: Value = serde_json::from_slice(&bench_out.stdout).unwrap();
    assert_eq!(bench_json["findings"].as_u64(), Some(2));
    assert_eq!(
        bench_json["engine_diagnostics"]["active_backends"][0]["backend_id"].as_str(),
        Some("vectorscan")
    );
}

#[test]
fn cli_reveal_preserves_canonical_finding_indices_when_allowlist_suppresses_earlier_finding() {
    let tmp = TempDir::new().unwrap();
    let tok_fix = build_pack_fixture(tmp.path(), "tok", "ads.tok", TOKEN_YAML, "sec.api_token");
    let ws = setup_workspace_with_packs(tmp.path(), &[("tok.adspack", &tok_fix)]);
    let corpus = tmp.path().join("corpus");

    // Two distinct token findings in the same file -> canonical indices 0 and 1.
    let target_file = corpus.join("two_tokens.txt");
    write_file(&target_file, b"one TOK-A1B2C3D4\ntwo TOK-Z9Y8X7W6\n");

    let scan_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        corpus.to_str().unwrap(),
    ]);
    assert!(
        scan_out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let scan_json: Value = serde_json::from_slice(&scan_out.stdout).unwrap();
    let scan_ulid = scan_json["scan_ulid"].as_str().unwrap().to_owned();

    // Read raw ScanStore meta & findings to allowlist canonical finding #0.
    let store = ads_store::ScanStore::open_readonly(ws.join("scans").join(&scan_ulid)).unwrap();
    let meta = store.meta();
    let raw_findings = store.read_object_findings(1).unwrap();
    assert_eq!(raw_findings.len(), 2);

    let ws_store = ads_config::WorkspaceStore::portable(&ws);
    let mut allowlist = ads_config::AllowlistConfig::default();
    allowlist
        .ignored_values
        .push(ads_config::AllowlistValueEntry {
            key_id_hex: hex::encode(meta.key_id),
            value_hmac_hex: hex::encode(raw_findings[0].value_hmac.as_bytes()),
            detector_key: None,
            note: Some(String::from("suppress finding 0")),
            created_at_ns: 1,
        });
    ws_store.save_allowlist(&allowlist).unwrap();

    // 1. `reveal --json` without `--finding` suppresses #0, keeps #1 with canonical finding_index = 1.
    let rev_all = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &scan_ulid,
        "--object",
        "1",
    ]);
    assert!(
        rev_all.status.success(),
        "reveal all failed: {}",
        String::from_utf8_lossy(&rev_all.stderr)
    );
    let rev_all_json: Value = serde_json::from_slice(&rev_all.stdout).unwrap();
    let findings_arr = rev_all_json["findings"].as_array().unwrap();
    assert_eq!(findings_arr.len(), 1);
    assert_eq!(findings_arr[0]["finding_index"].as_u64(), Some(1));
    assert_eq!(
        findings_arr[0]["matched_value"].as_str(),
        Some("TOK-Z9Y8X7W6")
    );

    // 2. `reveal --finding 1 --json` addresses canonical index 1 (NOT out-of-bounds).
    let rev_one = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "reveal",
        "--scan",
        &scan_ulid,
        "--object",
        "1",
        "--finding",
        "1",
    ]);
    assert!(
        rev_one.status.success(),
        "reveal --finding 1 failed: {}",
        String::from_utf8_lossy(&rev_one.stderr)
    );
    let rev_one_json: Value = serde_json::from_slice(&rev_one.stdout).unwrap();
    assert_eq!(
        rev_one_json["findings"][0]["finding_index"].as_u64(),
        Some(1)
    );
    assert_eq!(
        rev_one_json["findings"][0]["matched_value"].as_str(),
        Some("TOK-Z9Y8X7W6")
    );
}

#[test]
fn cli_scan_job_propagates_extended_job_config_fields_into_scan_meta_and_spec() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let tok_fix = build_pack_fixture(tmp.path(), "tok", "ads.tok", TOKEN_YAML, "sec.api_token");
    let ws = setup_workspace_with_packs(
        tmp.path(),
        &[("inn.adspack", &inn_fix), ("tok.adspack", &tok_fix)],
    );
    let corpus = tmp.path().join("corpus");
    write_file(
        &corpus.join("doc.txt"),
        "ИНН 500100732259\nTOK-A1B2C3D4\n".as_bytes(),
    );

    let job_path = tmp.path().join("extended-job.toml");
    write_file(
        &job_path,
        format!(
            "schema_version = 1\nid = \"ext_fields\"\nname = \"Nightly Audit Job\"\ntargets = [\"{}\"]\nread_plan = \"fast_scan\"\nocr = false\narchive_max_depth = 3\nload_profile = \"background\"\ndisabled_packs = [\"ads.tok\"]\n",
            corpus.display()
        )
        .as_bytes(),
    );

    let out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--job",
        job_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "scan --job failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        json["total_occurrences"].as_u64(),
        Some(1),
        "ads.tok pack was disabled via job.disabled_packs"
    );
    let scan_ulid = json["scan_ulid"].as_str().unwrap().to_owned();

    let store = ads_store::ScanStore::open_readonly(ws.join("scans").join(&scan_ulid)).unwrap();
    let meta = store.meta();
    assert_eq!(meta.display_name.as_deref(), Some("Nightly Audit Job"));
    assert!(matches!(meta.read_plan, ads_app::ReadPlan::FastScan { .. }));

    let ws_store = ads_config::WorkspaceStore::portable(&ws);
    let spec = ws_store.load_scan_spec(&scan_ulid).unwrap();
    assert_eq!(spec.ocr_enabled, Some(false));
    assert_eq!(
        spec.load_profile,
        Some(ads_config::ScanLoadProfile::Background)
    );
    assert_eq!(spec.disabled_packs, vec![String::from("ads.tok")]);

    // Explicit CLI flag (`--fast-scan`) takes precedence over `read_plan = "full"` in JobConfig.
    let full_job_path = tmp.path().join("full-job.toml");
    write_file(
        &full_job_path,
        format!(
            "schema_version = 1\nid = \"full_job\"\ntargets = [\"{}\"]\nread_plan = \"full\"\n",
            corpus.display()
        )
        .as_bytes(),
    );
    let override_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--job",
        full_job_path.to_str().unwrap(),
        "--fast-scan",
    ]);
    assert!(
        override_out.status.success(),
        "scan --job --fast-scan failed: {}",
        String::from_utf8_lossy(&override_out.stderr)
    );
    let override_json: Value = serde_json::from_slice(&override_out.stdout).unwrap();
    let override_ulid = override_json["scan_ulid"].as_str().unwrap().to_owned();
    let override_store =
        ads_store::ScanStore::open_readonly(ws.join("scans").join(&override_ulid)).unwrap();
    assert!(matches!(
        override_store.meta().read_plan,
        ads_app::ReadPlan::FastScan { .. }
    ));

    // Template JobConfig without `targets` or `connection_id` works with `--stdin` and applies job options.
    let stdin_job_path = tmp.path().join("stdin-template-job.toml");
    write_file(
        &stdin_job_path,
        b"schema_version = 1\nid = \"stdin_tpl\"\nname = \"Stdin Template\"\ndisabled_packs = [\"ads.tok\"]\n",
    );
    let stdin_out = run_cli_with_stdin(
        &[
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
            "scan",
            "--job",
            stdin_job_path.to_str().unwrap(),
            "--stdin",
        ],
        "ИНН 500100732259\nTOK-A1B2C3D4\n".as_bytes(),
    );
    assert!(
        stdin_out.status.success(),
        "scan --job <no-targets> --stdin failed: {}",
        String::from_utf8_lossy(&stdin_out.stderr)
    );
    let stdin_json: Value = serde_json::from_slice(&stdin_out.stdout).unwrap();
    assert_eq!(stdin_json["total_occurrences"].as_u64(), Some(1));
    let stdin_ulid = stdin_json["scan_ulid"].as_str().unwrap().to_owned();
    let stdin_store =
        ads_store::ScanStore::open_readonly(ws.join("scans").join(&stdin_ulid)).unwrap();
    assert_eq!(
        stdin_store.meta().display_name.as_deref(),
        Some("Stdin Template")
    );
}

#[test]
fn cli_scan_job_profile_selector_and_cli_profile_precedence() {
    let tmp = TempDir::new().unwrap();
    let inn_fix = build_pack_fixture(tmp.path(), "inn", "ads.inn", INN_YAML, "ru.inn.12");
    let tok_fix = build_pack_fixture(tmp.path(), "tok", "ads.tok", TOKEN_YAML, "sec.api_token");
    let ws = setup_workspace_with_packs(
        tmp.path(),
        &[("inn.adspack", &inn_fix), ("tok.adspack", &tok_fix)],
    );

    let ws_store = ads_config::WorkspaceStore::portable(&ws);
    ws_store
        .save_profile(&ads_config::ScanProfileConfig::default())
        .unwrap();
    ws_store
        .save_profile(&ads_config::ScanProfileConfig {
            id: String::from("strict"),
            min_severity: Some(ads_app::Severity::Critical),
            ..ads_config::ScanProfileConfig::default()
        })
        .unwrap();

    let corpus = tmp.path().join("corpus");
    write_file(
        &corpus.join("doc.txt"),
        "ИНН 500100732259\nTOK-A1B2C3D4\n".as_bytes(),
    );

    let job_path = tmp.path().join("strict-job.toml");
    write_file(
        &job_path,
        format!(
            "schema_version = 1\nid = \"strict_profile_job\"\ntargets = [\"{}\"]\nprofile = \"strict\"\n",
            corpus.display()
        )
        .as_bytes(),
    );

    // 1. Without --profile, job.profile ("strict") is applied (only critical sec.api_token matches).
    let job_only_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--job",
        job_path.to_str().unwrap(),
    ]);
    assert!(
        job_only_out.status.success(),
        "scan --job (strict profile) failed: {}",
        String::from_utf8_lossy(&job_only_out.stderr)
    );
    let job_only_json: Value = serde_json::from_slice(&job_only_out.stdout).unwrap();
    assert_eq!(job_only_json["total_occurrences"].as_u64(), Some(1));
    let job_only_ulid = job_only_json["scan_ulid"].as_str().unwrap();
    let job_only_store =
        ads_store::ScanStore::open_readonly(ws.join("scans").join(job_only_ulid)).unwrap();
    assert_eq!(job_only_store.meta().scan_profile, "strict");

    // 2. With --profile default, CLI flag takes precedence over job.profile ("strict") (both detectors match).
    let override_out = run_cli(&[
        "--workspace",
        ws.to_str().unwrap(),
        "--json",
        "scan",
        "--job",
        job_path.to_str().unwrap(),
        "--profile",
        "default",
    ]);
    assert!(
        override_out.status.success(),
        "scan --job --profile default failed: {}",
        String::from_utf8_lossy(&override_out.stderr)
    );
    let override_json: Value = serde_json::from_slice(&override_out.stdout).unwrap();
    assert_eq!(override_json["total_occurrences"].as_u64(), Some(2));
    let override_ulid = override_json["scan_ulid"].as_str().unwrap();
    let override_store =
        ads_store::ScanStore::open_readonly(ws.join("scans").join(override_ulid)).unwrap();
    assert_eq!(override_store.meta().scan_profile, "default");
}

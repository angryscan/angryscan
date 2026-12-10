use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use ads_pack::{
    Pack, PackLoadLimits, TrustStore, compute_pack_key_id, parse_pubkey_hex, parse_seed_hex,
};
use serde_json::Value;
use tempfile::TempDir;

fn angryscan_bin() -> &'static str {
    env!("CARGO_BIN_EXE_angryscan")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(angryscan_bin())
        .args(args)
        .output()
        .expect("failed to execute angryscan binary")
}

fn write_file(path: &Path, content: &str) {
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

const PCRE2_YAML: &str = r#"key: "ru.passport.pcre2"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "ru"
pattern: '(?<=паспорт\s)\d{10}'
capabilities_required:
  - "pcre2"
max_match_bytes: 32
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
scoring:
  prior: -1.5
  report_threshold: 0.7
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 32
  right_ctx: 32
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "4509123456"
  fp:
    - text: "1111111111"
"#;

const CUSTOM_VALIDATOR_YAML: &str = r#"key: "custom.corp_id"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: 'CORP-\d{6}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - CustomValidator:
            plugin_id: "corp.id.validator"
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "KeepFirst"
  keep_first: 5
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "CORP-391827"
  fp:
    - text: "CORP-000000"
"#;

fn extract_detector_key(detector_yaml: &str) -> String {
    for line in detector_yaml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("key:") {
            return rest.trim().trim_matches('"').trim_matches('\'').to_owned();
        }
    }
    panic!("detector YAML missing key: line");
}

fn write_complete_locales(dir: &Path, keys: &[&str]) {
    use std::fmt::Write;

    let mut en = String::new();
    let mut ru = String::new();
    for key in keys {
        let slug = key.replace(['.', '_'], "-");
        let _ = writeln!(
            en,
            "detector-{slug}-name = Test {key}\ndetector-{slug}-description = Test detector {key}"
        );
        let _ = writeln!(
            ru,
            "detector-{slug}-name = Тест {key}\ndetector-{slug}-description = Тестовый детектор {key}"
        );
    }
    write_file(&dir.join("locales/en.ftl"), &en);
    write_file(&dir.join("locales/ru.ftl"), &ru);
}

fn create_valid_pack(dir: &Path, pack_id: &str, detector_yaml: &str) {
    write_file(
        &dir.join("pack.toml"),
        &format!("pack_id = \"{pack_id}\"\npack_version = \"1.2.3\"\nmin_engine_abi = 1\n"),
    );
    write_file(&dir.join("detectors/det.yaml"), detector_yaml);
    let key = extract_detector_key(detector_yaml);
    write_complete_locales(dir, &[key.as_str()]);
}

#[test]
fn pack_keygen_creates_valid_hex_keypair_and_prints_key_id() {
    let tmp = TempDir::new().unwrap();
    let sk_path = tmp.path().join("keys/signing.key");
    let pk_path = tmp.path().join("keys/signing.pub");

    let out = run_cli(&[
        "pack",
        "keygen",
        "--signing-key-out",
        sk_path.to_str().unwrap(),
        "--pubkey-out",
        pk_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let sk_hex = fs::read_to_string(&sk_path).unwrap();
    let pk_hex = fs::read_to_string(&pk_path).unwrap();
    assert_eq!(sk_hex.trim().len(), 64);
    assert_eq!(pk_hex.trim().len(), 64);
    assert_eq!(sk_hex.trim(), sk_hex.trim().to_ascii_lowercase());
    assert_eq!(pk_hex.trim(), pk_hex.trim().to_ascii_lowercase());

    let _seed = parse_seed_hex(&sk_hex).unwrap();
    let pubkey = parse_pubkey_hex(&pk_hex).unwrap();
    let expected_key_id = hex::encode(compute_pack_key_id(&pubkey));

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&expected_key_id),
        "expected key_id {expected_key_id} in stdout: {stdout}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "signing key permissions should be 0600");
    }
}

#[test]
fn pack_validate_single_and_workspace_autodiscovery() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("packs");
    let pack_a = ws.join("alpha");
    let pack_b = ws.join("beta");
    create_valid_pack(&pack_a, "ads.alpha", INN_YAML);
    create_valid_pack(&pack_b, "ads.beta", TOKEN_YAML);

    // Single pack validation
    let out_single = run_cli(&["pack", "validate", "--dir", pack_a.to_str().unwrap()]);
    assert!(
        out_single.status.success(),
        "single validate failed: {}",
        String::from_utf8_lossy(&out_single.stderr)
    );

    // Multi-pack workspace auto-discovery (<DIR>/*/pack.toml)
    let out_ws = run_cli(&["pack", "validate", "--dir", ws.to_str().unwrap()]);
    assert!(
        out_ws.status.success(),
        "workspace validate failed: {}",
        String::from_utf8_lossy(&out_ws.stderr)
    );
    let stdout = String::from_utf8_lossy(&out_ws.stdout);
    assert!(stdout.contains("ads.alpha"), "stdout: {stdout}");
    assert!(stdout.contains("ads.beta"), "stdout: {stdout}");

    // Empty workspace directory must fail
    let empty = tmp.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    let out_empty = run_cli(&["pack", "validate", "--dir", empty.to_str().unwrap()]);
    assert!(!out_empty.status.success());
}

#[test]
fn pack_build_with_signing_key_and_ephemeral_dev_key() {
    let tmp = TempDir::new().unwrap();
    let pack_dir = tmp.path().join("pack_inn");
    create_valid_pack(&pack_dir, "ads.pii.ru", INN_YAML);

    let sk_path = tmp.path().join("dev.key");
    let pk_path = tmp.path().join("dev.pub");
    let keygen_out = run_cli(&[
        "pack",
        "keygen",
        "--signing-key-out",
        sk_path.to_str().unwrap(),
        "--pubkey-out",
        pk_path.to_str().unwrap(),
    ]);
    assert!(keygen_out.status.success());

    let out_signed = tmp.path().join("dist/ads.pii.ru.adspack");
    let build_out = run_cli(&[
        "pack",
        "build",
        "--dir",
        pack_dir.to_str().unwrap(),
        "--out",
        out_signed.to_str().unwrap(),
        "--signing-key",
        sk_path.to_str().unwrap(),
        "--pack-version",
        "2.0.1",
    ]);
    assert!(
        build_out.status.success(),
        "build with --signing-key failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    assert!(out_signed.exists());

    let pk = parse_pubkey_hex(&fs::read_to_string(&pk_path).unwrap()).unwrap();
    let trust = TrustStore::new(false, &[pk]).unwrap();
    let loaded = Pack::load_file(&out_signed, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(loaded.pack_id(), "ads.pii.ru");
    assert_eq!(loaded.pack_version().to_string(), "2.0.1");

    // Ephemeral dev key build
    let eph_pack = tmp.path().join("dist/eph.adspack");
    let eph_pub = tmp.path().join("dist/eph.pub");
    let eph_out = run_cli(&[
        "pack",
        "build",
        "--dir",
        pack_dir.to_str().unwrap(),
        "--out",
        eph_pack.to_str().unwrap(),
        "--ephemeral-dev-key",
        "--pubkey-out",
        eph_pub.to_str().unwrap(),
    ]);
    assert!(
        eph_out.status.success(),
        "build with --ephemeral-dev-key failed: {}",
        String::from_utf8_lossy(&eph_out.stderr)
    );
    let eph_pk = parse_pubkey_hex(&fs::read_to_string(&eph_pub).unwrap()).unwrap();
    let eph_trust = TrustStore::new(false, &[eph_pk]).unwrap();
    Pack::load_file(&eph_pack, &eph_trust, &PackLoadLimits::default()).unwrap();
}

#[test]
fn l1_gate_rejects_unreachable_threshold_in_validate_and_build() {
    let tmp = TempDir::new().unwrap();
    let pack_dir = tmp.path().join("unreachable");
    let yaml = r#"key: "test.unreachable"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: 'ABC-\d{4}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators: []
scoring:
  prior: -5.0
  report_threshold: 0.99
  pattern_llr: 1.0
  field_weights:
    col: 2.0
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "ABC-1234"
      field: "col"
  fp:
    - text: "XYZ-1234"
"#;
    create_valid_pack(&pack_dir, "ads.neg", yaml);

    let val = run_cli(&["pack", "validate", "--dir", pack_dir.to_str().unwrap()]);
    assert!(
        !val.status.success(),
        "validate should reject unreachable threshold"
    );
    let val_err = String::from_utf8_lossy(&val.stderr);
    assert!(
        val_err.contains("unreachable threshold"),
        "expected unreachable threshold error, got: {val_err}"
    );

    let out_file = tmp.path().join("should_not_exist.adspack");
    let bld = run_cli(&[
        "pack",
        "build",
        "--dir",
        pack_dir.to_str().unwrap(),
        "--out",
        out_file.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(
        !bld.status.success(),
        "build should reject unreachable threshold"
    );
    let bld_err = String::from_utf8_lossy(&bld.stderr);
    assert!(
        bld_err.contains("unreachable threshold"),
        "expected unreachable threshold error in build, got: {bld_err}"
    );
    assert!(
        !out_file.exists(),
        "output file must not be created on L1 failure"
    );
}

#[test]
fn l1_gate_rejects_tabular_fp_and_missed_tp() {
    let tmp = TempDir::new().unwrap();

    // 1. Tabular fp false positive: field = "order_timestamp" lacks negative token weight
    let fp_pack = tmp.path().join("bad_fp");
    let bad_fp_yaml = INN_YAML.replace("timestamp: -6.0", "timestamp: 4.0");
    create_valid_pack(&fp_pack, "ads.bad_fp", &bad_fp_yaml);

    let val_fp = run_cli(&["pack", "validate", "--dir", fp_pack.to_str().unwrap()]);
    assert!(
        !val_fp.status.success(),
        "validate should reject tabular fp hit"
    );
    assert!(
        String::from_utf8_lossy(&val_fp.stderr).contains("fp[1]"),
        "stderr: {}",
        String::from_utf8_lossy(&val_fp.stderr)
    );
    let out_fp = tmp.path().join("bad_fp.adspack");
    let bld_fp = run_cli(&[
        "pack",
        "build",
        "--dir",
        fp_pack.to_str().unwrap(),
        "--out",
        out_fp.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(
        !bld_fp.status.success(),
        "build should reject tabular fp hit"
    );
    assert!(!out_fp.exists());

    // 2. Missed tp at L1 scoring level (L0 pattern passes, L1 threshold rejects)
    let tp_pack = tmp.path().join("missed_tp");
    let missed_tp_yaml = INN_YAML
        .replace("field: \"inn\"", "field: \"other\"")
        .replace("full_cell_llr: 3.8", "full_cell_llr: 0.0");
    create_valid_pack(&tp_pack, "ads.missed_tp", &missed_tp_yaml);

    let tp_validate = run_cli(&["pack", "validate", "--dir", tp_pack.to_str().unwrap()]);
    assert!(
        !tp_validate.status.success(),
        "validate should reject missed tp"
    );
    assert!(
        String::from_utf8_lossy(&tp_validate.stderr).contains("tp[0]"),
        "stderr: {}",
        String::from_utf8_lossy(&tp_validate.stderr)
    );
    let tp_out_file = tmp.path().join("missed_tp.adspack");
    let tp_build = run_cli(&[
        "pack",
        "build",
        "--dir",
        tp_pack.to_str().unwrap(),
        "--out",
        tp_out_file.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(!tp_build.status.success(), "build should reject missed tp");
    assert!(!tp_out_file.exists());
}

#[test]
fn l1_gate_rejects_unicode_key_collision() {
    let tmp = TempDir::new().unwrap();

    // Unicode-folding key collision in context_weights ("ИНН" vs "инн") and field_weights ("Inn" vs "inn")
    let col_pack = tmp.path().join("unicode_collision");
    let collision_yaml = INN_YAML.replace(
        "  context_weights:\n    инн: 4.5",
        "  context_weights:\n    инн: 4.5\n    ИНН: 3.0",
    );
    create_valid_pack(&col_pack, "ads.collision", &collision_yaml);

    let val_col = run_cli(&["pack", "validate", "--dir", col_pack.to_str().unwrap()]);
    assert!(
        !val_col.status.success(),
        "validate should reject Unicode key collision"
    );
    assert!(
        String::from_utf8_lossy(&val_col.stderr).contains("Unicode-folding key collision"),
        "stderr: {}",
        String::from_utf8_lossy(&val_col.stderr)
    );
    let out_col = tmp.path().join("collision.adspack");
    let bld_col = run_cli(&[
        "pack",
        "build",
        "--dir",
        col_pack.to_str().unwrap(),
        "--out",
        out_col.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(
        !bld_col.status.success(),
        "build should reject Unicode key collision"
    );
    assert!(!out_col.exists());

    let field_col_pack = tmp.path().join("field_collision");
    let field_col_yaml = INN_YAML.replace(
        "  field_weights:\n    inn: 4.5",
        "  field_weights:\n    inn: 4.5\n    Inn: 4.0",
    );
    create_valid_pack(&field_col_pack, "ads.field_collision", &field_col_yaml);
    let val_field_col = run_cli(&[
        "pack",
        "validate",
        "--dir",
        field_col_pack.to_str().unwrap(),
    ]);
    assert!(!val_field_col.status.success());
    assert!(
        String::from_utf8_lossy(&val_field_col.stderr).contains("field_weights"),
        "stderr: {}",
        String::from_utf8_lossy(&val_field_col.stderr)
    );
}

#[test]
fn l1_gate_preserves_warning_mode_for_pcre2_and_offline_custom_validator() {
    let tmp = TempDir::new().unwrap();
    let pack_dir = tmp.path().join("warnings_pack");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.warnings\"\npack_version = \"1.0.0\"\n",
    );
    write_file(&pack_dir.join("detectors/pcre2.yaml"), PCRE2_YAML);
    write_file(
        &pack_dir.join("detectors/custom.yaml"),
        CUSTOM_VALIDATOR_YAML,
    );
    write_complete_locales(&pack_dir, &["ru.passport.pcre2", "custom.corp_id"]);

    let val = run_cli(&["pack", "validate", "--dir", pack_dir.to_str().unwrap()]);
    assert!(
        val.status.success(),
        "validate should succeed in warning mode: {}",
        String::from_utf8_lossy(&val.stderr)
    );
    let stderr = String::from_utf8_lossy(&val.stderr);
    assert!(
        stderr.contains("warning:"),
        "expected warnings in stderr: {stderr}"
    );

    let out_file = tmp.path().join("warnings.adspack");
    let bld = run_cli(&[
        "pack",
        "build",
        "--dir",
        pack_dir.to_str().unwrap(),
        "--out",
        out_file.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(
        bld.status.success(),
        "build should succeed in warning mode: {}",
        String::from_utf8_lossy(&bld.stderr)
    );
    assert!(out_file.exists());
}

fn build_test_packs(tmp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let inn_src = tmp.path().join("src_inn");
    let token_src = tmp.path().join("src_token");
    create_valid_pack(&inn_src, "ads.pii.ru", INN_YAML);
    create_valid_pack(&token_src, "ads.secrets", TOKEN_YAML);

    let sk = tmp.path().join("test.key");
    let pk = tmp.path().join("test.pub");
    assert!(
        run_cli(&[
            "pack",
            "keygen",
            "--signing-key-out",
            sk.to_str().unwrap(),
            "--pubkey-out",
            pk.to_str().unwrap(),
        ])
        .status
        .success()
    );

    let inn_pack = tmp.path().join("inn.adspack");
    let token_pack = tmp.path().join("token.adspack");
    assert!(
        run_cli(&[
            "pack",
            "build",
            "--dir",
            inn_src.to_str().unwrap(),
            "--out",
            inn_pack.to_str().unwrap(),
            "--signing-key",
            sk.to_str().unwrap(),
        ])
        .status
        .success()
    );
    assert!(
        run_cli(&[
            "pack",
            "build",
            "--dir",
            token_src.to_str().unwrap(),
            "--out",
            token_pack.to_str().unwrap(),
            "--signing-key",
            sk.to_str().unwrap(),
        ])
        .status
        .success()
    );
    (inn_pack, token_pack, pk)
}

#[test]
fn pack_test_without_corpus_lists_active_detectors() {
    let tmp = TempDir::new().unwrap();
    let (inn_pack, token_pack, pk) = build_test_packs(&tmp);

    let no_corpus = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        token_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
    ]);
    assert!(
        no_corpus.status.success(),
        "pack test without corpus failed: {}",
        String::from_utf8_lossy(&no_corpus.stderr)
    );
    let no_corpus_stdout = String::from_utf8_lossy(&no_corpus.stdout);
    assert!(no_corpus_stdout.contains("ru.inn.12"));
    assert!(no_corpus_stdout.contains("sec.api_token"));
}

#[test]
fn pack_test_with_corpus_reports_metrics_and_enforces_assertions() {
    let tmp = TempDir::new().unwrap();
    let (inn_pack, token_pack, pk) = build_test_packs(&tmp);

    let corpus_dir = tmp.path().join("corpus");
    write_file(
        &corpus_dir.join("01_text.jsonl"),
        concat!(
            r#"{"id":"c1","medium":"text","profile":"balanced","text":"ИНН: 500100732259 и TOK-A1B2C3D4","expected":[{"detector_key":"ru.inn.12","value":"500100732259"},{"detector_key":"sec.api_token","value":"TOK-A1B2C3D4"}]}"#,
            "\n",
            r#"{"id":"c2","medium":"text","profile":"high_recall","text":"500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
            "\n",
            r#"{"id":"c3","medium":"text","text":"просто число 500100732259 без ключа","expected":[],"forbidden_detectors":["ru.inn.12"]}"#,
            "\n",
            r#"{"id":"c4","medium":"text","text":"обычный текст без ПДн и TOK-11111111","expected":[]}"#,
            "\n"
        ),
    );
    write_file(
        &corpus_dir.join("02_record.jsonl"),
        concat!(
            r#"{"id":"r1","medium":"record","fields":[{"name":"order_timestamp","value":"500100732259"},{"name":"client_inn","value":"500100732259"}],"expected":[{"detector_key":"ru.inn.12","value":"500100732259","field_index":1}],"forbidden_detectors":[]}"#,
            "\n"
        ),
    );

    let pass_corpus = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        token_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--corpus",
        corpus_dir.to_str().unwrap(),
    ]);
    assert!(
        pass_corpus.status.success(),
        "passing corpus failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pass_corpus.stdout),
        String::from_utf8_lossy(&pass_corpus.stderr)
    );
    let pass_stdout = String::from_utf8_lossy(&pass_corpus.stdout);
    assert!(pass_stdout.contains("Precision"));
    assert!(pass_stdout.contains("Recall"));
    assert!(pass_stdout.contains("F1"));

    let missed_expected_file = tmp.path().join("missed_expected.jsonl");
    write_file(
        &missed_expected_file,
        r#"{"id":"fn_case","medium":"text","text":"ничего","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
    );
    let missed_res = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--corpus",
        missed_expected_file.to_str().unwrap(),
    ]);
    assert!(!missed_res.status.success(), "missed expected should fail");

    let forbidden_hit_file = tmp.path().join("forbidden_hit.jsonl");
    write_file(
        &forbidden_hit_file,
        r#"{"id":"fp_case","medium":"text","text":"ИНН 500100732259","expected":[],"forbidden_detectors":["ru.inn.12"]}"#,
    );
    let forbidden_res = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--corpus",
        forbidden_hit_file.to_str().unwrap(),
    ]);
    assert!(
        !forbidden_res.status.success(),
        "forbidden detector hit should fail"
    );

    let bad_trap_file = tmp.path().join("bad_trap.jsonl");
    write_file(
        &bad_trap_file,
        r#"{"id":"trap_case","medium":"text","text":"ИНН 500100732259","expected":[]}"#,
    );
    let fail_trap = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--corpus",
        bad_trap_file.to_str().unwrap(),
    ]);
    assert!(
        !fail_trap.status.success(),
        "pure negative trap hit should fail"
    );
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[test]
fn pack_validate_accepts_capi_fixture_source() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture_src = manifest_dir.join("../ads-capi-detect/tests/fixtures/src");

    // Legacy M0 fixture locales lack detector-<slug>-name/description, so strict CLI validate rejects it.
    let legacy_out = run_cli(&["pack", "validate", "--dir", fixture_src.to_str().unwrap()]);
    assert!(
        !legacy_out.status.success(),
        "legacy M0 fixture without detector-*-name/description must fail strict pack validate"
    );

    // Copying the fixture and adding complete .ftl keys makes strict pack validate succeed.
    let tmp = TempDir::new().unwrap();
    let copied = tmp.path().join("capi_fixture_complete");
    copy_dir_recursive(&fixture_src, &copied);
    write_complete_locales(
        &copied,
        &[
            "card.pan",
            "custom.corp_id",
            "ru.inn.12",
            "ru.passport.pcre2",
            "sec.api_token",
        ],
    );

    let out = run_cli(&["pack", "validate", "--dir", copied.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "fixture validate with complete locales failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_multi_pack_fixture(tmp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let pack_dir = tmp.path().join("pack_multi");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.multi\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(&pack_dir.join("detectors/inn.yaml"), INN_YAML);
    write_file(&pack_dir.join("detectors/pcre2.yaml"), PCRE2_YAML);
    write_complete_locales(&pack_dir, &["ru.inn.12", "ru.passport.pcre2"]);

    let adspack = tmp.path().join("multi.adspack");
    let pubkey = tmp.path().join("multi.pub");
    assert!(
        run_cli(&[
            "pack",
            "build",
            "--dir",
            pack_dir.to_str().unwrap(),
            "--out",
            adspack.to_str().unwrap(),
            "--ephemeral-dev-key",
            "--pubkey-out",
            pubkey.to_str().unwrap(),
        ])
        .status
        .success()
    );
    (adspack, pubkey)
}

#[test]
fn pack_inspect_supports_text_and_json() {
    let tmp = TempDir::new().unwrap();
    let (adspack, pubkey) = build_multi_pack_fixture(&tmp);

    let inspect_text = run_cli(&[
        "pack",
        "inspect",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--format",
        "text",
    ]);
    assert!(inspect_text.status.success());
    let inspect_txt_out = String::from_utf8_lossy(&inspect_text.stdout);
    assert!(inspect_txt_out.contains("ads.multi"));
    assert!(inspect_txt_out.contains("ru.inn.12"));

    let inspect_json = run_cli(&[
        "pack",
        "inspect",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(inspect_json.status.success());
    let parsed_inspect: Value = serde_json::from_slice(&inspect_json.stdout).unwrap();
    assert_eq!(parsed_inspect["pack_id"], "ads.multi");
    assert_eq!(parsed_inspect["min_engine_abi"], 1);
    let dets = parsed_inspect["detectors"].as_array().unwrap();
    assert_eq!(dets.len(), 2);
    let inn_meta = dets.iter().find(|d| d["key"] == "ru.inn.12").unwrap();
    assert_eq!(inn_meta["requires_context"], true);
}

#[test]
fn pack_export_supports_dialects_and_formats() {
    let tmp = TempDir::new().unwrap();
    let (adspack, pubkey) = build_multi_pack_fixture(&tmp);

    let export_re2 = run_cli(&[
        "pack",
        "export",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--dialect",
        "re2",
        "--format",
        "json",
    ]);
    assert!(export_re2.status.success());
    let parsed_re2: Value = serde_json::from_slice(&export_re2.stdout).unwrap();
    let entries = parsed_re2["detectors"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let inn_exp = entries.iter().find(|d| d["key"] == "ru.inn.12").unwrap();
    assert_eq!(inn_exp["max_match_bytes"], 12);
    assert_eq!(inn_exp["requires_context"], true);
    let pcre2_exp = entries
        .iter()
        .find(|d| d["key"] == "ru.passport.pcre2")
        .unwrap();
    assert!(pcre2_exp["diagnostic"].as_str().is_some());

    let export_pcre2 = run_cli(&[
        "pack",
        "export",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--dialect",
        "pcre2",
        "--format",
        "json",
    ]);
    assert!(export_pcre2.status.success());
    let parsed_pcre2: Value = serde_json::from_slice(&export_pcre2.stdout).unwrap();
    let pcre2_raw = parsed_pcre2["detectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["key"] == "ru.passport.pcre2")
        .unwrap();
    assert_eq!(pcre2_raw["pattern"], "(?<=паспорт\\s)\\d{10}");

    let export_rust_text = run_cli(&[
        "pack",
        "export",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--dialect",
        "rust_regex",
        "--format",
        "text",
    ]);
    assert!(export_rust_text.status.success());
}

#[test]
fn pack_bench_reports_throughput_and_compile_time() {
    let tmp = TempDir::new().unwrap();
    let (adspack, pubkey) = build_multi_pack_fixture(&tmp);

    let bench_input = tmp.path().join("bench.txt");
    let sample =
        "ИНН клиента 500100732259 и обычный текст для теста производительности. ".repeat(200);
    write_file(&bench_input, &sample);

    let bench_out = run_cli(&[
        "pack",
        "bench",
        "--packs",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--input",
        bench_input.to_str().unwrap(),
        "--iterations",
        "3",
    ]);
    assert!(
        bench_out.status.success(),
        "bench failed: {}",
        String::from_utf8_lossy(&bench_out.stderr)
    );
    let bench_stdout = String::from_utf8_lossy(&bench_out.stdout);
    assert!(
        bench_stdout.contains("MB/s"),
        "bench stdout: {bench_stdout}"
    );
    assert!(
        bench_stdout.contains("compile_ms"),
        "bench stdout: {bench_stdout}"
    );
}

#[cfg(unix)]
#[test]
fn pack_keygen_overwrites_existing_0644_file_with_0600_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let sk_path = tmp.path().join("keys/existing.key");
    let pk_path = tmp.path().join("keys/existing.pub");

    write_file(&sk_path, &"x".repeat(128));
    fs::set_permissions(&sk_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777,
        0o644
    );

    let out = run_cli(&[
        "pack",
        "keygen",
        "--signing-key-out",
        sk_path.to_str().unwrap(),
        "--pubkey-out",
        pk_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "keygen overwrite failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mode = fs::metadata(&sk_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "overwritten signing key must have mode 0600");

    let sk_hex = fs::read_to_string(&sk_path).unwrap();
    assert_eq!(sk_hex.len(), 64);
    assert_eq!(sk_hex, sk_hex.to_ascii_lowercase());
    parse_seed_hex(&sk_hex).expect("overwritten signing key must be valid hex seed");
}

#[test]
fn corpus_prioritizes_field_index_assertions_over_wildcard() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use ads_cli::corpus::run_corpus;
    use ads_detect::{DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget};
    use ads_pack::PackSourceKind;

    let tmp = TempDir::new().unwrap();
    let (inn_pack, _token_pack, pk_path) = build_test_packs(&tmp);
    let pk = parse_pubkey_hex(&fs::read_to_string(&pk_path).unwrap()).unwrap();
    let trust = TrustStore::new(false, &[pk]).unwrap();
    let pack = Arc::new(Pack::load_file(&inn_pack, &trust, &PackLoadLimits::default()).unwrap());
    let plan = DetectionPlan::from_sources_with_options(
        vec![(PackSourceKind::External, pack)],
        &BTreeSet::new(),
        &PlanOptions::default(),
    )
    .unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    let corpus_file = tmp.path().join("priority.jsonl");
    write_file(
        &corpus_file,
        concat!(
            r#"{"id":"dup_fields","medium":"record","fields":[{"name":"inn","value":"500100732259"},{"name":"backup_inn","value":"500100732259"}],"expected":[{"detector_key":"ru.inn.12","value":"500100732259"},{"detector_key":"ru.inn.12","value":"500100732259","field_index":0}]}"#,
            "\n"
        ),
    );

    let report = run_corpus(&plan, &mut scratch, &corpus_file).unwrap();
    assert_eq!(
        report.summary.tp, 2,
        "expected 2 TPs, misses={:?}",
        report.misses
    );
    assert_eq!(
        report.summary.fn_count, 0,
        "expected FN == 0, misses={:?}",
        report.misses
    );
    assert_eq!(
        report.summary.fp, 0,
        "expected FP == 0, misses={:?}",
        report.misses
    );
    assert!(report.is_pass());
}

#[cfg(unix)]
#[test]
fn collect_corpus_files_skips_symlink_directory_loops() {
    use std::os::unix::fs::symlink;

    use ads_cli::corpus::collect_corpus_files;

    let tmp = TempDir::new().unwrap();
    let corpus_dir = tmp.path().join("corpus");
    let sub_dir = corpus_dir.join("nested");
    let valid_file = sub_dir.join("cases.jsonl");
    write_file(&valid_file, "");

    let external_file = tmp.path().join("external.jsonl");
    write_file(&external_file, "");

    // Cyclic directory symlink pointing back to ancestor and valid file symlink.
    symlink(&corpus_dir, sub_dir.join("loop_parent")).unwrap();
    symlink(&external_file, corpus_dir.join("linked.jsonl")).unwrap();

    let collected = collect_corpus_files(&corpus_dir).unwrap();
    assert_eq!(collected, vec![corpus_dir.join("linked.jsonl"), valid_file]);
}

#[test]
fn pack_bench_handles_text_larger_than_64kib_striped() {
    let tmp = TempDir::new().unwrap();
    let (adspack, pubkey) = build_multi_pack_fixture(&tmp);

    let bench_input = tmp.path().join("bench_large.txt");
    // Repeat invalid 12-digit numbers (~2.6 MiB > 64 KiB) to exceed single-window 4 MiB candidate budget
    // in unstriped `scan_text`, while succeeding under 64 KiB `scan_text_striped`, plus one valid INN.
    let mut sample = "500100732250 ".repeat(200_000);
    sample.push_str("ИНН клиента 500100732259.");
    assert!(sample.len() > 64 * 1024);
    write_file(&bench_input, &sample);

    let bench_out = run_cli(&[
        "pack",
        "bench",
        "--packs",
        adspack.to_str().unwrap(),
        "--pubkey",
        pubkey.to_str().unwrap(),
        "--input",
        bench_input.to_str().unwrap(),
        "--iterations",
        "1",
    ]);
    assert!(
        bench_out.status.success(),
        "bench on >64 KiB text failed: {}",
        String::from_utf8_lossy(&bench_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&bench_out.stdout);
    assert!(stdout.contains("findings=1"), "stdout: {stdout}");
    assert!(stdout.contains("MB/s"), "stdout: {stdout}");
}

#[test]
fn l1_gate_fp_reports_confirmed_finding_instead_of_unverified_custom_plugin() {
    use ads_cli::l1_gate::{L1Error, run_l1_gate};
    use ads_pack::compiler::load_pack_source;

    let tmp = TempDir::new().unwrap();
    let pack_dir = tmp.path().join("mixed_custom_luhn");
    let yaml = r#"key: "custom.mixed_luhn"
version: "1.0.0"
severity: "high"
category: "pii"
pattern: '\d{16}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - CustomValidator:
            plugin_id: "corp.id.validator"
        - "Luhn"
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "4276380012345679"
  fp:
    - text: "4276380012345670 4276380012345679"
      field: "order_timestamp"
"#;
    create_valid_pack(&pack_dir, "ads.mixed_custom", yaml);

    let source = load_pack_source(&pack_dir, None).unwrap();
    let err = run_l1_gate(&source).expect_err("fp with confirmed Luhn hit must fail L1");
    match err {
        L1Error::FpTriggered { matched_value, .. } => {
            assert_eq!(
                matched_value, "4276380012345679",
                "expected confirmed finding value rather than unverified plugin hit"
            );
        }
        other => panic!("expected L1Error::FpTriggered, got {other:?}"),
    }
}

fn build_pack_with_new_key(
    dir: &Path,
    pack_id: &str,
    yaml: &str,
    key_prefix: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let src_dir = dir.join(format!("src_{key_prefix}"));
    create_valid_pack(&src_dir, pack_id, yaml);

    let sk_path = dir.join(format!("{key_prefix}.key"));
    let pk_path = dir.join(format!("{key_prefix}.pub"));
    assert!(
        run_cli(&[
            "pack",
            "keygen",
            "--signing-key-out",
            sk_path.to_str().unwrap(),
            "--pubkey-out",
            pk_path.to_str().unwrap(),
        ])
        .status
        .success()
    );

    let pack_out = dir.join(format!("{key_prefix}.adspack"));
    assert!(
        run_cli(&[
            "pack",
            "build",
            "--dir",
            src_dir.to_str().unwrap(),
            "--out",
            pack_out.to_str().unwrap(),
            "--signing-key",
            sk_path.to_str().unwrap(),
        ])
        .status
        .success()
    );

    (pack_out, pk_path)
}

#[test]
fn pack_test_multi_key_via_repeated_flags_directory_and_multi_key_file() {
    let tmp = TempDir::new().unwrap();
    let (pack1, pk1) = build_pack_with_new_key(tmp.path(), "ads.pii.ru", INN_YAML, "k1");
    let (pack2, pk2) = build_pack_with_new_key(tmp.path(), "ads.secrets", TOKEN_YAML, "k2");
    let (pack3_unknown, _pk3) =
        build_pack_with_new_key(tmp.path(), "ads.unknown", INN_YAML, "k3_unknown");

    // 1. Repeated --pubkey k1.pub --pubkey k2.pub -> PASS
    let repeated_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        pack1.to_str().unwrap(),
        pack2.to_str().unwrap(),
        "--pubkey",
        pk1.to_str().unwrap(),
        "--pubkey",
        pk2.to_str().unwrap(),
    ]);
    assert!(
        repeated_out.status.success(),
        "repeated --pubkey failed: {}",
        String::from_utf8_lossy(&repeated_out.stderr)
    );
    let repeated_stdout = String::from_utf8_lossy(&repeated_out.stdout);
    assert!(repeated_stdout.contains("ru.inn.12"));
    assert!(repeated_stdout.contains("sec.api_token"));

    // 2. Directory --pubkey keys_dir/ with two *.pub files -> PASS
    let keys_dir = tmp.path().join("keys_dir");
    fs::create_dir_all(&keys_dir).unwrap();
    let pk1_hex = fs::read_to_string(&pk1).unwrap();
    let pk2_hex = fs::read_to_string(&pk2).unwrap();
    write_file(&keys_dir.join("01_first.pub"), &pk1_hex);
    write_file(&keys_dir.join("02_second.pub"), &pk2_hex);
    write_file(&keys_dir.join("README.txt"), "ignored non-pub file");

    let dir_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        pack1.to_str().unwrap(),
        pack2.to_str().unwrap(),
        "--pubkey",
        keys_dir.to_str().unwrap(),
    ]);
    assert!(
        dir_out.status.success(),
        "directory --pubkey failed: {}",
        String::from_utf8_lossy(&dir_out.stderr)
    );

    // 3. Single .pub file containing two keys -> PASS
    let combined_pub = tmp.path().join("combined.pub");
    write_file(
        &combined_pub,
        &format!("# trusted release keys\n{pk1_hex}\n{pk2_hex}\n"),
    );
    let combined_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        pack1.to_str().unwrap(),
        pack2.to_str().unwrap(),
        "--pubkey",
        combined_pub.to_str().unwrap(),
    ]);
    assert!(
        combined_out.status.success(),
        "multi-key file --pubkey failed: {}",
        String::from_utf8_lossy(&combined_out.stderr)
    );

    // 4. Empty directory -> non-zero exit and clear error
    let empty_dir = tmp.path().join("empty_keys_dir");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        pack1.to_str().unwrap(),
        "--pubkey",
        empty_dir.to_str().unwrap(),
    ]);
    assert!(!empty_out.status.success(), "empty dir --pubkey must fail");
    let empty_err = String::from_utf8_lossy(&empty_out.stderr);
    assert!(
        empty_err.contains(".pub") || empty_err.contains("empty"),
        "expected clear error for empty pubkey directory, got: {empty_err}"
    );

    // 5. Pack signed by unknown key -> non-zero exit (UnknownSigningKey)
    let unknown_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        pack1.to_str().unwrap(),
        pack3_unknown.to_str().unwrap(),
        "--pubkey",
        keys_dir.to_str().unwrap(),
    ]);
    assert!(
        !unknown_out.status.success(),
        "unknown signing key pack must fail"
    );
    let unknown_err = String::from_utf8_lossy(&unknown_out.stderr);
    assert!(
        unknown_err.contains("unknown signing key"),
        "expected unknown signing key error, got: {unknown_err}"
    );
}

#[test]
fn pack_inspect_and_export_accept_pubkey_before_positional_pack() {
    let tmp = TempDir::new().unwrap();
    let (adspack, pubkey) = build_multi_pack_fixture(&tmp);

    let inspect_before = run_cli(&[
        "pack",
        "inspect",
        "--pubkey",
        pubkey.to_str().unwrap(),
        adspack.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        inspect_before.status.success(),
        "inspect with --pubkey before positional <PACK> failed: {}",
        String::from_utf8_lossy(&inspect_before.stderr)
    );
    let parsed_inspect: Value = serde_json::from_slice(&inspect_before.stdout).unwrap();
    assert_eq!(parsed_inspect["pack_id"], "ads.multi");

    let export_before = run_cli(&[
        "pack",
        "export",
        "--pubkey",
        pubkey.to_str().unwrap(),
        adspack.to_str().unwrap(),
        "--dialect",
        "re2",
        "--format",
        "json",
    ]);
    assert!(
        export_before.status.success(),
        "export with --pubkey before positional <PACK> failed: {}",
        String::from_utf8_lossy(&export_before.stderr)
    );
    let parsed_export: Value = serde_json::from_slice(&export_before.stdout).unwrap();
    assert_eq!(parsed_export["pack_id"], "ads.multi");
}

#[test]
fn pack_validate_and_build_reject_missing_locale_file_and_keys() {
    let tmp = TempDir::new().unwrap();

    // 1. Missing locales/ru.ftl -> non-zero exit in both validate and build
    let missing_ru = tmp.path().join("missing_ru");
    create_valid_pack(&missing_ru, "ads.missing_ru", TOKEN_YAML);
    fs::remove_file(missing_ru.join("locales/ru.ftl")).unwrap();

    let val_missing_file = run_cli(&["pack", "validate", "--dir", missing_ru.to_str().unwrap()]);
    assert!(
        !val_missing_file.status.success(),
        "validate must reject missing locales/ru.ftl"
    );
    let val_err = String::from_utf8_lossy(&val_missing_file.stderr);
    assert!(
        val_err.contains("locales/ru.ftl"),
        "expected missing locales/ru.ftl in stderr, got: {val_err}"
    );

    let out_missing_file = tmp.path().join("missing_ru.adspack");
    let bld_missing_file = run_cli(&[
        "pack",
        "build",
        "--dir",
        missing_ru.to_str().unwrap(),
        "--out",
        out_missing_file.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(
        !bld_missing_file.status.success(),
        "build must reject missing locales/ru.ftl"
    );
    assert!(
        !out_missing_file.exists(),
        "output pack must not be created when locale file is missing"
    );

    // 2. Missing detector-<slug>-description (for key with '.' and '_') -> non-zero exit
    let missing_key = tmp.path().join("missing_key");
    create_valid_pack(&missing_key, "ads.missing_key", TOKEN_YAML);
    write_file(
        &missing_key.join("locales/en.ftl"),
        "detector-sec-api-token-name = API Token\n",
    );

    let val_missing_key = run_cli(&["pack", "validate", "--dir", missing_key.to_str().unwrap()]);
    assert!(
        !val_missing_key.status.success(),
        "validate must reject missing detector-sec-api-token-description"
    );
    let key_err = String::from_utf8_lossy(&val_missing_key.stderr);
    assert!(
        key_err.contains("detector-sec-api-token-description"),
        "expected missing key in stderr, got: {key_err}"
    );

    let out_missing_key = tmp.path().join("missing_key.adspack");
    let bld_missing_key = run_cli(&[
        "pack",
        "build",
        "--dir",
        missing_key.to_str().unwrap(),
        "--out",
        out_missing_key.to_str().unwrap(),
        "--ephemeral-dev-key",
    ]);
    assert!(
        !bld_missing_key.status.success(),
        "build must reject missing locale key"
    );
    assert!(!out_missing_key.exists());
}

#[test]
fn pack_test_require_full_coverage_enforces_corpus_coverage() {
    let tmp = TempDir::new().unwrap();
    let (inn_pack, token_pack, pk) = build_test_packs(&tmp);

    // 1. --require-full-coverage without --corpus is rejected by clap
    let no_corpus = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        token_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--require-full-coverage",
    ]);
    assert!(
        !no_corpus.status.success(),
        "--require-full-coverage without --corpus must fail clap parsing"
    );
    let clap_err = String::from_utf8_lossy(&no_corpus.stderr);
    assert!(
        clap_err.contains("--corpus"),
        "expected clap requires='--corpus' message, got: {clap_err}"
    );

    // 2. Corpus covering only ru.inn.12 (sec.api_token is uncovered, even if in forbidden_detectors) -> fails and prints sec.api_token
    let partial_corpus = tmp.path().join("partial_corpus.jsonl");
    write_file(
        &partial_corpus,
        concat!(
            r#"{"id":"only_inn","medium":"text","text":"ИНН 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}],"forbidden_detectors":["sec.api_token"]}"#,
            "\n"
        ),
    );
    let partial_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        token_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--corpus",
        partial_corpus.to_str().unwrap(),
        "--require-full-coverage",
    ]);
    assert!(
        !partial_out.status.success(),
        "partial corpus must fail --require-full-coverage"
    );
    let partial_err = String::from_utf8_lossy(&partial_out.stderr);
    assert!(
        partial_err.contains("sec.api_token"),
        "expected uncovered detector 'sec.api_token' in stderr, got: {partial_err}"
    );

    // 3. Corpus covering all active detectors (ru.inn.12 and sec.api_token) -> passes
    let full_corpus = tmp.path().join("full_corpus.jsonl");
    write_file(
        &full_corpus,
        concat!(
            r#"{"id":"both","medium":"text","text":"ИНН 500100732259 и TOK-A1B2C3D4","expected":[{"detector_key":"ru.inn.12","value":"500100732259"},{"detector_key":"sec.api_token","value":"TOK-A1B2C3D4"}]}"#,
            "\n"
        ),
    );
    let full_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        inn_pack.to_str().unwrap(),
        token_pack.to_str().unwrap(),
        "--pubkey",
        pk.to_str().unwrap(),
        "--corpus",
        full_corpus.to_str().unwrap(),
        "--require-full-coverage",
    ]);
    assert!(
        full_out.status.success(),
        "full corpus should pass --require-full-coverage: stdout={} stderr={}",
        String::from_utf8_lossy(&full_out.stdout),
        String::from_utf8_lossy(&full_out.stderr)
    );

    // 4. Skipped capability detector (e.g. pcre2) is NOT active in DetectionPlan, so corpus covering active detectors passes --require-full-coverage.
    let (multi_pack, multi_pk) = build_multi_pack_fixture(&tmp);
    let active_only_corpus = tmp.path().join("active_only_corpus.jsonl");
    write_file(
        &active_only_corpus,
        r#"{"id":"active_inn","medium":"text","text":"ИНН 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
    );
    let active_only_out = run_cli(&[
        "pack",
        "test",
        "--packs",
        multi_pack.to_str().unwrap(),
        "--pubkey",
        multi_pk.to_str().unwrap(),
        "--corpus",
        active_only_corpus.to_str().unwrap(),
        "--require-full-coverage",
    ]);
    assert!(
        active_only_out.status.success(),
        "corpus covering all active detectors (skipping inactive pcre2) should pass: stdout={} stderr={}",
        String::from_utf8_lossy(&active_only_out.stdout),
        String::from_utf8_lossy(&active_only_out.stderr)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn masked_preview_protects_dsn_pem_and_telegram_bot_token() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use ads_detect::{DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, scan_text};
    use ads_pack::{MaskStrategy, PackSourceKind, mask_preview};

    let tmp = TempDir::new().unwrap();
    let pack_dir = tmp.path().join("secrets_pack");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.secrets.test\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(
        &pack_dir.join("detectors/dsn_uri.yaml"),
        r#"key: "secret.dsn_uri"
version: "1.0.0"
severity: "critical"
category: "secret"
pattern: 'postgres://[^\s"'']{4,128}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
scoring: { prior: -1.0, report_threshold: 0.7, pattern_llr: 2.0, field_weights: {}, context_weights: {}, left_ctx: 16, right_ctx: 16 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests:
  tp:
    - text: "postgres://appuser:Sup3rS3cretPass@db.internal:5432/prod"
  fp:
    - text: "https://example.com/docs"
"#,
    );
    write_file(
        &pack_dir.join("detectors/pem_private_key.yaml"),
        r#"key: "secret.pem_private_key"
version: "1.0.0"
severity: "critical"
category: "secret"
pattern: '-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[A-Za-z0-9+/=\s]{16,256}-----END (?:RSA |EC )?PRIVATE KEY-----'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
scoring: { prior: -1.0, report_threshold: 0.7, pattern_llr: 2.0, field_weights: {}, context_weights: {}, left_ctx: 16, right_ctx: 16 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests:
  tp:
    - text: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----"
  fp:
    - text: "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEF\n-----END PUBLIC KEY-----"
"#,
    );
    write_file(
        &pack_dir.join("detectors/telegram_bot_token.yaml"),
        r#"key: "secret.telegram_bot_token"
version: "1.0.0"
severity: "critical"
category: "secret"
pattern: '\d{6,10}:[A-Za-z0-9_-]{35}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
scoring: { prior: -1.0, report_threshold: 0.7, pattern_llr: 2.0, field_weights: {}, context_weights: {}, left_ctx: 16, right_ctx: 16 }
mask_default: { strategy: "KeepFirst", keep_first: 6, keep_last: 0, mask_char: "*" }
tests:
  tp:
    - text: "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX"
  fp:
    - text: "123456789:short"
"#,
    );
    write_complete_locales(
        &pack_dir,
        &[
            "secret.dsn_uri",
            "secret.pem_private_key",
            "secret.telegram_bot_token",
        ],
    );

    let out_pack = tmp.path().join("secrets.adspack");
    let pub_path = tmp.path().join("secrets.pub");
    let build_out = run_cli(&[
        "pack",
        "build",
        "--dir",
        pack_dir.to_str().unwrap(),
        "--out",
        out_pack.to_str().unwrap(),
        "--ephemeral-dev-key",
        "--pubkey-out",
        pub_path.to_str().unwrap(),
    ]);
    assert!(
        build_out.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let pk = parse_pubkey_hex(&fs::read_to_string(&pub_path).unwrap()).unwrap();
    let trust = TrustStore::new(false, &[pk]).unwrap();
    let pack = Arc::new(Pack::load_file(&out_pack, &trust, &PackLoadLimits::default()).unwrap());
    let plan = DetectionPlan::from_sources_with_options(
        vec![(PackSourceKind::External, Arc::clone(&pack))],
        &BTreeSet::new(),
        &PlanOptions::default(),
    )
    .unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    // 1. secret.dsn_uri -> Redact (0 unmasked chars, password never leaked)
    let dsn_text = "dsn=postgres://appuser:Sup3rS3cretPass@db.internal:5432/prod";
    let dsn_out = scan_text(&plan, &mut scratch, dsn_text, None).unwrap();
    let dsn_finding = dsn_out
        .findings
        .iter()
        .find(|f| f.detector_key == "secret.dsn_uri")
        .unwrap();
    let dsn_det = pack
        .detector(pack.find_detector("secret.dsn_uri").unwrap())
        .unwrap();
    assert_eq!(dsn_det.mask_default.strategy, MaskStrategy::Redact);
    let dsn_preview = mask_preview(
        &dsn_text[dsn_finding.start..dsn_finding.end],
        &dsn_det.mask_default,
    );
    assert_ne!(dsn_preview.as_str(), "");
    assert!(dsn_preview.as_str().chars().all(|c| c == '*'));
    assert!(!dsn_preview.as_str().contains("Sup3rS3cretPass"));
    assert!(!dsn_preview.as_str().contains("appuser"));

    // 2. secret.pem_private_key -> Redact (0 unmasked chars)
    let pem_text =
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----";
    let pem_out = scan_text(&plan, &mut scratch, pem_text, None).unwrap();
    let pem_finding = pem_out
        .findings
        .iter()
        .find(|f| f.detector_key == "secret.pem_private_key")
        .unwrap();
    let pem_det = pack
        .detector(pack.find_detector("secret.pem_private_key").unwrap())
        .unwrap();
    assert_eq!(pem_det.mask_default.strategy, MaskStrategy::Redact);
    let pem_preview = mask_preview(
        &pem_text[pem_finding.start..pem_finding.end],
        &pem_det.mask_default,
    );
    assert_ne!(pem_preview.as_str(), "");
    assert!(pem_preview.as_str().chars().all(|c| c == '*'));
    assert!(!pem_preview.as_str().contains("MIIEvQIBADAN"));

    // 3. secret.telegram_bot_token -> KeepFirst(6), secret after ':' is fully masked
    let tg_text = "bot_token=123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX";
    let tg_out = scan_text(&plan, &mut scratch, tg_text, None).unwrap();
    let tg_finding = tg_out
        .findings
        .iter()
        .find(|f| f.detector_key == "secret.telegram_bot_token")
        .unwrap();
    let tg_det = pack
        .detector(pack.find_detector("secret.telegram_bot_token").unwrap())
        .unwrap();
    assert_eq!(tg_det.mask_default.strategy, MaskStrategy::KeepFirst);
    assert_eq!(tg_det.mask_default.keep_first, 6);
    let tg_preview = mask_preview(
        &tg_text[tg_finding.start..tg_finding.end],
        &tg_det.mask_default,
    );
    assert!(tg_preview.as_str().starts_with("123456"));
    assert!(tg_preview.as_str()[6..].chars().all(|c| c == '*'));
    assert!(!tg_preview.as_str().contains("AAHdqTcv"));
}

#[test]
#[ignore = "requires ADS_TEST_PACKS_DIR and ADS_TEST_PUBKEY pointing to official built .adspack bundles"]
fn masked_preview_official_packs() {
    use ads_pack::{MaskStrategy, mask_preview, parse_pubkeys_text};

    let packs_dir =
        std::env::var("ADS_TEST_PACKS_DIR").expect("ADS_TEST_PACKS_DIR env var must be set");
    let pubkey_path =
        std::env::var("ADS_TEST_PUBKEY").expect("ADS_TEST_PUBKEY env var must be set");

    let mut keys = Vec::new();
    let pub_meta = Path::new(&pubkey_path);
    if pub_meta.is_dir() {
        for entry in fs::read_dir(pub_meta).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("pub") {
                keys.extend(parse_pubkeys_text(&fs::read_to_string(p).unwrap()).unwrap());
            }
        }
    } else {
        keys.extend(parse_pubkeys_text(&fs::read_to_string(pub_meta).unwrap()).unwrap());
    }
    let trust = TrustStore::new(false, &keys).unwrap();
    let limits = PackLoadLimits::default();

    let secrets_pack = Pack::load_file(
        Path::new(&packs_dir).join("ads.secrets.adspack"),
        &trust,
        &limits,
    )
    .unwrap();
    let it_pack = Pack::load_file(
        Path::new(&packs_dir).join("ads.it-assets.adspack"),
        &trust,
        &limits,
    )
    .unwrap();

    // 1. secret.dsn_uri -> Redact (0 open characters)
    let dsn_det = secrets_pack
        .detector(secrets_pack.find_detector("secret.dsn_uri").unwrap())
        .unwrap();
    assert_eq!(dsn_det.mask_default.strategy, MaskStrategy::Redact);
    let dsn_preview = mask_preview(
        "postgres://admin:S3cr3tP@ss@db.example.com:5432/app",
        &dsn_det.mask_default,
    );
    assert!(
        dsn_preview
            .as_str()
            .chars()
            .all(|c| c == dsn_det.mask_default.mask_char)
    );

    // 2. secret.telegram_bot_token -> KeepFirst(6) (prefix up to ':', secret token masked)
    let tg_det = secrets_pack
        .detector(
            secrets_pack
                .find_detector("secret.telegram_bot_token")
                .unwrap(),
        )
        .unwrap();
    assert_eq!(tg_det.mask_default.strategy, MaskStrategy::KeepFirst);
    assert_eq!(tg_det.mask_default.keep_first, 6);
    let tg_sample = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX";
    let tg_preview = mask_preview(tg_sample, &tg_det.mask_default);
    assert!(tg_preview.as_str().starts_with("123456"));
    assert!(
        tg_preview.as_str()[6..]
            .chars()
            .all(|c| c == tg_det.mask_default.mask_char)
    );
    assert!(!tg_preview.as_str().contains("AAHdqTcv"));

    // 3. secret.pem_private_key -> Redact (0 open characters)
    let pem_key_det = secrets_pack
        .detector(
            secrets_pack
                .find_detector("secret.pem_private_key")
                .unwrap(),
        )
        .unwrap();
    assert_eq!(pem_key_det.mask_default.strategy, MaskStrategy::Redact);
    let pem_key_preview = mask_preview(
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----",
        &pem_key_det.mask_default,
    );
    assert!(
        pem_key_preview
            .as_str()
            .chars()
            .all(|c| c == pem_key_det.mask_default.mask_char)
    );

    // 4. it.pem_certificate -> Redact (0 open characters)
    let pem_cert_det = it_pack
        .detector(it_pack.find_detector("it.pem_certificate").unwrap())
        .unwrap();
    assert_eq!(pem_cert_det.mask_default.strategy, MaskStrategy::Redact);
    let pem_cert_preview = mask_preview(
        "-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJALa\n-----END CERTIFICATE-----",
        &pem_cert_det.mask_default,
    );
    assert!(
        pem_cert_preview
            .as_str()
            .chars()
            .all(|c| c == pem_cert_det.mask_default.mask_char)
    );
}

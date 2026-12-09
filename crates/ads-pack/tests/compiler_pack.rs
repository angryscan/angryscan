use std::fs;
use std::path::Path;
use std::process::Command;

use ads_pack::compiler::validate_pack_dir;
use ads_pack::{Pack, PackLoadLimits, TrustStore, parse_pubkey_hex};
use ads_types::{DetectorId, Normalizer, Severity};
use ads_validate::DictionaryProvider;
use ed25519_dalek::SigningKey;
use semver::Version;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_ads-pack-dev")
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

const CARD_YAML: &str = r#"key: "card.pan"
version: "1.0.0"
severity: "critical"
category: "finance"
pattern: '\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - BinTableLookup:
      dict_ref: "card_bins"
  - "Luhn"
scoring:
  prior: -2.0
  report_threshold: 0.7
  pattern_llr: 1.5
  field_weights:
    pan: 3.0
  context_weights:
    card: 1.2
  left_ctx: 64
  right_ctx: 64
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
    - text: "not a valid luhn 4276 3800 1234 5670"
"#;

const INN_YAML: &str = r#"key: "ru.inn.12"
version: "1.0.0"
severity: "high"
category: "pii"
pattern: '\d{12}'
boundary:
  left: "Digit"
  right: "Digit"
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
  prior: -3.0
  report_threshold: 0.7
  pattern_llr: -0.5
  field_weights:
    inn: 4.5
  context_weights:
    инн: 2.0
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
  fp:
    - text: "500100732250"
"#;

const PASSPORT_PCRE2_YAML: &str = r#"key: "ru.passport.pcre2"
version: "1.1.0"
severity: "high"
category: "pii"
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

fn create_sample_pack_dir(root: &Path) {
    write_file(&root.join("pack.toml"), "pack_version = \"1.2.3\"\n");

    write_file(
        &root.join("dictionaries/card_bins.txt"),
        "# Visa and Mastercard test prefixes\n\n427638\n546938\n",
    );

    write_file(
        &root.join("locales/en.ftl"),
        "ru-card-pan = Bank Card PAN\nru-inn-12 = Russian INN (12 digits)\n",
    );
    write_file(
        &root.join("locales/ru.ftl"),
        "ru-card-pan = Номер банковской карты\nru-inn-12 = ИНН (12 цифр)\n",
    );

    write_file(&root.join("detectors/finance/card.yaml"), CARD_YAML);
    write_file(&root.join("detectors/ru/inn.yml"), INN_YAML);
    write_file(
        &root.join("detectors/ru/passport_pcre2.yaml"),
        PASSPORT_PCRE2_YAML,
    );
}

#[test]
fn validate_and_build_ephemeral_dev_key_and_reload_with_pure_rust_loader() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("pack_src");
    create_sample_pack_dir(&pack_dir);

    let validated = validate_pack_dir(&pack_dir).unwrap();
    assert_eq!(validated.pack_version, Version::new(1, 2, 3));
    assert_eq!(validated.detectors_count, 3);
    // pcre2 detector emits a warning that L0 pattern matching was skipped
    assert!(validated.warnings.iter().any(|w| matches!(
        w,
        ads_pack::compiler::CompileWarning::Pcre2MatchingSkipped { detector_key }
        if detector_key == "ru.passport.pcre2"
    )));

    let validate_out = Command::new(bin_path())
        .args(["validate", "--dir"])
        .arg(&pack_dir)
        .output()
        .unwrap();
    assert!(
        validate_out.status.success(),
        "validate failed: stderr={}",
        String::from_utf8_lossy(&validate_out.stderr)
    );

    let out_pack = dir.path().join("out.adspack");
    let pubkey_out = dir.path().join("out.pub");
    let build_out = Command::new(bin_path())
        .args(["build", "--dir"])
        .arg(&pack_dir)
        .arg("--out")
        .arg(&out_pack)
        .args([
            "--pack-version",
            "2.5.0",
            "--ephemeral-dev-key",
            "--pubkey-out",
        ])
        .arg(&pubkey_out)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "build failed: stderr={}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let pub_hex = fs::read_to_string(&pubkey_out).unwrap();
    assert_eq!(pub_hex.len(), 64);
    assert!(
        pub_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    let pubkey = parse_pubkey_hex(&pub_hex).unwrap();

    let mut trust = TrustStore::empty();
    trust.add_pubkey(&pubkey).unwrap();

    let loaded = Pack::load_file(&out_pack, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(loaded.pack_version(), &Version::new(2, 5, 0));
    assert_eq!(loaded.detector_count(), 3);
    assert_eq!(loaded.find_detector("card.pan"), Some(DetectorId(0)));
    assert_eq!(loaded.find_detector("ru.inn.12"), Some(DetectorId(1)));
    assert_eq!(
        loaded.find_detector("ru.passport.pcre2"),
        Some(DetectorId(2))
    );

    let card = loaded.detector(DetectorId(0)).unwrap();
    assert_eq!(card.severity, Severity::Critical);
    assert_eq!(card.normalizer, Normalizer::DigitsOnly);
    assert_eq!(card.pattern.max_match_bytes(), 19);
    assert!(
        loaded
            .dictionaries()
            .bin_table("card_bins")
            .unwrap()
            .contains(b"427638")
    );
    assert_eq!(
        loaded.localize("ru", "ru-card-pan").as_deref(),
        Some("Номер банковской карты")
    );
    assert_eq!(
        loaded.localize("en", "ru-inn-12").as_deref(),
        Some("Russian INN (12 digits)")
    );
}

#[test]
fn build_with_signing_key_file_with_crlf_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("pack_src");
    create_sample_pack_dir(&pack_dir);

    let seed = [0x42u8; 32];
    let expected_vk = SigningKey::from_bytes(&seed).verifying_key();
    let key_file = dir.path().join("signing.key");
    fs::write(&key_file, format!("{}\r\n", hex::encode(seed))).unwrap();

    let out_pack = dir.path().join("signed.adspack");
    let pubkey_out = dir.path().join("signed.pub");
    let build_out = Command::new(bin_path())
        .args(["build", "--dir"])
        .arg(&pack_dir)
        .arg("--out")
        .arg(&out_pack)
        .arg("--signing-key")
        .arg(&key_file)
        .arg("--pubkey-out")
        .arg(&pubkey_out)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "build failed: stderr={}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let written_pub = parse_pubkey_hex(&fs::read_to_string(&pubkey_out).unwrap()).unwrap();
    assert_eq!(&written_pub, expected_vk.as_bytes());

    let mut trust = TrustStore::empty();
    trust.add_pubkey(expected_vk.as_bytes()).unwrap();
    let loaded = Pack::load_file(&out_pack, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(loaded.pack_version(), &Version::new(1, 2, 3));
}

#[test]
fn rejects_failing_tp_passing_fp_duplicate_key_and_schema_violation() {
    // 1. Failing TP (bad Luhn in tp vector)
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_tp");
        create_sample_pack_dir(&pack_dir);
        let card_path = pack_dir.join("detectors/finance/card.yaml");
        let content = fs::read_to_string(&card_path)
            .unwrap()
            .replace("4276 3800 1234 5679", "4276 3800 1234 5670");
        fs::write(&card_path, content).unwrap();
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            ads_pack::compiler::CompileError::TestVectorGateFailed {
                ref detector_key,
                kind: "tp",
                ..
            } if detector_key == "card.pan"
        ));
    }

    // 2. Passing FP (valid Luhn + valid BIN in fp vector!)
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_fp");
        create_sample_pack_dir(&pack_dir);
        let card_path = pack_dir.join("detectors/finance/card.yaml");
        let content = fs::read_to_string(&card_path)
            .unwrap()
            .replace("4276 3800 1234 5670", "4276 3800 1234 5679");
        fs::write(&card_path, content).unwrap();
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            ads_pack::compiler::CompileError::TestVectorGateFailed {
                ref detector_key,
                kind: "fp",
                ..
            } if detector_key == "card.pan"
        ));
    }

    // 3. Duplicate key
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("dup_key");
        create_sample_pack_dir(&pack_dir);
        let copy_path = pack_dir.join("detectors/finance/card_dup.yaml");
        let orig = fs::read_to_string(pack_dir.join("detectors/finance/card.yaml")).unwrap();
        fs::write(&copy_path, orig).unwrap();
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            ads_pack::compiler::CompileError::DuplicateDetectorKey(ref k) if k == "card.pan"
        ));
    }

    // 4. Schema violation (pcre2 without max_match_bytes)
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_schema");
        create_sample_pack_dir(&pack_dir);
        let pcre_path = pack_dir.join("detectors/ru/passport_pcre2.yaml");
        let bad = fs::read_to_string(&pcre_path)
            .unwrap()
            .replace("max_match_bytes: 32\n", "");
        fs::write(&pcre_path, bad).unwrap();
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            ads_pack::compiler::CompileError::InvalidSchema { .. }
        ));

        let cli_fail = Command::new(bin_path())
            .args(["validate", "--dir"])
            .arg(&pack_dir)
            .output()
            .unwrap();
        assert!(!cli_fail.status.success());
    }

    // 5. Missing referenced dictionary
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("missing_dict");
        create_sample_pack_dir(&pack_dir);
        fs::remove_file(pack_dir.join("dictionaries/card_bins.txt")).unwrap();
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            ads_pack::compiler::CompileError::MissingDictionary {
                ref detector_key,
                ref dict_ref,
                ..
            } if detector_key == "card.pan" && dict_ref == "card_bins"
        ));
    }
}

#[test]
fn rejects_invalid_dict_ref_characters() {
    for bad_ref in ["bad:name", r"bad\0name"] {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_dict_ref");
        create_sample_pack_dir(&pack_dir);
        let card_path = pack_dir.join("detectors/finance/card.yaml");
        let content = fs::read_to_string(&card_path)
            .unwrap()
            .replace("card_bins", bad_ref);
        fs::write(&card_path, content).unwrap();
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            ads_pack::compiler::CompileError::InvalidDictionaryRef { .. }
        ));
    }
}

#[test]
fn signing_source_debug_redacts_key_and_rejects_duplicate_canonical_locales() {
    let seed = [0x99u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let src = ads_pack::compiler::SigningSource::Key(Box::new(sk));
    let dbg = format!("{src:?}");
    assert!(dbg.contains("REDACTED"));
    assert!(!dbg.contains("99"));

    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("dup_locales");
    create_sample_pack_dir(&pack_dir);
    write_file(&pack_dir.join("locales/sub/EN.ftl"), "ru-card-pan = Dup\n");
    let err = validate_pack_dir(&pack_dir).unwrap_err();
    assert!(matches!(
        err,
        ads_pack::compiler::CompileError::InvalidLocale { .. }
    ));
}

#[test]
fn compiles_fst_dictionary_and_custom_validator_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("fst_custom");
    create_sample_pack_dir(&pack_dir);

    write_file(&pack_dir.join("dictionaries/keywords.txt"), "alpha\nbeta\n");
    write_file(
        &pack_dir.join("detectors/custom_fst.yaml"),
        r#"key: "custom.token"
version: "1.0.0"
severity: "medium"
category: "secret"
pattern: '(?i:[a-z]{4,6})'
boundary: "WordAscii"
normalizer: "AsciiLower"
normalizer_version: 1
validators:
  - FstSetMember:
      dict_ref: "keywords"
  - CustomValidator:
      plugin_id: "corp.validator"
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 1.5
  field_weights: {}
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
    - text: "ALPHA"
  fp:
    - text: "gamma"
"#,
    );

    let validated = validate_pack_dir(&pack_dir).unwrap();
    assert_eq!(validated.detectors_count, 4);
    assert!(validated.warnings.iter().any(|w| matches!(
        w,
        ads_pack::compiler::CompileWarning::CustomValidatorSkipped { detector_key, .. }
        if detector_key == "custom.token"
    )));

    let seed = [0x15u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let (bytes, _) = ads_pack::compiler::compile_pack_to_bytes(&pack_dir, None, &sk).unwrap();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    let loaded = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert!(
        loaded
            .dictionaries()
            .fst_set("keywords")
            .unwrap()
            .contains(b"alpha")
    );
    assert!(
        !loaded
            .dictionaries()
            .fst_set("keywords")
            .unwrap()
            .contains(b"gamma")
    );
}

const CUSTOM_LINEAR_COMBO_YAML: &str = r#"key: "custom.linear.combo"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '\d{6}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - CustomValidator:
      plugin_id: "corp.linear"
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 1.5
  field_weights: {}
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
    - text: "391827"
  fp:
    - text: "482910"
"#;

const CUSTOM_PCRE2_COMBO_YAML: &str = r#"key: "custom.pcre2.combo"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '(?<=id=)\d{6}'
capabilities_required:
  - "pcre2"
max_match_bytes: 16
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - CustomValidator:
      plugin_id: "corp.pcre2"
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 1.5
  field_weights: {}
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
    - text: "391827"
  fp:
    - text: "482910"
"#;

#[test]
fn not_degenerate_plus_custom_validator_allows_fp_passing_builtin_for_linear_and_pcre2() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("custom_combo");
    create_sample_pack_dir(&pack_dir);

    write_file(
        &pack_dir.join("detectors/custom_linear.yaml"),
        CUSTOM_LINEAR_COMBO_YAML,
    );
    write_file(
        &pack_dir.join("detectors/custom_pcre2.yaml"),
        CUSTOM_PCRE2_COMBO_YAML,
    );

    let validated = validate_pack_dir(&pack_dir).unwrap();
    assert_eq!(validated.detectors_count, 5);
    assert!(validated.warnings.iter().any(|w| matches!(
        w,
        ads_pack::compiler::CompileWarning::TestVectorValidatorSkipped {
            detector_key,
            kind: "fp",
            index: 0,
            ..
        } if detector_key == "custom.linear.combo"
    )));
    assert!(validated.warnings.iter().any(|w| matches!(
        w,
        ads_pack::compiler::CompileWarning::TestVectorValidatorSkipped {
            detector_key,
            kind: "fp",
            index: 0,
            ..
        } if detector_key == "custom.pcre2.combo"
    )));

    // Built-in NotDegenerate still rejects degenerate tp vectors even when CustomValidator is present
    let bad_linear_tp_dir = dir.path().join("bad_linear_tp");
    create_sample_pack_dir(&bad_linear_tp_dir);
    write_file(
        &bad_linear_tp_dir.join("detectors/custom_linear.yaml"),
        &CUSTOM_LINEAR_COMBO_YAML.replace("391827", "111111"),
    );
    let err_linear = validate_pack_dir(&bad_linear_tp_dir).unwrap_err();
    assert!(matches!(
        err_linear,
        ads_pack::compiler::CompileError::TestVectorGateFailed {
            ref detector_key,
            kind: "tp",
            ..
        } if detector_key == "custom.linear.combo"
    ));

    let bad_pcre2_tp_dir = dir.path().join("bad_pcre2_tp");
    create_sample_pack_dir(&bad_pcre2_tp_dir);
    write_file(
        &bad_pcre2_tp_dir.join("detectors/custom_pcre2.yaml"),
        &CUSTOM_PCRE2_COMBO_YAML.replace("391827", "111111"),
    );
    let err_pcre2 = validate_pack_dir(&bad_pcre2_tp_dir).unwrap_err();
    assert!(matches!(
        err_pcre2,
        ads_pack::compiler::CompileError::TestVectorGateFailed {
            ref detector_key,
            kind: "tp",
            ..
        } if detector_key == "custom.pcre2.combo"
    ));
}

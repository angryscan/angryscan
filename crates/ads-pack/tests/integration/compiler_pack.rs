use std::fs;
use std::path::Path;

use ads_pack::compiler::{
    BuildOptions, CompileError, CompileWarning, PackCompileOptions, SigningSource, TestMedium,
    TestPeerField, TestProfile, build_pack_to_file, compile_pack_to_bytes_with_options,
    load_pack_source, load_pack_source_with_options, read_signing_key_file, validate_pack_dir,
    validate_pack_dir_with_options,
};
use ads_pack::{Pack, PackLoadLimits, RecognizerSpec, TrustStore, parse_pubkey_hex};
use ads_types::{DetectorId, Normalizer, Severity};
use ads_validate::DictionaryProvider;
use ed25519_dalek::SigningKey;
use semver::Version;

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
        concat!(
            "detector-card-pan-name = Bank Card PAN\n",
            "detector-card-pan-description = Payment card number (PAN)\n",
            "detector-ru-inn-12-name = Russian INN (12 digits)\n",
            "detector-ru-inn-12-description = Russian individual taxpayer ID\n",
            "detector-ru-passport-pcre2-name = Russian Passport (PCRE2)\n",
            "detector-ru-passport-pcre2-description = Internal Russian passport number\n",
        ),
    );
    write_file(
        &root.join("locales/ru.ftl"),
        concat!(
            "detector-card-pan-name = Номер банковской карты\n",
            "detector-card-pan-description = Номер платёжной карты (PAN)\n",
            "detector-ru-inn-12-name = ИНН (12 цифр)\n",
            "detector-ru-inn-12-description = Идентификационный номер налогоплательщика\n",
            "detector-ru-passport-pcre2-name = Паспорт РФ (PCRE2)\n",
            "detector-ru-passport-pcre2-description = Серия и номер паспорта РФ\n",
        ),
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

    let out_pack = dir.path().join("out.adspack");
    let pubkey_out = dir.path().join("out.pub");
    let ver_override = Version::new(2, 5, 0);
    let build_res = build_pack_to_file(
        &pack_dir,
        &out_pack,
        &BuildOptions {
            pack_version_override: Some(&ver_override),
            signing_source: SigningSource::Ephemeral,
            pubkey_out: Some(&pubkey_out),
            require_locales: false,
        },
    )
    .unwrap();
    assert_eq!(build_res.pack_version, ver_override);
    assert_eq!(build_res.detectors_count, 3);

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
        loaded.localize("ru", "detector-card-pan-name").as_deref(),
        Some("Номер банковской карты")
    );
    assert_eq!(
        loaded.localize("en", "detector-ru-inn-12-name").as_deref(),
        Some("Russian INN (12 digits)")
    );
    assert_eq!(
        loaded
            .localize("ru", "detector-ru-passport-pcre2-description")
            .as_deref(),
        Some("Серия и номер паспорта РФ")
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
    let sk = read_signing_key_file(&key_file).unwrap();
    build_pack_to_file(
        &pack_dir,
        &out_pack,
        &BuildOptions {
            pack_version_override: None,
            signing_source: SigningSource::Key(Box::new(sk)),
            pubkey_out: Some(&pubkey_out),
            require_locales: false,
        },
    )
    .unwrap();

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
    write_file(
        &pack_dir.join("locales/sub/EN.ftl"),
        "detector-card-pan-name = Dup\n",
    );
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

#[test]
fn validates_existing_m0_capi_fixture_sources() {
    let fixture_src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ads-capi-detect/tests/fixtures/src");
    let validated = validate_pack_dir(&fixture_src).unwrap();
    assert_eq!(validated.detectors_count, 5);
    assert_eq!(validated.pack_id, "");
    assert_eq!(validated.min_engine_abi, 1);
}

#[allow(clippy::too_many_lines)]
fn write_m1_test_pack(pack_dir: &Path) {
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.m1.test\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(&pack_dir.join("dictionaries/bins.txt"), "427638\n");
    write_file(&pack_dir.join("dictionaries/words.txt"), "Alpha\nИван\n");
    write_file(
        &pack_dir.join("dictionaries/words_raw.txt"),
        "Alpha\nИван\n",
    );
    write_file(&pack_dir.join("dictionaries/stop.txt"), "STOP\n");
    write_file(
        &pack_dir.join("dictionaries/ru_ranks.txt"),
        "Секретный\nГенерал\n",
    );

    let mut bip39_words = Vec::with_capacity(2048);
    for i in 0..2048usize {
        let w = match i {
            0 => "abandon".to_owned(),
            1 | 2 => format!("abao{i:04}"),
            3 => "about".to_owned(),
            _ => format!("w{i:04}"),
        };
        bip39_words.push(w);
    }
    write_file(
        &pack_dir.join("dictionaries/bip39_en.txt"),
        &bip39_words.join("\n"),
    );

    write_file(
        &pack_dir.join("detectors/d01_snils_and_validators.yaml"),
        r#"key: "ru.snils.test"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "ru"
tags: ["snils", "checksum"]
pattern: '\d{11}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - WeightedMod:
      weights: [9, 8, 7, 6, 5, 4, 3, 2, 1]
      modulus: 101
      secondary_mod: 100
      check_digit_index: 9
      check_len: 2
  - SequenceQuality:
      min_unique_chars: 3
      max_zero_ratio_bp: 8000
      reject_palindrome: true
  - AnyOf:
      validators:
        - NumericRange:
            selector: { mode: "slice", start: 0, end: 3 }
            min: 100
            max: 999
        - CalendarDateRange:
            selector: { mode: "full" }
            format: "dmy"
            min_year: 1900
            max_year: 2099
scoring:
  prior: -3.0
  report_threshold: 0.7
  pattern_llr: 0.5
  field_weights:
    snils: 4.5
  field_token_weights:
    snils: 4.0
    price: -6.0
  peer_detector_weights:
    ru.inn.12: 2.5
  context_weights:
    снилс: 3.0
  full_cell_llr: 3.5
  high_recall_threshold: 0.35
  left_ctx: 48
  right_ctx: 48
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "99600020100"
      context: "СНИЛС:"
      medium: "cell"
      profile: "high_recall"
      peers:
        - name: "inn"
          value: "500100732259"
  fp:
    - text: "99600020101"
    - text: "99600020100"
      field: "order_timestamp"
      medium: "cell"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d02_crypto_and_anyof.yaml"),
        r#"key: "crypto.mixed.test"
version: "1.0.0"
severity: "high"
category: "crypto"
pattern: '[A-Za-z0-9: ]{10,120}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - Base58Check:
            alphabet: "ripple"
        - "Base58Check"
        - Base58Check: {}
        - CashAddrChecksum:
            default_prefix: "bitcoincash"
        - Crc16Checksum:
            variant: "xmodem_base64_ton"
        - Bip39Checksum:
            dict_ref: "bip39_en"
        - LuhnMod10:
            prefix: "80840"
        - Iso7064Mod97:
            rotate_prefix: 0
            expected_rem: 1
        - FstSetMember:
            dict_ref: "words_raw"
            negate: false
        - TokenSetCheck:
            dict_ref: "words"
            match_mode: "all"
            token_indices: [0]
            case_fold: true
        - TokenStats:
            min_tokens: 1
            max_tokens: 24
            min_unique_tokens: 1
        - SecretQuality:
            min_char_classes: 1
            min_entropy_bp: 0
            reject_placeholders: false
        - BinTableLookup:
            dict_ref: "bins"
            prefix_lens: [6]
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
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
    - text: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
  fp:
    - text: "not_valid_anything_here"
"#,
    );

    // Recognizers: literal_set with word_stem_ru, token_sequence (reusing bip39_en in FstSet!), kv, delimited_pair, cell_value_only, anchored_window, prefix_anchored
    write_file(
        &pack_dir.join("detectors/d03_lit_stem.yaml"),
        r#"key: "ru.rank.test"
version: "1.0.0"
severity: "medium"
category: "pii"
jurisdiction: "ru"
pattern: '[А-Яа-яЁё]{4,32}'
boundary: "WordUnicode"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "literal_set"
  dict_ref: "ru_ranks"
  case_insensitive: true
  word_stem_ru: true
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 1.0
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "секретного"
  fp:
    - text: "случайное"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d04_bip39_tokseq.yaml"),
        r#"key: "crypto.bip39.test"
version: "1.0.0"
severity: "critical"
category: "crypto"
pattern: '[a-z ]{20,200}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "token_sequence"
  alphabet: "ascii_lower"
  word_counts: [12]
  min_word_len: 3
  max_word_len: 8
  token_rules:
    - op: "dict"
      dict_ref: "bip39_en"
  stop_dict_ref: "stop"
  allow_all_caps: false
  allow_initials: false
validators:
  - Bip39Checksum:
      dict_ref: "bip39_en"
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  fp:
    - text: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d05_kv_pair_cell_win_pfx.yaml"),
        r#"key: "auth.kv.test"
version: "1.0.0"
severity: "high"
category: "secret"
pattern: '[^\s"'':;<>]{6,32}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "key_value_assign"
  keys: ["password"]
  operators: [":", "="]
  allow_quoted: true
  max_gap_bytes: 16
  also_cell_only: true
validators:
  - SecretQuality:
      min_char_classes: 3
      min_entropy_bp: 2000
      reject_placeholders: true
scoring:
  prior: -2.0
  report_threshold: 0.7
  pattern_llr: 2.0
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
    - text: "\"password\": \"Tr0ub4dor&3!\""
  fp:
    - text: "password = Tr0ub4dor&3!"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d06_pair.yaml"),
        r#"key: "auth.pair.test"
version: "1.0.0"
severity: "high"
category: "secret"
pattern: '[A-Za-z0-9!@]{6,32}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "delimited_pair"
  left_pattern: '[a-z]{3,12}'
  left_boundary: "WordAscii"
  delimiters: [":"]
  max_gap_bytes: 0
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 1.0
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "alice:Secret99"
  fp:
    - text: "Secret99"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d07_cell.yaml"),
        r#"key: "pii.cell.test"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '\d{6}'
boundary: "Digit"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "cell_value_only"
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 1.0
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "123456"
      medium: "cell"
  fp:
    - text: "123456"
      medium: "text"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d08_win_and_prefix.yaml"),
        r#"key: "pii.win.test"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '\d{6}'
boundary: "Digit"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "anchored_window"
  anchor_groups:
    - literals: ["ул.", "пр."]
      case_insensitive: true
  min_distinct_groups: 1
  max_left_bytes: 64
  max_right_bytes: 32
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 1.0
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "ул. Ленина 123456"
  fp:
    - text: "просто число 123456"
"#,
    );

    write_file(
        &pack_dir.join("detectors/d09_prefix.yaml"),
        r#"key: "sec.pfx.test"
version: "1.0.0"
severity: "high"
category: "secret"
pattern: 'AKIA[A-Z0-9]{16}'
boundary: "Alnum"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "prefix_anchored"
  prefixes: ["AKIA"]
  case_insensitive: false
scoring:
  prior: 0.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 0
  right_ctx: 0
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "AKIAIOSFODNN7EXAMPLE"
  fp:
    - text: "AKIAIOSFODNN7EXAMPLE"
      field: "not_secret"
"#,
    );
}

#[test]
fn compiles_all_new_m1_validators_recognizers_scoring_and_load_pack_source() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("m1_pack");
    write_m1_test_pack(&pack_dir);

    let source = load_pack_source(&pack_dir, None).unwrap();
    assert_eq!(source.pack_id, "ads.m1.test");
    assert_eq!(source.pack_version, Version::new(1, 0, 0));
    assert_eq!(source.min_engine_abi, 1);
    assert_eq!(source.detectors.len(), 9);

    // Check word_stem_ru expanded BinTable (lowercased, stemmed, sorted, deduplicated)
    let ranks = source.dictionaries.bin_table("ru_ranks").unwrap();
    assert!(ranks.contains("секретный".as_bytes()));
    assert!(ranks.contains("секретная".as_bytes()));
    assert!(ranks.contains("секретного".as_bytes()));
    assert!(ranks.contains("секретному".as_bytes()));
    assert!(ranks.contains("секретным".as_bytes()));
    assert!(ranks.contains("генерал".as_bytes()));
    assert!(ranks.contains("генерала".as_bytes()));
    assert!(ranks.contains("генералом".as_bytes()));

    // Check FstSet normalization: stop_dict_ref lowercased, bip39_en in BOTH BinTable and FstSet, words folded
    assert!(
        source
            .dictionaries
            .fst_set("stop")
            .unwrap()
            .contains(b"stop")
    );
    assert!(
        source
            .dictionaries
            .fst_set("words")
            .unwrap()
            .contains("иван".as_bytes())
    );
    assert!(
        source
            .dictionaries
            .fst_set("bip39_en")
            .unwrap()
            .contains(b"abandon")
    );
    assert!(
        source
            .dictionaries
            .bin_table("bip39_en")
            .unwrap()
            .contains(b"abandon")
    );

    // Check deferred L1 warnings for contextual/non-Regex fp vectors
    let deferred_keys: Vec<&str> = source
        .warnings
        .iter()
        .filter_map(|w| match w {
            CompileWarning::TestVectorDeferredToL1 { detector_key, .. } => {
                Some(detector_key.as_str())
            }
            _ => None,
        })
        .collect();
    assert!(deferred_keys.contains(&"ru.snils.test")); // fp[1] has field/medium
    assert!(deferred_keys.contains(&"auth.pair.test")); // non-Regex recognizer
    assert!(deferred_keys.contains(&"pii.cell.test")); // non-Regex recognizer
    assert!(deferred_keys.contains(&"pii.win.test")); // non-Regex recognizer
    assert!(deferred_keys.contains(&"sec.pfx.test")); // non-Regex recognizer + field

    // Check TestVector metadata parsed cleanly
    let snils_src = source
        .detectors
        .iter()
        .find(|d| d.detector.key == "ru.snils.test")
        .unwrap();
    assert_eq!(snils_src.detector.jurisdiction, "ru");
    assert_eq!(snils_src.detector.tags, vec!["snils", "checksum"]);
    assert_eq!(snils_src.tp[0].medium, Some(TestMedium::Cell));
    assert_eq!(snils_src.tp[0].profile, Some(TestProfile::HighRecall));
    assert_eq!(
        snils_src.tp[0].peers,
        vec![TestPeerField {
            name: "inn".to_owned(),
            value: "500100732259".to_owned(),
        }]
    );
    assert_eq!(snils_src.tp[0].effective_text(), "СНИЛС: 99600020100");
    assert_eq!(snils_src.detector.scoring.full_cell_llr, 3.5);
    assert_eq!(snils_src.detector.scoring.high_recall_threshold, Some(0.35));

    // Check conversion to runtime Pack & CBOR roundtrip
    let runtime_pack = source.to_runtime_pack().unwrap();
    assert_eq!(runtime_pack.pack_id(), "ads.m1.test");
    assert_eq!(runtime_pack.detector_count(), 9);

    let seed = [0x31u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let (bytes, build_res) =
        ads_pack::compiler::compile_pack_to_bytes(&pack_dir, None, &sk).unwrap();
    assert_eq!(build_res.pack_id, "ads.m1.test");
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    let loaded = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(loaded.pack_id(), "ads.m1.test");
    assert!(matches!(
        loaded
            .detector(loaded.find_detector("auth.pair.test").unwrap())
            .unwrap()
            .recognizer,
        RecognizerSpec::DelimitedPair { .. }
    ));
}

#[allow(clippy::too_many_lines)]
#[test]
fn detects_conflicting_dictionary_modes_and_missing_nested_dicts() {
    // 1. ConflictingDictionaryMode: LiteralSet case_insensitive true vs false
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("conflict_lit");
        create_sample_pack_dir(&pack_dir);
        write_file(&pack_dir.join("dictionaries/shared.txt"), "Alpha\n");
        write_file(
            &pack_dir.join("detectors/lit_raw.yaml"),
            r#"key: "lit.raw"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '[A-Za-z]{4,10}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "literal_set"
  dict_ref: "shared"
  case_insensitive: false
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "Alpha" }], fp: [{ text: "Beta" }] }
"#,
        );
        write_file(
            &pack_dir.join("detectors/lit_ci.yaml"),
            r#"key: "lit.ci"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '[A-Za-z]{4,10}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "literal_set"
  dict_ref: "shared"
  case_insensitive: true
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "alpha" }], fp: [{ text: "beta" }] }
"#,
        );
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            CompileError::ConflictingDictionaryMode { ref dict_ref, .. } if dict_ref == "shared"
        ));
    }

    // 2. ConflictingDictionaryMode: TokenSetCheck case_fold=true vs FstSetMember raw
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("conflict_fst");
        create_sample_pack_dir(&pack_dir);
        write_file(&pack_dir.join("dictionaries/shared_fst.txt"), "Alpha\n");
        write_file(
            &pack_dir.join("detectors/fst_raw.yaml"),
            r#"key: "fst.raw"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '[A-Za-z]{4,10}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
validators:
  - FstSetMember: { dict_ref: "shared_fst" }
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "Alpha" }], fp: [{ text: "Beta" }] }
"#,
        );
        write_file(
            &pack_dir.join("detectors/tok_fold.yaml"),
            r#"key: "tok.fold"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '[A-Za-z]{4,10}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
validators:
  - TokenSetCheck: { dict_ref: "shared_fst", match_mode: "all", case_fold: true }
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "Alpha" }], fp: [{ text: "Beta" }] }
"#,
        );
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            CompileError::ConflictingDictionaryMode { ref dict_ref, .. } if dict_ref == "shared_fst"
        ));
    }

    // 3. Missing dictionary inside AnyOf reports exact detector_key
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("missing_nested");
        create_sample_pack_dir(&pack_dir);
        write_file(
            &pack_dir.join("detectors/nested_dict.yaml"),
            r#"key: "nested.dict"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '\d{6}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - BinTableLookup: { dict_ref: "nonexistent_nested" }
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "123456" }], fp: [{ text: "000000" }] }
"#,
        );
        let err = validate_pack_dir(&pack_dir).unwrap_err();
        assert!(matches!(
            err,
            CompileError::MissingDictionary {
                ref detector_key,
                ref dict_ref,
                ..
            } if detector_key == "nested.dict" && dict_ref == "nonexistent_nested"
        ));
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn handles_anyof_custom_validators_and_rejects_invalid_m1_metadata() {
    // 4. F3: CustomValidator inside AnyOf emits CustomValidatorSkipped and skips PCRE2 when no builtin exists
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("anyof_custom");
        create_sample_pack_dir(&pack_dir);
        write_file(
            &pack_dir.join("detectors/pcre2_anyof_custom.yaml"),
            r#"key: "pcre2.anyof.custom"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '(?<=id=)\d{6}'
capabilities_required: ["pcre2"]
max_match_bytes: 16
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - CustomValidator: { plugin_id: "corp.nested" }
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "123456" }], fp: [{ text: "654321" }] }
"#,
        );
        let validated = validate_pack_dir(&pack_dir).unwrap();
        assert!(validated.warnings.iter().any(|w| matches!(
            w,
            CompileWarning::CustomValidatorSkipped { detector_key, plugin_ids }
            if detector_key == "pcre2.anyof.custom" && plugin_ids == &vec!["corp.nested".to_owned()]
        )));
        assert!(validated.warnings.iter().any(|w| matches!(
            w,
            CompileWarning::TestVectorValidatorSkipped { detector_key, kind: "tp/fp", .. }
            if detector_key == "pcre2.anyof.custom"
        )));
    }

    // 5. Compile-time rejections: min_engine_abi = 0, AnyOf depth 5, invalid RecognizerSpec, invalid ScoringConfig
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_abi");
        create_sample_pack_dir(&pack_dir);
        write_file(
            &pack_dir.join("pack.toml"),
            "pack_version = \"1.0.0\"\nmin_engine_abi = 0\n",
        );
        assert!(matches!(
            validate_pack_dir(&pack_dir).unwrap_err(),
            CompileError::InvalidManifest(_)
        ));
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_anyof_depth");
        create_sample_pack_dir(&pack_dir);
        write_file(
            &pack_dir.join("detectors/d5.yaml"),
            r#"key: "bad.d5"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '\d{4}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - AnyOf:
            validators:
              - AnyOf:
                  validators:
                    - AnyOf:
                        validators:
                          - AnyOf:
                              validators: ["NotDegenerate"]
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "1234" }], fp: [{ text: "1111" }] }
"#,
        );
        assert!(matches!(
            validate_pack_dir(&pack_dir).unwrap_err(),
            CompileError::InvalidSchema { .. }
        ));
    }

    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("bad_tok_bounds");
        create_sample_pack_dir(&pack_dir);
        write_file(
            &pack_dir.join("detectors/bad_tok.yaml"),
            r#"key: "bad.tok"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '[a-z]{4,10}'
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "token_sequence"
  alphabet: "ascii_lower"
  word_counts: [2]
  min_word_len: 8
  max_word_len: 4
  token_rules:
    - op: "any_word"
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "abcd" }], fp: [{ text: "efgh" }] }
"#,
        );
        assert!(matches!(
            validate_pack_dir(&pack_dir).unwrap_err(),
            CompileError::InvalidSchema { .. }
        ));
    }

    // F3: Unknown field in pack.toml must be rejected (not silently ignored)
    {
        let dir = tempfile::tempdir().unwrap();
        let pack_dir = dir.path().join("unknown_manifest_field");
        create_sample_pack_dir(&pack_dir);
        write_file(
            &pack_dir.join("pack.toml"),
            "pack_version = \"1.0.0\"\nmin_engine_version = 2\n",
        );
        assert!(matches!(
            validate_pack_dir(&pack_dir).unwrap_err(),
            CompileError::InvalidManifest(_)
        ));
    }
}

#[test]
fn pack_source_to_runtime_pack_enforces_sort_dense_ids_and_unique_keys() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("src_invariants");
    create_sample_pack_dir(&pack_dir);

    let mut source = load_pack_source(&pack_dir, None).unwrap();
    assert!(source.detectors.len() >= 2);
    // Reverse detectors to break lexicographical order and DetectorId alignment.
    source.detectors.reverse();
    let pack = source.to_runtime_pack().unwrap();
    for (expected_idx, det) in pack.detectors().iter().enumerate() {
        assert_eq!(det.id.as_usize(), expected_idx);
        assert_eq!(pack.find_detector(&det.key), Some(det.id));
    }

    // Duplicate detector key in mutated PackSource must be rejected.
    let dup = source.detectors[0].clone();
    source.detectors.push(dup);
    assert!(matches!(
        source.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::DuplicateDetectorKey(_)
    ));
}

#[test]
fn pack_source_to_runtime_pack_validates_detector_invariants() {
    use ads_validate::ValidatorSpec;

    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("src_invariants_full");
    create_sample_pack_dir(&pack_dir);
    let base = load_pack_source(&pack_dir, None).unwrap();

    // 1. Empty category
    let mut s = base.clone();
    s.detectors[0].detector.category.clear();
    assert!(matches!(
        s.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::CorruptCbor(_)
    ));

    // 2. Empty jurisdiction
    let mut s = base.clone();
    s.detectors[0].detector.jurisdiction.clear();
    assert!(matches!(
        s.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::CorruptCbor(_)
    ));

    // 3. Invalid normalizer_version
    let mut s = base.clone();
    s.detectors[0].detector.normalizer_version = 2;
    assert!(matches!(
        s.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::CorruptCbor(_)
    ));

    // 4. Invalid scoring config
    let mut s = base.clone();
    s.detectors[0].detector.scoring.report_threshold = 1.5;
    assert!(matches!(
        s.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::CorruptCbor(_)
    ));

    // 5. Excessive AnyOf depth (> MAX_ANY_OF_DEPTH = 4)
    let mut s = base.clone();
    let mut deep = ValidatorSpec::NotDegenerate;
    for _ in 0..5 {
        deep = ValidatorSpec::AnyOf {
            validators: vec![deep],
        };
    }
    s.detectors[0].detector.validators = vec![deep];
    assert!(matches!(
        s.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::CorruptCbor(_)
    ));

    // 6. Invalid RecognizerSpec
    let mut s = base;
    s.detectors[0].detector.recognizer = RecognizerSpec::LiteralSet {
        dict_ref: String::new(),
        case_insensitive: false,
        word_stem_ru: false,
    };
    assert!(matches!(
        s.to_runtime_pack().unwrap_err(),
        ads_pack::PackError::CorruptCbor(_)
    ));
}

#[test]
fn word_stem_ru_case_sensitive_expands_uppercase_endings() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("ru_stem_caps");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.ru.caps\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(&pack_dir.join("dictionaries/ru_caps.txt"), "СЕКРЕТНЫЙ\n");
    write_file(
        &pack_dir.join("detectors/ru_caps.yaml"),
        r#"key: "ru.caps.stem"
version: "1.0.0"
severity: "medium"
category: "pii"
jurisdiction: "ru"
pattern: '[А-ЯЁ]{4,32}'
boundary: "WordUnicode"
normalizer: "Raw"
normalizer_version: 1
recognizer:
  kind: "literal_set"
  dict_ref: "ru_caps"
  case_insensitive: false
  word_stem_ru: true
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests:
  tp:
    - text: "СЕКРЕТНОГО"
  fp:
    - text: "секретного"
"#,
    );

    let source = load_pack_source(&pack_dir, None).unwrap();
    let table = source.dictionaries.bin_table("ru_caps").unwrap();
    assert!(table.contains("СЕКРЕТНЫЙ".as_bytes()));
    assert!(table.contains("СЕКРЕТНОГО".as_bytes()));
    assert!(table.contains("СЕКРЕТНАЯ".as_bytes()));
    assert!(!table.contains("СЕКРЕТНЫЙого".as_bytes()));
}

#[test]
fn roundtrip_new_unicode_normalizers_in_adspack() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("new_normalizers_pack");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.norm.test\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(
        &pack_dir.join("locales/en.ftl"),
        concat!(
            "detector-finance-iban-test-name = IBAN\n",
            "detector-finance-iban-test-description = International Bank Account Number\n",
            "detector-ru-full-name-test-name = Full Name\n",
            "detector-ru-full-name-test-description = Russian full name\n",
        ),
    );
    write_file(
        &pack_dir.join("locales/ru.ftl"),
        concat!(
            "detector-finance-iban-test-name = IBAN\n",
            "detector-finance-iban-test-description = Международный номер банковского счёта\n",
            "detector-ru-full-name-test-name = ФИО\n",
            "detector-ru-full-name-test-description = Фамилия, имя и отчество\n",
        ),
    );

    write_file(
        &pack_dir.join("detectors/iban.yaml"),
        r#"key: "finance.iban.test"
version: "1.0.0"
severity: "high"
category: "finance"
pattern: '[A-Za-z]{2}\d{2}[A-Za-z0-9 -]{8,30}'
boundary: "WordAscii"
normalizer: "StripSeparatorsLower"
normalizer_version: 1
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
  keep_first: 4
  keep_last: 0
  mask_char: "*"
tests:
  tp:
    - text: "DE89 3704-0044 0532 0130 00"
  fp:
    - text: "not an iban"
"#,
    );

    write_file(
        &pack_dir.join("detectors/full_name.yaml"),
        r#"key: "ru.full_name.test"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '[А-ЯЁа-яё]{2,20}[ \t]{1,4}[А-ЯЁа-яё]{2,20}[ \t]{1,4}[А-ЯЁа-яё]{2,20}'
boundary: "WordUnicode"
normalizer: "UnicodeLowerCollapseWs"
normalizer_version: 1
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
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
    - text: "ИВАНОВ   Иван\tИванович"
  fp:
    - text: "просто текст"
"#,
    );

    let validated = validate_pack_dir(&pack_dir).unwrap();
    assert_eq!(validated.detectors_count, 2);

    let seed = [0x33u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let (bytes, _) = ads_pack::compiler::compile_pack_to_bytes(&pack_dir, None, &sk).unwrap();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    let loaded = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    let iban_id = loaded.find_detector("finance.iban.test").unwrap();
    let iban = loaded.detector(iban_id).unwrap();
    assert_eq!(iban.normalizer, Normalizer::StripSeparatorsLower);
    assert_eq!(iban.normalizer_version, 1);

    let name_id = loaded.find_detector("ru.full_name.test").unwrap();
    let name = loaded.detector(name_id).unwrap();
    assert_eq!(name.normalizer, Normalizer::UnicodeLowerCollapseWs);
    assert_eq!(name.normalizer_version, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn roundtrip_fst_set_member_after_last_in_adspack() {
    use ads_validate::{SpanSelector, ValidatorSpec, Verdict, validate_chain};

    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("fst_after_last_pack");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.fst.afterlast\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(
        &pack_dir.join("locales/en.ftl"),
        concat!(
            "detector-pii-email-tld-name = Email\n",
            "detector-pii-email-tld-description = Email address\n",
            "detector-pii-social-handle-name = Social\n",
            "detector-pii-social-handle-description = Social handle\n",
        ),
    );
    write_file(
        &pack_dir.join("locales/ru.ftl"),
        concat!(
            "detector-pii-email-tld-name = Email\n",
            "detector-pii-email-tld-description = Адрес электронной почты\n",
            "detector-pii-social-handle-name = Соцсеть\n",
            "detector-pii-social-handle-description = Идентификатор в соцсети\n",
        ),
    );
    write_file(
        &pack_dir.join("dictionaries/email_tlds.txt"),
        "com\norg\nexample\n",
    );
    write_file(
        &pack_dir.join("dictionaries/social_blocklist.txt"),
        "@media\n@admin\n",
    );

    write_file(
        &pack_dir.join("detectors/email.yaml"),
        r#"key: "pii.email.tld"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: '[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,64}'
boundary: "None"
normalizer: "AsciiLower"
normalizer_version: 1
validators:
  - FstSetMember:
      dict_ref: "email_tlds"
      selector:
        mode: "after_last"
        sep: "."
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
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
    - text: "ivan@example.com"
  fp:
    - text: "icon@2x.png"
    - text: "foo@bar.notatld"
"#,
    );

    write_file(
        &pack_dir.join("detectors/social.yaml"),
        r#"key: "pii.social.handle"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: '@[A-Za-z0-9_]{3,20}'
boundary: "WordAscii"
normalizer: "AsciiLower"
normalizer_version: 1
validators:
  - FstSetMember:
      dict_ref: "social_blocklist"
      negate: true
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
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
    - text: "@ivan_dev"
  fp:
    - text: "@media"
"#,
    );

    let validated = validate_pack_dir(&pack_dir).unwrap();
    assert_eq!(validated.detectors_count, 2);

    let seed = [0x44u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let (bytes, _) = ads_pack::compiler::compile_pack_to_bytes(&pack_dir, None, &sk).unwrap();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    let loaded = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    let email_id = loaded.find_detector("pii.email.tld").unwrap();
    let email = loaded.detector(email_id).unwrap();
    assert_eq!(
        email.validators,
        vec![ValidatorSpec::FstSetMember {
            dict_ref: "email_tlds".to_owned(),
            selector: Some(SpanSelector::AfterLast {
                sep: ".".to_owned()
            }),
            negate: false,
        }]
    );
    assert_eq!(
        validate_chain(
            &email.validators,
            "pii.email.tld",
            b"ivan@example.com",
            Some(loaded.dictionaries()),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &email.validators,
            "pii.email.tld",
            b"nodot",
            Some(loaded.dictionaries()),
            None
        )
        .verdict,
        Verdict::Fail
    );

    let social_id = loaded.find_detector("pii.social.handle").unwrap();
    let social = loaded.detector(social_id).unwrap();
    assert_eq!(
        social.validators,
        vec![ValidatorSpec::FstSetMember {
            dict_ref: "social_blocklist".to_owned(),
            selector: None,
            negate: true,
        }]
    );
    assert_eq!(
        validate_chain(
            &social.validators,
            "pii.social.handle",
            b"@ivan_dev",
            Some(loaded.dictionaries()),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &social.validators,
            "pii.social.handle",
            b"@media",
            Some(loaded.dictionaries()),
            None
        )
        .verdict,
        Verdict::Fail
    );
}

#[test]
fn require_locales_rejects_missing_locale_file_and_preserves_backwards_compat() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("sample");
    create_sample_pack_dir(&pack_dir);

    let require_opts = PackCompileOptions {
        require_locales: true,
    };

    // Valid pack with complete ru/en locales passes all *_with_options entrypoints.
    let validated = validate_pack_dir_with_options(&pack_dir, require_opts).unwrap();
    assert_eq!(validated.detectors_count, 3);
    let source = load_pack_source_with_options(&pack_dir, require_opts).unwrap();
    assert_eq!(source.detectors.len(), 3);
    let seed = [0x51u8; 32];
    let sk = SigningKey::from_bytes(&seed);
    let bytes = compile_pack_to_bytes_with_options(&pack_dir, &sk, require_opts).unwrap();
    assert_ne!(bytes.len(), 0);

    // 1. Missing locales/ru.ftl -> CompileError::MissingLocaleFile { locale: "ru" }
    let missing_ru = dir.path().join("missing_ru");
    create_sample_pack_dir(&missing_ru);
    fs::remove_file(missing_ru.join("locales/ru.ftl")).unwrap();
    assert!(matches!(
        validate_pack_dir_with_options(&missing_ru, require_opts).unwrap_err(),
        CompileError::MissingLocaleFile { ref locale } if locale == "ru"
    ));
    assert!(matches!(
        load_pack_source_with_options(&missing_ru, require_opts).unwrap_err(),
        CompileError::MissingLocaleFile { ref locale } if locale == "ru"
    ));
    assert!(matches!(
        compile_pack_to_bytes_with_options(&missing_ru, &sk, require_opts).unwrap_err(),
        CompileError::MissingLocaleFile { ref locale } if locale == "ru"
    ));
    // Backward compatibility: default options (require_locales = false) still succeed.
    assert!(validate_pack_dir(&missing_ru).is_ok());

    // 2. Missing locales/en.ftl -> CompileError::MissingLocaleFile { locale: "en" }
    let missing_en = dir.path().join("missing_en");
    create_sample_pack_dir(&missing_en);
    fs::remove_file(missing_en.join("locales/en.ftl")).unwrap();
    assert!(matches!(
        validate_pack_dir_with_options(&missing_en, require_opts).unwrap_err(),
        CompileError::MissingLocaleFile { ref locale } if locale == "en"
    ));
    assert!(validate_pack_dir(&missing_en).is_ok());
}

#[test]
fn require_locales_rejects_missing_or_empty_detector_keys() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("sample");
    create_sample_pack_dir(&pack_dir);

    let require_opts = PackCompileOptions {
        require_locales: true,
    };

    // 1. Missing detector-<slug>-name (with '.' and '_' -> '-') -> CompileError::MissingLocaleKey
    let slug_pack = dir.path().join("slug_missing");
    create_sample_pack_dir(&slug_pack);
    write_file(
        &slug_pack.join("detectors/secret/api_key.yaml"),
        r#"key: "secret.api_key"
version: "1.0.0"
severity: "high"
category: "secret"
pattern: 'KEY-[A-Z0-9]{8}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
scoring: { prior: 0.0, report_threshold: 0.5, pattern_llr: 1.0, field_weights: {}, context_weights: {}, left_ctx: 0, right_ctx: 0 }
mask_default: { strategy: "Redact", keep_first: 0, keep_last: 0, mask_char: "*" }
tests: { tp: [{ text: "KEY-ABCD1234" }], fp: [{ text: "VAL-ABCD1234" }] }
"#,
    );
    assert!(matches!(
        validate_pack_dir_with_options(&slug_pack, require_opts).unwrap_err(),
        CompileError::MissingLocaleKey {
            ref locale,
            ref detector_key,
            ref message_id,
        } if locale == "ru"
            && detector_key == "secret.api_key"
            && message_id == "detector-secret-api-key-name"
    ));
    // Backward compatibility: require_locales = false still accepts it.
    assert!(validate_pack_dir(&slug_pack).is_ok());

    // 2. Empty value (`{ "   " }`) for detector-<slug>-description -> CompileError::MissingLocaleKey
    let empty_desc_ru = format!(
        "{}\ndetector-secret-api-key-name = Ключ API\ndetector-secret-api-key-description = {{ \"   \" }}\n",
        fs::read_to_string(slug_pack.join("locales/ru.ftl")).unwrap()
    );
    write_file(&slug_pack.join("locales/ru.ftl"), &empty_desc_ru);
    let valid_en = format!(
        "{}\ndetector-secret-api-key-name = API Key\ndetector-secret-api-key-description = Secret API key\n",
        fs::read_to_string(slug_pack.join("locales/en.ftl")).unwrap()
    );
    write_file(&slug_pack.join("locales/en.ftl"), &valid_en);
    assert!(matches!(
        validate_pack_dir_with_options(&slug_pack, require_opts).unwrap_err(),
        CompileError::MissingLocaleKey {
            ref locale,
            ref detector_key,
            ref message_id,
        } if locale == "ru"
            && detector_key == "secret.api_key"
            && message_id == "detector-secret-api-key-description"
    ));

    // 3. Attribute-only message (no value) in en.ftl -> CompileError::MissingLocaleKey
    let valid_ru = empty_desc_ru.replace("{ \"   \" }", "Секретный ключ API");
    write_file(&slug_pack.join("locales/ru.ftl"), &valid_ru);
    let attr_only_en = format!(
        "{}\ndetector-secret-api-key-name =\n    .tooltip = API Key\ndetector-secret-api-key-description = Secret API key\n",
        fs::read_to_string(pack_dir.join("locales/en.ftl")).unwrap()
    );
    write_file(&slug_pack.join("locales/en.ftl"), &attr_only_en);
    assert!(matches!(
        validate_pack_dir_with_options(&slug_pack, require_opts).unwrap_err(),
        CompileError::MissingLocaleKey {
            ref locale,
            ref detector_key,
            ref message_id,
        } if locale == "en"
            && detector_key == "secret.api_key"
            && message_id == "detector-secret-api-key-name"
    ));
}

#[test]
fn build_pack_to_file_enforces_require_locales() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("sample");
    create_sample_pack_dir(&pack_dir);

    let out_file = dir.path().join("valid.adspack");
    let built = build_pack_to_file(
        &pack_dir,
        &out_file,
        &BuildOptions {
            pack_version_override: None,
            signing_source: SigningSource::Ephemeral,
            pubkey_out: None,
            require_locales: true,
        },
    )
    .unwrap();
    assert_eq!(built.detectors_count, 3);
    assert!(out_file.exists());

    // build_pack_to_file with require_locales = true fails if locales/ru.ftl is removed.
    fs::remove_file(pack_dir.join("locales/ru.ftl")).unwrap();
    let out_fail = dir.path().join("fail.adspack");
    assert!(matches!(
        build_pack_to_file(
            &pack_dir,
            &out_fail,
            &BuildOptions {
                pack_version_override: None,
                signing_source: SigningSource::Ephemeral,
                pubkey_out: None,
                require_locales: true,
            },
        )
        .unwrap_err(),
        CompileError::MissingLocaleFile { ref locale } if locale == "ru"
    ));
    assert!(!out_fail.exists());
}

#[test]
fn require_locales_rejects_broken_fluent_placeholder_and_empty_interpolation() {
    let dir = tempfile::tempdir().unwrap();
    let require_opts = PackCompileOptions {
        require_locales: true,
    };

    // 1. Broken variable placeholder `{ $missing }` produces FluentError -> CompileError::InvalidLocale
    let broken_var_dir = dir.path().join("broken_var");
    create_sample_pack_dir(&broken_var_dir);
    let broken_en = fs::read_to_string(broken_var_dir.join("locales/en.ftl"))
        .unwrap()
        .replace(
            "detector-card-pan-name = Bank Card PAN",
            "detector-card-pan-name = { $missing }",
        );
    write_file(&broken_var_dir.join("locales/en.ftl"), &broken_en);

    let err = validate_pack_dir_with_options(&broken_var_dir, require_opts).unwrap_err();
    assert!(
        matches!(
            err,
            CompileError::InvalidLocale {
                ref file,
                ref details,
            } if file.ends_with("locales/en.ftl")
                && details.contains("detector-card-pan-name")
        ),
        "unexpected error: {err:?}"
    );
    assert!(matches!(
        load_pack_source_with_options(&broken_var_dir, require_opts).unwrap_err(),
        CompileError::InvalidLocale { .. }
    ));
    let sk = SigningKey::from_bytes(&[0x52u8; 32]);
    assert!(matches!(
        compile_pack_to_bytes_with_options(&broken_var_dir, &sk, require_opts).unwrap_err(),
        CompileError::InvalidLocale { .. }
    ));

    // 2. Whitespace-only select/interpolated value must format without bidi isolating chars
    //    so it is still detected as empty -> CompileError::MissingLocaleKey.
    let blank_term_dir = dir.path().join("blank_term");
    create_sample_pack_dir(&blank_term_dir);
    let blank_ru = fs::read_to_string(blank_term_dir.join("locales/ru.ftl"))
        .unwrap()
        .replace(
            "detector-card-pan-name = Номер банковской карты",
            "detector-card-pan-name = { \" \" }{ 0 ->\n   *[0] { \" \" }\n}",
        );
    write_file(&blank_term_dir.join("locales/ru.ftl"), &blank_ru);

    assert!(matches!(
        validate_pack_dir_with_options(&blank_term_dir, require_opts).unwrap_err(),
        CompileError::MissingLocaleKey {
            ref locale,
            ref detector_key,
            ref message_id,
        } if locale == "ru"
            && detector_key == "card.pan"
            && message_id == "detector-card-pan-name"
    ));
}

#[test]
fn detector_schema_accepts_redact_label_mask_strategy() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("pack_redact_label");
    create_sample_pack_dir(&pack_dir);

    let card_yaml = fs::read_to_string(pack_dir.join("detectors/finance/card.yaml"))
        .unwrap()
        .replace(
            "  strategy: \"PreserveFormat\"\n  keep_first: 4\n  keep_last: 4",
            "  strategy: \"RedactLabel\"\n  keep_first: 0\n  keep_last: 0",
        );
    write_file(&pack_dir.join("detectors/finance/card.yaml"), &card_yaml);

    let sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let bytes = compile_pack_to_bytes_with_options(
        &pack_dir,
        &sk,
        PackCompileOptions {
            require_locales: false,
        },
    )
    .expect("RedactLabel strategy must pass detector.schema.json validation and compile");

    let mut trust = TrustStore::empty();
    trust.add_pubkey(&sk.verifying_key().to_bytes()).unwrap();
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    let card_id = pack.find_detector("card.pan").unwrap();
    let det = pack.detector(card_id).unwrap();
    assert_eq!(det.mask_default, ads_pack::MaskConfig::redact_label());
}

#[test]
fn detector_schema_accepts_and_validates_external_llr_weight() {
    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("pack_ext_llr");
    create_sample_pack_dir(&pack_dir);

    let card_path = pack_dir.join("detectors/finance/card.yaml");
    let orig_yaml = fs::read_to_string(&card_path).unwrap();
    let custom_yaml = orig_yaml.replace(
        "  right_ctx: 64",
        "  right_ctx: 64\n  external_llr_weight: 1.5",
    );
    assert_ne!(custom_yaml, orig_yaml);
    write_file(&card_path, &custom_yaml);

    let sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let bytes = compile_pack_to_bytes_with_options(
        &pack_dir,
        &sk,
        PackCompileOptions {
            require_locales: false,
        },
    )
    .expect("external_llr_weight: 1.5 must pass detector.schema.json validation");

    let mut trust = TrustStore::empty();
    trust.add_pubkey(&sk.verifying_key().to_bytes()).unwrap();
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    let card_id = pack.find_detector("card.pan").unwrap();
    assert!(
        (pack.detector(card_id).unwrap().scoring.external_llr_weight - 1.5).abs() <= f64::EPSILON
    );

    let invalid_yaml = orig_yaml.replace(
        "  right_ctx: 64",
        "  right_ctx: 64\n  external_llr_weight: -0.1",
    );
    assert_ne!(invalid_yaml, orig_yaml);
    write_file(&card_path, &invalid_yaml);
    let err = compile_pack_to_bytes_with_options(
        &pack_dir,
        &sk,
        PackCompileOptions {
            require_locales: false,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CompileError::InvalidSchema { .. }),
        "negative external_llr_weight must fail detector.schema.json validation, got {err:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn schema_and_compiler_support_all_of_dmy_text_ru_token_set_opts_and_sequences() {
    use ads_pack::{CURRENT_ENGINE_ABI, RecognizerSpec, TokenSequenceTemplate};
    use ads_validate::{DateOrder, ValidatorSpec};

    assert_eq!(CURRENT_ENGINE_ABI, 2);

    let dir = tempfile::tempdir().unwrap();
    let pack_dir = dir.path().join("pack_m25f_01");
    write_file(
        &pack_dir.join("pack.toml"),
        "pack_id = \"ads.m25f.test\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(&pack_dir.join("dictionaries/us_first.txt"), "bryan\njohn\n");
    write_file(
        &pack_dir.join("dictionaries/us_last.txt"),
        "brown\nsmith\njones\ngrant\n",
    );
    write_file(
        &pack_dir.join("detectors/us_name.yaml"),
        r#"key: "us.full_name"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: "[A-Za-z.,-]{2,32}(?:,[ \t\r\n\u00A0\u202F]{1,16}|[ \t\r\n\u00A0\u202F]{1,16})[A-Za-z.-]{2,32}"
boundary: "WordUnicode"
normalizer: "UnicodeLowerCollapseWs"
normalizer_version: 1
validators:
  - AnyOf:
      validators:
        - TokenSetCheck:
            dict_ref: "us_last"
            match_mode: "all"
            token_indices: [1]
            case_fold: true
            split_hyphenated: true
        - AllOf:
            validators:
              - TokenSetCheck:
                  dict_ref: "us_last"
                  match_mode: "all"
                  token_indices: [0]
                  case_fold: true
                  strip_punctuation: true
                  split_hyphenated: true
                  require_comma_after: 0
              - TokenSetCheck:
                  dict_ref: "us_first"
                  match_mode: "all"
                  token_indices: [1]
                  case_fold: true
                  split_hyphenated: true
recognizer:
  kind: "token_sequence"
  alphabet: "latin_title"
  word_counts: [2]
  min_word_len: 2
  max_word_len: 32
  allow_hyphenated: true
  max_hyphen_parts: 3
  token_rules:
    - op: "dict"
      dict_ref: "us_first"
    - op: "dict"
      dict_ref: "us_last"
  sequences:
    - rules: [0, 1]
      allow_initials_mask: 0
    - rules: [1, 0]
      allow_initials_mask: 0
      comma_after_index: 0
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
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
    - text: "Brown, Bryan"
    - text: "John Smith-Jones"
  fp:
    - text: "Grant Permission"
"#,
    );
    write_file(
        &pack_dir.join("detectors/ru_date.yaml"),
        r#"key: "ru.birth_date"
version: "1.0.0"
severity: "low"
category: "pii"
pattern: "\\d{1,2}[ \\t\u00A0\u202F]{1,4}\\p{Cyrillic}{3,16}[ \\t\u00A0\u202F]{1,4}\\d{4}(?:[ \\t\u00A0\u202F]{1,4}(?:г\\.|г|года))?"
boundary: "WordUnicode"
normalizer: "TrimWhitespace"
normalizer_version: 1
validators:
  - CalendarDateRange:
      selector:
        mode: "full"
      format: "dmy_text_ru"
      min_year: 1900
      max_year: 2030
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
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
    - text: "21\u00A0августа\u202F1959\u00A0г."
    - text: "29 февраля 2024"
  fp:
    - text: "30 февраля 1990"
    - text: "29 февраля 2023"
"#,
    );

    let validated = validate_pack_dir(&pack_dir).expect("pack must validate");
    assert_eq!(validated.min_engine_abi, 1);
    assert_eq!(validated.detectors_count, 2);

    let sk = SigningKey::from_bytes(&[0x63u8; 32]);
    let bytes = compile_pack_to_bytes_with_options(
        &pack_dir,
        &sk,
        PackCompileOptions {
            require_locales: false,
        },
    )
    .expect("compile pack");
    let mut trust = TrustStore::empty();
    trust.add_pubkey(&sk.verifying_key().to_bytes()).unwrap();
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    let us_det = pack
        .detector(pack.find_detector("us.full_name").unwrap())
        .unwrap();
    assert!(matches!(
        &us_det.recognizer,
        RecognizerSpec::TokenSequence {
            allow_hyphenated: true,
            max_hyphen_parts: 3,
            sequences,
            ..
        } if sequences == &[
            TokenSequenceTemplate {
                rules: vec![0, 1],
                allow_initials_mask: 0,
                comma_after_index: None,
            },
            TokenSequenceTemplate {
                rules: vec![1, 0],
                allow_initials_mask: 0,
                comma_after_index: Some(0),
            },
        ]
    ));
    let date_det = pack
        .detector(pack.find_detector("ru.birth_date").unwrap())
        .unwrap();
    assert!(matches!(
        date_det.validators.as_slice(),
        [ValidatorSpec::CalendarDateRange {
            format: DateOrder::DmyTextRu,
            ..
        }]
    ));

    // Reject out-of-bounds rule index in TokenSequenceTemplate
    let bad_rule_idx = fs::read_to_string(pack_dir.join("detectors/us_name.yaml"))
        .unwrap()
        .replace("rules: [1, 0]", "rules: [1, 9]");
    write_file(&pack_dir.join("detectors/us_name.yaml"), &bad_rule_idx);
    assert!(validate_pack_dir(&pack_dir).is_err());

    // Reject out-of-bounds comma_after_index in TokenSequenceTemplate
    let bad_comma_idx = bad_rule_idx
        .replace("rules: [1, 9]", "rules: [1, 0]")
        .replace("comma_after_index: 0", "comma_after_index: 1");
    write_file(&pack_dir.join("detectors/us_name.yaml"), &bad_comma_idx);
    assert!(validate_pack_dir(&pack_dir).is_err());
}

#[test]
fn default_token_sequence_and_token_set_fields_serialize_bit_identically_to_legacy_json() {
    use ads_pack::{RecognizerSpec, TokenAlphabet, TokenRule};
    use ads_validate::{TokenMatchMode, ValidatorSpec};

    let legacy_rec_json = r#"{"kind":"token_sequence","alphabet":"latin_title","word_counts":[2],"min_word_len":2,"max_word_len":24,"token_rules":[{"op":"any_word"}],"stop_dict_ref":null,"allow_all_caps":false,"allow_initials":false}"#;
    let parsed_rec: RecognizerSpec = serde_json::from_str(legacy_rec_json).unwrap();
    let explicit_default_rec = RecognizerSpec::TokenSequence {
        alphabet: TokenAlphabet::LatinTitle,
        word_counts: vec![2],
        min_word_len: 2,
        max_word_len: 24,
        token_rules: vec![TokenRule::AnyWord],
        stop_dict_ref: None,
        allow_all_caps: false,
        allow_initials: false,
        allow_hyphenated: false,
        max_hyphen_parts: 3,
        sequences: Vec::new(),
    };
    assert_eq!(parsed_rec, explicit_default_rec);
    assert_eq!(
        serde_json::to_vec(&explicit_default_rec).unwrap(),
        legacy_rec_json.as_bytes()
    );

    let legacy_tsc_json = r#"{"TokenSetCheck":{"dict_ref":"names","match_mode":"all"}}"#;
    let parsed_tsc: ValidatorSpec = serde_json::from_str(legacy_tsc_json).unwrap();
    let explicit_default_tsc = ValidatorSpec::TokenSetCheck {
        dict_ref: String::from("names"),
        match_mode: TokenMatchMode::All,
        token_indices: Vec::new(),
        case_fold: false,
        strip_punctuation: false,
        split_hyphenated: false,
        require_comma_after: None,
    };
    assert_eq!(parsed_tsc, explicit_default_tsc);
    assert_eq!(
        serde_json::to_vec(&explicit_default_tsc).unwrap(),
        legacy_tsc_json.as_bytes()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_policy_schema_conditional_abi_and_validator_gates() {
    use ads_pack::compiler::compile_pack_to_bytes;
    use ads_pack::{CURRENT_ENGINE_ABI, ExternalPolicy};
    use ads_validate::{ValidatorSpec, ValidatorStrength};
    use ed25519_dalek::SigningKey;

    assert_eq!(CURRENT_ENGINE_ABI, 2);

    let dir = tempfile::tempdir().unwrap();
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    // 1. Pack WITHOUT `external` compiles with min_engine_abi = 1 even when pack.toml omits it.
    let plain_dir = dir.path().join("pack_plain");
    write_file(
        &plain_dir.join("pack.toml"),
        "pack_id = \"ads.plain\"\npack_version = \"1.0.0\"\n",
    );
    write_file(
        &plain_dir.join("detectors/plain.yaml"),
        r#"key: "test.plain"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: "[A-Z][a-z]{1,20} [A-Z][a-z]{1,20}"
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
scoring:
  prior: -1.0
  report_threshold: 0.5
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
    - text: "John Smith"
  fp:
    - text: "12345"
"#,
    );
    let (plain_bytes, plain_res) = compile_pack_to_bytes(&plain_dir, None, &sk).unwrap();
    assert_eq!(plain_res.min_engine_abi, 1);
    let plain_pack = Pack::from_bytes(&plain_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(plain_pack.min_engine_abi(), 1);
    let plain_det = plain_pack
        .detector(plain_pack.find_detector("test.plain").unwrap())
        .unwrap();
    assert!(plain_det.external.is_none());

    // 2. Pack WITH `external` compiles with min_engine_abi = 2 and compiles standalone dict refs.
    let ext_dir = dir.path().join("pack_ext");
    write_file(
        &ext_dir.join("pack.toml"),
        "pack_id = \"ads.ext\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
    );
    write_file(
        &ext_dir.join("dictionaries/allow_words.txt"),
        "john\nsmith\n",
    );
    write_file(
        &ext_dir.join("detectors/ext_name.yaml"),
        r#"key: "us.full_name"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: "[A-Z][a-z]{1,20} [A-Z][a-z]{1,20}"
boundary: "WordAscii"
normalizer: "UnicodeLowerCollapseWs"
normalizer_version: 1
scoring:
  prior: -1.0
  report_threshold: 0.5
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
external:
  allow_standalone: true
  standalone_prior: -2.2
  standalone_llr_weight: 1.0
  standalone_threshold_override: 0.65
  standalone_high_recall_threshold_override: 0.45
  standalone_validators:
    - "NotDegenerate"
    - TokenSetCheck:
        dict_ref: "allow_words"
        match_mode: "any"
        case_fold: true
  standalone_validator_strength: "StructuralOrDictionary"
tests:
  tp:
    - text: "John Smith"
  fp:
    - text: "12345"
"#,
    );
    let (ext_bytes, ext_res) = compile_pack_to_bytes(&ext_dir, None, &sk).unwrap();
    assert_eq!(ext_res.min_engine_abi, 2);
    let ext_pack = Pack::from_bytes(&ext_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(ext_pack.min_engine_abi(), 2);
    let ext_det = ext_pack
        .detector(ext_pack.find_detector("us.full_name").unwrap())
        .unwrap();
    let expected_ext = ExternalPolicy {
        allow_standalone: true,
        standalone_prior: Some(-2.2),
        standalone_llr_weight: Some(1.0),
        standalone_threshold_override: Some(0.65),
        standalone_high_recall_threshold_override: Some(0.45),
        standalone_validators: vec![
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::TokenSetCheck {
                dict_ref: String::from("allow_words"),
                match_mode: ads_validate::TokenMatchMode::Any,
                token_indices: Vec::new(),
                case_fold: true,
                strip_punctuation: false,
                split_hyphenated: false,
                require_comma_after: None,
            },
        ],
        standalone_validator_strength: Some(ValidatorStrength::StructuralOrDictionary),
    };
    assert_eq!(ext_det.external, Some(expected_ext));

    // 3. Thresholds out of [0.0, 1.0] and negative standalone_llr_weight are rejected with InvalidSchema.
    for (name, field_line) in [
        ("bad_thr", "  standalone_threshold_override: 1.5"),
        (
            "bad_hr_thr",
            "  standalone_high_recall_threshold_override: -0.1",
        ),
        ("neg_llr_weight", "  standalone_llr_weight: -0.5"),
    ] {
        let bad_thr_dir = dir.path().join(format!("pack_{name}"));
        write_file(
            &bad_thr_dir.join("pack.toml"),
            "pack_id = \"ads.bad\"\npack_version = \"1.0.0\"\n",
        );
        write_file(
            &bad_thr_dir.join("detectors/bad.yaml"),
            &format!(
                r#"key: "test.{name}"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: "[A-Z][a-z]{{1,20}}"
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {{}}
  context_weights: {{}}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
external:
  allow_standalone: true
{field_line}
tests:
  tp:
    - text: "Alice"
  fp:
    - text: "12345"
"#
            ),
        );
        let err = validate_pack_dir(&bad_thr_dir).unwrap_err();
        assert!(
            matches!(err, CompileError::InvalidSchema { .. }),
            "{name} expected InvalidSchema, got {err:?}"
        );
    }

    // 4. CustomValidator in standalone_validators (top-level, AnyOf, AllOf) is rejected with InvalidSchema.
    for (name, val_yaml) in [
        (
            "top_custom",
            "    - CustomValidator:\n        plugin_id: \"org.bad.plugin\"",
        ),
        (
            "nested_any_of_custom",
            "    - AnyOf:\n        validators:\n          - CustomValidator:\n              plugin_id: \"org.bad.plugin\"",
        ),
        (
            "nested_all_of_custom",
            "    - AllOf:\n        validators:\n          - CustomValidator:\n              plugin_id: \"org.bad.plugin\"",
        ),
    ] {
        let bad_val_dir = dir.path().join(format!("pack_{name}"));
        write_file(
            &bad_val_dir.join("pack.toml"),
            "pack_id = \"ads.badval\"\npack_version = \"1.0.0\"\n",
        );
        write_file(
            &bad_val_dir.join("detectors/bad.yaml"),
            &format!(
                r#"key: "test.{name}"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: "[A-Z][a-z]{{1,20}}"
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {{}}
  context_weights: {{}}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
external:
  allow_standalone: true
  standalone_validators:
{val_yaml}
tests:
  tp:
    - text: "Alice"
  fp:
    - text: "12345"
"#
            ),
        );
        let err = validate_pack_dir(&bad_val_dir).unwrap_err();
        assert!(
            matches!(err, CompileError::InvalidSchema { .. }),
            "{name} expected InvalidSchema, got {err:?}"
        );
    }

    // 5. PCRE2 detector with empty `validators` still evaluates `standalone_validators` on `tp`.
    let pcre2_bad_dir = dir.path().join("pack_pcre2_standalone_fail");
    write_file(
        &pcre2_bad_dir.join("pack.toml"),
        "pack_id = \"ads.pcre2.sa\"\npack_version = \"1.0.0\"\n",
    );
    write_file(
        &pcre2_bad_dir.join("detectors/pcre2_sa.yaml"),
        r#"key: "test.pcre2_sa"
version: "1.0.0"
severity: "medium"
category: "pii"
pattern: "(?<=id=)[A-Z]{4}"
capabilities_required: ["pcre2"]
max_match_bytes: 16
boundary: "None"
normalizer: "Raw"
normalizer_version: 1
scoring:
  prior: -1.0
  report_threshold: 0.5
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "Redact"
  keep_first: 0
  keep_last: 0
  mask_char: "*"
external:
  allow_standalone: true
  standalone_validators:
    - "NotDegenerate"
tests:
  tp:
    - text: "AAAA"
  fp:
    - text: "1234"
"#,
    );
    let err = validate_pack_dir(&pcre2_bad_dir).unwrap_err();
    assert!(
        matches!(
            err,
            CompileError::TestVectorGateFailed {
                kind: "tp",
                index: 0,
                ..
            }
        ),
        "PCRE2 tp failing standalone_validators must fail TestVectorGateFailed, got {err:?}"
    );
}

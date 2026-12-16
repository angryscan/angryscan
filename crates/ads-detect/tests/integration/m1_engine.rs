use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, DetectError, DetectionPlan, DetectionScratch, Engine, PlanOptions,
    RecordField, ReferenceEngine, RustEngine, ScanProfile, ScratchBudget, UserSigBoundary,
    UserSignature, scan_record, scan_record_with_profile, scan_text, scan_text_striped,
    scan_text_striped_with_profile, scan_text_with_profile,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, AnchorGroup, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec,
    ScoringConfig, TokenAlphabet, TokenRule, TrustStore, compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{Normalizer, Severity};
use ads_validate::{
    BinTable, FstSet, InMemoryDictionaryProvider, ValidatorSpec, ValidatorStrength, WeightedCharMap,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct DetSpec<'a> {
    key: &'a str,
    category: &'a str,
    jurisdiction: &'a str,
    pattern: &'a str,
    boundary: BoundaryRule,
    normalizer: Normalizer,
    validators: Vec<ValidatorSpec>,
    recognizer: RecognizerSpec,
    scoring: ScoringConfig,
}

fn make_scoring(
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    left_ctx: usize,
    right_ctx: usize,
) -> ScoringConfig {
    ScoringConfig {
        prior,
        report_threshold,
        pattern_llr,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx,
        right_ctx,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    }
}

fn build_pack(
    sk: &SigningKey,
    pack_id: &str,
    dets: &[DetSpec<'_>],
    dicts: &InMemoryDictionaryProvider,
) -> Arc<Pack> {
    let mut cbor_dets = Vec::with_capacity(dets.len());
    for d in dets {
        let validators_val = ciborium::Value::serialized(&d.validators).unwrap();
        let boundary_val = ciborium::Value::serialized(&d.boundary).unwrap();
        let normalizer_val = ciborium::Value::serialized(&d.normalizer).unwrap();
        let recognizer_val = ciborium::Value::serialized(&d.recognizer).unwrap();
        let scoring_val = ciborium::Value::serialized(&d.scoring).unwrap();
        let mask_val = ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        })
        .unwrap();
        cbor_dets.push(
            cbor!({
                "key" => d.key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => d.category,
                "jurisdiction" => d.jurisdiction,
                "pattern" => d.pattern,
                "capabilities_required" => [],
                "boundary" => boundary_val,
                "normalizer" => normalizer_val,
                "normalizer_version" => 1u64,
                "validators" => validators_val,
                "recognizer" => recognizer_val,
                "scoring" => scoring_val,
                "mask_default" => mask_val
            })
            .unwrap(),
        );
    }

    let dict_val = ciborium::Value::serialized(dicts).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => cbor_dets,
        "dictionaries" => dict_val,
        "locales" => locales_val
    })
    .unwrap();

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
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

    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);

    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap())
}

fn inn12_validators() -> Vec<ValidatorSpec> {
    vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 10,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
        ValidatorSpec::WeightedMod {
            weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 11,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ]
}

#[test]
fn scoring_cyrillic_context_short_keyword_boundaries_and_high_recall_profile() {
    let sk = signing_key(11);
    let mut scoring = make_scoring(-2.5, 0.70, -0.2, 48, 24);
    scoring.context_weights.insert("инн".to_owned(), 4.5);
    scoring.context_weights.insert("pan".to_owned(), 2.0);
    scoring.context_weights.insert("inn".to_owned(), 4.5);
    scoring.high_recall_threshold = Some(0.05);

    let det = DetSpec {
        key: "ru.inn.12",
        category: "pii",
        jurisdiction: "ru",
        pattern: r"\d{12}",
        boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
        normalizer: Normalizer::DigitsOnly,
        validators: inn12_validators(),
        recognizer: RecognizerSpec::Regex,
        scoring,
    };
    let pack = build_pack(
        &sk,
        "ads.pii.ru",
        &[det],
        &InMemoryDictionaryProvider::new(),
    );

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();

    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // 1. Cyrillic case-folding ("ИНН" and "Инн") + short keyword protection ("company" / "inner")
    let cases = [
        ("ИНН: 500100732259", 1),
        ("Инн клиента 500100732259", 1),
        ("company inner id 500100732259", 0),
        ("inn 500100732259", 1),
    ];
    for (text, expected_len) in cases {
        let out_rust = scan_text(&rust_plan, &mut rust_scratch, text, None).unwrap();
        let out_ref = reference
            .scan_text(&ref_plan, &mut ref_scratch, text, None)
            .unwrap();
        assert_eq!(out_rust, out_ref, "text={text:?}");
        assert_eq!(out_rust.findings.len(), expected_len, "text={text:?}");
    }

    // 2. HighRecall profile switch without plan recompilation
    let bare = "bare value 500100732259 here";
    let balanced_out = scan_text_with_profile(
        &rust_plan,
        &mut rust_scratch,
        bare,
        ScanProfile::Balanced,
        None,
    )
    .unwrap();
    assert_eq!(balanced_out.findings.len(), 0);
    let hr_out = scan_text_with_profile(
        &rust_plan,
        &mut rust_scratch,
        bare,
        ScanProfile::HighRecall,
        None,
    )
    .unwrap();
    let hr_ref = reference
        .scan_text_with_profile(
            &ref_plan,
            &mut ref_scratch,
            bare,
            ScanProfile::HighRecall,
            None,
        )
        .unwrap();
    assert_eq!(hr_out, hr_ref);
    assert_eq!(hr_out.findings.len(), 1);
}

#[test]
fn scoring_field_weights_priority_tokenization_and_full_cell_llr() {
    let sk = signing_key(19);
    let mut scoring = make_scoring(-2.5, 0.70, -0.2, 48, 24);
    scoring.field_weights.insert("inn".to_owned(), 4.5);
    scoring.field_token_weights.insert("inn".to_owned(), 4.5);
    scoring
        .field_token_weights
        .insert("timestamp".to_owned(), -6.0);
    scoring.full_cell_llr = 3.8;

    let det = DetSpec {
        key: "ru.inn.12",
        category: "pii",
        jurisdiction: "ru",
        pattern: r"\d{12}",
        boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
        normalizer: Normalizer::DigitsOnly,
        validators: inn12_validators(),
        recognizer: RecognizerSpec::Regex,
        scoring,
    };
    let pack = build_pack(
        &sk,
        "ads.pii.ru",
        &[det],
        &InMemoryDictionaryProvider::new(),
    );

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // full_cell_llr in headerless table, field_weights priority (no double-sum),
    // camelCase & snake_case tokenization, suppressing negative token weights
    let fields = [
        RecordField {
            name: "",
            value: " 500100732259 ",
        },
        RecordField {
            name: "inn",
            value: "500100732259",
        },
        RecordField {
            name: "clientInn",
            value: "500100732259",
        },
        RecordField {
            name: "order_timestamp",
            value: "500100732259",
        },
        RecordField {
            name: "orderTimestamp",
            value: "500100732259",
        },
    ];
    let rec_rust = scan_record_with_profile(
        &rust_plan,
        &mut rust_scratch,
        &fields,
        ScanProfile::Balanced,
        None,
    )
    .unwrap();
    let rec_ref = reference
        .scan_record_with_profile(
            &ref_plan,
            &mut ref_scratch,
            &fields,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
    assert_eq!(rec_rust, rec_ref);
    assert_eq!(rec_rust.findings.len(), 3);
    assert_eq!(rec_rust.findings[0].field_index, Some(0));
    assert_eq!(rec_rust.findings[1].field_index, Some(1));
    assert_eq!(rec_rust.findings[2].field_index, Some(2));
    // Exact field_weights("inn") = 4.5 + full_cell_llr = 3.8 (NO double-counting with field_token_weights["inn"])
    let expected_inn_conf = ads_detect::scorer::sigmoid(-2.5 - 0.2 + 4.5 + 3.8);
    assert!((rec_rust.findings[1].confidence - expected_inn_conf).abs() < 1e-12);
    assert!((rec_rust.findings[2].confidence - expected_inn_conf).abs() < 1e-12);
}

#[test]
fn two_phase_peer_detector_weights_order_independent_and_text_inert() {
    let sk = signing_key(12);
    let mut email_scoring = make_scoring(0.0, 0.5, 2.0, 0, 0);
    let mut pass_scoring = make_scoring(-3.0, 0.5, 1.0, 0, 0);
    pass_scoring
        .peer_detector_weights
        .insert("pii.email".to_owned(), 4.0);
    // Mutual cycle test: email also has peer_detector_weights -> auth.password, which shouldn't create 2-hop cycle
    email_scoring
        .peer_detector_weights
        .insert("auth.password".to_owned(), 2.0);

    let email_det = DetSpec {
        key: "pii.email",
        category: "pii",
        jurisdiction: "global",
        pattern: r"[a-z]{3,12}@[a-z]{3,12}\.[a-z]{2,4}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::Regex,
        scoring: email_scoring,
    };
    let pass_det = DetSpec {
        key: "auth.password",
        category: "secret",
        jurisdiction: "global",
        pattern: r#"[^\s"':;<>]{4,64}"#,
        boundary: BoundaryRule::default(),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::CellValueOnly,
        scoring: pass_scoring,
    };

    let pack = build_pack(
        &sk,
        "ads.combo",
        &[email_det, pass_det],
        &InMemoryDictionaryProvider::new(),
    );
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // Password in column 0 BEFORE Email in column 1 -> password gets 1-hop boost!
    let fields_fwd = [
        RecordField {
            name: "col0",
            value: "Tr0ub4dor&3!",
        },
        RecordField {
            name: "col1",
            value: "user@mail.ru",
        },
    ];
    let out_rust = rust
        .scan_record(&rust_plan, &mut rust_scratch, &fields_fwd, None)
        .unwrap();
    let out_ref = reference
        .scan_record(&ref_plan, &mut ref_scratch, &fields_fwd, None)
        .unwrap();
    assert_eq!(out_rust, out_ref);
    assert_eq!(out_rust.findings.len(), 2);
    assert_eq!(out_rust.findings[0].detector_key, "auth.password");
    assert_eq!(out_rust.findings[1].detector_key, "pii.email");
    // Email confidence must remain sigmoid(0.0 + 2.0) because password was NOT in Confirmed_1!
    let expected_email_conf = ads_detect::scorer::sigmoid(2.0);
    assert!((out_rust.findings[1].confidence - expected_email_conf).abs() < 1e-12);

    // Without email column -> password alone below threshold
    let solo = [RecordField {
        name: "col0",
        value: "Tr0ub4dor&3!",
    }];
    let solo_out = rust
        .scan_record(&rust_plan, &mut rust_scratch, &solo, None)
        .unwrap();
    assert_eq!(solo_out.findings.len(), 0);

    // Text scan must not trigger CellValueOnly nor peer_detector_weights
    let text_out = rust
        .scan_text(
            &rust_plan,
            &mut rust_scratch,
            "Tr0ub4dor&3! user@mail.ru",
            None,
        )
        .unwrap();
    assert_eq!(text_out.findings.len(), 1);
    assert_eq!(text_out.findings[0].detector_key, "pii.email");
}

fn sample_multi_pack_sources() -> Vec<(PackSourceKind, Arc<Pack>)> {
    let sk = signing_key(13);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));

    let fin_pack = build_pack(
        &sk,
        "ads.finance",
        &[DetSpec {
            key: "card.pan",
            category: "finance",
            jurisdiction: "global",
            pattern: r"\d{16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: vec![ValidatorSpec::Luhn],
            recognizer: RecognizerSpec::Regex,
            scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
        }],
        &dicts,
    );
    let ru_pack = build_pack(
        &sk,
        "ads.pii.ru",
        &[DetSpec {
            key: "ru.inn.12",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"\d{12}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: inn12_validators(),
            recognizer: RecognizerSpec::Regex,
            scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
        }],
        &InMemoryDictionaryProvider::new(),
    );
    let us_pack = build_pack(
        &sk,
        "ads.pii.us",
        &[DetSpec {
            key: "us.ssn",
            category: "pii",
            jurisdiction: "us",
            pattern: r"\d{3}-\d{2}-\d{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: vec![],
            recognizer: RecognizerSpec::Regex,
            scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
        }],
        &InMemoryDictionaryProvider::new(),
    );

    vec![
        (PackSourceKind::Builtin, fin_pack),
        (PackSourceKind::Builtin, ru_pack),
        (PackSourceKind::Builtin, us_pack),
    ]
}

#[test]
fn plan_filtering_validation_errors_and_empty_sources() {
    let sources = sample_multi_pack_sources();

    // 1. Collision with "card.pan" -> InvalidArgument
    let bad_opts = PlanOptions {
        include_jurisdictions: vec!["global".to_owned(), "ru".to_owned()],
        user_signatures: vec![UserSignature {
            key: "card.pan".to_owned(),
            literal: "CUSTOM".to_owned(),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
        ..PlanOptions::default()
    };
    let err =
        DetectionPlan::from_sources_with_options(sources.clone(), &BTreeSet::new(), &bad_opts)
            .unwrap_err();
    assert!(matches!(err, DetectError::InvalidArgument(_)));

    let ref_err = ReferenceEngine::new()
        .compile_sources_with_options(&sources, &BTreeSet::new(), &bad_opts)
        .unwrap_err();
    assert!(matches!(ref_err, DetectError::InvalidArgument(_)));

    // 2. Empty key or literal, or duplicate user signature key -> InvalidArgument
    let empty_sig_opts = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::new(),
            literal: "ABC".to_owned(),
            severity: Severity::Low,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
        ..PlanOptions::default()
    };
    assert!(matches!(
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &empty_sig_opts),
        Err(DetectError::InvalidArgument(_))
    ));

    // 3. Key and category filtering
    let filtered = DetectionPlan::from_sources_with_options(
        sources,
        &BTreeSet::new(),
        &PlanOptions {
            include_categories: vec!["pii".to_owned()],
            exclude_keys: vec!["us.ssn".to_owned()],
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(filtered.detector_count(), 1);
    assert!(filtered.find_detector("ru.inn.12").is_some());
    assert_eq!(filtered.find_detector("card.pan"), None);
    assert_eq!(filtered.find_detector("us.ssn"), None);
}

#[test]
fn plan_filtering_user_signatures_boundaries_and_dense_ids() {
    let sources = sample_multi_pack_sources();
    let valid_opts = PlanOptions {
        include_jurisdictions: vec!["global".to_owned(), "ru".to_owned()],
        user_signatures: vec![
            UserSignature {
                key: "user.pin".to_owned(),
                literal: "PIN".to_owned(),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
            },
            UserSignature {
                key: "user.secret_ru".to_owned(),
                literal: "СЕКРЕТ".to_owned(),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WordPrefix,
                case_insensitive: true,
                mask_default: MaskConfig::redact('*'),
            },
        ],
        ..PlanOptions::default()
    };

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_sources_with_options(&sources, &BTreeSet::new(), &valid_opts)
        .unwrap();
    let ref_plan = reference
        .compile_sources_with_options(&sources, &BTreeSet::new(), &valid_opts)
        .unwrap();

    assert_eq!(rust_plan.find_detector("us.ssn"), None);
    assert!(rust_plan.find_detector("card.pan").is_some());
    assert!(rust_plan.find_detector("ru.inn.12").is_some());
    let pin_id = rust_plan.find_detector("user.pin").unwrap();
    let sec_id = rust_plan.find_detector("user.secret_ru").unwrap();
    assert_eq!(rust_plan.detector_key(pin_id), Some("user.pin"));
    assert_eq!(rust_plan.detector_key(sec_id), Some("user.secret_ru"));
    assert_eq!(rust_plan.detector_count(), 4);

    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    let text = "alpine ping PIN: 1234, совершенно секретно, SSN 123-45-6789";
    let out_rust = rust
        .scan_text(&rust_plan, &mut rust_scratch, text, None)
        .unwrap();
    let out_ref = reference
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();
    assert_eq!(out_rust, out_ref);
    assert_eq!(out_rust.findings.len(), 2);

    assert_eq!(out_rust.findings[0].detector_id, pin_id);
    assert_eq!(
        &text[out_rust.findings[0].start..out_rust.findings[0].end],
        "PIN"
    );
    assert_eq!(out_rust.findings[0].confidence, 1.0);
    assert_eq!(out_rust.findings[0].confidence_bp, 10_000);
    assert_eq!(
        out_rust.findings[0].validator_strength,
        ValidatorStrength::None
    );

    assert_eq!(out_rust.findings[1].detector_id, sec_id);
    assert_eq!(
        &text[out_rust.findings[1].start..out_rust.findings[1].end],
        "секрет"
    );

    // UserSignatures with empty sources
    let empty_src_plan = DetectionPlan::from_sources_with_options(
        Vec::new(),
        &BTreeSet::new(),
        &PlanOptions {
            user_signatures: valid_opts.user_signatures,
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert_eq!(empty_src_plan.detector_count(), 2);
}

#[test]
fn stress_budget_65_plus_detectors_4mib_and_4096b() {
    let sk = signing_key(14);
    let mut dets = Vec::new();
    let mut owned_keys = Vec::new();
    let mut owned_pats = Vec::new();

    // 66 rules including complex variable patterns that exceed dense::DFA 256 KiB limit
    for i in 0..64 {
        owned_keys.push(format!("stress.rule.{i:02}"));
        if i == 0 {
            owned_pats.push(r"[ab]{1,18}a[ab]{1,18}Z".to_owned());
        } else {
            owned_pats.push(format!(r"R{i:02}[A-Z]{{4}}[0-9]{{4}}"));
        }
    }
    owned_keys.push("stress.dense.overlap".to_owned());
    owned_pats.push(r"\d{2,4}".to_owned());
    owned_keys.push("stress.card".to_owned());
    owned_pats.push(r"\d{4} \d{4} \d{4} \d{4}".to_owned());

    for i in 0..owned_keys.len() {
        dets.push(DetSpec {
            key: &owned_keys[i],
            category: "stress",
            jurisdiction: "global",
            pattern: &owned_pats[i],
            boundary: if i == 65 {
                BoundaryRule::symmetric(BoundarySpec::Digit)
            } else {
                BoundaryRule::default()
            },
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::Regex,
            scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
        });
    }

    let pack = build_pack(&sk, "ads.stress", &dets, &InMemoryDictionaryProvider::new());
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    assert_eq!(plan.detector_count(), 66);
    assert!(
        !plan.has_dense_dfa(),
        "66-rule stress plan must exceed Tier 0 dense::DFA 256 KiB limit and exercise HybridDfa/CompactFallback"
    );

    // 1. Default 4 MiB budget on sparse + real HybridDfa thrashing input (GaveUp + lossless ReferenceEngine match)
    let mut scratch_4m = rust.new_scratch(&plan, ScratchBudget::default()).unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();
    let mut sparse = "x".repeat(70 * 1024);
    sparse.push_str(" 4276 3800 1234 5679 ");
    sparse.push_str(&"y".repeat(4096));
    let out_4m = scan_text(&plan, &mut scratch_4m, &sparse, None).unwrap();
    assert_eq!(out_4m.findings.len(), 1);
    assert_eq!(out_4m.findings[0].detector_key, "stress.card");
    assert!(scratch_4m.peak_bytes() <= ScratchBudget::default().max_bytes);

    let mut binary_noise = String::with_capacity(140_000);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for idx in 0..120_000 {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        binary_noise.push(if (rng >> 63) == 1 { 'a' } else { 'b' });
        if idx > 0 && idx % 30_000 == 0 {
            binary_noise.push('Z');
        }
    }
    binary_noise.push('Z');
    let out_thrash = scan_text(&plan, &mut scratch_4m, &binary_noise, None).unwrap();
    let ref_thrash = reference
        .scan_text(&ref_plan, &mut ref_scratch, &binary_noise, None)
        .unwrap();
    assert!(
        scratch_4m.hybrid_gave_up_count() > 0,
        "expected pathological 120 KiB binary input to trigger HybridDfa GaveUp at 4 MiB"
    );
    assert_ne!(out_thrash.findings.len(), 0);
    assert_eq!(out_thrash, ref_thrash);
    assert!(scratch_4m.peak_bytes() <= ScratchBudget::default().max_bytes);

    // 2. Minimum 4096 B budget on sparse large text -> MUST succeed with peak_bytes <= 4096
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut min_scratch = rust.new_scratch(&plan, min_budget).unwrap();
    let min_out = scan_text(&plan, &mut min_scratch, &sparse, None).unwrap();
    assert_eq!(min_out, out_4m);
    assert!(min_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // 3. Dense candidate stream (>= 256 overlapping valid candidates) at 4096 B -> ScratchLimitExceeded
    let dense_input = "7".repeat(140);
    let err = scan_text(&plan, &mut min_scratch, &dense_input, None).unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
    assert!(min_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // 4. F1 regression: reusing the same 4096 B scratch after ScratchLimitExceeded MUST succeed
    let recovery = scan_text(&plan, &mut min_scratch, "12", None).unwrap();
    assert_eq!(recovery.findings.len(), 1);
    assert_eq!(recovery.findings[0].detector_key, "stress.dense.overlap");
    assert!(min_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn f1_noisy_rejected_candidates_do_not_poison_reused_4096b_scratch() {
    let sk = signing_key(20);
    let dets = vec![DetSpec {
        key: "noisy.luhn",
        category: "pii",
        jurisdiction: "global",
        pattern: r"\d{4}",
        boundary: BoundaryRule::default(),
        normalizer: Normalizer::Raw,
        validators: vec![ValidatorSpec::Luhn],
        recognizer: RecognizerSpec::Regex,
        scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
    }];
    let pack = build_pack(&sk, "ads.noisy", &dets, &InMemoryDictionaryProvider::new());
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut scratch = DetectionScratch::new(&plan, min_budget).unwrap();

    // 105 invalid Luhn 4-digit spans (~2520 B in EngineScratch + 1088 B PatternScratch = 3608 B <= 4096 B)
    let noisy_input = "1112 ".repeat(105);
    let noisy_out = scan_text(&plan, &mut scratch, &noisy_input, None).unwrap();
    assert_eq!(noisy_out.findings.len(), 0);

    // Next scan has 15 valid Luhn spans (15 * 56 B = 840 B) -> must NOT exceed 4096 B from prior raw peak!
    let valid_input = "4242 ".repeat(15);
    let valid_out = scan_text(&plan, &mut scratch, &valid_input, None).unwrap();
    assert_eq!(valid_out.findings.len(), 15);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn f2_context_weights_f64_summation_order_matches_reference_engine() {
    let sk = signing_key(21);
    let mut scoring = make_scoring(0.0, 0.5, 0.0, 128, 64);
    scoring.context_weights.insert("alpha_ctx".to_owned(), 0.3);
    scoring.context_weights.insert("beta_ctx".to_owned(), 0.2);
    scoring.context_weights.insert("gamma_ctx".to_owned(), 0.1);

    let det = DetSpec {
        key: "ctx.float.order",
        category: "pii",
        jurisdiction: "global",
        pattern: r"ID-[0-9]{4}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::Regex,
        scoring,
    };
    let pack = build_pack(&sk, "ads.f2", &[det], &InMemoryDictionaryProvider::new());
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // Reverse alphabetical order in text so AC hit order differs from BTreeMap order
    let text = "gamma_ctx beta_ctx alpha_ctx ID-1234";
    let out_rust = rust
        .scan_text(&rust_plan, &mut rust_scratch, text, None)
        .unwrap();
    let out_ref = reference
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();
    assert_eq!(out_rust, out_ref);
    assert_eq!(out_rust.findings.len(), 1);
    assert_eq!(
        out_rust.findings[0].confidence.to_bits(),
        out_ref.findings[0].confidence.to_bits()
    );
}

fn simple_det(
    key: &'static str,
    category: &'static str,
    jurisdiction: &'static str,
    pattern: &'static str,
    boundary: BoundaryRule,
    recognizer: RecognizerSpec,
    pattern_llr: f64,
) -> DetSpec<'static> {
    DetSpec {
        key,
        category,
        jurisdiction,
        pattern,
        boundary,
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer,
        scoring: make_scoring(0.0, 0.5, pattern_llr, 0, 0),
    }
}

fn build_multi_mechanism_dets() -> Vec<DetSpec<'static>> {
    let mut dets = build_prefix_kv_pair_dets();
    dets.extend(build_window_token_regex_dets());
    dets
}

fn build_prefix_kv_pair_dets() -> Vec<DetSpec<'static>> {
    vec![
        simple_det(
            "it.pem_cert",
            "it",
            "global",
            r"-----BEGIN CERTIFICATE-----",
            BoundaryRule::default(),
            RecognizerSpec::Regex,
            2.0,
        ),
        simple_det(
            "secret.pem_key",
            "secret",
            "global",
            r"-----BEGIN PRIVATE KEY-----",
            BoundaryRule::default(),
            RecognizerSpec::Regex,
            2.5,
        ),
        simple_det(
            "ru.phrase",
            "pii",
            "ru",
            r"[a-z ]{4,32}",
            BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            RecognizerSpec::LiteralSet {
                dict_ref: "phrases".to_owned(),
                case_insensitive: true,
                word_stem_ru: false,
            },
            2.0,
        ),
        simple_det(
            "auth.kv_password",
            "secret",
            "global",
            r#"[^\s"':;<>]{4,64}"#,
            BoundaryRule::default(),
            RecognizerSpec::KeyValueAssign {
                keys: vec!["password".to_owned(), "пароль".to_owned()],
                operators: vec![":".to_owned(), "=".to_owned()],
                allow_quoted: true,
                max_gap_bytes: 8,
                also_cell_only: false,
            },
            2.0,
        ),
        simple_det(
            "auth.combo_password",
            "secret",
            "global",
            r"[A-Za-z0-9!@#]{4,16}",
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
            RecognizerSpec::DelimitedPair {
                left_pattern: r"[a-z]{3,10}@[a-z]{3,10}\.[a-z]{2,4}".to_owned(),
                left_boundary: BoundarySpec::WordAscii,
                delimiters: vec![":".to_owned()],
                max_gap_bytes: 0,
            },
            2.0,
        ),
    ]
}

fn build_window_token_regex_dets() -> Vec<DetSpec<'static>> {
    vec![
        simple_det(
            "ru.passport_aw",
            "pii",
            "ru",
            r"\d{4} \d{6}",
            BoundaryRule::symmetric(BoundarySpec::Digit),
            RecognizerSpec::AnchoredWindow {
                anchor_groups: vec![AnchorGroup {
                    literals: vec!["паспорт".to_owned()],
                    case_insensitive: true,
                }],
                min_distinct_groups: 1,
                max_left_bytes: 32,
                max_right_bytes: 16,
            },
            2.0,
        ),
        simple_det(
            "crypto.bip39",
            "crypto",
            "global",
            r"[a-z ]{12,64}",
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
            RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::AsciiLower,
                word_counts: vec![3],
                min_word_len: 4,
                max_word_len: 10,
                token_rules: vec![TokenRule::Dict {
                    dict_ref: "bip39".to_owned(),
                }],
                stop_dict_ref: None,
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: false,
                max_hyphen_parts: 3,
                sequences: Vec::new(),
            },
            2.0,
        ),
        simple_det(
            "secret.ghp",
            "secret",
            "global",
            r"ghp_[A-Za-z0-9]{8}",
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
            RecognizerSpec::PrefixAnchored {
                prefixes: vec!["ghp_".to_owned()],
                case_insensitive: false,
            },
            2.0,
        ),
        simple_det(
            "misc.ci_and_cyr",
            "pii",
            "ru",
            r"(?:(?i:key)[0-9]{3})|(?:\p{Cyrillic}{5})",
            BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            RecognizerSpec::Regex,
            2.0,
        ),
    ]
}

fn multi_mechanism_plans() -> &'static (DetectionPlan, ads_detect::ReferencePlan) {
    static PLANS: OnceLock<(DetectionPlan, ads_detect::ReferencePlan)> = OnceLock::new();
    PLANS.get_or_init(|| {
        let sk = signing_key(15);
        let mut dicts = InMemoryDictionaryProvider::new();
        dicts.insert_bin_table(
            "phrases",
            BinTable::from_entries(["alpha beta", "beta gamma", "alpha beta gamma"]),
        );
        dicts.insert_fst_set(
            "bip39",
            FstSet::from_entries(["abandon", "ability", "able", "about"]),
        );

        let dets = build_multi_mechanism_dets();
        let pack = build_pack(&sk, "ads.multi", &dets, &dicts);
        let opts = PlanOptions {
            user_signatures: vec![UserSignature {
                key: "user.sig".to_owned(),
                literal: "Токен".to_owned(),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::redact('*'),
            }],
            ..PlanOptions::default()
        };
        let sources = vec![(PackSourceKind::Builtin, pack)];
        let rust_plan = RustEngine::new()
            .compile_sources_with_options(&sources, &BTreeSet::new(), &opts)
            .unwrap();
        let ref_plan = ReferenceEngine::new()
            .compile_sources_with_options(&sources, &BTreeSet::new(), &opts)
            .unwrap();
        (rust_plan, ref_plan)
    })
}

#[test]
fn json_key_value_exact_stripe_boundary_s_i_eq_val_start() {
    let (rust_plan, ref_plan) = multi_mechanism_plans();
    let mut rust_scratch = DetectionScratch::new(rust_plan, ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(ref_plan, ScratchBudget::default())
        .unwrap();

    // Place `MyS3cr3t!` at exact byte offset 64 (stripe_size = 64 => S_1 == val_start!)
    let prefix = r#"{"pad": "012345678901234567890123456789012345678", "password": ""#;
    let prefix_pad = "x".repeat(64usize.saturating_sub(prefix.len()));
    let json = format!(r#"{prefix_pad}{prefix}MyS3cr3t!"}}"#);
    let val_start = json.find("MyS3cr3t!").unwrap();
    assert_eq!(val_start, 64);

    let full_rust = scan_text(rust_plan, &mut rust_scratch, &json, None).unwrap();
    let striped_rust = scan_text_striped(rust_plan, &mut rust_scratch, &json, 64, None).unwrap();
    let full_ref = ReferenceEngine::new()
        .scan_text(ref_plan, &mut ref_scratch, &json, None)
        .unwrap();
    let striped_ref = ReferenceEngine::new()
        .scan_text_striped(ref_plan, &mut ref_scratch, &json, 64, None)
        .unwrap();

    assert_eq!(full_rust, full_ref);
    assert_eq!(striped_rust, full_rust);
    assert_eq!(striped_ref, full_ref);
    assert_eq!(full_rust.findings.len(), 1);
    assert_eq!(
        &json[full_rust.findings[0].start..full_rust.findings[0].end],
        "MyS3cr3t!"
    );
}

#[test]
fn kelvin_sign_not_matched_by_ascii_case_insensitive_and_literal_set_overlap_chain() {
    let (rust_plan, ref_plan) = multi_mechanism_plans();
    let mut rust_scratch = DetectionScratch::new(rust_plan, ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(ref_plan, ScratchBudget::default())
        .unwrap();

    // U+212A Kelvin sign 'K' MUST NOT match `(?i:key)` (strict ASCII semantics)
    // "alpha beta gammaX" fails outer right boundary on 'X', so inner "alpha beta" must survive!
    let text = "\u{212A}ey123 KEY123 alpha beta gammaX Токен пароль=S3cr3t! abandon ability able";
    let out_rust = scan_text(rust_plan, &mut rust_scratch, text, None).unwrap();
    let out_ref = ReferenceEngine::new()
        .scan_text(ref_plan, &mut ref_scratch, text, None)
        .unwrap();
    assert_eq!(out_rust, out_ref);
    assert!(
        out_rust
            .findings
            .iter()
            .any(|f| f.detector_key == "ru.phrase" && &text[f.start..f.end] == "alpha beta")
    );
    assert!(
        !out_rust
            .findings
            .iter()
            .any(|f| &text[f.start..f.end] == "\u{212A}ey123")
    );
    assert!(
        out_rust
            .findings
            .iter()
            .any(|f| &text[f.start..f.end] == "KEY123")
    );
}

fn multi_fragment_strategy() -> impl Strategy<Value = String> {
    let tok = prop_oneof![
        Just("-----BEGIN CERTIFICATE-----".to_owned()),
        Just("-----BEGIN PRIVATE KEY-----".to_owned()),
        Just("alpha beta gammaX".to_owned()),
        Just("alpha beta gamma".to_owned()),
        Just("beta gamma".to_owned()),
        Just(r#""password": "MyS3cr3t!""#.to_owned()),
        Just("пароль = Abcd1234".to_owned()),
        Just("user@mail.ru:P4ssw0rd!".to_owned()),
        Just("паспорт 4500 123456".to_owned()),
        Just("abandon ability able".to_owned()),
        Just("ghp_12345678".to_owned()),
        Just("\u{212A}ey123".to_owned()),
        Just("KEY123".to_owned()),
        Just("Привет".to_owned()),
        Just("токен".to_owned()),
        Just(" ".to_owned()),
        Just("x".to_owned()),
    ];
    proptest::collection::vec(tok, 0..=80).prop_map(|v| v.concat())
}

proptest! {
    #[test]
    fn proptest_rust_equals_reference_and_striped_across_all_mechanisms(
        text in multi_fragment_strategy(),
        stripe_size in prop_oneof![
            3 => 64usize..=192,
            2 => 193usize..=1024,
            1 => 1025usize..=65536,
        ],
        high_recall in any::<bool>(),
    ) {
        let (rust_plan, ref_plan) = multi_mechanism_plans();
        let mut rust_scratch = DetectionScratch::new(rust_plan, ScratchBudget::default()).unwrap();
        let mut ref_scratch = ReferenceEngine::new().new_scratch(ref_plan, ScratchBudget::default()).unwrap();
        let profile = if high_recall { ScanProfile::HighRecall } else { ScanProfile::Balanced };

        let rust_full = scan_text_with_profile(rust_plan, &mut rust_scratch, &text, profile, None).unwrap();
        let rust_striped = scan_text_striped_with_profile(rust_plan, &mut rust_scratch, &text, stripe_size, profile, None).unwrap();
        let ref_full = ReferenceEngine::new().scan_text_with_profile(ref_plan, &mut ref_scratch, &text, profile, None).unwrap();
        let ref_striped = ReferenceEngine::new().scan_text_striped_with_profile(ref_plan, &mut ref_scratch, &text, stripe_size, profile, None).unwrap();

        prop_assert_eq!(&rust_full, &ref_full);
        prop_assert_eq!(&rust_striped, &rust_full);
        prop_assert_eq!(&ref_striped, &ref_full);
    }
}

#[test]
fn f1_score_candidate_context_unicode_expansion_does_not_poison_reused_4096b_scratch() {
    let sk = signing_key(31);
    let mut scoring = make_scoring(-2.0, 0.5, 0.0, 3000, 0);
    scoring.context_weights.insert("ctx_kw".to_owned(), 4.0);

    let det = DetSpec {
        key: "ctx.unicode.expand",
        category: "pii",
        jurisdiction: "global",
        pattern: r"ID-[0-9]{4}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::Regex,
        scoring,
    };
    let pack = build_pack(
        &sk,
        "ads.f1.ctx",
        &[det],
        &InMemoryDictionaryProvider::new(),
    );
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut scratch = DetectionScratch::new(&plan, min_budget).unwrap();

    // U+0130 ('İ') is 2 UTF-8 bytes, lowercases to 'i' + U+0307 (3 UTF-8 bytes).
    // 1300 * 2 + 8 = 2608 B passes the first bill_bytes check inside score_candidate_context,
    // then fold_lowercase_into expands to 3908 B and doubles Vec capacity past 4096 B,
    // triggering ScratchLimitExceeded on the second bill_bytes.
    let unicode_ctx = format!("{} ID-1234", "\u{0130}".repeat(1300));
    let err = scan_text(&plan, &mut scratch, &unicode_ctx, None).unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // Reusing the same 4096 B scratch on empty string and valid text/record MUST succeed.
    let empty_out = scan_text(&plan, &mut scratch, "", None).unwrap();
    assert_eq!(empty_out.findings.len(), 0);

    let valid_out = scan_text(&plan, &mut scratch, "ctx_kw ID-1234", None).unwrap();
    assert_eq!(valid_out.findings.len(), 1);

    let rec_err = scan_record(
        &plan,
        &mut scratch,
        &[RecordField {
            name: "f",
            value: &unicode_ctx,
        }],
        None,
    )
    .unwrap_err();
    assert!(matches!(
        rec_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));

    let rec_empty = scan_record(
        &plan,
        &mut scratch,
        &[RecordField {
            name: "f",
            value: "",
        }],
        None,
    )
    .unwrap();
    assert_eq!(rec_empty.findings.len(), 0);

    let rec_valid = scan_record(
        &plan,
        &mut scratch,
        &[RecordField {
            name: "f",
            value: "ctx_kw ID-1234",
        }],
        None,
    )
    .unwrap();
    assert_eq!(rec_valid.findings.len(), 1);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // Boundary capacity check: grow ctx_lower_buf to ~1608 B, then evaluate a ~2415 B context
    // without parasitic doubling (1608 * 2 = 3216 + engine_live = 4328 > 4096 B,
    // whereas exact Vec::with_capacity(2415) fits within 4096 B).
    let mut fresh_scratch = DetectionScratch::new(&plan, min_budget).unwrap();
    let mid_ctx = format!("{} ID-1234", "a".repeat(1600));
    let _ = scan_text(&plan, &mut fresh_scratch, &mid_ctx, None).unwrap();
    let boundary_ctx = format!("ctx_kw {} ID-1234", "a".repeat(2400));
    let boundary_out = scan_text(&plan, &mut fresh_scratch, &boundary_ctx, None).unwrap();
    assert_eq!(boundary_out.findings.len(), 1);
    assert!(fresh_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn f1_idle_ctx_lower_buf_capacity_does_not_poison_subsequent_scans() {
    let sk = signing_key(34);
    let mut scoring = make_scoring(-2.0, 0.5, 0.0, 3000, 0);
    scoring.context_weights.insert("ctx_kw".to_owned(), 4.0);

    let det = DetSpec {
        key: "ctx.idle.cap",
        category: "pii",
        jurisdiction: "global",
        pattern: r"ID-[0-9]{4}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::Regex,
        scoring,
    };
    let mut peer_scoring = make_scoring(-3.0, 0.5, 1.0, 0, 0);
    peer_scoring
        .peer_detector_weights
        .insert("ctx.idle.cap".to_owned(), 4.0);
    let peer_det = DetSpec {
        key: "ctx.idle.peer",
        category: "pii",
        jurisdiction: "global",
        pattern: r"PEER[0-9]{2}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::CellValueOnly,
        scoring: peer_scoring,
    };
    let pack = build_pack(
        &sk,
        "ads.f1.idle",
        &[det, peer_det],
        &InMemoryDictionaryProvider::new(),
    );
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut scratch = DetectionScratch::new(&plan, min_budget).unwrap();

    // Scan 1 leaves idle ctx_lower_buf.capacity() == 2765 B (<= 4096 B with engine buffers).
    let large_ctx = format!("ctx_kw {} ID-1234", "a".repeat(2750));
    let first = scan_text(&plan, &mut scratch, &large_ctx, None).unwrap();
    assert_eq!(first.findings.len(), 1);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // Scan 2 has short context (30 B) and 3 matches; idle 2765 B capacity must be released
    // rather than causing ScratchLimitExceeded at charge_working_bytes(winners).
    let multi = scan_text(&plan, &mut scratch, "ctx_kw ID-1234 ID-5678 ID-9012", None).unwrap();
    assert_eq!(multi.findings.len(), 3);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // Re-seed idle 2765 B capacity, then run a 16-column empty record so charge_buffers
    // (field_ranges = 256 B) also releases idle ctx_lower_buf instead of overflowing 4096 B.
    let _ = scan_text(&plan, &mut scratch, &large_ctx, None).unwrap();
    let empty_fields: Vec<RecordField<'_>> = (0..16)
        .map(|_| RecordField {
            name: "empty",
            value: "",
        })
        .collect();
    let rec_out = scan_record(&plan, &mut scratch, &empty_fields, None).unwrap();
    assert_eq!(rec_out.findings.len(), 0);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

fn build_f2_peer_pack(seed: u8, peer_weight: f64, det_a_pattern: &str) -> Arc<Pack> {
    let sk = signing_key(seed);
    let mut peer_scoring = make_scoring(-3.0, 0.5, 1.0, 0, 0);
    peer_scoring
        .peer_detector_weights
        .insert("det.a".to_owned(), peer_weight);

    let det_a = DetSpec {
        key: "det.a",
        category: "pii",
        jurisdiction: "global",
        pattern: det_a_pattern,
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::Regex,
        scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
    };
    let det_b = DetSpec {
        key: "det.b",
        category: "pii",
        jurisdiction: "global",
        pattern: r"BB[0-9]{2}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::CellValueOnly,
        scoring: peer_scoring,
    };
    build_pack(
        &sk,
        "ads.f2.record",
        &[det_a, det_b],
        &InMemoryDictionaryProvider::new(),
    )
}

#[test]
fn f2_two_phase_record_scan_accounts_phase_bufs_in_collect_field() {
    let pack = build_f2_peer_pack(32, 4.0, r"AA[0-9]{2,1200}");
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();

    // Part A: In Phase 1 collect_field, normalized.len() (1202 B) + engine_live (~1088 B)
    // + field_ranges (140 * 16 = 2240 B) exceeds 4096 B, even though phase_candidates is 0 B.
    let mut fields_overflow: Vec<RecordField<'_>> = (0..140)
        .map(|_| RecordField {
            name: "empty",
            value: "",
        })
        .collect();
    let long_match = format!("AA{}", "1".repeat(1200));
    fields_overflow.push(RecordField {
        name: "late",
        value: &long_match,
    });

    let mut rust_scratch = rust.new_scratch(&rust_plan, min_budget).unwrap();
    let err = rust
        .scan_record(&rust_plan, &mut rust_scratch, &fields_overflow, None)
        .unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));

    // Also verify RefRecordDriver::collect_field bills field_ranges + phase_candidates together.
    let mut ref_overflow: Vec<RecordField<'_>> = (0..250)
        .map(|_| RecordField {
            name: "empty",
            value: "",
        })
        .collect();
    ref_overflow.push(RecordField {
        name: "late",
        value: "AA11 AA22",
    });
    let mut ref_scratch_ov = reference.new_scratch(&ref_plan, min_budget).unwrap();
    let ref_err = reference
        .scan_record(&ref_plan, &mut ref_scratch_ov, &ref_overflow, None)
        .unwrap_err();
    assert!(matches!(
        ref_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
    assert!(
        ref_scratch_ov.peak_bytes() > 250 * std::mem::size_of::<std::ops::Range<usize>>(),
        "RefRecordDriver::collect_field must bill field_ranges + phase_candidates before charge_buffers"
    );

    // Part B: Column 0 has 10 matches, followed by 70 empty columns.
    // Fits within 4096 B in both Phase 1 and Phase 2 for both RustEngine and ReferenceEngine,
    // and ReferenceEngine's peak_bytes() must account for phase_bufs (field_ranges + confirmed_pairs).
    let col0_val = "AA11 ".repeat(10);
    let mut fields_clear: Vec<RecordField<'_>> = Vec::with_capacity(71);
    fields_clear.push(RecordField {
        name: "col0",
        value: &col0_val,
    });
    for _ in 0..70 {
        fields_clear.push(RecordField {
            name: "empty",
            value: "",
        });
    }

    let mut rust_scratch_clear = rust.new_scratch(&rust_plan, min_budget).unwrap();
    let mut ref_scratch_clear = reference.new_scratch(&ref_plan, min_budget).unwrap();
    let rust_out = rust
        .scan_record(&rust_plan, &mut rust_scratch_clear, &fields_clear, None)
        .unwrap();
    let ref_out = reference
        .scan_record(&ref_plan, &mut ref_scratch_clear, &fields_clear, None)
        .unwrap();
    assert_eq!(rust_out, ref_out);
    assert_eq!(rust_out.findings.len(), 10);
    assert!(rust_scratch_clear.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
    assert!(ref_scratch_clear.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
    let expected_min_ref_peak = 71 * std::mem::size_of::<std::ops::Range<usize>>() + 10 * 8;
    assert!(
        ref_scratch_clear.peak_bytes() >= expected_min_ref_peak,
        "ref peak {} should include phase_bufs (>= {})",
        ref_scratch_clear.peak_bytes(),
        expected_min_ref_peak
    );
}

#[test]
fn f2_two_phase_record_scan_clears_column_buffers_between_fields() {
    let sk = signing_key(33);
    let mut neg_peer_scoring = make_scoring(0.0, 0.5, 2.0, 0, 0);
    neg_peer_scoring
        .peer_detector_weights
        .insert("det.b".to_owned(), -5.0);
    let neg_det_a = DetSpec {
        key: "det.a",
        category: "pii",
        jurisdiction: "global",
        pattern: r"AA[0-9]{2}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::Regex,
        scoring: neg_peer_scoring,
    };
    let strong_det_b = DetSpec {
        key: "det.b",
        category: "pii",
        jurisdiction: "global",
        pattern: r"BB[0-9]{2}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        recognizer: RecognizerSpec::CellValueOnly,
        scoring: make_scoring(0.0, 0.5, 2.0, 0, 0),
    };
    let neg_pack = build_pack(
        &sk,
        "ads.f2.neg",
        &[neg_det_a, strong_det_b],
        &InMemoryDictionaryProvider::new(),
    );
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let neg_rust_plan = rust
        .compile_pack(Arc::clone(&neg_pack), &BTreeSet::new())
        .unwrap();
    let neg_ref_plan = reference.compile_pack(neg_pack, &BTreeSet::new()).unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();

    // Negative peer boost suppresses det.a in Phase 2, isolating Phase 1 peak.
    // Col 0 confirms det.b; Col 1 has 17 det.a matches (accepted_spans = 272 B); Col 2..101 are empty.
    // With per-column clearing total is ~4032 B <= 4096 B; without clearing accepted_spans
    // would stay alive across Col 2..101 and push Phase 1 past 4096 B (~4304 B).
    let col1_val = "AA11 ".repeat(17);
    let mut fields_neg: Vec<RecordField<'_>> = Vec::with_capacity(102);
    fields_neg.push(RecordField {
        name: "col0",
        value: "BB11",
    });
    fields_neg.push(RecordField {
        name: "col1",
        value: &col1_val,
    });
    for _ in 0..100 {
        fields_neg.push(RecordField {
            name: "empty",
            value: "",
        });
    }
    let mut neg_rust_scratch = rust.new_scratch(&neg_rust_plan, min_budget).unwrap();
    let mut neg_ref_scratch = reference.new_scratch(&neg_ref_plan, min_budget).unwrap();
    let neg_rust_out = rust
        .scan_record(&neg_rust_plan, &mut neg_rust_scratch, &fields_neg, None)
        .unwrap();
    let neg_ref_out = reference
        .scan_record(&neg_ref_plan, &mut neg_ref_scratch, &fields_neg, None)
        .unwrap();
    assert_eq!(neg_rust_out, neg_ref_out);
    assert_eq!(neg_rust_out.findings.len(), 1);
    assert_eq!(neg_rust_out.findings[0].detector_key, "det.b");
    assert!(neg_rust_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
    assert!(neg_ref_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

fn assert_striped_matches_unstriped(
    rust_plan: &DetectionPlan,
    rust_scratch: &mut DetectionScratch,
    ref_plan: &ads_detect::ReferencePlan,
    ref_scratch: &mut ads_detect::ReferenceScratch,
    text: &str,
    expected: &ads_detect::ScanOutput,
) {
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    for stripe_size in [1usize, 3, 4, 7, 10, 15, 24] {
        let striped_rust = rust
            .scan_text_striped(rust_plan, rust_scratch, text, stripe_size, None)
            .unwrap();
        let striped_ref = reference
            .scan_text_striped(ref_plan, ref_scratch, text, stripe_size, None)
            .unwrap();
        assert_eq!(
            &striped_rust, expected,
            "rust striped mismatch text={text:?}, stripe={stripe_size}"
        );
        assert_eq!(
            &striped_ref, expected,
            "ref striped mismatch text={text:?}, stripe={stripe_size}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn context_window_edge_respects_real_word_boundaries_across_engines_and_stripes() {
    let sk = signing_key(41);
    let mut scoring = make_scoring(-3.0, 0.5, 0.0, 4, 4);
    scoring.context_weights.insert("pan".to_owned(), 3.0);
    scoring.context_weights.insert("inn".to_owned(), 3.0);
    scoring.high_recall_threshold = Some(0.01);

    let det = DetSpec {
        key: "ru.inn.ctx_edge",
        category: "pii",
        jurisdiction: "ru",
        pattern: r"\d{12}",
        boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
        normalizer: Normalizer::DigitsOnly,
        validators: inn12_validators(),
        recognizer: RecognizerSpec::Regex,
        scoring: scoring.clone(),
    };
    let pack = build_pack(
        &sk,
        "ads.ctx.edge",
        &[det],
        &InMemoryDictionaryProvider::new(),
    );

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    assert_eq!(
        ads_detect::scorer::compute_context_llr(&scoring, "compan 500100732259", 7, 19),
        0.0
    );
    assert_eq!(
        ads_detect::scorer::compute_context_llr(&scoring, "500100732259 inner", 0, 12),
        0.0
    );
    assert_eq!(
        ads_detect::scorer::compute_context_llr(&scoring, "pan 500100732259", 4, 16),
        3.0
    );
    assert_eq!(
        ads_detect::scorer::compute_context_llr(&scoring, "500100732259 inn", 0, 12),
        3.0
    );

    let expected_zero_conf = ads_detect::scorer::sigmoid(-3.0);
    for text in [
        "compan 500100732259",
        "500100732259 inner",
        "xxxx compan 500100732259",
        "500100732259 inner xxxx",
        "бpan 500100732259",
        "500100732259 innж",
        "🔒бpan 500100732259",
        "500100732259 innж🔒",
    ] {
        let balanced = rust
            .scan_text(&rust_plan, &mut rust_scratch, text, None)
            .unwrap();
        assert!(balanced.findings.is_empty(), "balanced text={text:?}");
        let hr_rust = rust
            .scan_text_with_profile(
                &rust_plan,
                &mut rust_scratch,
                text,
                ScanProfile::HighRecall,
                None,
            )
            .unwrap();
        let hr_ref = reference
            .scan_text_with_profile(
                &ref_plan,
                &mut ref_scratch,
                text,
                ScanProfile::HighRecall,
                None,
            )
            .unwrap();
        assert_eq!(hr_rust, hr_ref, "hr mismatch text={text:?}");
        assert_eq!(hr_rust.findings.len(), 1, "hr text={text:?}");
        assert_eq!(
            hr_rust.findings[0].confidence.to_bits(),
            expected_zero_conf.to_bits()
        );
        assert_striped_matches_unstriped(
            &rust_plan,
            &mut rust_scratch,
            &ref_plan,
            &mut ref_scratch,
            text,
            &balanced,
        );
    }

    let expected_pos_conf = ads_detect::scorer::sigmoid(0.0);
    for text in [
        "pan 500100732259",
        "500100732259 inn",
        "🔒pan 500100732259",
        "500100732259 inn🔒",
        "aaaa 🔒pan 500100732259",
        "500100732259 inn🔒 zzzz",
    ] {
        let balanced = rust
            .scan_text(&rust_plan, &mut rust_scratch, text, None)
            .unwrap();
        let balanced_ref = reference
            .scan_text(&ref_plan, &mut ref_scratch, text, None)
            .unwrap();
        assert_eq!(balanced, balanced_ref, "pos text={text:?}");
        assert_eq!(balanced.findings.len(), 1, "pos text={text:?}");
        assert_eq!(
            balanced.findings[0].confidence.to_bits(),
            expected_pos_conf.to_bits()
        );
        assert_striped_matches_unstriped(
            &rust_plan,
            &mut rust_scratch,
            &ref_plan,
            &mut ref_scratch,
            text,
            &balanced,
        );
    }
}

#[test]
fn scan_record_precomputed_field_weights_and_many_candidates_bitwise_match() {
    let sk = signing_key(42);
    let mut scoring = make_scoring(-2.5, 0.0001, -0.2, 0, 0);
    scoring.field_weights.insert("Inn".to_owned(), 4.5);
    scoring.field_token_weights.insert("Inn".to_owned(), 4.5);
    scoring.field_token_weights.insert("Order".to_owned(), 1.25);
    scoring
        .field_token_weights
        .insert("Timestamp".to_owned(), -6.0);
    scoring.full_cell_llr = 3.8;

    let det = DetSpec {
        key: "ru.inn.field_perf",
        category: "pii",
        jurisdiction: "ru",
        pattern: r"\d{12}",
        boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
        normalizer: Normalizer::DigitsOnly,
        validators: inn12_validators(),
        recognizer: RecognizerSpec::Regex,
        scoring: scoring.clone(),
    };
    let pack = build_pack(
        &sk,
        "ads.field.perf",
        &[det],
        &InMemoryDictionaryProvider::new(),
    );

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // 40 valid INNs in a single cell -> tests per-column normalization across many candidates
    let many_inns = vec!["500100732259"; 40].join(" ");
    let fields = [
        RecordField {
            name: "INN",
            value: &many_inns,
        },
        RecordField {
            name: "Order_Timestamp",
            value: &many_inns,
        },
        RecordField {
            name: "inn",
            value: "500100732259",
        },
    ];

    let out_rust = rust
        .scan_record(&rust_plan, &mut rust_scratch, &fields, None)
        .unwrap();
    let out_ref = reference
        .scan_record(&ref_plan, &mut ref_scratch, &fields, None)
        .unwrap();
    assert_eq!(out_rust, out_ref);
    assert_eq!(out_rust.findings.len(), 81);

    let expected_inn_multi = ads_detect::scorer::sigmoid(
        -2.5 - 0.2 + ads_detect::scorer::compute_field_llr(&scoring, Some("INN")),
    );
    let expected_order_ts = ads_detect::scorer::sigmoid(
        -2.5 - 0.2 + ads_detect::scorer::compute_field_llr(&scoring, Some("Order_Timestamp")),
    );
    let expected_inn_full = ads_detect::scorer::sigmoid(
        -2.5 - 0.2 + ads_detect::scorer::compute_field_llr(&scoring, Some("inn")) + 3.8,
    );

    for f in &out_rust.findings {
        let expected = match f.field_index {
            Some(0) => expected_inn_multi,
            Some(1) => expected_order_ts,
            Some(2) => expected_inn_full,
            other => panic!("unexpected field_index {other:?}"),
        };
        assert_eq!(
            f.confidence.to_bits(),
            expected.to_bits(),
            "field_index={:?}",
            f.field_index
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn parity_unicode_spaces_literal_set_hyphenated_sequences_dmy_text_ru_and_kelvin() {
    use ads_pack::{TokenAlphabet, TokenRule, TokenSequenceTemplate};
    use ads_validate::{DateOrder, TokenMatchMode};

    let sk = signing_key(42);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("agencies", BinTable::from_entries(["ФСБ России"]));
    dicts.insert_fst_set(
        "ru_first",
        FstSet::from_entries(["иван", "сергей", "никита"]),
    );
    dicts.insert_fst_set(
        "ru_last",
        FstSet::from_entries(["иванов", "орлов", "денисов"]),
    );
    dicts.insert_fst_set("us_first", FstSet::from_entries(["bryan", "john", "grant"]));
    dicts.insert_fst_set(
        "us_last",
        FstSet::from_entries(["brown", "smith", "jones", "grant"]),
    );
    let mut bip_words: Vec<String> = Vec::with_capacity(2048);
    bip_words.push(String::from("abandon"));
    bip_words.push(String::from("ability"));
    bip_words.push(String::from("able"));
    bip_words.push(String::from("about"));
    for i in 4..2048 {
        bip_words.push(format!("w{i:04}"));
    }
    dicts.insert_bin_table("bip39_en", BinTable::from_entries(bip_words));
    dicts.insert_fst_set("bip39_fst", FstSet::from_entries(["abandon", "about"]));

    let specs = [
        DetSpec {
            key: "ru.security_affiliation",
            category: "pii",
            jurisdiction: "ru",
            pattern: "[\\p{Cyrillic} \t\u{00A0}\u{202F}\n]{3,64}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::UnicodeLowerCollapseWs,
            validators: vec![],
            recognizer: RecognizerSpec::LiteralSet {
                dict_ref: String::from("agencies"),
                case_insensitive: false,
                word_stem_ru: false,
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "ru.full_name",
            category: "pii",
            jurisdiction: "ru",
            pattern: "[\\p{Cyrillic}.-]{2,40}(?:[ \t\r\n\u{00A0}\u{202F}]{0,16}[\\p{Cyrillic}.-]{2,40}){1,2}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::UnicodeLowerCollapseWs,
            validators: vec![],
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::CyrillicTitle,
                word_counts: vec![2, 3],
                min_word_len: 2,
                max_word_len: 32,
                token_rules: vec![
                    TokenRule::Dict {
                        dict_ref: String::from("ru_last"),
                    },
                    TokenRule::Dict {
                        dict_ref: String::from("ru_first"),
                    },
                ],
                stop_dict_ref: None,
                allow_all_caps: true,
                allow_initials: true,
                allow_hyphenated: true,
                max_hyphen_parts: 3,
                sequences: vec![
                    TokenSequenceTemplate {
                        rules: vec![0, 1],
                        allow_initials_mask: 0b10,
                        comma_after_index: None,
                    },
                    TokenSequenceTemplate {
                        rules: vec![1, 0],
                        allow_initials_mask: 0b01,
                        comma_after_index: None,
                    },
                    TokenSequenceTemplate {
                        rules: vec![1, 1, 0],
                        allow_initials_mask: 0b011,
                        comma_after_index: None,
                    },
                ],
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "us.full_name",
            category: "pii",
            jurisdiction: "us",
            pattern: "[A-Za-z.,-]{2,32}(?:,[ \t\r\n\u{00A0}\u{202F}]{1,16}|[ \t\r\n\u{00A0}\u{202F}]{1,16})[A-Za-z.-]{2,32}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::UnicodeLowerCollapseWs,
            validators: vec![ValidatorSpec::AnyOf {
                validators: vec![
                    ValidatorSpec::TokenSetCheck {
                        dict_ref: String::from("us_last"),
                        match_mode: TokenMatchMode::All,
                        token_indices: vec![1],
                        case_fold: true,
                        strip_punctuation: false,
                        split_hyphenated: true,
                        require_comma_after: None,
                    },
                    ValidatorSpec::AllOf {
                        validators: vec![
                            ValidatorSpec::TokenSetCheck {
                                dict_ref: String::from("us_last"),
                                match_mode: TokenMatchMode::All,
                                token_indices: vec![0],
                                case_fold: true,
                                strip_punctuation: true,
                                split_hyphenated: true,
                                require_comma_after: Some(0),
                            },
                            ValidatorSpec::TokenSetCheck {
                                dict_ref: String::from("us_first"),
                                match_mode: TokenMatchMode::All,
                                token_indices: vec![1],
                                case_fold: true,
                                strip_punctuation: false,
                                split_hyphenated: true,
                                require_comma_after: None,
                            },
                        ],
                    },
                ],
            }],
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::LatinTitle,
                word_counts: vec![2],
                min_word_len: 2,
                max_word_len: 32,
                token_rules: vec![
                    TokenRule::Dict {
                        dict_ref: String::from("us_first"),
                    },
                    TokenRule::Dict {
                        dict_ref: String::from("us_last"),
                    },
                ],
                stop_dict_ref: None,
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: true,
                max_hyphen_parts: 3,
                sequences: vec![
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
                ],
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "ru.birth_date",
            category: "pii",
            jurisdiction: "ru",
            pattern: "\\d{1,2}[ \t\u{00A0}\u{202F}]{1,4}\\p{Cyrillic}{3,16}[ \t\u{00A0}\u{202F}]{1,4}\\d{4}(?:[ \t\u{00A0}\u{202F}]{1,4}(?:г\\.|г|года))?",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::TrimWhitespace,
            validators: vec![ValidatorSpec::CalendarDateRange {
                selector: ads_validate::SpanSelector::Full,
                format: DateOrder::DmyTextRu,
                min_year: 1900,
                max_year: 2030,
                negate: false,
            }],
            recognizer: RecognizerSpec::Regex,
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "crypto.bip39_seed",
            category: "crypto",
            jurisdiction: "global",
            pattern: "[a-z]{2,12}(?:[ \t\r\n\u{00A0}\u{202F}]{1,16}[a-z]{2,12}){11}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::TrimWhitespace,
            validators: vec![ValidatorSpec::Bip39Checksum {
                dict_ref: String::from("bip39_en"),
            }],
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::AsciiLower,
                word_counts: vec![12],
                min_word_len: 2,
                max_word_len: 12,
                token_rules: vec![TokenRule::Dict {
                    dict_ref: String::from("bip39_fst"),
                }],
                stop_dict_ref: None,
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: false,
                max_hyphen_parts: 3,
                sequences: Vec::new(),
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "auth.pair",
            category: "secret",
            jurisdiction: "global",
            pattern: r"[A-Za-z0-9!]{6,16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::DelimitedPair {
                left_pattern: r"[a-z]{1,32}@[a-z]{1,32}\.[a-z]{1,8}".to_owned(),
                left_boundary: BoundarySpec::WordUnicode,
                delimiters: vec![String::from(":")],
                max_gap_bytes: 2,
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "secret.kv",
            category: "secret",
            jurisdiction: "global",
            pattern: r"[A-Za-z0-9!]{6,16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::KeyValueAssign {
                keys: vec![String::from("token")],
                operators: vec![String::from("=")],
                allow_quoted: false,
                max_gap_bytes: 2,
                also_cell_only: false,
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
        DetSpec {
            key: "secret.ascii_key",
            category: "secret",
            jurisdiction: "global",
            pattern: r"(?i:key)_[0-9]{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::Regex,
            scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
        },
    ];

    let pack = build_pack(&sk, "ads.m25f.parity", &specs, &dicts);
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_pack(pack, &BTreeSet::new())
        .unwrap();
    let mut rust_scratch = DetectionScratch::new(&rust_plan, ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    let bip = "abandon\u{00A0}abandon\u{202F}abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let text = format!(
        "И.\u{202F}И.\u{00A0}Иванов; В.Ю. Орлов-Денисов; ФСБ\u{00A0}России; Brown, Bryan; Smith, John; John Smith-Jones; Grant Permission; John-Server Smith; 21 августа 1959 г.; 29 февраля 2024; 30 февраля 1990; 29 февраля 2023; {bip}; user@mail.ru\u{00A0}:\u{202F}Passw0rd1; token\u{202F}=\u{00A0}Secr3t22; \u{212A}ey_1234; KEY_1234"
    );

    let full_rust = scan_text(&rust_plan, &mut rust_scratch, &text, None).unwrap();
    let full_ref = ReferenceEngine::new()
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    assert_eq!(full_rust, full_ref);

    for stripe_size in [64usize, 73, 128, 256, 65_536] {
        let striped_rust =
            scan_text_striped(&rust_plan, &mut rust_scratch, &text, stripe_size, None).unwrap();
        let striped_ref = ReferenceEngine::new()
            .scan_text_striped(&ref_plan, &mut ref_scratch, &text, stripe_size, None)
            .unwrap();
        assert_eq!(striped_rust, full_rust, "stripe_size={stripe_size}");
        assert_eq!(striped_ref, full_ref, "stripe_size={stripe_size}");
    }

    let matched: Vec<(&str, &str)> = full_rust
        .findings
        .iter()
        .map(|f| (f.detector_key.as_str(), &text[f.start..f.end]))
        .collect();

    assert!(matched.contains(&("ru.full_name", "И.\u{202F}И.\u{00A0}Иванов")));
    assert!(matched.contains(&("ru.full_name", "В.Ю. Орлов-Денисов")));
    assert!(matched.contains(&("ru.security_affiliation", "ФСБ\u{00A0}России")));
    assert!(matched.contains(&("us.full_name", "Brown, Bryan")));
    assert!(matched.contains(&("us.full_name", "Smith, John")));
    assert!(matched.contains(&("us.full_name", "John Smith-Jones")));
    assert!(matched.contains(&("ru.birth_date", "21 августа 1959 г.")));
    assert!(matched.contains(&("ru.birth_date", "29 февраля 2024")));
    assert!(matched.contains(&("crypto.bip39_seed", bip)));
    assert!(matched.contains(&("auth.pair", "Passw0rd1")));
    assert!(matched.contains(&("secret.kv", "Secr3t22")));
    assert!(matched.contains(&("secret.ascii_key", "KEY_1234")));

    // Rejections
    assert!(!matched.iter().any(|(_, s)| *s == "Grant Permission"));
    assert!(!matched.iter().any(|(_, s)| s.contains("John-Server")));
    assert!(!matched.iter().any(|(_, s)| *s == "30 февраля 1990"));
    assert!(!matched.iter().any(|(_, s)| *s == "29 февраля 2023"));
    assert!(!matched.iter().any(|(_, s)| *s == "\u{212A}ey_1234"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn parity_long_hyphenated_tokens_over_2048_bytes_dict_stop_and_suffix() {
    use ads_pack::{TokenAlphabet, TokenRule};

    let part = format!("A{}", "a".repeat(240));
    let long_match = format!("{}-{part}", [part.as_str(); 8].join("-"));
    let mut long_suffix_parts = vec![part.as_str(); 8];
    let tail_zz = format!("A{}zz", "a".repeat(238));
    long_suffix_parts.push(tail_zz.as_str());
    let long_suffix = long_suffix_parts.join("-");
    let long_stop = format!("{}-B{}zz", [part.as_str(); 8].join("-"), "b".repeat(238));
    // Token whose prefix before byte 2048 ends in `part-A...zz`, but actual end is `part-A...xx`.
    let mut long_false_suffix_parts = vec![part.as_str(); 8];
    let false_p8 = format!("A{}zz", "a".repeat(110));
    long_false_suffix_parts[7] = false_p8.as_str();
    let tail_xx = format!("A{}xx", "a".repeat(238));
    long_false_suffix_parts.push(tail_xx.as_str());
    let long_false_suffix = long_false_suffix_parts.join("-");
    // Two-part suffix so no single hyphen part can satisfy SuffixAny; only the full >2048 B token end matches.
    let two_part_suffix = format!("{part}-{tail_zz}").to_lowercase();
    assert!(long_match.len() > 2048);
    assert!(long_suffix.len() > 2048);
    assert!(long_stop.len() > 2048);
    assert!(long_false_suffix.len() > 2048);

    let sk = signing_key(43);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set(
        "long_dict",
        FstSet::from_entries([long_match.to_lowercase()]),
    );
    dicts.insert_fst_set(
        "long_stop",
        FstSet::from_entries([long_stop.to_lowercase()]),
    );

    let specs = [
        DetSpec {
            key: "tok.long_dict",
            category: "pii",
            jurisdiction: "global",
            pattern: r"[A-Za-z-]{2,2500} [A-Za-z]{2,16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::LatinTitle,
                word_counts: vec![2],
                min_word_len: 2,
                max_word_len: 255,
                token_rules: vec![
                    TokenRule::Dict {
                        dict_ref: String::from("long_dict"),
                    },
                    TokenRule::AnyWord,
                ],
                stop_dict_ref: Some(String::from("long_stop")),
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: true,
                max_hyphen_parts: 10,
                sequences: Vec::new(),
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 0, 0),
        },
        DetSpec {
            key: "tok.long_suffix",
            category: "pii",
            jurisdiction: "global",
            pattern: r"[A-Za-z-]{2,2500} [A-Za-z]{2,16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: vec![],
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::LatinTitle,
                word_counts: vec![2],
                min_word_len: 2,
                max_word_len: 255,
                token_rules: vec![
                    TokenRule::SuffixAny {
                        suffixes: vec![two_part_suffix],
                    },
                    TokenRule::AnyWord,
                ],
                stop_dict_ref: Some(String::from("long_stop")),
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: true,
                max_hyphen_parts: 10,
                sequences: Vec::new(),
            },
            scoring: make_scoring(-1.0, 0.5, 2.0, 0, 0),
        },
    ];

    let pack = build_pack(&sk, "ads.long_hyphen", &specs, &dicts);
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_pack(pack, &BTreeSet::new())
        .unwrap();
    let mut rust_scratch = DetectionScratch::new(&rust_plan, ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    let text = format!(
        "{long_match} Name; {long_suffix} Name; {long_stop} Name; {long_false_suffix} Name"
    );
    let out_rust = scan_text(&rust_plan, &mut rust_scratch, &text, None).unwrap();
    let out_ref = ReferenceEngine::new()
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    assert_eq!(out_rust, out_ref);
    assert!(
        out_rust
            .findings
            .iter()
            .any(|f| f.detector_key == "tok.long_dict"
                && text[f.start..f.end] == format!("{long_match} Name"))
    );
    assert!(
        out_rust
            .findings
            .iter()
            .any(|f| f.detector_key == "tok.long_suffix"
                && text[f.start..f.end] == format!("{long_suffix} Name"))
    );
    assert!(
        !out_rust
            .findings
            .iter()
            .any(|f| text[f.start..f.end] == format!("{long_stop} Name"))
    );
    assert!(
        !out_rust
            .findings
            .iter()
            .any(|f| text[f.start..f.end] == format!("{long_false_suffix} Name"))
    );
}

#[test]
fn exact_literal_set_fast_path_and_ws_folding_parity_with_reference_and_striped() {
    let sk = signing_key(91);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table(
        "agencies",
        BinTable::from_entries(["ФСБ России", "Alpha Beta", "Alpha Beta Gamma"]),
    );

    let specs = [DetSpec {
        key: "ru.exact_ls",
        category: "pii",
        jurisdiction: "ru",
        pattern: "[\\p{Cyrillic}A-Za-z \t\u{00A0}\u{202F}\n]{3,64}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        normalizer: Normalizer::UnicodeLowerCollapseWs,
        validators: vec![],
        recognizer: RecognizerSpec::LiteralSet {
            dict_ref: String::from("agencies"),
            case_insensitive: false,
            word_stem_ru: false,
        },
        scoring: make_scoring(-1.0, 0.5, 2.0, 16, 16),
    }];

    let pack = build_pack(&sk, "ads.f4.exact_ls", &specs, &dicts);
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_pack(pack, &BTreeSet::new())
        .unwrap();
    let mut rust_scratch = DetectionScratch::new(&rust_plan, ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // 1. Clean ASCII/UTF-8 text without collapsible whitespace (exercises zero-copy fast path)
    let clean_text =
        "Сотрудник ФСБ России и Alpha Beta Gamma — без табов и двойных пробелов; фсб россии мимо.";
    let clean_rust = scan_text(&rust_plan, &mut rust_scratch, clean_text, None).unwrap();
    let clean_ref = ReferenceEngine::new()
        .scan_text(&ref_plan, &mut ref_scratch, clean_text, None)
        .unwrap();
    assert_eq!(clean_rust, clean_ref);
    assert_eq!(
        clean_rust
            .findings
            .iter()
            .map(|f| &clean_text[f.start..f.end])
            .collect::<Vec<_>>(),
        vec!["ФСБ России", "Alpha Beta Gamma"]
    );
    for stripe_size in [32usize, 64, 73, 128] {
        let striped =
            scan_text_striped(&rust_plan, &mut rust_scratch, clean_text, stripe_size, None)
                .unwrap();
        assert_eq!(striped, clean_rust, "clean stripe_size={stripe_size}");
    }

    // 2. Text with \t, \n, double spaces '  ', \u{00A0}, and \u{202F} (exercises folding fallback)
    let ws_text = "Сотрудник ФСБ\u{00A0}России, потом ФСБ\tРоссии, ФСБ\nРоссии, Alpha  Beta, и Alpha\u{202F}\n\tBeta\u{00A0}Gamma.";
    let ws_rust = scan_text(&rust_plan, &mut rust_scratch, ws_text, None).unwrap();
    let ws_ref = ReferenceEngine::new()
        .scan_text(&ref_plan, &mut ref_scratch, ws_text, None)
        .unwrap();
    assert_eq!(ws_rust, ws_ref);
    assert_eq!(
        ws_rust
            .findings
            .iter()
            .map(|f| &ws_text[f.start..f.end])
            .collect::<Vec<_>>(),
        vec![
            "ФСБ\u{00A0}России",
            "ФСБ\tРоссии",
            "ФСБ\nРоссии",
            "Alpha  Beta",
            "Alpha\u{202F}\n\tBeta\u{00A0}Gamma",
        ]
    );
    for stripe_size in [32usize, 64, 73, 128] {
        let striped =
            scan_text_striped(&rust_plan, &mut rust_scratch, ws_text, stripe_size, None).unwrap();
        assert_eq!(striped, ws_rust, "ws stripe_size={stripe_size}");
    }
}

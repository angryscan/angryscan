use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, CalibrationCandidate, CandidateScanOutput, CustomValidator, DetectError,
    DetectionPlan, Engine, PlanOptions, RecordField, ReferenceEngine, ScanProfile, ScratchBudget,
    USER_RULE_RAW_LOGIT, UserRegexRule, UserSigBoundary, UserSignature, scan_record,
    scan_record_with_candidates, scan_text, scan_text_with_candidates,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{ADSPACK_MAGIC, Pack, RecognizerSpec, ScoringConfig, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{FindingFlags, Normalizer, Severity};
use ads_validate::{
    InMemoryDictionaryProvider, ValidatorSpec, ValidatorStrength, Verdict, WeightedCharMap,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct DetSpec<'a> {
    key: &'a str,
    pattern: &'a str,
    boundary: BoundaryRule,
    normalizer: Normalizer,
    validators: Vec<ValidatorSpec>,
    scoring: ScoringConfig,
}

fn make_scoring(
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    field_weights: BTreeMap<String, f64>,
    peer_detector_weights: BTreeMap<String, f64>,
) -> ScoringConfig {
    ScoringConfig {
        prior,
        report_threshold,
        pattern_llr,
        field_weights,
        context_weights: BTreeMap::new(),
        left_ctx: 16,
        right_ctx: 16,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights,
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    }
}

fn build_test_pack(sk: &SigningKey, pack_id: &str, specs: &[DetSpec<'_>]) -> Arc<Pack> {
    let dicts = ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap();
    let locales = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let mask = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::KeepLast,
        keep_first: 0,
        keep_last: 4,
        mask_char: '*',
    })
    .unwrap();

    let det_values: Vec<ciborium::Value> = specs
        .iter()
        .map(|s| {
            let boundary = ciborium::Value::serialized(&s.boundary).unwrap();
            let validators = ciborium::Value::serialized(&s.validators).unwrap();
            let recognizer = ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap();
            let scoring = ciborium::Value::serialized(&s.scoring).unwrap();
            cbor!({
                "key" => s.key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => s.pattern,
                "capabilities_required" => [],
                "boundary" => boundary,
                "normalizer" => format!("{:?}", s.normalizer),
                "normalizer_version" => 1u64,
                "validators" => validators,
                "recognizer" => recognizer,
                "scoring" => scoring,
                "mask_default" => mask.clone()
            })
            .unwrap()
        })
        .collect();

    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => det_values,
        "dictionaries" => dicts,
        "locales" => locales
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

    let trust = ads_pack::TrustStore::new(false, &[*vk.as_bytes()]).unwrap();
    Arc::new(Pack::from_bytes(&container, &trust, &ads_pack::PackLoadLimits::default()).unwrap())
}

fn inn_validators() -> Vec<ValidatorSpec> {
    vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0],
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
            weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0],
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

fn snils_validators() -> Vec<ValidatorSpec> {
    vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
            modulus: 101,
            secondary_mod: Some(100),
            check_digit_index: 9,
            check_len: 2,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ]
}

struct MockCustomValidator;

impl CustomValidator for MockCustomValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        for (cand, out) in candidates.iter().zip(out_verdicts.iter_mut()) {
            *out = match *cand {
                b"CUST-PASS01" => Verdict::Pass,
                b"CUST-UNKN01" => Verdict::Unknown,
                _ => Verdict::Fail,
            };
        }
    }
}

fn sigmoid_ref(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn calibration_text_subthreshold_validation_arbitration_user_rules_and_parity() {
    let sk = signing_key(51);
    let specs = [
        DetSpec {
            key: "custom.sub",
            pattern: r"CUST-[A-Z0-9]{6}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: vec![ValidatorSpec::CustomValidator {
                plugin_id: String::from("test.plugin"),
            }],
            // logit_base = -2.0 + 0.5 = -1.5 -> sigmoid(-1.5) ~= 0.182 < 0.70
            scoring: make_scoring(-2.0, 0.70, 0.5, BTreeMap::new(), BTreeMap::new()),
        },
        DetSpec {
            key: "ru.inn.12",
            pattern: r"\d{12}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: inn_validators(),
            // logit_base = -1.2 + 0.2 = -1.0 -> sigmoid(-1.0) ~= 0.2689 < 0.70
            scoring: make_scoring(-1.2, 0.70, 0.2, BTreeMap::new(), BTreeMap::new()),
        },
        DetSpec {
            key: "test.token_inner",
            pattern: r"AB-[0-9]{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::None),
            normalizer: Normalizer::Raw,
            validators: vec![],
            // logit_base = 1.0 -> passes threshold, loses arbitration to test.token_outer (longer span)
            scoring: make_scoring(0.0, 0.50, 1.0, BTreeMap::new(), BTreeMap::new()),
        },
        DetSpec {
            key: "test.token_outer",
            pattern: r"WRAP-AB-[0-9]{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: vec![],
            // logit_base = 2.0 -> passes threshold, wins arbitration
            scoring: make_scoring(0.0, 0.50, 2.0, BTreeMap::new(), BTreeMap::new()),
        },
    ];
    let pack = build_test_pack(&sk, "ads.calib.text", &specs);
    let options = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.sig"),
            literal: String::from("MY_SECRET_SIG"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
        user_regexes: vec![UserRegexRule {
            key: String::from("user.regex"),
            pattern: r"URX-[0-9]{4}".to_owned(),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
        ..PlanOptions::default()
    };

    let rust_plan = DetectionPlan::from_sources_with_options(
        [(ads_pack::PackSourceKind::Builtin, Arc::clone(&pack))],
        &BTreeSet::new(),
        &options,
    )
    .unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_sources_with_options(
            &[(ads_pack::PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &options,
        )
        .unwrap();
    let mut rust_scratch = rust_plan.new_scratch(ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // Contains:
    // - valid subthreshold INN 500100732259
    // - invalid checksum INN 500100732250 (must be filtered out)
    // - custom pass CUST-PASS01 (subthreshold, valid)
    // - custom unknown CUST-UNKN01 (subthreshold, fail-open with UNVERIFIED_PLUGIN_ERROR)
    // - custom fail CUST-FAIL01 (must be filtered out)
    // - overlapping WRAP-AB-1234 (outer wins, inner loses arbitration)
    // - MY_SECRET_SIG and URX-9876 (user rules with raw_logit == 20.0)
    let text = "500100732259 500100732250 CUST-PASS01 CUST-UNKN01 CUST-FAIL01 WRAP-AB-1234 MY_SECRET_SIG URX-9876";
    let validator = MockCustomValidator;

    let normal_rust = scan_text(&rust_plan, &mut rust_scratch, text, Some(&validator)).unwrap();
    let diag_rust: CandidateScanOutput = scan_text_with_candidates(
        &rust_plan,
        &mut rust_scratch,
        text,
        ScanProfile::Balanced,
        Some(&validator),
    )
    .unwrap();
    let diag_ref: CandidateScanOutput = ReferenceEngine::new()
        .scan_text_with_candidates(
            &ref_plan,
            &mut ref_scratch,
            text,
            ScanProfile::Balanced,
            Some(&validator),
        )
        .unwrap();

    assert_eq!(diag_rust, diag_ref);
    assert_eq!(diag_rust.findings, normal_rust.findings);

    let keys_and_spans: Vec<(&str, &str, bool, bool)> = diag_rust
        .candidates
        .iter()
        .map(|c| {
            (
                rust_plan.detector_key(c.detector_id).unwrap(),
                &text[c.start..c.end],
                c.passed_threshold,
                c.survived_arbitration,
            )
        })
        .collect();

    // Invalid INN and CUST-FAIL01 must NOT appear.
    assert!(
        !keys_and_spans
            .iter()
            .any(|(_, s, _, _)| *s == "500100732250")
    );
    assert!(
        !keys_and_spans
            .iter()
            .any(|(_, s, _, _)| *s == "CUST-FAIL01")
    );

    // Valid sub-threshold INN must appear with exact logit -1.0.
    let inn_cand = diag_rust
        .candidates
        .iter()
        .find(|c| rust_plan.detector_key(c.detector_id) == Some("ru.inn.12"))
        .expect("subthreshold valid INN");
    assert_eq!(&text[inn_cand.start..inn_cand.end], "500100732259");
    assert!((inn_cand.raw_logit - (-1.0)).abs() < 1e-12);
    assert_eq!(
        inn_cand.confidence_bp,
        ((sigmoid_ref(-1.0) * 10_000.0).round() as u16)
    );
    assert!(!inn_cand.passed_threshold);
    assert!(!inn_cand.survived_arbitration);
    assert_eq!(
        inn_cand.validator_strength,
        ValidatorStrength::ChecksumOrCrypto
    );

    // Custom pass & unknown sub-threshold candidates
    let cust_pass = diag_rust
        .candidates
        .iter()
        .find(|c| &text[c.start..c.end] == "CUST-PASS01")
        .expect("CUST-PASS01");
    assert!((cust_pass.raw_logit - (-1.5)).abs() < 1e-12);
    assert!(!cust_pass.passed_threshold);
    assert!(!cust_pass.survived_arbitration);
    assert_eq!(cust_pass.flags, FindingFlags::EMPTY);
    assert_eq!(
        cust_pass.validator_strength,
        ValidatorStrength::ChecksumOrCrypto
    );

    let cust_unkn = diag_rust
        .candidates
        .iter()
        .find(|c| &text[c.start..c.end] == "CUST-UNKN01")
        .expect("CUST-UNKN01");
    assert!(!cust_unkn.passed_threshold);
    assert!(!cust_unkn.survived_arbitration);
    assert!(
        cust_unkn
            .flags
            .contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR)
    );

    // Arbitration loser & winner
    let inner = diag_rust
        .candidates
        .iter()
        .find(|c| rust_plan.detector_key(c.detector_id) == Some("test.token_inner"))
        .expect("inner");
    assert!(inner.passed_threshold);
    assert!(!inner.survived_arbitration);

    let outer = diag_rust
        .candidates
        .iter()
        .find(|c| rust_plan.detector_key(c.detector_id) == Some("test.token_outer"))
        .expect("outer");
    assert!(outer.passed_threshold);
    assert!(outer.survived_arbitration);

    // UserSignature & UserRegex have finite raw_logit == 20.0
    for key in ["user.sig", "user.regex"] {
        let uc: &CalibrationCandidate = diag_rust
            .candidates
            .iter()
            .find(|c| rust_plan.detector_key(c.detector_id) == Some(key))
            .expect(key);
        assert!(uc.raw_logit.is_finite());
        assert_eq!(uc.raw_logit, USER_RULE_RAW_LOGIT);
        assert_eq!(uc.confidence_bp, 10_000);
        assert!(uc.passed_threshold);
        assert!(uc.survived_arbitration);
    }

    assert_eq!(
        diag_rust
            .candidates
            .iter()
            .filter(|c| c.survived_arbitration)
            .count(),
        diag_rust.findings.len()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn calibration_record_confirmed1_isolation_and_phase2_logit_parity() {
    let sk = signing_key(52);
    // ru.snils has NO peer weights, prior=-2.0, pattern_llr=0.5 -> logit_base = -1.5 (sub-threshold in notes)
    // peer.boosted_by_snils has peer_detector_weights: { ru.snils: 5.0 }, prior=-2.0, pattern_llr=0.5
    //   -> if ru.snils polluted Confirmed_1, peer.boosted_by_snils would reach +3.5 (above threshold)!
    //   -> because ru.snils MUST NOT enter Confirmed_1, peer.boosted_by_snils stays at -1.5!
    // ru.inn.12 in "inn" field gets field_weight +4.0 -> passes Phase 1 and enters Confirmed_1!
    // peer.boosted_by_inn has peer_detector_weights: { ru.inn.12: 2.0 }, prior=-2.5, pattern_llr=0.5
    //   -> logit_base = -2.0, Phase 2 logit = 0.0 -> sigmoid(0.0) = 0.50 < 0.70 (still sub-threshold, raw_logit == 0.0)
    let mut inn_fields = BTreeMap::new();
    inn_fields.insert(String::from("inn"), 4.0);
    let mut snils_peers = BTreeMap::new();
    snils_peers.insert(String::from("ru.snils"), 5.0);
    let mut inn_peers = BTreeMap::new();
    inn_peers.insert(String::from("ru.inn.12"), 2.0);

    let specs = [
        DetSpec {
            key: "ru.snils",
            pattern: r"\d{3}-\d{3}-\d{3} \d{2}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: snils_validators(),
            scoring: make_scoring(-2.0, 0.70, 0.5, BTreeMap::new(), BTreeMap::new()),
        },
        DetSpec {
            key: "peer.boosted_by_snils",
            pattern: r"SNILSPEER-[0-9]{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: vec![],
            scoring: make_scoring(-2.0, 0.70, 0.5, BTreeMap::new(), snils_peers),
        },
        DetSpec {
            key: "ru.inn.12",
            pattern: r"\d{12}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: inn_validators(),
            scoring: make_scoring(-2.0, 0.70, 0.5, inn_fields, BTreeMap::new()),
        },
        DetSpec {
            key: "peer.boosted_by_inn",
            pattern: r"INNPEER-[0-9]{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: vec![],
            scoring: make_scoring(-2.5, 0.70, 0.5, BTreeMap::new(), inn_peers),
        },
    ];
    let pack = build_test_pack(&sk, "ads.calib.rec", &specs);
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_pack(pack, &BTreeSet::new())
        .unwrap();
    let mut rust_scratch = rust_plan.new_scratch(ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // Valid SNILS: 112-233-445 95; invalid SNILS: 112-233-445 00
    let fields = [
        RecordField {
            name: "notes",
            value: "112-233-445 95 and 112-233-445 00",
        },
        RecordField {
            name: "col1",
            value: "SNILSPEER-1234",
        },
        RecordField {
            name: "inn",
            value: "500100732259",
        },
        RecordField {
            name: "col3",
            value: "INNPEER-5678",
        },
    ];

    let normal_rust = scan_record(&rust_plan, &mut rust_scratch, &fields, None).unwrap();
    let diag_rust = scan_record_with_candidates(
        &rust_plan,
        &mut rust_scratch,
        &fields,
        ScanProfile::Balanced,
        None,
    )
    .unwrap();
    let diag_ref = ReferenceEngine::new()
        .scan_record_with_candidates(
            &ref_plan,
            &mut ref_scratch,
            &fields,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();

    assert_eq!(diag_rust, diag_ref);
    assert_eq!(diag_rust.findings, normal_rust.findings);

    // Only ru.inn.12 in field 2 passes threshold.
    assert_eq!(diag_rust.findings.len(), 1);
    assert_eq!(diag_rust.findings[0].detector_key, "ru.inn.12");
    assert_eq!(diag_rust.findings[0].field_index, Some(2));

    // Invalid SNILS must NOT be in candidates.
    assert!(!diag_rust.candidates.iter().any(|c| {
        c.field_index == Some(0) && &fields[0].value[c.start..c.end] == "112-233-445 00"
    }));

    // Valid sub-threshold SNILS in field 0: raw_logit == -1.5, passed_threshold == false.
    let snils = diag_rust
        .candidates
        .iter()
        .find(|c| rust_plan.detector_key(c.detector_id) == Some("ru.snils"))
        .expect("valid subthreshold SNILS");
    assert_eq!(snils.field_index, Some(0));
    assert!((snils.raw_logit - (-1.5)).abs() < 1e-12);
    assert!(!snils.passed_threshold);
    assert!(!snils.survived_arbitration);

    // peer.boosted_by_snils in field 1 MUST NOT receive boost from sub-threshold SNILS!
    let snils_peer = diag_rust
        .candidates
        .iter()
        .find(|c| rust_plan.detector_key(c.detector_id) == Some("peer.boosted_by_snils"))
        .expect("peer.boosted_by_snils");
    assert_eq!(snils_peer.field_index, Some(1));
    assert!((snils_peer.raw_logit - (-1.5)).abs() < 1e-12);
    assert!(!snils_peer.passed_threshold);

    // peer.boosted_by_inn in field 3 DOES receive +2.0 boost from confirmed ru.inn.12 in field 2 -> raw_logit == 0.0!
    let inn_peer = diag_rust
        .candidates
        .iter()
        .find(|c| rust_plan.detector_key(c.detector_id) == Some("peer.boosted_by_inn"))
        .expect("peer.boosted_by_inn");
    assert_eq!(inn_peer.field_index, Some(3));
    assert!((inn_peer.raw_logit - 0.0).abs() < 1e-12);
    assert_eq!(inn_peer.confidence_bp, 5000);
    assert!(!inn_peer.passed_threshold);
    assert!(!inn_peer.survived_arbitration);
}

#[test]
fn calibration_respects_scratch_budget_on_dense_subthreshold_input() {
    let sk = signing_key(53);
    let specs = [DetSpec {
        key: "tok.sub",
        pattern: r"TOK-[A-Z0-9]{8}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![],
        scoring: make_scoring(-3.0, 0.70, 0.5, BTreeMap::new(), BTreeMap::new()),
    }];
    let pack = build_test_pack(&sk, "ads.calib.budget", &specs);
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let mut min_scratch = rust_plan
        .new_scratch(ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap())
        .unwrap();

    let dense = "TOK-A1B2C3D4 ".repeat(300);
    let err = scan_text_with_candidates(
        &rust_plan,
        &mut min_scratch,
        &dense,
        ScanProfile::Balanced,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, DetectError::ScratchLimitExceeded { .. }),
        "expected ScratchLimitExceeded, got {err:?}"
    );
    assert!(min_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn calibration_single_pass_record_custom_validator_parity() {
    let sk = signing_key(54);
    let specs = [DetSpec {
        key: "custom.sub",
        pattern: r"CUST-[A-Z0-9]{6}",
        boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
        normalizer: Normalizer::Raw,
        validators: vec![ValidatorSpec::CustomValidator {
            plugin_id: String::from("test.plugin"),
        }],
        scoring: make_scoring(-2.0, 0.70, 0.5, BTreeMap::new(), BTreeMap::new()),
    }];
    let pack = build_test_pack(&sk, "ads.calib.singlepass", &specs);
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_pack(pack, &BTreeSet::new())
        .unwrap();
    let mut rust_scratch = rust_plan.new_scratch(ScratchBudget::default()).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    let fields = [
        RecordField {
            name: "f0",
            value: "CUST-PASS01 CUST-FAIL01",
        },
        RecordField {
            name: "f1",
            value: "CUST-UNKN01",
        },
    ];
    let validator = MockCustomValidator;
    let diag_rust = scan_record_with_candidates(
        &rust_plan,
        &mut rust_scratch,
        &fields,
        ScanProfile::Balanced,
        Some(&validator),
    )
    .unwrap();
    let diag_ref = ReferenceEngine::new()
        .scan_record_with_candidates(
            &ref_plan,
            &mut ref_scratch,
            &fields,
            ScanProfile::Balanced,
            Some(&validator),
        )
        .unwrap();
    assert_eq!(diag_rust, diag_ref);
    assert_eq!(diag_rust.findings, []);
    assert_eq!(diag_rust.candidates.len(), 2);
    assert_eq!(diag_rust.candidates[0].field_index, Some(0));
    assert!(!diag_rust.candidates[0].passed_threshold);
    assert_eq!(diag_rust.candidates[1].field_index, Some(1));
    assert!(
        diag_rust.candidates[1]
            .flags
            .contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR)
    );
}

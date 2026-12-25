use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use ads_detect::resolver::{Candidate, resolve_conflicts, spans_overlap};
use ads_detect::scorer::{confidence_to_bp, score_candidate, sigmoid};
use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, DetectionPlan, DetectionScratch,
    Engine, Program, RecordField, ReferenceEngine, RustEngine, ScanProfile, Scratch, ScratchBudget,
    WindowSlice, resolve_closed_stream_components_before, scan_record, scan_record_with_profile,
    scan_text, scan_text_striped, scan_text_with_profile, scan_window_candidates,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, OverlayDiagnostic, Pack, PackLoadLimits, PackSourceKind, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{
    DetectorId, FindingFlags, Normalizer, PluginFaultSummary, Severity, StreamOverlapWindow,
};
use ads_validate::{
    BinTable, CustomValidator, InMemoryDictionaryProvider, ValidatorSpec, ValidatorStrength,
    Verdict, WeightedCharMap,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key_from_byte(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

#[allow(clippy::too_many_arguments)]
fn cbor_detector(
    key: &str,
    version: &str,
    pattern: &str,
    capabilities_required: &[&str],
    max_match_bytes: Option<u64>,
    boundary: &BoundaryRule,
    normalizer: Normalizer,
    validators: &[ValidatorSpec],
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    field_weights: &[(&str, f64)],
    context_weights: &[(&str, f64)],
    left_ctx: usize,
    right_ctx: usize,
) -> ciborium::Value {
    let caps: Vec<ciborium::Value> = capabilities_required
        .iter()
        .map(|s| ciborium::Value::Text((*s).to_owned()))
        .collect();
    let validators_val = ciborium::Value::serialized(&validators.to_vec()).unwrap();
    let boundary_val = ciborium::Value::serialized(boundary).unwrap();
    let normalizer_val = ciborium::Value::serialized(&normalizer).unwrap();
    let mask_val = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::PreserveFormat,
        keep_first: 4,
        keep_last: 4,
        mask_char: '*',
    })
    .unwrap();
    let max_mb_val = match max_match_bytes {
        Some(n) => ciborium::Value::Integer(n.into()),
        None => ciborium::Value::Null,
    };
    let fw: BTreeMap<String, f64> = field_weights
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect();
    let cw: BTreeMap<String, f64> = context_weights
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect();
    let fw_val = ciborium::Value::serialized(&fw).unwrap();
    let cw_val = ciborium::Value::serialized(&cw).unwrap();

    cbor!({
        "key" => key,
        "version" => version,
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => caps,
        "max_match_bytes" => max_mb_val,
        "boundary" => boundary_val,
        "normalizer" => normalizer_val,
        "normalizer_version" => 1u64,
        "validators" => validators_val,
        "scoring" => {
            "prior" => prior,
            "report_threshold" => report_threshold,
            "pattern_llr" => pattern_llr,
            "field_weights" => fw_val,
            "context_weights" => cw_val,
            "left_ctx" => left_ctx as u64,
            "right_ctx" => right_ctx as u64
        },
        "mask_default" => mask_val
    })
    .unwrap()
}

fn build_signed_pack(
    sk: &SigningKey,
    detectors: &[ciborium::Value],
    dictionaries: &InMemoryDictionaryProvider,
) -> Arc<Pack> {
    let dict_val = ciborium::Value::serialized(dictionaries).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_version" => "1.0.0",
        "detectors" => detectors,
        "dictionaries" => dict_val,
        "locales" => locales_val
    })
    .unwrap();
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let header_len: u32 = 64;
    let uncompressed_len = cbor_bytes.len() as u64;
    let compressed_len = compressed.len() as u64;

    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&header_len.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&uncompressed_len.to_le_bytes());
    header.extend_from_slice(&compressed_len.to_le_bytes());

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

fn card_detector_cbor(left_ctx: usize, right_ctx: usize) -> ciborium::Value {
    cbor_detector(
        "card.pan",
        "1.0.0",
        r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::BinTableLookup {
                dict_ref: "card_bins".to_owned(),
                prefix_lens: Some(vec![6]),
            },
            ValidatorSpec::Luhn,
        ],
        -2.0,
        0.5,
        2.5,
        &[("pan", 2.0)],
        &[("card", 1.5), ("карта", 1.5)],
        left_ctx,
        right_ctx,
    )
}

fn check_program<P: Program>(p: &P) -> usize {
    assert_eq!(p.detector_key(DetectorId(0)), Some("card.pan"));
    p.detector_count()
}

fn check_scratch<S: Scratch>(s: &S) -> ScratchBudget {
    s.budget()
}

#[test]
fn scratch_budget_and_plan_mismatch_contracts() {
    assert_eq!(ADS_SCRATCH_MIN_BYTES, 4096);
    assert_eq!(DEFAULT_SCRATCH_MAX_BYTES, 4 * 1024 * 1024);

    let default_budget = ScratchBudget::new(0).unwrap();
    assert_eq!(default_budget.max_bytes, DEFAULT_SCRATCH_MAX_BYTES);

    let err = ScratchBudget::new(100).unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded {
            used_or_requested: 100,
            limit: ADS_SCRATCH_MIN_BYTES,
        }
    ));

    let min_budget = ScratchBudget::new(4096).unwrap();
    assert_eq!(min_budget.max_bytes, 4096);

    let sk = signing_key_from_byte(1);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));
    let pack = build_signed_pack(&sk, &[card_detector_cbor(32, 32)], &dicts);

    let engine = RustEngine::new();
    let plan1 = engine
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let plan2 = engine
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    assert_ne!(plan1.plan_id(), plan2.plan_id());

    let mut scratch = engine.new_scratch(&plan1, min_budget).unwrap();
    assert_eq!(scratch.plan_id(), plan1.plan_id());

    let mismatch = engine.scan_text(&plan2, &mut scratch, "4276 3800 1234 5679", None);
    assert!(matches!(
        mismatch.unwrap_err(),
        DetectError::PlanMismatch {
            expected_plan_id,
            actual_plan_id,
        } if expected_plan_id == plan2.plan_id() && actual_plan_id == plan1.plan_id()
    ));

    // Verify Program & Scratch trait introspection directly
    assert_eq!(check_program(&plan1), 1);
    assert_eq!(check_scratch(&scratch), min_budget);

    // > 64 KiB sparse text with 1 valid card MUST pass under 4096 B scratch budget!
    let mut sparse = "x".repeat(70 * 1024);
    sparse.push_str(" 4276 3800 1234 5679 ");
    sparse.push_str(&"y".repeat(4096));
    let out = scan_text(&plan1, &mut scratch, &sparse, None).unwrap();
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].detector_key, "card.pan");

    // Also verify ReferenceEngine matches on the sparse text under 4096 B budget
    let ref_engine = ReferenceEngine::new();
    let ref_plan = ref_engine.compile_pack(pack, &BTreeSet::new()).unwrap();
    let mut ref_scratch = ref_engine.new_scratch(&ref_plan, min_budget).unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, &sparse, None)
        .unwrap();
    assert_eq!(ref_out.findings.len(), 1);
    assert_eq!(ref_out.findings[0].detector_key, "card.pan");

    // Dense input with >= 256 overlapping candidates under 4096 B scratch budget MUST fail.
    let dense_det = cbor_detector(
        "dense.overlap",
        "1.0.0",
        r"\d{2,4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[],
        0.0,
        0.5,
        1.0,
        &[],
        &[],
        0,
        0,
    );
    let dense_pack = build_signed_pack(&sk, &[dense_det], &InMemoryDictionaryProvider::new());
    let dense_plan = engine.compile_pack(dense_pack, &BTreeSet::new()).unwrap();
    let mut dense_scratch = engine.new_scratch(&dense_plan, min_budget).unwrap();
    // 120 digits yields > 300 overlapping 2..4-digit candidates.
    let dense_input = "7".repeat(120);
    let dense_err = scan_text(&dense_plan, &mut dense_scratch, &dense_input, None).unwrap_err();
    assert!(matches!(
        dense_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
    assert!(dense_scratch.peak_bytes() <= 4096);
}

#[test]
fn calibrated_llr_scorer_inn_field_and_context_weights() {
    assert!((sigmoid(0.0) - 0.5).abs() < 1e-12);
    let pos_extreme = sigmoid(10_000.0);
    let neg_extreme = sigmoid(-10_000.0);
    assert!(pos_extreme.is_finite() && (pos_extreme - 1.0).abs() < 1e-12);
    assert!(neg_extreme.is_finite() && neg_extreme == 0.0);

    let sk = signing_key_from_byte(2);
    let inn_det = cbor_detector(
        "ru.inn.12",
        "1.0.0",
        r"\d{12}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &inn12_validators(),
        -3.0,
        0.70,
        -0.5,
        &[("inn", 4.5)],
        &[("инн", 4.5), ("taxpayer", 1.0)],
        12,
        12,
    );
    let pack = build_signed_pack(&sk, &[inn_det], &InMemoryDictionaryProvider::new());
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    // 1. Bare valid INN in log without context -> dropped (< 0.70)
    let bare = scan_text(&plan, &mut scratch, "log entry 500100732259 done", None).unwrap();
    assert_eq!(bare.findings.len(), 0);

    // 2. Column "inn" and "INN" (case-insensitive exact match) -> detected with confidence >= 0.70
    let rec = scan_record(
        &plan,
        &mut scratch,
        &[
            RecordField {
                name: "inn",
                value: "500100732259",
            },
            RecordField {
                name: "INN",
                value: "500100732259",
            },
            RecordField {
                name: "inn_extra",
                value: "500100732259",
            },
            RecordField {
                name: "inn",
                value: "500100732250", // invalid checksum -> Verdict::Fail
            },
        ],
        None,
    )
    .unwrap();
    assert_eq!(rec.findings.len(), 2);
    assert_eq!(rec.findings[0].field_index, Some(0));
    assert_eq!(rec.findings[1].field_index, Some(1));
    let expected_conf = sigmoid(-3.0 - 0.5 + 4.5);
    assert!(expected_conf >= 0.70);
    assert!((rec.findings[0].confidence - expected_conf).abs() < 1e-12);
    assert_eq!(
        rec.findings[0].confidence_bp,
        confidence_to_bp(expected_conf)
    );

    // 3. Context window with repeated keyword (counted AT MOST ONCE!) + UTF-8 outward alignment
    // "инн инн 500100732259 TAXPAYER"
    // Window around "500100732259" with left_ctx=12 covers "инн инн " (14 bytes, cuts into 'и' -> expands outward!)
    let ctx_text = "инн инн 500100732259 TAXPAYER";
    let ctx_out = scan_text(&plan, &mut scratch, ctx_text, None).unwrap();
    assert_eq!(ctx_out.findings.len(), 1);
    let expected_ctx_conf = sigmoid(-3.0 - 0.5 + 4.5 + 1.0);
    assert!((ctx_out.findings[0].confidence - expected_ctx_conf).abs() < 1e-12);

    let ctx_single = "инн 500100732259";
    let ctx_single_out = scan_text(&plan, &mut scratch, ctx_single, None).unwrap();
    assert_eq!(ctx_single_out.findings.len(), 1);
    let expected_single_conf = sigmoid(-3.0 - 0.5 + 4.5);
    assert!((ctx_single_out.findings[0].confidence - expected_single_conf).abs() < 1e-12);

    // 4. Mid-UTF-8-char boundaries on left and right sides of context window (outward expansion)
    // Left: '!'(0..1) + 'и'(1..3) + 'н'(3..5) + 'н'(5..7) + "...... "(7..14) -> start=14, 14-12=2 inside 'и' (1..3)
    let left_mid_utf8 = "!инн...... 500100732259";
    let left_mid_out = scan_text(&plan, &mut scratch, left_mid_utf8, None).unwrap();
    assert_eq!(left_mid_out.findings.len(), 1);
    assert!((left_mid_out.findings[0].confidence - expected_single_conf).abs() < 1e-12);

    // Right: "500100732259"(0..12) + " ......"(12..19) + 'и'(19..21) + 'н'(21..23) + 'н'(23..25) -> end=12, 12+12=24 inside last 'н' (23..25)
    let right_mid_utf8 = "500100732259 ......инн";
    let right_mid_out = scan_text(&plan, &mut scratch, right_mid_utf8, None).unwrap();
    assert_eq!(right_mid_out.findings.len(), 1);
    assert!((right_mid_out.findings[0].confidence - expected_single_conf).abs() < 1e-12);

    // Direct scorer check with external_llr
    let det = plan.detector(DetectorId(0)).unwrap();
    let start = ctx_text.find("500100732259").unwrap();
    let end = start + 12;
    let with_ext = score_candidate(
        &det.detector.scoring,
        ctx_text,
        start,
        end,
        Some("INN"),
        0.25,
    );
    let expected_ext = sigmoid(-3.0 - 0.5 + 4.5 + 4.5 + 1.0 + 0.25);
    assert!((with_ext - expected_ext).abs() < 1e-12);
}

fn make_candidate(
    detector_id: u16,
    strength: ValidatorStrength,
    start: usize,
    end: usize,
    confidence: f64,
) -> Candidate {
    Candidate {
        detector_id: DetectorId(detector_id),
        severity: Severity::High,
        field_index: None,
        flags: FindingFlags::EMPTY,
        strength,
        start,
        end,
        confidence,
        confidence_bp: confidence_to_bp(confidence),
    }
}

#[test]
fn conflict_resolver_checksum_chain_and_tie_break() {
    // Empty half-open intervals do not overlap non-empty spans
    assert!(!spans_overlap(5, 5, 0, 10));
    assert!(!spans_overlap(0, 10, 5, 5));
    assert!(!spans_overlap(5, 5, 5, 5));
    assert!(!spans_overlap(0, 5, 5, 10));
    assert!(spans_overlap(0, 6, 5, 10));

    // 1. Unit tests on resolver directly
    let keys = ["a.id", "b.id", "card.pan", "phone.ru", "mid.b"];
    let lookup = |id: DetectorId| keys[id.as_usize()];

    // Card (ChecksumOrCrypto) vs Phone (None)
    let mut card_vs_phone = vec![
        make_candidate(3, ValidatorStrength::None, 0, 10, 0.99),
        make_candidate(2, ValidatorStrength::ChecksumOrCrypto, 0, 16, 0.80),
    ];
    let mut accepted = Vec::new();
    let winners = resolve_conflicts(&mut card_vs_phone, &mut accepted, lookup);
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].detector_id, DetectorId(2));

    // Chain A-B-C where B has highest priority -> B wins, A and C excluded
    let mut chain = vec![
        make_candidate(0, ValidatorStrength::StructuralOrDictionary, 0, 10, 0.75),
        make_candidate(4, ValidatorStrength::ChecksumOrCrypto, 5, 15, 0.80),
        make_candidate(1, ValidatorStrength::StructuralOrDictionary, 10, 20, 0.95),
    ];
    let winners_chain = resolve_conflicts(&mut chain, &mut accepted, lookup);
    assert_eq!(winners_chain.len(), 1);
    assert_eq!(winners_chain[0].detector_id, DetectorId(4));

    // Tie-break a.id vs b.id (reverse order in input!)
    let mut tie = vec![
        make_candidate(1, ValidatorStrength::StructuralOrDictionary, 2, 8, 0.90),
        make_candidate(0, ValidatorStrength::StructuralOrDictionary, 2, 8, 0.90),
    ];
    let winners_tie = resolve_conflicts(&mut tie, &mut accepted, lookup);
    assert_eq!(winners_tie.len(), 1);
    assert_eq!(winners_tie[0].detector_id, DetectorId(0));

    // 2. End-to-end via ReferenceEngine: 16-digit card overlapping 10-digit phone
    let sk = signing_key_from_byte(3);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));
    let phone_det = cbor_detector(
        "phone.ten",
        "1.0.0",
        r"\d{10}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::DigitsOnly,
        &[],
        0.0,
        0.5,
        3.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[phone_det, card_detector_cbor(0, 0)], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let out = scan_text(&plan, &mut scratch, "4276380012345679", None).unwrap();
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].detector_key, "card.pan");
}

struct UnknownPluginValidator;

impl CustomValidator for UnknownPluginValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        assert_eq!(candidates.len(), out_verdicts.len());
        out_verdicts.fill(Verdict::Unknown);
    }
}

#[test]
fn custom_validator_unknown_fails_open_and_records_plugin_fault() {
    let sk = signing_key_from_byte(4);
    let corp_det = cbor_detector(
        "corp.token",
        "1.0.0",
        r"CORP-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::CustomValidator {
                plugin_id: "corp-validator".to_owned(),
            },
        ],
        0.0,
        0.70,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[corp_det], &InMemoryDictionaryProvider::new());
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    let validator = UnknownPluginValidator;
    let out = scan_text(
        &plan,
        &mut scratch,
        "token CORP-135792 and CORP-246801",
        Some(&validator),
    )
    .unwrap();

    assert_eq!(out.findings.len(), 2);
    for f in &out.findings {
        assert!(f.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
        assert_eq!(
            f.validator_strength,
            ValidatorStrength::StructuralOrDictionary
        );
    }
    assert_eq!(out.plugin_faults.len(), 1);
    assert_eq!(out.plugin_faults[0].plugin_id, "corp-validator");
    assert_eq!(out.plugin_faults[0].fault_count, 2);
    assert!(!out.plugin_faults[0].disabled_faulted);

    // Also test short-circuit on Luhn/NotDegenerate -> Verdict::Fail -> CustomValidator NOT called!
    let sk_sc = signing_key_from_byte(8);
    let mut dicts_sc = InMemoryDictionaryProvider::new();
    dicts_sc.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));
    let sc_det = cbor_detector(
        "card.with.plugin",
        "1.0.0",
        r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[
            ValidatorSpec::Luhn,
            ValidatorSpec::CustomValidator {
                plugin_id: "should-not-run".to_owned(),
            },
        ],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack_sc = build_signed_pack(&sk_sc, &[sc_det], &dicts_sc);
    let plan_sc = DetectionPlan::from_pack(pack_sc, &BTreeSet::new()).unwrap();
    let mut scratch_sc = DetectionScratch::new(&plan_sc, ScratchBudget::default()).unwrap();
    // Invalid Luhn (last digit 0 instead of 9) short-circuits before CustomValidator
    let out_fail = scan_text(
        &plan_sc,
        &mut scratch_sc,
        "4276 3800 1234 5670",
        Some(&validator),
    )
    .unwrap();
    assert_eq!(out_fail.findings.len(), 0);
    assert_eq!(out_fail.plugin_faults.len(), 0);

    let out_none = scan_text(&plan, &mut scratch, "CORP-135792", None).unwrap();
    assert_eq!(out_none.findings.len(), 1);
    assert!(
        out_none.findings[0]
            .flags
            .contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR)
    );
    assert_eq!(out_none.plugin_faults.len(), 1);
    assert_eq!(out_none.plugin_faults[0].fault_count, 1);

    // Striped scan with CustomValidator(Unknown) must also match unstriped findings & plugin_faults
    let text_multi = "CORP-135792                                     CORP-246801";
    let unstriped = scan_text(&plan, &mut scratch, text_multi, Some(&validator)).unwrap();
    let striped = scan_text_striped(&plan, &mut scratch, text_multi, 16, Some(&validator)).unwrap();
    assert_eq!(striped, unstriped);
}

#[test]
fn scan_record_resolves_conflicts_independently_per_field() {
    let sk = signing_key_from_byte(9);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));
    let phone_det = cbor_detector(
        "phone.ten",
        "1.0.0",
        r"\d{10}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::DigitsOnly,
        &[],
        0.0,
        0.5,
        3.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[phone_det, card_detector_cbor(0, 0)], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    let out = scan_record(
        &plan,
        &mut scratch,
        &[
            RecordField {
                name: "col_a",
                value: "4276380012345679",
            },
            RecordField {
                name: "col_b",
                value: "9161234567",
            },
        ],
        None,
    )
    .unwrap();

    assert_eq!(out.findings.len(), 2);
    assert_eq!(out.findings[0].field_index, Some(0));
    assert_eq!(out.findings[0].detector_key, "card.pan");
    assert_eq!(out.findings[1].field_index, Some(1));
    assert_eq!(out.findings[1].detector_key, "phone.ten");
}

#[test]
fn detection_plan_survives_pack_drop_skips_pcre2_and_remaps_ids() {
    let sk = signing_key_from_byte(5);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));
    let pcre2_det = cbor_detector(
        "aaa.pcre2.secret",
        "1.0.0",
        r"(?<=secret=)[0-9]{8}",
        &["pcre2"],
        Some(16),
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let card_det = card_detector_cbor(16, 16);
    let pack = build_signed_pack(&sk, &[pcre2_det, card_det], &dicts);

    // Inside Pack: aaa.pcre2.secret -> 0, card.pan -> 1
    assert_eq!(pack.find_detector("aaa.pcre2.secret"), Some(DetectorId(0)));
    assert_eq!(pack.find_detector("card.pan"), Some(DetectorId(1)));

    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    // Original Arc<Pack> was moved into from_pack and dropped on caller side; plan must stay valid!

    assert_eq!(plan.detector_count(), 1);
    assert_eq!(plan.find_detector("aaa.pcre2.secret"), None);
    // Remapped densely to DetectorId(0)!
    assert_eq!(plan.find_detector("card.pan"), Some(DetectorId(0)));
    assert_eq!(plan.detector_key(DetectorId(0)), Some("card.pan"));
    assert_eq!(plan.detector_key(DetectorId(1)), None);
    assert_eq!(
        plan.diagnostics(),
        &[OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities {
            detector_key: "aaa.pcre2.secret".to_owned(),
            version: semver::Version::new(1, 0, 0),
            missing_capabilities: vec!["pcre2".to_owned()],
            source: PackSourceKind::Builtin,
        }]
    );

    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let out = scan_text(&plan, &mut scratch, "pan 4276 3800 1234 5679 end", None).unwrap();
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].detector_id, DetectorId(0));
    assert_eq!(out.findings[0].detector_key, "card.pan");
}

#[test]
fn striped_regression_left_ctx_zero_and_adjacent_overlapping_chains() {
    let sk = signing_key_from_byte(6);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));

    // Explicitly left_ctx = 0!
    let card_det = card_detector_cbor(0, 0);
    let pack = build_signed_pack(&sk, &[card_det], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    // Place '9' at byte 63 (end of stripe 0 with stripe_size = 64) and "4276 3800 1234 5679" at byte 64!
    let mut text = "a".repeat(63);
    text.push_str("94276 3800 1234 5679");
    let unstriped = scan_text(&plan, &mut scratch, &text, None).unwrap();
    assert_eq!(unstriped.findings.len(), 0);

    let striped = scan_text_striped(&plan, &mut scratch, &text, 64, None).unwrap();
    assert_eq!(striped, unstriped);

    // Adjacent & overlapping chain crossing stripe boundaries
    let tok_det = cbor_detector(
        "tok.overlap",
        "1.0.0",
        r"\d{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[],
        0.0,
        0.5,
        1.0,
        &[],
        &[("ключ", 1.0)],
        10,
        10,
    );
    let pack2 = build_signed_pack(&sk, &[tok_det, card_detector_cbor(10, 10)], &dicts);
    let plan2 = DetectionPlan::from_pack(pack2, &BTreeSet::new()).unwrap();
    let mut scratch2 = DetectionScratch::new(&plan2, ScratchBudget::default()).unwrap();

    let chain_text =
        "ключ 42763800123456794276380012345679 🔒 привет 12345678 4276-3800-1234-5679 ключ";
    let expected = scan_text(&plan2, &mut scratch2, chain_text, None).unwrap();
    assert_ne!(expected.findings.len(), 0);
    for stripe_size in [1, 3, 7, 16, 32, 64, 128] {
        let actual =
            scan_text_striped(&plan2, &mut scratch2, chain_text, stripe_size, None).unwrap();
        assert_eq!(actual, expected, "mismatch at stripe_size={stripe_size}");
    }

    // Nullable pattern (a?) must match identically on "" and multi-stripe non-empty inputs
    let nullable_det = cbor_detector(
        "nullable.opt",
        "1.0.0",
        r"a?",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[],
        0.0,
        0.0,
        1.0,
        &[],
        &[],
        0,
        0,
    );
    let nullable_pack = build_signed_pack(&sk, &[nullable_det], &InMemoryDictionaryProvider::new());
    let nullable_plan = DetectionPlan::from_pack(nullable_pack, &BTreeSet::new()).unwrap();
    let mut nullable_scratch =
        DetectionScratch::new(&nullable_plan, ScratchBudget::default()).unwrap();

    for input in ["", "bbbbbbbbbb", "abbbabbbba"] {
        let expected_null = scan_text(&nullable_plan, &mut nullable_scratch, input, None).unwrap();
        for stripe_size in [2, 3, 64] {
            let actual_null = scan_text_striped(
                &nullable_plan,
                &mut nullable_scratch,
                input,
                stripe_size,
                None,
            )
            .unwrap();
            assert_eq!(
                actual_null, expected_null,
                "nullable mismatch for input={input:?} stripe_size={stripe_size}"
            );
        }
    }
}

fn utf8_fragment_strategy() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("4276 3800 1234 5679".to_owned()),
        Just("94276 3800 1234 5679".to_owned()),
        Just("4276-3800-1234-5679".to_owned()),
        Just("500100732259".to_owned()),
        Just("500100732250".to_owned()),
        Just("инн".to_owned()),
        Just("INN_CTX".to_owned()),
        Just("card".to_owned()),
        Just("карта".to_owned()),
        Just("🔒".to_owned()),
        Just("привет".to_owned()),
        Just(" ".to_owned()),
        Just("9".to_owned()),
        Just("a".to_owned()),
    ];
    proptest::collection::vec(token, 0..=160).prop_map(|parts| parts.concat())
}

fn proptest_plan() -> &'static DetectionPlan {
    static PLAN: OnceLock<DetectionPlan> = OnceLock::new();
    PLAN.get_or_init(|| {
        let sk = signing_key_from_byte(7);
        let mut dicts = InMemoryDictionaryProvider::new();
        dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));
        let inn_det = cbor_detector(
            "ru.inn.12",
            "1.0.0",
            r"\d{12}",
            &[],
            None,
            &BoundaryRule::symmetric(BoundarySpec::Digit),
            Normalizer::DigitsOnly,
            &inn12_validators(),
            -3.0,
            0.70,
            -0.5,
            &[("inn", 4.5)],
            &[("инн", 4.5), ("inn_ctx", 4.5)],
            16,
            16,
        );
        let pack = build_signed_pack(&sk, &[card_detector_cbor(0, 0), inn_det], &dicts);
        DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap()
    })
}

proptest! {
    #[test]
    fn proptest_striped_matches_unstriped_byte_for_byte(
        text in utf8_fragment_strategy(),
        stripe_size in prop_oneof![
            3 => 64usize..=192,
            2 => 193usize..=1024,
            1 => 1025usize..=65536,
        ],
    ) {
        let plan = proptest_plan();
        let mut scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();

        let full = scan_text(plan, &mut scratch, &text, None).unwrap();
        let striped = scan_text_striped(plan, &mut scratch, &text, stripe_size, None).unwrap();
        prop_assert_eq!(full, striped);
    }
}

#[test]
fn striped_dense_60k_matches_fits_default_4mib_scratch_budget() {
    let sk = signing_key_from_byte(11);
    let email_det = cbor_detector(
        "pii.email",
        "1.0.0",
        r"[a-zA-Z0-9._-]{1,20}@[a-zA-Z0-9.-]{1,20}\.[a-zA-Z]{2,8}",
        &[],
        Some(64),
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[email_det], &InMemoryDictionaryProvider::new());

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();

    let count = 60_500usize;
    let corpus = "sample@mail.ru\n".repeat(count);
    assert!(corpus.len() > 850_000);

    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let rust_out = rust
        .scan_text_striped(&rust_plan, &mut rust_scratch, &corpus, 64 * 1024, None)
        .unwrap();
    assert_eq!(rust_out.findings.len(), count);
    assert!(
        rust_scratch.peak_bytes() <= ScratchBudget::default().max_bytes,
        "rust peak {} exceeded 4 MiB",
        rust_scratch.peak_bytes()
    );

    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();
    let ref_out = reference
        .scan_text_striped(&ref_plan, &mut ref_scratch, &corpus, 64 * 1024, None)
        .unwrap();
    assert_eq!(ref_out.findings.len(), count);
    assert_eq!(rust_out, ref_out);
    assert!(
        ref_scratch.peak_bytes() <= ScratchBudget::default().max_bytes,
        "ref peak {} exceeded 4 MiB",
        ref_scratch.peak_bytes()
    );

    // Single-stripe candidate overflow under 4096 B must still return ScratchLimitExceeded.
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut min_scratch = rust.new_scratch(&rust_plan, min_budget).unwrap();
    let dense_small = "sample@mail.ru\n".repeat(120);
    let err = rust
        .scan_text_striped(&rust_plan, &mut min_scratch, &dense_small, 64 * 1024, None)
        .unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
}

#[test]
fn striped_resolution_4096b_budget_accounts_candidates_and_winners() {
    let sk = signing_key_from_byte(13);
    let single_match_det = cbor_detector(
        "pii.id",
        "1.0.0",
        r"ID-[0-9]{4}",
        &[],
        Some(7),
        &BoundaryRule::symmetric(BoundarySpec::WordAscii),
        Normalizer::Raw,
        &[],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let boundary_pack =
        build_signed_pack(&sk, &[single_match_det], &InMemoryDictionaryProvider::new());
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_boundary_plan = rust
        .compile_pack(Arc::clone(&boundary_pack), &BTreeSet::new())
        .unwrap();
    let ref_boundary_plan = reference
        .compile_pack(boundary_pack, &BTreeSet::new())
        .unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();

    // `candidates` alone fits within 4096 B during collection, while simultaneous
    // `candidates + winners` during resolution exceeds 4096 B.
    let rust_boundary_text = "ID-1234 ".repeat(37);
    let mut rust_boundary_scratch = rust.new_scratch(&rust_boundary_plan, min_budget).unwrap();
    let rust_full_err = rust
        .scan_text(
            &rust_boundary_plan,
            &mut rust_boundary_scratch,
            &rust_boundary_text,
            None,
        )
        .unwrap_err();
    assert!(matches!(
        rust_full_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
    let rust_striped_err = rust
        .scan_text_striped(
            &rust_boundary_plan,
            &mut rust_boundary_scratch,
            &rust_boundary_text,
            64 * 1024,
            None,
        )
        .unwrap_err();
    assert!(matches!(
        rust_striped_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));

    let ref_boundary_text = "ID-1234 ".repeat(60);
    let mut ref_boundary_scratch = reference
        .new_scratch(&ref_boundary_plan, min_budget)
        .unwrap();
    let ref_full_err = reference
        .scan_text(
            &ref_boundary_plan,
            &mut ref_boundary_scratch,
            &ref_boundary_text,
            None,
        )
        .unwrap_err();
    assert!(matches!(
        ref_full_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
    let ref_striped_err = reference
        .scan_text_striped(
            &ref_boundary_plan,
            &mut ref_boundary_scratch,
            &ref_boundary_text,
            64 * 1024,
            None,
        )
        .unwrap_err();
    assert!(matches!(
        ref_striped_err,
        DetectError::ScratchLimitExceeded { limit: 4096, .. }
    ));
}

fn simple_chain_detector(
    key: &str,
    pattern: &str,
    max_match_bytes: u64,
    pattern_llr: f64,
) -> ciborium::Value {
    cbor_detector(
        key,
        "1.0.0",
        pattern,
        &[],
        Some(max_match_bytes),
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[],
        0.0,
        0.5,
        pattern_llr,
        &[],
        &[],
        0,
        0,
    )
}

#[test]
fn striped_multi_stripe_overlap_chain_matches_unstriped_and_reference() {
    let sk = signing_key_from_byte(12);
    let pack = build_signed_pack(
        &sk,
        &[
            simple_chain_detector("chain.weak", r"A\d{30}B", 32, 1.0),
            simple_chain_detector("chain.mid", r"B\d{57}C", 59, 3.0),
            simple_chain_detector("chain.strong", r"C\d{70}D", 72, 6.0),
        ],
        &InMemoryDictionaryProvider::new(),
    );

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();

    // Layout with stripe_size = 64 (boundaries at 64, 128, 192):
    // - weak   [40, 72)   crosses S_1 = 64
    // - mid    [71, 130)  overlaps weak at [71, 72), crosses S_2 = 128
    // - strong [129, 201) overlaps mid at [129, 130), crosses S_3 = 192
    // strong suppresses mid, freeing weak to survive alongside strong!
    let mut text = "x".repeat(40);
    text.push('A');
    text.push_str(&"1".repeat(30));
    text.push('B');
    text.push_str(&"2".repeat(57));
    text.push('C');
    text.push_str(&"3".repeat(70));
    text.push('D');
    text.push_str(&"y".repeat(32));

    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    let rust_full = rust
        .scan_text(&rust_plan, &mut rust_scratch, &text, None)
        .unwrap();
    let ref_full = reference
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    assert_eq!(rust_full, ref_full);
    assert_eq!(rust_full.findings.len(), 2);
    assert_eq!(rust_full.findings[0].detector_key, "chain.weak");
    assert_eq!(rust_full.findings[1].detector_key, "chain.strong");

    for stripe_size in [16, 32, 64, 96, 128] {
        let rust_striped = rust
            .scan_text_striped(&rust_plan, &mut rust_scratch, &text, stripe_size, None)
            .unwrap();
        let ref_striped = reference
            .scan_text_striped(&ref_plan, &mut ref_scratch, &text, stripe_size, None)
            .unwrap();
        assert_eq!(
            rust_striped, rust_full,
            "rust striped mismatch at stripe_size={stripe_size}"
        );
        assert_eq!(
            ref_striped, ref_full,
            "ref striped mismatch at stripe_size={stripe_size}"
        );
    }
}

#[test]
fn from_sources_filters_pcre2_and_from_catalog_rejects_pcre2() {
    let sk_builtin = signing_key_from_byte(51);
    let sk_ext = signing_key_from_byte(52);
    let dicts = InMemoryDictionaryProvider::new();

    let linear_det = cbor_detector(
        "ru.passport",
        "1.0.0",
        r"\d{4} \d{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pcre2_det = cbor_detector(
        "ru.passport",
        "1.1.0",
        r"(?<=паспорт\s)\d{6}",
        &["pcre2"],
        Some(32),
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );

    let sources = vec![
        (
            PackSourceKind::Builtin,
            build_signed_pack(&sk_builtin, &[linear_det], &dicts),
        ),
        (
            PackSourceKind::External,
            build_signed_pack(&sk_ext, &[pcre2_det], &dicts),
        ),
    ];

    let mut host_caps = BTreeSet::from(["pcre2".to_owned(), "custom_cap".to_owned()]);
    let filtered_caps = ads_detect::filter_pure_rust_capabilities(&host_caps);
    assert!(!filtered_caps.contains("pcre2"));
    assert!(filtered_caps.contains("custom_cap"));

    let rust_plan = DetectionPlan::from_sources(sources.clone(), &host_caps).unwrap();
    let ref_plan = ads_detect::ReferencePlan::from_sources(sources.clone(), &host_caps).unwrap();
    let opts = ads_detect::PlanOptions::default();
    let rust_opts =
        DetectionPlan::from_sources_with_options(sources.clone(), &host_caps, &opts).unwrap();
    let ref_opts =
        ads_detect::ReferencePlan::from_sources_with_options(sources.clone(), &host_caps, &opts)
            .unwrap();

    for p in [&rust_plan, &rust_opts] {
        let id = p.find_detector("ru.passport").unwrap();
        assert_eq!(
            p.detector(id).unwrap().detector.version,
            semver::Version::new(1, 0, 0)
        );
    }
    for p in [&ref_plan, &ref_opts] {
        let id = p.find_detector("ru.passport").unwrap();
        assert_eq!(
            p.detector(id).unwrap().detector.version,
            semver::Version::new(1, 0, 0)
        );
    }
    assert_eq!(
        rust_plan.diagnostics(),
        &[OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities {
            detector_key: "ru.passport".to_owned(),
            version: semver::Version::new(1, 1, 0),
            missing_capabilities: vec!["pcre2".to_owned()],
            source: PackSourceKind::External,
        }]
    );
    assert_eq!(ref_plan.diagnostics(), rust_plan.diagnostics());

    // Pre-resolved catalog containing PatternSpec::Pcre2 must be rejected by from_catalog.
    host_caps.insert("pcre2".to_owned());
    let pcre2_catalog = Arc::new(ads_pack::OverlayResolver::resolve(sources, &host_caps).unwrap());
    assert!(
        pcre2_catalog
            .detectors()
            .iter()
            .any(|d| d.detector.pattern.is_pcre2())
    );
    assert!(matches!(
        DetectionPlan::from_catalog(Arc::clone(&pcre2_catalog)),
        Err(DetectError::UnsupportedCapability(ref cap)) if cap == "pcre2"
    ));
    assert!(matches!(
        ads_detect::ReferencePlan::from_catalog(pcre2_catalog),
        Err(DetectError::UnsupportedCapability(ref cap)) if cap == "pcre2"
    ));
}

type RecordedBatchCall = (String, String, Vec<Vec<u8>>);

#[derive(Default)]
struct RecordingBatchValidator {
    calls: std::sync::Mutex<Vec<RecordedBatchCall>>,
    fault_summary: Option<PluginFaultSummary>,
    fail_prefix: Option<&'static [u8]>,
    pass_prefix: Option<&'static [u8]>,
}

impl RecordingBatchValidator {
    fn calls(&self) -> Vec<RecordedBatchCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl CustomValidator for RecordingBatchValidator {
    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        self.calls.lock().unwrap().push((
            plugin_id.to_owned(),
            detector_key.to_owned(),
            candidates.iter().map(|c| (*c).to_vec()).collect(),
        ));
        for (cand, out) in candidates.iter().zip(out_verdicts.iter_mut()) {
            if let Some(fail_p) = self.fail_prefix
                && cand.starts_with(fail_p)
            {
                *out = Verdict::Fail;
            } else if let Some(pass_p) = self.pass_prefix
                && cand.starts_with(pass_p)
            {
                *out = Verdict::Pass;
            } else {
                *out = Verdict::Unknown;
            }
        }
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        self.fault_summary
            .as_ref()
            .filter(|s| s.plugin_id == plugin_id)
            .cloned()
    }
}

#[test]
fn batched_custom_validator_invokes_once_per_window_and_forwards_fault_summary() {
    let sk = signing_key_from_byte(21);
    let corp_det = cbor_detector(
        "corp.token",
        "1.0.0",
        r"CORP-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::CustomValidator {
                plugin_id: "val.corp".to_owned(),
            },
        ],
        0.0,
        0.70,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[corp_det], &InMemoryDictionaryProvider::new());
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    // 1. Single text window with 5 candidates -> validate_batch called EXACTLY 1 time with len 5.
    let validator_text = RecordingBatchValidator {
        pass_prefix: Some(b"CORP-1"),
        fail_prefix: Some(b"CORP-9"),
        fault_summary: Some(PluginFaultSummary {
            plugin_id: String::from("val.corp"),
            fault_count: 1,
            disabled_faulted: true,
            last_error: Some(String::from("shm timeout")),
        }),
        ..Default::default()
    };
    let text = "CORP-100001 CORP-100002 CORP-900003 CORP-100004 CORP-500005";
    let out_text = scan_text_with_profile(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        Some(&validator_text),
    )
    .unwrap();
    let text_calls = validator_text.calls();
    assert_eq!(
        text_calls.len(),
        1,
        "validate_batch must be called once per window, got {text_calls:?}"
    );
    assert_eq!(text_calls[0].0, "val.corp");
    assert_eq!(text_calls[0].1, "corp.token");
    assert_eq!(text_calls[0].2.len(), 5);
    assert_eq!(out_text.findings.len(), 4);
    assert_eq!(out_text.plugin_faults.len(), 1);
    assert_eq!(out_text.plugin_faults[0].plugin_id, "val.corp");
    assert!(out_text.plugin_faults[0].disabled_faulted);
    assert_eq!(
        out_text.plugin_faults[0].last_error.as_deref(),
        Some("shm timeout")
    );

    // 2. Streaming scan_window_candidates also batches once per window and forwards fault_summary.
    let validator_win = RecordingBatchValidator {
        fault_summary: Some(PluginFaultSummary {
            plugin_id: String::from("val.corp"),
            fault_count: 5,
            disabled_faulted: true,
            last_error: Some(String::from("shm timeout")),
        }),
        ..Default::default()
    };
    let win_out = scan_window_candidates(
        &plan,
        &mut scratch,
        WindowSlice {
            bytes: text,
            window: StreamOverlapWindow {
                window_start: 0,
                window_end: text.len() as u64,
                core_start: 0,
                core_end: text.len() as u64,
                is_bof: true,
                is_eof: true,
            },
        },
        ScanProfile::Balanced,
        Some(&validator_win),
    )
    .unwrap();
    assert_eq!(validator_win.calls().len(), 1);
    assert_eq!(validator_win.calls()[0].2.len(), 5);
    assert_eq!(win_out.candidates.len(), 5);
    assert_eq!(win_out.plugin_faults.len(), 1);
    assert!(win_out.plugin_faults[0].disabled_faulted);
    assert_eq!(
        win_out.plugin_faults[0].last_error.as_deref(),
        Some("shm timeout")
    );
}

#[test]
fn batched_custom_validator_invokes_once_per_record_single_pass() {
    let sk = signing_key_from_byte(21);
    let corp_det = cbor_detector(
        "corp.token",
        "1.0.0",
        r"CORP-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::CustomValidator {
                plugin_id: "val.corp".to_owned(),
            },
        ],
        0.0,
        0.70,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[corp_det], &InMemoryDictionaryProvider::new());
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    let validator_rec = RecordingBatchValidator {
        pass_prefix: Some(b"CORP-1"),
        fail_prefix: Some(b"CORP-9"),
        ..Default::default()
    };
    let fields = [
        RecordField {
            name: "f0",
            value: "CORP-100001",
        },
        RecordField {
            name: "f1",
            value: "CORP-900002",
        },
        RecordField {
            name: "f2",
            value: "CORP-100003",
        },
    ];
    let rec_out = scan_record(&plan, &mut scratch, &fields, Some(&validator_rec)).unwrap();
    let rec_calls = validator_rec.calls();
    assert_eq!(rec_calls.len(), 1);
    assert_eq!(rec_calls[0].2.len(), 3);
    assert_eq!(rec_out.findings.len(), 2);
}

fn make_corp_token_detector(validators: &[ValidatorSpec]) -> ciborium::Value {
    cbor_detector(
        "corp.token",
        "1.0.0",
        r"CORP-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        validators,
        0.0,
        0.70,
        2.0,
        &[],
        &[],
        0,
        0,
    )
}

#[test]
fn batched_custom_validator_invokes_once_per_record_two_phase() {
    let sk_peer = signing_key_from_byte(22);
    let peer_det_val = make_corp_token_detector(&[ValidatorSpec::CustomValidator {
        plugin_id: "val.corp".to_owned(),
    }]);
    let mut peer_boosted_det = cbor_detector(
        "peer.boosted",
        "1.0.0",
        r"BOOST-[0-9]{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[],
        -1.0,
        0.70,
        0.5,
        &[],
        &[],
        0,
        0,
    );
    let map = peer_boosted_det.as_map_mut().unwrap();
    let idx = map
        .iter()
        .position(|(k, _)| k.as_text() == Some("scoring"))
        .unwrap();
    map[idx].1.as_map_mut().unwrap().push((
        ciborium::Value::Text(String::from("peer_detector_weights")),
        cbor!({ "corp.token" => 2.5 }).unwrap(),
    ));
    let weak_overlap_det = cbor_detector(
        "weak.corp_prefix",
        "1.0.0",
        r"CORP-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[],
        0.0,
        0.70,
        1.0,
        &[],
        &[],
        0,
        0,
    );
    let peer_pack = build_signed_pack(
        &sk_peer,
        &[peer_det_val, peer_boosted_det, weak_overlap_det],
        &InMemoryDictionaryProvider::new(),
    );
    let peer_plan = DetectionPlan::from_pack(peer_pack, &BTreeSet::new()).unwrap();
    let mut peer_scratch = DetectionScratch::new(&peer_plan, ScratchBudget::default()).unwrap();
    let validator_peer = RecordingBatchValidator {
        pass_prefix: Some(b"CORP-1"),
        fail_prefix: Some(b"CORP-9"),
        ..Default::default()
    };
    let peer_fields = [
        RecordField {
            name: "f0",
            value: "CORP-900001",
        },
        RecordField {
            name: "f1",
            value: "CORP-900002",
        },
        RecordField {
            name: "f2",
            value: "CORP-100003",
        },
        RecordField {
            name: "f3",
            value: "BOOST-4242",
        },
    ];
    let peer_out = scan_record_with_profile(
        &peer_plan,
        &mut peer_scratch,
        &peer_fields,
        ScanProfile::Balanced,
        Some(&validator_peer),
    )
    .unwrap();
    let peer_calls = validator_peer.calls();
    assert_eq!(peer_calls.len(), 1);
    assert_eq!(peer_calls[0].2.len(), 3);
    assert_eq!(peer_out.findings.len(), 4);
    assert_eq!(peer_out.findings[0].detector_key, "weak.corp_prefix");
    assert_eq!(peer_out.findings[1].detector_key, "weak.corp_prefix");
    assert_eq!(peer_out.findings[2].detector_key, "corp.token");
    assert_eq!(peer_out.findings[3].detector_key, "peer.boosted");
}

#[test]
fn batched_custom_validator_handles_any_of_and_accounts_scratch_budget() {
    let sk = signing_key_from_byte(23);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));

    // Detector with Luhn + AnyOf([BinTableLookup, CustomValidator])
    let det_any_of = cbor_detector(
        "corp.anyof",
        "1.0.0",
        r"ANY-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[ValidatorSpec::AnyOf {
            validators: vec![
                ValidatorSpec::BinTableLookup {
                    dict_ref: String::from("card_bins"),
                    prefix_lens: None,
                },
                ValidatorSpec::CustomValidator {
                    plugin_id: String::from("val.anyof"),
                },
            ],
        }],
        0.0,
        0.6,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    // Detector with BinTableLookup (does not match ANY-) inside AnyOf([NotDegenerate, CustomValidator])
    let det_any_struct = cbor_detector(
        "corp.any_struct",
        "1.0.0",
        r"STR-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[ValidatorSpec::AnyOf {
            validators: vec![
                ValidatorSpec::NotDegenerate,
                ValidatorSpec::CustomValidator {
                    plugin_id: String::from("val.struct"),
                },
            ],
        }],
        0.0,
        0.6,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[det_any_of, det_any_struct], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    // STR-111111 fails NotDegenerate (constant digits after prefix? Wait: NotDegenerate checks whole slice "STR-111111" which is not constant; use STR-123456 vs fail CustomValidator).
    // For ANY-100001 (BinTable fails): CustomValidator Pass -> ChecksumOrCrypto.
    // For ANY-900002 (BinTable fails): CustomValidator Fail -> dropped!
    // For STR-135792 (NotDegenerate passes): CustomValidator Unknown -> Pass > Unknown, strength = StructuralOrDictionary, flags = EMPTY!
    let validator = RecordingBatchValidator {
        pass_prefix: Some(b"ANY-1"),
        fail_prefix: Some(b"ANY-9"),
        ..Default::default()
    };
    let text = "ANY-100001 ANY-900002 STR-135792";
    let out = scan_text(&plan, &mut scratch, text, Some(&validator)).unwrap();
    let calls = validator.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(out.findings.len(), 2);

    let f_any = out
        .findings
        .iter()
        .find(|f| f.detector_key == "corp.anyof")
        .unwrap();
    assert_eq!(
        f_any.validator_strength,
        ValidatorStrength::ChecksumOrCrypto
    );
    assert_eq!(f_any.flags, FindingFlags::EMPTY);

    let f_str = out
        .findings
        .iter()
        .find(|f| f.detector_key == "corp.any_struct")
        .unwrap();
    assert_eq!(
        f_str.validator_strength,
        ValidatorStrength::StructuralOrDictionary
    );
    assert_eq!(f_str.flags, FindingFlags::EMPTY);
}

#[test]
#[allow(clippy::too_many_lines)]
fn batched_custom_validator_handles_all_of_and_short_circuits_on_fail() {
    let sk = signing_key_from_byte(25);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["SHT-13"]));

    let det_all_of = cbor_detector(
        "corp.allof",
        "1.0.0",
        r"ALL-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[ValidatorSpec::AllOf {
            validators: vec![
                ValidatorSpec::NotDegenerate,
                ValidatorSpec::CustomValidator {
                    plugin_id: String::from("val.allof"),
                },
            ],
        }],
        0.0,
        0.6,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let det_short_circuit = cbor_detector(
        "corp.allof_short",
        "1.0.0",
        r"SHT-[0-9]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[ValidatorSpec::AllOf {
            validators: vec![
                ValidatorSpec::CustomValidator {
                    plugin_id: String::from("val.short"),
                },
                ValidatorSpec::BinTableLookup {
                    dict_ref: String::from("card_bins"),
                    prefix_lens: None,
                },
            ],
        }],
        0.0,
        0.6,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[det_all_of, det_short_circuit], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

    // `corp.allof`:
    // - ALL-135792: NotDegenerate Pass + CustomValidator Pass -> Pass (ChecksumOrCrypto)
    // - ALL-999999: NotDegenerate Pass + CustomValidator Fail -> rejected
    // - ALL-246810: NotDegenerate Pass + CustomValidator Unknown -> Unknown (fail-open in L1 with UNVERIFIED_PLUGIN_ERROR)
    // `corp.allof_short` (`AllOf([CustomValidator("val.short"), BinTableLookup])`):
    // - SHT-999999 & SHT-246810 fail BinTableLookup ("SHT-13") -> short-circuited before batching, never sent to `val.short`.
    // - SHT-135792 passes BinTableLookup -> sent alone to `val.short` and passes.
    let validator = RecordingBatchValidator {
        pass_prefix: Some(b"ALL-1"),
        fail_prefix: Some(b"ALL-9"),
        ..Default::default()
    };
    let text = "ALL-135792 ALL-999999 ALL-246810 SHT-135792 SHT-999999 SHT-246810";
    let out = scan_text(&plan, &mut scratch, text, Some(&validator)).unwrap();
    let calls = validator.calls();
    assert_eq!(calls.len(), 2);

    let short_calls: Vec<_> = calls
        .iter()
        .filter(|(pid, _, _)| pid == "val.short")
        .collect();
    assert_eq!(short_calls.len(), 1);
    assert_eq!(short_calls[0].2, vec![b"SHT-135792".to_vec()]);

    let allof_findings: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.detector_key == "corp.allof")
        .collect();
    assert_eq!(allof_findings.len(), 2);

    let f_pass = allof_findings
        .iter()
        .find(|f| &text[f.start..f.end] == "ALL-135792")
        .unwrap();
    assert_eq!(
        f_pass.validator_strength,
        ValidatorStrength::ChecksumOrCrypto
    );
    assert_eq!(f_pass.flags, FindingFlags::EMPTY);

    let f_unk = allof_findings
        .iter()
        .find(|f| &text[f.start..f.end] == "ALL-246810")
        .unwrap();
    assert_eq!(f_unk.validator_strength, ValidatorStrength::None);
    assert_eq!(f_unk.flags, FindingFlags::UNVERIFIED_PLUGIN_ERROR);

    let short_findings: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.detector_key == "corp.allof_short")
        .collect();
    assert_eq!(short_findings.len(), 1);
    assert_eq!(
        &text[short_findings[0].start..short_findings[0].end],
        "SHT-135792"
    );
    assert_eq!(
        short_findings[0].validator_strength,
        ValidatorStrength::None
    );
    assert_eq!(
        short_findings[0].flags,
        FindingFlags::UNVERIFIED_PLUGIN_ERROR
    );
}

#[test]
fn batched_custom_validator_accounts_deferred_buffers_in_scratch_budget() {
    use std::fmt::Write as _;

    let validator = RecordingBatchValidator {
        pass_prefix: Some(b"LONG-"),
        ..Default::default()
    };
    let sk_budget = signing_key_from_byte(24);
    let long_det = cbor_detector(
        "corp.long",
        "1.0.0",
        r"LONG-[0-9]{120}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[ValidatorSpec::CustomValidator {
            plugin_id: String::from("val.long"),
        }],
        0.0,
        0.6,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let long_pack = build_signed_pack(&sk_budget, &[long_det], &InMemoryDictionaryProvider::new());
    let long_plan = DetectionPlan::from_pack(long_pack, &BTreeSet::new()).unwrap();
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut small_scratch = DetectionScratch::new(&long_plan, min_budget).unwrap();

    let single = format!("LONG-{} ", "1357924680".repeat(12));
    let small_out = scan_text(&long_plan, &mut small_scratch, &single, Some(&validator)).unwrap();
    assert_eq!(small_out.findings.len(), 1);
    assert!(small_scratch.peak_bytes() >= single.trim().len());

    let mut many = String::new();
    for i in 0..35 {
        let _ = write!(many, "LONG-{i:03}{} ", "135792468".repeat(13));
    }
    let err = scan_text(&long_plan, &mut small_scratch, &many, Some(&validator)).unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded {
            limit: ADS_SCRATCH_MIN_BYTES,
            ..
        }
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn composite_arbitration_end_to_end_rust_reference_and_striped() {
    let sk = signing_key_from_byte(31);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));

    // 1. secret.dsn_uri (StructuralOrDictionary) vs nested pii.email (None / high confidence)
    let dsn_det = cbor_detector(
        "secret.dsn_uri",
        "1.0.0",
        r"postgres://[a-z0-9_.+-]{1,32}@[a-z0-9.-]{1,32}:[0-9]{2,5}/[a-z0-9_]{1,32}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let email_det = cbor_detector(
        "pii.email",
        "1.0.0",
        r"[a-z0-9_.+-]{1,32}@[a-z0-9.-]{1,32}\.[a-z]{2,6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        6.0, // higher confidence than dsn_det
        &[],
        &[],
        0,
        0,
    );

    // 2. secret.slack_token (StructuralOrDictionary) vs nested ru.inn.12 (ChecksumOrCrypto)
    let slack_det = cbor_detector(
        "secret.slack_token",
        "1.0.0",
        r"xoxb-[0-9]{12}-[a-zA-Z0-9]{10}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let inn_det = cbor_detector(
        "ru.inn.12",
        "1.0.0",
        r"\d{12}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::Luhn],
        0.0,
        0.5,
        6.0,
        &[],
        &[],
        0,
        0,
    );

    // 3. Equal spans: aws_secret_key (40) & gcp_api_key (39) vs generic_api_key; generic_api_key vs card.pan
    let aws_secret_det = cbor_detector(
        "secret.aws_secret_key",
        "1.0.0",
        r"AWSSEC_[A-Za-z0-9]{33}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordAscii),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let gcp_api_det = cbor_detector(
        "secret.gcp_api_key",
        "1.0.0",
        r"AIza[0-9A-Za-z_-]{35}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordAscii),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let generic_api_det = cbor_detector(
        "secret.generic_api_key",
        "1.0.0",
        r"(?:AWSSEC_[A-Za-z0-9]{33}|AIza[0-9A-Za-z_-]{35}|GEN[0-9]{16}XYZ|427638[0-9]{10})",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        6.0, // higher confidence than aws/gcp
        &[],
        &[],
        0,
        0,
    );

    // 4. Composite with ValidatorStrength::None must NOT dominate nested ChecksumOrCrypto
    let tg_none_det = cbor_detector(
        "secret.telegram_bot_token",
        "1.0.0",
        r"tg-[0-9]{12}-[a-z]{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[], // ValidatorStrength::None!
        0.0,
        0.5,
        6.0,
        &[],
        &[],
        0,
        0,
    );

    // 5. External conflict C overlapping left edge of composite (card.pan overlapping "4276..." prefix of slack token)
    let slack_ext_det = cbor_detector(
        "secret.slack_token",
        "1.0.0",
        r"380012345679xoxb-[0-9]{12}-[a-zA-Z0-9]{8}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );

    // Pack A: cases 1..4 + 6
    let pack_a = build_signed_pack(
        &sk,
        &[
            dsn_det,
            email_det,
            slack_det,
            inn_det.clone(),
            aws_secret_det,
            gcp_api_det,
            generic_api_det,
            card_detector_cbor(0, 0),
            tg_none_det,
        ],
        &dicts,
    );

    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack_a), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack_a, &BTreeSet::new()).unwrap();
    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // Case 1: dsn_uri beats nested email
    // Case 2: slack_token beats nested ru.inn.12 (valid Luhn 12 digits: 424242424242)
    // Case 3a: aws_secret_key (40) beats generic_api_key (40)
    // Case 3b: gcp_api_key (39) beats generic_api_key (39)
    // Case 4a: generic_api_key (enclosing) loses to card.pan (4276380012345679)
    // Case 4b: generic_api_key (equal 16) loses to card.pan (4276380012345679)
    // Case 6: telegram_bot_token (None) loses to nested ru.inn.12 (ChecksumOrCrypto)
    let aws_40 = format!("AWSSEC_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"); // 7 + 33 = 40
    let gcp_39 = format!("AIza{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r"); // 4 + 35 = 39
    assert_eq!(aws_40.len(), 40);
    assert_eq!(gcp_39.len(), 39);

    let text = format!(
        "dsn=postgres://alice@db.example.org:5432/app slack=xoxb-424242424242-AbCdEf1234 \
         aws={aws_40} gcp={gcp_39} enc=GEN4276380012345679XYZ eq=4276380012345679 tg=tg-424242424242-abcdef"
    );

    let full_rust = rust
        .scan_text(&rust_plan, &mut rust_scratch, &text, None)
        .unwrap();
    let full_ref = reference
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    assert_eq!(full_rust, full_ref);

    let keys: Vec<&str> = full_rust
        .findings
        .iter()
        .map(|f| f.detector_key.as_str())
        .collect();
    assert_eq!(
        keys,
        vec![
            "secret.dsn_uri",
            "secret.slack_token",
            "secret.aws_secret_key",
            "secret.gcp_api_key",
            "card.pan",
            "card.pan",
            "ru.inn.12",
        ]
    );

    for stripe_size in [32usize, 64, 128] {
        let striped_rust = rust
            .scan_text_striped(&rust_plan, &mut rust_scratch, &text, stripe_size, None)
            .unwrap();
        let striped_ref = reference
            .scan_text_striped(&ref_plan, &mut ref_scratch, &text, stripe_size, None)
            .unwrap();
        assert_eq!(
            striped_rust, full_rust,
            "rust striped mismatch at {stripe_size}"
        );
        assert_eq!(
            striped_ref, full_rust,
            "ref striped mismatch at {stripe_size}"
        );
    }

    // Case 5: External conflict C (card.pan) overlapping left edge of composite A (secret.slack_token)
    // without touching nested B (ru.inn.12) -> C wins, A rejected, B survives!
    let pack_ext = build_signed_pack(
        &sk,
        &[slack_ext_det, inn_det, card_detector_cbor(0, 0)],
        &dicts,
    );
    let rust_ext_plan = rust
        .compile_pack(Arc::clone(&pack_ext), &BTreeSet::new())
        .unwrap();
    let ref_ext_plan = reference.compile_pack(pack_ext, &BTreeSet::new()).unwrap();
    let mut rust_ext_scratch = rust
        .new_scratch(&rust_ext_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_ext_scratch = reference
        .new_scratch(&ref_ext_plan, ScratchBudget::default())
        .unwrap();

    // card.pan matches [4..20) = "4276380012345679"
    // slack_ext_det matches [8..45) = "380012345679xoxb-424242424242-AbCdEf12"
    // ru.inn.12 matches [25..37) = "424242424242" (completely disjoint from card.pan!)
    let ext_text = "key=4276380012345679xoxb-424242424242-AbCdEf12 end";
    let ext_full_rust = rust
        .scan_text(&rust_ext_plan, &mut rust_ext_scratch, ext_text, None)
        .unwrap();
    let ext_full_ref = reference
        .scan_text(&ref_ext_plan, &mut ref_ext_scratch, ext_text, None)
        .unwrap();
    assert_eq!(ext_full_rust, ext_full_ref);
    assert_eq!(
        ext_full_rust
            .findings
            .iter()
            .map(|f| f.detector_key.as_str())
            .collect::<Vec<_>>(),
        vec!["card.pan", "ru.inn.12"]
    );

    for stripe_size in [8usize, 16, 24, 32] {
        let striped_rust = rust
            .scan_text_striped(
                &rust_ext_plan,
                &mut rust_ext_scratch,
                ext_text,
                stripe_size,
                None,
            )
            .unwrap();
        let striped_ref = reference
            .scan_text_striped(
                &ref_ext_plan,
                &mut ref_ext_scratch,
                ext_text,
                stripe_size,
                None,
            )
            .unwrap();
        assert_eq!(striped_rust, ext_full_rust);
        assert_eq!(striped_ref, ext_full_rust);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn pem_4kib_striped_overlap_matches_unstriped_and_preserves_external_conflict_parity() {
    let sk = signing_key_from_byte(32);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638"]));

    // PEM detector with max_match_bytes == 4096 (4 KiB):
    // "-----BEGIN PRIVATE KEY-----" (27 B) + body <= 4044 B + "-----END PRIVATE KEY-----" (25 B) = 4096 B
    let pem_det = cbor_detector(
        "secret.pem_private_key",
        "1.0.0",
        r"-----BEGIN PRIVATE KEY-----[A-Za-z0-9+/=\n]{16,4044}-----END PRIVATE KEY-----",
        &[],
        Some(4096),
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::Raw,
        &[ValidatorSpec::NotDegenerate],
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        0,
        0,
    );
    let inn_det = cbor_detector(
        "ru.inn.12",
        "1.0.0",
        r"\d{12}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::Luhn],
        0.0,
        0.5,
        6.0,
        &[],
        &[],
        0,
        0,
    );
    // External card.pan overlapping the tail/boundary of a second PEM if placed adjacent,
    // or a prefix pattern overlapping "-----BEGIN" on left edge of PEM.
    let prefix_conflict = cbor_detector(
        "test.pem_header_conflict",
        "1.0.0",
        r"HDR4276380012345679-----BEGIN ",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::Luhn],
        0.0,
        0.5,
        6.0,
        &[],
        &[],
        0,
        0,
    );

    let pack = build_signed_pack(&sk, &[pem_det, inn_det, prefix_conflict], &dicts);
    let rust = RustEngine::new();
    let reference = ReferenceEngine::new();
    let rust_plan = rust
        .compile_pack(Arc::clone(&pack), &BTreeSet::new())
        .unwrap();
    let ref_plan = reference.compile_pack(pack, &BTreeSet::new()).unwrap();
    assert!(rust_plan.max_match_bytes() >= 4096);
    assert!(ref_plan.max_match_bytes() >= 4096);

    let mut rust_scratch = rust
        .new_scratch(&rust_plan, ScratchBudget::default())
        .unwrap();
    let mut ref_scratch = reference
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();

    // Build an exact 4096-byte (4 KiB) PEM block embedding a valid 12-digit Luhn inside its middle!
    let mut pem_4k = String::from("-----BEGIN PRIVATE KEY-----\n");
    pem_4k.push_str(&"A".repeat(2000));
    pem_4k.push_str("424242424242"); // nested ru.inn.12 at ~2028..2040
    pem_4k.push_str(&"B".repeat(2031));
    pem_4k.push_str("-----END PRIVATE KEY-----");
    assert_eq!(pem_4k.len(), 4096);

    // Block 1: standalone 4 KiB PEM crossing stripe boundaries (no external conflict) -> PEM wins, suppresses nested INN.
    // Block 2: 4 KiB PEM whose left edge is overlapped by higher-priority prefix_conflict -> prefix_conflict wins, nested INN survives!
    let mut text = "x".repeat(500);
    text.push_str(&pem_4k);
    text.push_str(&"y".repeat(600));
    text.push_str("HDR4276380012345679");
    text.push_str(&pem_4k);
    text.push_str(&"z".repeat(500));

    let full_rust = rust
        .scan_text(&rust_plan, &mut rust_scratch, &text, None)
        .unwrap();
    let full_ref = reference
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    assert_eq!(full_rust, full_ref);
    assert_eq!(
        full_rust
            .findings
            .iter()
            .map(|f| f.detector_key.as_str())
            .collect::<Vec<_>>(),
        vec![
            "secret.pem_private_key",
            "test.pem_header_conflict",
            "ru.inn.12",
        ]
    );

    for stripe_size in [512usize, 1024, 2048, 4096] {
        let striped_rust = rust
            .scan_text_striped(&rust_plan, &mut rust_scratch, &text, stripe_size, None)
            .unwrap();
        let striped_ref = reference
            .scan_text_striped(&ref_plan, &mut ref_scratch, &text, stripe_size, None)
            .unwrap();
        assert_eq!(
            striped_rust, full_rust,
            "PEM 4KiB rust striped mismatch at {stripe_size}"
        );
        assert_eq!(
            striped_ref, full_rust,
            "PEM 4KiB ref striped mismatch at {stripe_size}"
        );
    }

    // Also verify scan_window_candidates + resolve_closed_stream_components_before parity on 4 KiB PEM
    let windows = ads_types::split_utf8_overlap_windows(
        text.as_bytes(),
        1024,
        rust_plan.max_left_ctx(),
        rust_plan.max_match_bytes(),
        rust_plan.max_right_ctx(),
    );
    assert!(
        windows
            .iter()
            .filter(|w| !w.is_eof)
            .all(|w| w.window_end - w.core_end >= 4096),
        "non-EOF stripe overlap must be >= 4 KiB for 4 KiB PEM"
    );
    let mut stream_cands = Vec::new();
    let mut stream_findings = Vec::new();
    let win_count = windows.len();
    for (idx, w) in windows.iter().enumerate() {
        let out = scan_window_candidates(
            &rust_plan,
            &mut rust_scratch,
            WindowSlice {
                bytes: &text[w.window_start..w.window_end],
                window: StreamOverlapWindow {
                    core_start: w.core_start as u64,
                    core_end: w.core_end as u64,
                    window_start: w.window_start as u64,
                    window_end: w.window_end as u64,
                    is_bof: w.is_bof,
                    is_eof: w.is_eof,
                },
            },
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        stream_cands.extend(out.candidates);
        let cutoff = (idx + 1 < win_count).then_some(w.core_end as u64);
        let flushed = resolve_closed_stream_components_before(&mut stream_cands, cutoff, |id| {
            rust_plan.detector_key(id)
        });
        stream_findings.extend(flushed.findings);
    }
    assert_eq!(stream_cands.len(), 0);
    assert_eq!(
        stream_findings
            .iter()
            .map(|f| (f.detector_key.as_str(), f.start, f.end))
            .collect::<Vec<_>>(),
        full_rust
            .findings
            .iter()
            .map(|f| (f.detector_key.as_str(), f.start as u64, f.end as u64))
            .collect::<Vec<_>>()
    );
}

#[test]
fn record_field_reexports_ads_types_record_field() {
    let from_types: ads_types::RecordField<'_> = ads_types::RecordField::new("email", "a@b.test");
    let from_contracts: ads_detect::contracts::RecordField<'_> = from_types;
    let from_root: RecordField<'_> = from_contracts;
    assert_eq!(from_root, from_types);
}

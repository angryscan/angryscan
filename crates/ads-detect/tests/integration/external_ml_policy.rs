use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ads_detect::{
    AnalyzerBackend, AnalyzerOutput, CustomValidator, DEFAULT_SCRATCH_MAX_BYTES, DetectionPlan,
    ExternalSpanSignal, RecordField, ScanProfile, ScratchBudget, WindowSlice,
    scan_record_with_analyzers, scan_text_with_analyzers, scan_window_candidates_with_analyzers,
    scan_window_candidates_with_analyzers_and_core, scorer::sigmoid,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{FindingFlags, Normalizer, Severity, StreamOverlapWindow};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, ValidatorStrength, Verdict};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_signed_pack(
    sk: &SigningKey,
    detectors: &[ciborium::Value],
    dictionaries: &InMemoryDictionaryProvider,
) -> Arc<Pack> {
    let payload = cbor!({
        "pack_version" => "1.0.0",
        "min_engine_abi" => 2u16,
        "detectors" => detectors,
        "dictionaries" => ciborium::Value::serialized(dictionaries).unwrap(),
        "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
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

    let mut pack_bytes = Vec::with_capacity(signed_msg.len() + 64);
    pack_bytes.extend_from_slice(&header);
    pack_bytes.extend_from_slice(&sig.to_bytes());
    pack_bytes.extend_from_slice(&compressed);

    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap())
}

#[allow(clippy::too_many_arguments)]
fn make_detector(
    key: &str,
    pattern: &str,
    boundary: &BoundaryRule,
    validators: &[ValidatorSpec],
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    external_llr_weight: f64,
    external: Option<&ExternalPolicy>,
) -> ciborium::Value {
    let mut map = vec![
        (
            ciborium::Value::Text(String::from("key")),
            ciborium::Value::Text(key.to_owned()),
        ),
        (
            ciborium::Value::Text(String::from("version")),
            ciborium::Value::Text(String::from("1.0.0")),
        ),
        (
            ciborium::Value::Text(String::from("severity")),
            ciborium::Value::serialized(&Severity::High).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("category")),
            ciborium::Value::Text(String::from("pii")),
        ),
        (
            ciborium::Value::Text(String::from("tags")),
            ciborium::Value::Array(Vec::new()),
        ),
        (
            ciborium::Value::Text(String::from("pattern")),
            ciborium::Value::Text(pattern.to_owned()),
        ),
        (
            ciborium::Value::Text(String::from("capabilities_required")),
            ciborium::Value::Array(Vec::new()),
        ),
        (
            ciborium::Value::Text(String::from("boundary")),
            ciborium::Value::serialized(boundary).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("normalizer")),
            ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("normalizer_version")),
            ciborium::Value::Integer(1u16.into()),
        ),
        (
            ciborium::Value::Text(String::from("validators")),
            ciborium::Value::serialized(validators).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("recognizer")),
            ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("scoring")),
            cbor!({
                "prior" => prior,
                "report_threshold" => report_threshold,
                "pattern_llr" => pattern_llr,
                "left_ctx" => 0usize,
                "right_ctx" => 0usize,
                "context_weights" => BTreeMap::<String, f64>::new(),
                "field_weights" => BTreeMap::<String, f64>::new(),
                "external_llr_weight" => external_llr_weight,
            })
            .unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("mask_default")),
            ciborium::Value::serialized(&MaskConfig {
                strategy: MaskStrategy::PreserveFormat,
                keep_first: 2,
                keep_last: 2,
                mask_char: '*',
            })
            .unwrap(),
        ),
    ];
    if let Some(ext) = external {
        map.push((
            ciborium::Value::Text(String::from("external")),
            ciborium::Value::serialized(ext).unwrap(),
        ));
    }
    ciborium::Value::Map(map)
}

struct FnAnalyzer {
    id: &'static str,
    f: Box<dyn Fn(&str) -> AnalyzerOutput + Send + Sync>,
}

impl AnalyzerBackend for FnAnalyzer {
    fn backend_id(&self) -> &str {
        self.id
    }

    fn analyze_text(&self, text: &str) -> AnalyzerOutput {
        (self.f)(text)
    }
}

struct FixedCustomValidator {
    verdict: Verdict,
}

impl CustomValidator for FixedCustomValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        _candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        out_verdicts.fill(self.verdict);
    }
}

#[test]
fn boost_only_contains_low_iou_boosts_without_external_analyzer_flag() {
    let sk = signing_key(101);
    let dicts = InMemoryDictionaryProvider::new();

    // Regex matches full address "г. Москва, ул. Ленина, д. 5" (base logit = -2.0 + 0.0 = -2.0 < 0.5).
    // With boost_only signal on "Москва" (external_llr = 4.0, weight = 1.0 -> logit = +2.0 >= 0.5).
    let d_addr = make_detector(
        "ru.address",
        r"г\. Москва, ул\. Ленина, д\. 5",
        &BoundaryRule::symmetric(BoundarySpec::None),
        &[],
        -2.0,
        0.5,
        0.0,
        1.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            ..ExternalPolicy::default()
        }),
    );

    let pack = build_signed_pack(&sk, &[d_addr], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "г. Москва, ул. Ленина, д. 5 и отдельно Казань";
    let moscow_start = text.find("Москва").unwrap();
    let moscow_end = moscow_start + "Москва".len();
    let kazan_start = text.find("Казань").unwrap();
    let kazan_end = kazan_start + "Казань".len();

    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "loc-boost",
        f: Box::new(move |_| AnalyzerOutput {
            signals: vec![
                // Nested inside ru.address span with IoU < 0.5, boost_only = true -> MUST boost!
                ExternalSpanSignal {
                    detector_key: String::from("ru.address"),
                    start: moscow_start,
                    end: moscow_end,
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 4.0,
                    boost_only: true,
                },
                // Unmatched boost_only = true signal -> MUST NOT emit standalone even with allow_standalone = true!
                ExternalSpanSignal {
                    detector_key: String::from("ru.address"),
                    start: kazan_start,
                    end: kazan_end,
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 6.0,
                    boost_only: true,
                },
            ],
            fault: None,
        }),
    });

    let out = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        None,
        &[analyzer],
    )
    .unwrap();

    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].detector_key, "ru.address");
    assert_eq!(
        &text[out.findings[0].start..out.findings[0].end],
        "г. Москва, ул. Ленина, д. 5"
    );
    assert!(
        !out.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "regex finding boosted by ML must NOT have EXTERNAL_ANALYZER flag"
    );
}

#[test]
fn rejected_regex_candidate_does_not_absorb_standalone_ml_signal() {
    let sk = signing_key(102);
    let dicts = InMemoryDictionaryProvider::new();

    // `us.full_name` regex matches "Elena Kolesnikova", but `det.validators` rejects it
    // (MinLength(100) fails), while `standalone_validators` is empty and `allow_standalone = true`.
    let d_name = make_detector(
        "us.full_name",
        r"[A-Z][a-z]{2,15} [A-Z][a-z]{2,15}",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[ValidatorSpec::TokenStats {
            min_tokens: 5,
            max_tokens: 10,
            min_unique_tokens: 0,
        }],
        -1.0,
        0.6,
        0.5,
        1.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            standalone_validators: Vec::new(),
            ..ExternalPolicy::default()
        }),
    );

    let pack = build_signed_pack(&sk, &[d_name], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "Contact: Elena Kolesnikova";
    let span_start = text.find("Elena Kolesnikova").unwrap();
    let span_end = span_start + "Elena Kolesnikova".len();

    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "ner-name",
        f: Box::new(move |t| {
            let s = t.find("Elena Kolesnikova").unwrap();
            AnalyzerOutput {
                signals: vec![ExternalSpanSignal {
                    detector_key: String::from("us.full_name"),
                    start: s,
                    end: s + "Elena Kolesnikova".len(),
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 3.5,
                    boost_only: false,
                }],
                fault: None,
            }
        }),
    });

    // Text path
    let out_text = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&analyzer)],
    )
    .unwrap();
    assert_eq!(out_text.findings.len(), 1);
    assert_eq!(out_text.findings[0].start, span_start);
    assert_eq!(out_text.findings[0].end, span_end);
    assert!(
        out_text.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "rejected regex must not absorb ML signal; standalone ML must emit EXTERNAL_ANALYZER"
    );

    // Record path
    let fields = [RecordField {
        name: "notes",
        value: text,
    }];
    let out_rec = scan_record_with_analyzers(
        &plan,
        &mut scratch,
        &fields,
        ScanProfile::Balanced,
        None,
        &[analyzer],
    )
    .unwrap();
    assert_eq!(out_rec.findings.len(), 1);
    assert!(
        out_rec.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "record path: rejected regex must not absorb ML signal"
    );
}

#[test]
fn negative_external_llr_in_boost_does_not_penalize_regex_finding() {
    let sk = signing_key(103);
    let dicts = InMemoryDictionaryProvider::new();

    // Base logit = 0.5 + 0.5 = 1.0 (sigmoid = 0.731 >= 0.6).
    // Negative external_llr = -2.0 must NOT penalize it!
    let d_fio = make_detector(
        "ru.full_name",
        r"Иван Петров",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[],
        0.5,
        0.6,
        0.5,
        1.0,
        None,
    );

    let pack = build_signed_pack(&sk, &[d_fio], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "Иван Петров";
    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "neg-boost",
        f: Box::new(|t| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: t.len(),
                field_index: None,
                confidence_bp: 1000,
                external_llr: -2.0,
                boost_only: false,
            }],
            fault: None,
        }),
    });

    let out = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&analyzer)],
    )
    .unwrap();
    assert_eq!(out.findings.len(), 1);
    assert!((out.findings[0].confidence - sigmoid(1.0)).abs() < 1e-12);
    assert!(
        !out.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER)
    );

    let out_rec = scan_record_with_analyzers(
        &plan,
        &mut scratch,
        &[RecordField {
            name: "fio",
            value: text,
        }],
        ScanProfile::Balanced,
        None,
        &[analyzer],
    )
    .unwrap();
    assert_eq!(out_rec.findings.len(), 1);
    assert!((out_rec.findings[0].confidence - sigmoid(1.0)).abs() < 1e-12);
}

#[test]
fn allow_standalone_with_zero_scoring_external_llr_weight_not_dropped() {
    let sk = signing_key(104);
    let dicts = InMemoryDictionaryProvider::new();

    // scoring.external_llr_weight = 0.0, but external.allow_standalone = true and standalone_llr_weight = Some(1.0).
    let d_standalone = make_detector(
        "ner.standalone_only",
        r"NEVER_MATCH_XYZ",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[],
        -2.0,
        0.6,
        0.0,
        0.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            ..ExternalPolicy::default()
        }),
    );

    let pack = build_signed_pack(&sk, &[d_standalone], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "Сбербанк";
    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "standalone-only",
        f: Box::new(|t| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ner.standalone_only"),
                start: 0,
                end: t.len(),
                field_index: None,
                confidence_bp: 9000,
                external_llr: 3.0,
                boost_only: false,
            }],
            fault: None,
        }),
    });

    let out = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        None,
        &[analyzer],
    )
    .unwrap();
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].detector_key, "ner.standalone_only");
    assert!(
        out.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER)
    );
    assert!((out.findings[0].confidence - sigmoid(2.0)).abs() < 1e-12);
}

#[test]
fn standalone_ml_checks_boundaries_bof_eof_and_rejects_mid_word() {
    let sk = signing_key(105);
    let dicts = InMemoryDictionaryProvider::new();

    let d_name = make_detector(
        "ru.full_name",
        r"NEVER_MATCH_XYZ",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[],
        -1.0,
        0.6,
        0.0,
        1.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            ..ExternalPolicy::default()
        }),
    );

    let pack = build_signed_pack(&sk, &[d_name], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "Иван в Ивановка и Иван";
    let bof_s = 0;
    let bof_e = "Иван".len();
    let mid_s = text.find("Ивановка").unwrap();
    let mid_e = mid_s + "Иван".len();
    let eof_s = text.rfind("Иван").unwrap();
    let eof_e = text.len();

    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "boundary-check",
        f: Box::new(move |_| AnalyzerOutput {
            signals: vec![
                ExternalSpanSignal {
                    detector_key: String::from("ru.full_name"),
                    start: bof_s,
                    end: bof_e,
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                },
                // Inside "Ивановка" -> MUST be rejected by check_boundaries!
                ExternalSpanSignal {
                    detector_key: String::from("ru.full_name"),
                    start: mid_s,
                    end: mid_e,
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ru.full_name"),
                    start: eof_s,
                    end: eof_e,
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                },
            ],
            fault: None,
        }),
    });

    let out = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&analyzer)],
    )
    .unwrap();
    assert_eq!(
        out.findings.len(),
        2,
        "mid-word 'Иван' in 'Ивановка' must be rejected"
    );
    assert_eq!((out.findings[0].start, out.findings[0].end), (bof_s, bof_e));
    assert_eq!((out.findings[1].start, out.findings[1].end), (eof_s, eof_e));

    // Also test window with is_bof = false, is_eof = false: boundary at start/end of window
    // should fail WordUnicode when is_bof=false / is_eof=false!
    let win_out = scan_window_candidates_with_analyzers(
        &plan,
        &mut scratch,
        WindowSlice {
            bytes: text,
            window: StreamOverlapWindow {
                window_start: 10,
                window_end: 10 + text.len() as u64,
                core_start: 10,
                core_end: 10 + text.len() as u64,
                is_bof: false,
                is_eof: false,
            },
        },
        ScanProfile::Balanced,
        None,
        &[analyzer],
    )
    .unwrap();
    assert!(
        win_out.candidates.is_empty(),
        "when is_bof=false and is_eof=false, word spans touching window edges must fail WordUnicode boundary"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn standalone_scale_thresholds_validators_and_checksum_conflict_priority() {
    let sk = signing_key(106);
    let dicts = InMemoryDictionaryProvider::new();

    // `ru.legal_entity_name`:
    //   standalone_prior = -1.0, standalone_llr_weight = 1.0
    //   With external_llr = 1.5 -> logit = +0.5 -> sigmoid = 0.622459
    //   Balanced threshold override = 0.72 -> REJECTED in Balanced
    //   HighRecall threshold override = 0.50 -> ACCEPTED in HighRecall
    //   det.validators has MinLength(100) (would fail!), standalone_validators has MinLength(3) (passes).
    //   standalone_validator_strength = None -> computed from standalone_validators (Format/None < ChecksumOrCrypto).
    let d_org = make_detector(
        "ru.legal_entity_name",
        r"NEVER_MATCH_XYZ",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[ValidatorSpec::TokenStats {
            min_tokens: 5,
            max_tokens: 10,
            min_unique_tokens: 0,
        }],
        -5.0,
        0.5,
        0.0,
        0.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            standalone_threshold_override: Some(0.72),
            standalone_high_recall_threshold_override: Some(0.50),
            standalone_validators: vec![ValidatorSpec::TokenStats {
                min_tokens: 1,
                max_tokens: 5,
                min_unique_tokens: 0,
            }],
            standalone_validator_strength: None,
        }),
    );

    // Overlapping regex detector with ChecksumOrCrypto strength (via CustomValidator passing).
    let d_checksum = make_detector(
        "secret.checksum_token",
        r"Сбербанк",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[ValidatorSpec::CustomValidator {
            plugin_id: String::from("chk.plugin"),
        }],
        1.0,
        0.5,
        1.0,
        0.0,
        None,
    );

    let pack = build_signed_pack(&sk, &[d_org, d_checksum], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    // Part A: threshold override Balanced (0.72) vs HighRecall (0.50)
    let text_solo = "Газпром";
    let analyzer_solo: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "org-ner",
        f: Box::new(|t| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ru.legal_entity_name"),
                start: 0,
                end: t.len(),
                field_index: None,
                confidence_bp: 7000,
                external_llr: 1.5, // logit = 0.5 -> sigmoid = 0.6224 < 0.72, >= 0.50
                boost_only: false,
            }],
            fault: None,
        }),
    });

    let out_bal = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text_solo,
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&analyzer_solo)],
    )
    .unwrap();
    assert!(
        out_bal.findings.is_empty(),
        "sigmoid(0.5)=0.622 must be rejected by standalone_threshold_override=0.72"
    );

    let out_hr = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text_solo,
        ScanProfile::HighRecall,
        None,
        &[analyzer_solo],
    )
    .unwrap();
    assert_eq!(out_hr.findings.len(), 1);
    assert_eq!(out_hr.findings[0].detector_key, "ru.legal_entity_name");
    assert!(
        out_hr.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER)
    );

    // Part B: ChecksumOrCrypto beats standalone ML on identical span "Сбербанк"
    let text_conflict = "Сбербанк";
    let analyzer_conflict: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "org-conflict",
        f: Box::new(|t| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ru.legal_entity_name"),
                start: 0,
                end: t.len(),
                field_index: None,
                confidence_bp: 9900,
                external_llr: 6.0, // very high confidence, but weaker validator strength
                boost_only: false,
            }],
            fault: None,
        }),
    });
    let cv = FixedCustomValidator {
        verdict: Verdict::Pass,
    };
    let out_conflict = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text_conflict,
        ScanProfile::Balanced,
        Some(&cv),
        &[analyzer_conflict],
    )
    .unwrap();
    assert_eq!(out_conflict.findings.len(), 1);
    assert_eq!(
        out_conflict.findings[0].detector_key, "secret.checksum_token",
        "ChecksumOrCrypto must beat standalone ML in conflict resolution"
    );
    assert_eq!(
        out_conflict.findings[0].validator_strength,
        ValidatorStrength::ChecksumOrCrypto
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn deferred_regex_absorption_and_non_absorption_in_text_and_record() {
    let sk = signing_key(107);
    let dicts = InMemoryDictionaryProvider::new();

    // Regex detector with CustomValidator in `det.validators` AND `allow_standalone = true`
    // (with empty `standalone_validators`, bypassing `inputs.has_custom_validator`).
    let d_deferred = make_detector(
        "ner.deferred_regex",
        r"Сбербанк",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[ValidatorSpec::CustomValidator {
            plugin_id: String::from("ml.deferred.cv"),
        }],
        0.5,
        0.5,
        0.5,
        1.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            standalone_validators: Vec::new(),
            standalone_validator_strength: Some(ValidatorStrength::StructuralOrDictionary),
            ..ExternalPolicy::default()
        }),
    );

    let pack = build_signed_pack(&sk, &[d_deferred], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "Сбербанк";
    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "deferred-ml",
        f: Box::new(|t| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ner.deferred_regex"),
                start: 0,
                end: t.len(),
                field_index: None,
                confidence_bp: 9500,
                external_llr: 3.0,
                boost_only: false,
            }],
            fault: None,
        }),
    });

    // 1. CustomValidator rejects regex (Verdict::Fail) -> must NOT absorb ML signal -> standalone emits EXTERNAL_ANALYZER!
    let cv_fail = FixedCustomValidator {
        verdict: Verdict::Fail,
    };
    let out_text_fail = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        Some(&cv_fail),
        &[Arc::clone(&analyzer)],
    )
    .unwrap();
    assert_eq!(out_text_fail.findings.len(), 1);
    assert!(
        out_text_fail.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "text path: rejected Deferred regex must not absorb ML signal"
    );
    assert_eq!(
        out_text_fail.findings[0].validator_strength,
        ValidatorStrength::StructuralOrDictionary
    );

    let out_rec_fail = scan_record_with_analyzers(
        &plan,
        &mut scratch,
        &[RecordField {
            name: "org",
            value: text,
        }],
        ScanProfile::Balanced,
        Some(&cv_fail),
        &[Arc::clone(&analyzer)],
    )
    .unwrap();
    assert_eq!(out_rec_fail.findings.len(), 1);
    assert!(
        out_rec_fail.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "record path: rejected Deferred regex must not absorb ML signal"
    );

    // 2. CustomValidator accepts regex (Verdict::Pass) -> absorbs ML signal -> regex finding WITHOUT EXTERNAL_ANALYZER!
    let cv_pass = FixedCustomValidator {
        verdict: Verdict::Pass,
    };
    let out_text_pass = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        Some(&cv_pass),
        &[Arc::clone(&analyzer)],
    )
    .unwrap();
    assert_eq!(out_text_pass.findings.len(), 1);
    assert!(
        !out_text_pass.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "text path: surviving Deferred regex must absorb ML signal"
    );
    assert_eq!(
        out_text_pass.findings[0].validator_strength,
        ValidatorStrength::ChecksumOrCrypto
    );

    let out_rec_pass = scan_record_with_analyzers(
        &plan,
        &mut scratch,
        &[RecordField {
            name: "org",
            value: text,
        }],
        ScanProfile::Balanced,
        Some(&cv_pass),
        &[analyzer],
    )
    .unwrap();
    assert_eq!(out_rec_pass.findings.len(), 1);
    assert!(
        !out_rec_pass.findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "record path: surviving Deferred regex must absorb ML signal"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn window_analyzer_slicing_max_standalone_match_bytes_and_dedup() {
    let sk = signing_key(108);
    let dicts = InMemoryDictionaryProvider::new();

    // Linear standalone detector with pattern max_match_bytes = 200 (never matches test text)
    let d_org = make_detector(
        "ru.org",
        r"NEVER_MATCH_ORG_[A-Za-z]{1,184}",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[],
        -5.0,
        0.6,
        0.0,
        1.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            ..ExternalPolicy::default()
        }),
    );
    let d_regex = make_detector(
        "test.marker",
        r"MARK-\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[],
        1.0,
        0.5,
        1.0,
        0.0,
        None,
    );

    let pack = build_signed_pack(&sk, &[d_org, d_regex], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    assert_eq!(plan.max_standalone_match_bytes(), 200);

    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    // Build a window with 4096 B left context (containing a regex marker MARK-1234),
    // a 200 B core, and 500 B right context.
    let left_ctx = format!("MARK-1234 {}", "x ".repeat(2043));
    let core_start_rel = left_ctx.len();
    let entity = "AlphaBetaGammaCorp ".repeat(10); // 190 B > 128 B
    let entity = entity.trim_end(); // 189 B
    // Place entity starting 30 B before core_end_rel so it extends 159 B into right tail!
    let core_prefix = "y ".repeat(50); // 100 B
    let core_end_rel = core_start_rel + core_prefix.len() + 30;
    let right_tail = " z".repeat(250);
    let full_text = format!("{left_ctx}{core_prefix}{entity}{right_tail}");

    let seen_slices: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_slices);
    let entity_owned = entity.to_owned();
    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "slice-recorder",
        f: Box::new(move |slice| {
            seen_clone.lock().unwrap().push(slice.to_owned());
            let mut signals = Vec::new();
            if let Some(pos) = slice.find(&entity_owned) {
                // Emit duplicate signals for the exact same span to verify deduplication!
                signals.push(ExternalSpanSignal {
                    detector_key: String::from("ru.org"),
                    start: pos,
                    end: pos + entity_owned.len(),
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                });
                signals.push(ExternalSpanSignal {
                    detector_key: String::from("ru.org"),
                    start: pos,
                    end: pos + entity_owned.len(),
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 4.0,
                    boost_only: false,
                });
            }
            AnalyzerOutput {
                signals,
                fault: None,
            }
        }),
    });

    let full_window = StreamOverlapWindow {
        window_start: 0,
        window_end: full_text.len() as u64,
        core_start: 0,
        core_end: full_text.len() as u64,
        is_bof: true,
        is_eof: false,
    };

    let out = scan_window_candidates_with_analyzers_and_core(
        &plan,
        &mut scratch,
        WindowSlice {
            bytes: &full_text,
            window: full_window,
        },
        Some(core_start_rel..core_end_rel),
        ScanProfile::Balanced,
        None,
        &[analyzer],
    )
    .unwrap();

    // 1. Analyzer did NOT scan the full 4096 B left context (left_pad <= 128 B).
    let slices = seen_slices.lock().unwrap();
    assert_eq!(slices.len(), 1);
    assert!(
        !slices[0].contains("MARK-1234"),
        "analyzer must NOT scan the distant 4 KiB left context"
    );
    assert!(
        slices[0].len() <= 128 + (core_end_rel - core_start_rel) + 200 + 64,
        "analyzer slice length {} exceeded bounded pad budget",
        slices[0].len()
    );
    assert!(
        slices[0].contains(entity),
        "analyzer must receive full 189 B entity via right_pad >= max_standalone_match_bytes"
    );

    // 2. Regex marker in the distant 4 KiB left context IS still present in candidates (for MaskAllFindings).
    let regex_hits: Vec<_> = out
        .candidates
        .iter()
        .filter(|c| plan.detector_key(c.detector_id) == Some("test.marker"))
        .collect();
    assert_eq!(regex_hits.len(), 1);

    // 3. Standalone ML entity is emitted EXACTLY ONCE (deduped) with EXTERNAL_ANALYZER and max ext_llr=4.0!
    let ml_hits: Vec<_> = out
        .candidates
        .iter()
        .filter(|c| plan.detector_key(c.detector_id) == Some("ru.org"))
        .collect();
    assert_eq!(
        ml_hits.len(),
        1,
        "duplicate standalone signals must be deduped"
    );
    assert!(ml_hits[0].flags.contains(FindingFlags::EXTERNAL_ANALYZER));
    assert_eq!(
        &full_text
            [usize::try_from(ml_hits[0].start).unwrap()..usize::try_from(ml_hits[0].end).unwrap()],
        entity
    );
    assert!((ml_hits[0].confidence - sigmoid(3.0)).abs() < 1e-12);
}

#[test]
#[allow(clippy::too_many_lines)]
fn surviving_regex_absorbs_all_matching_signals_from_multiple_analyzers() {
    let sk = signing_key(108);
    let dicts = InMemoryDictionaryProvider::new();

    // Test both immediate (no custom validator) and deferred (custom validator) regex paths.
    for with_custom_validator in [false, true] {
        let validators: Vec<ValidatorSpec> = if with_custom_validator {
            vec![ValidatorSpec::CustomValidator {
                plugin_id: String::from("test.pass"),
            }]
        } else {
            Vec::new()
        };
        let d_fio = make_detector(
            "ru.full_name",
            r"Иван Петров",
            &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            &validators,
            0.5,
            0.6,
            0.5,
            1.0,
            Some(&ExternalPolicy {
                allow_standalone: true,
                standalone_prior: Some(-1.0),
                standalone_llr_weight: Some(1.0),
                ..ExternalPolicy::default()
            }),
        );

        let pack = build_signed_pack(&sk, &[d_fio], &dicts);
        let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
        let mut scratch = plan
            .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
            .unwrap();

        let text = "Иван Петров";
        // Analyzer 1 emits boost_only exact signal with higher LLR (4.0) so it wins match_external_llr.
        let a1: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
            id: "boost-exact",
            f: Box::new(|t| AnalyzerOutput {
                signals: vec![ExternalSpanSignal {
                    detector_key: String::from("ru.full_name"),
                    start: 0,
                    end: t.len(),
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 4.0,
                    boost_only: true,
                }],
                fault: None,
            }),
        });
        // Analyzer 2 emits standalone-capable exact/overlapping signal (3.0) on the same regex span.
        let a2: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
            id: "standalone-dup",
            f: Box::new(|t| AnalyzerOutput {
                signals: vec![ExternalSpanSignal {
                    detector_key: String::from("ru.full_name"),
                    start: 0,
                    end: t.len(),
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                }],
                fault: None,
            }),
        });

        let pass_validator = FixedCustomValidator {
            verdict: Verdict::Pass,
        };
        let custom: Option<&dyn CustomValidator> = if with_custom_validator {
            Some(&pass_validator)
        } else {
            None
        };

        let win = StreamOverlapWindow {
            window_start: 0,
            window_end: text.len() as u64,
            core_start: 0,
            core_end: text.len() as u64,
            is_bof: true,
            is_eof: true,
        };
        let out = scan_window_candidates_with_analyzers(
            &plan,
            &mut scratch,
            WindowSlice {
                bytes: text,
                window: win,
            },
            ScanProfile::Balanced,
            custom,
            &[Arc::clone(&a1), Arc::clone(&a2)],
        )
        .unwrap();

        assert_eq!(
            out.candidates.len(),
            1,
            "with_custom={with_custom_validator}: surviving regex must absorb ALL matching ML signals, got {:?}",
            out.candidates
        );
        assert!(
            !out.candidates[0]
                .flags
                .contains(FindingFlags::EXTERNAL_ANALYZER),
            "with_custom={with_custom_validator}: surviving candidate must be regex, not leaked standalone ML"
        );
        assert!((out.candidates[0].confidence - sigmoid(5.0)).abs() < 1e-12);

        // Also check record path (RustRecordDriver).
        let out_rec = scan_record_with_analyzers(
            &plan,
            &mut scratch,
            &[RecordField {
                name: "fio",
                value: text,
            }],
            ScanProfile::Balanced,
            custom,
            &[a1, a2],
        )
        .unwrap();
        assert_eq!(out_rec.findings.len(), 1);
        assert!(
            !out_rec.findings[0]
                .flags
                .contains(FindingFlags::EXTERNAL_ANALYZER)
        );
        assert!((out_rec.findings[0].confidence - sigmoid(5.0)).abs() < 1e-12);
    }
}

#[test]
fn negative_exact_signal_does_not_shadow_positive_overlapping_signal() {
    let sk = signing_key(109);
    let dicts = InMemoryDictionaryProvider::new();

    // Base logit = -2.0 + 0.5 = -1.5 (sigmoid = 0.182 < 0.6) -> regex alone fails threshold.
    // With positive boost +3.0 => logit = +1.5 (sigmoid = 0.818 >= 0.6) -> regex survives!
    let d_fio = make_detector(
        "ru.full_name",
        r"Иван Петров",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        &[],
        -2.0,
        0.6,
        0.5,
        1.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            ..ExternalPolicy::default()
        }),
    );

    let pack = build_signed_pack(&sk, &[d_fio], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "Иван Петров";
    let overlap_end = "Иван Петр".len(); // 17 B of 21 B => IoU = 17/21 >= 0.5

    // Analyzer 1 emits a negative (-2.0) signal on the EXACT span.
    let neg_exact: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "neg-exact",
        f: Box::new(|t| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: t.len(),
                field_index: None,
                confidence_bp: 1000,
                external_llr: -2.0,
                boost_only: false,
            }],
            fault: None,
        }),
    });
    // Analyzer 2 emits a positive (+3.0) standalone-capable signal on an overlapping span (IoU >= 0.5).
    let pos_overlap: Arc<dyn AnalyzerBackend> = Arc::new(FnAnalyzer {
        id: "pos-overlap",
        f: Box::new(move |_| AnalyzerOutput {
            signals: vec![ExternalSpanSignal {
                detector_key: String::from("ru.full_name"),
                start: 0,
                end: overlap_end,
                field_index: None,
                confidence_bp: 9000,
                external_llr: 3.0,
                boost_only: false,
            }],
            fault: None,
        }),
    });

    let win = StreamOverlapWindow {
        window_start: 0,
        window_end: text.len() as u64,
        core_start: 0,
        core_end: text.len() as u64,
        is_bof: true,
        is_eof: true,
    };
    let out = scan_window_candidates_with_analyzers(
        &plan,
        &mut scratch,
        WindowSlice {
            bytes: text,
            window: win,
        },
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&neg_exact), Arc::clone(&pos_overlap)],
    )
    .unwrap();

    assert_eq!(
        out.candidates.len(),
        1,
        "regex must receive +3.0 boost (not shadowed by -2.0) and absorb the positive signal: {:?}",
        out.candidates
    );
    assert!(
        !out.candidates[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER),
        "positive overlapping signal must be absorbed by surviving regex"
    );
    assert!((out.candidates[0].confidence - sigmoid(1.5)).abs() < 1e-12);
}

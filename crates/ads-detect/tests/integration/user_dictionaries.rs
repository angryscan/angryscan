//! Integration tests for `UserDictionaryRule` in `DetectionPlan` and `ReferencePlan`.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, CandidateBackend, CandidateProgram, CandidateRule, CandidateScratch,
    CandidateSpan, DEFAULT_SCRATCH_MAX_BYTES, DetectError, DetectionPlan, Engine,
    MAX_USER_DICTIONARY_ENTRIES, MAX_USER_DICTIONARY_ENTRY_BYTES, PlanOptions, RecordField,
    ReferenceEngine, ReferencePlan, ScanProfile, ScanWindowContext, ScratchBudget,
    USER_RULE_RAW_LOGIT, UserDictionaryRule, UserRegexRule, UserSigBoundary, UserSignature,
    WindowSlice, resolve_closed_stream_components_before, scan_record, scan_text,
    scan_text_striped, scan_text_with_candidates, scan_window_candidates,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern};
use ads_types::{Normalizer, Severity, StreamOverlapWindow, split_utf8_overlap_windows};
use ads_validate::InMemoryDictionaryProvider;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn default_mask() -> MaskConfig {
    MaskConfig {
        strategy: MaskStrategy::Redact,
        keep_first: 0,
        keep_last: 0,
        mask_char: '*',
    }
}

fn build_simple_pack(detectors: &[(&str, &str)]) -> Arc<Pack> {
    let sk = signing_key(77);
    let vk = sk.verifying_key().to_bytes();
    let key_id = compute_pack_key_id(&vk);

    let det_values: Vec<ciborium::Value> = detectors
        .iter()
        .map(|(key, pattern)| {
            let boundary_val =
                ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode))
                    .unwrap();
            let normalizer_val = ciborium::Value::serialized(&Normalizer::Raw).unwrap();
            let recognizer_val = ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap();
            let mask_val = ciborium::Value::serialized(&default_mask()).unwrap();
            let empty_map: BTreeMap<String, f64> = BTreeMap::new();
            let empty_map_val = ciborium::Value::serialized(&empty_map).unwrap();
            cbor!({
                "key" => *key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "pii",
                "pattern" => *pattern,
                "capabilities_required" => [],
                "max_match_bytes" => null,
                "boundary" => boundary_val,
                "normalizer" => normalizer_val,
                "normalizer_version" => 1u64,
                "validators" => [],
                "recognizer" => recognizer_val,
                "scoring" => {
                    "prior" => 0.0,
                    "report_threshold" => 0.5,
                    "pattern_llr" => 2.0,
                    "field_weights" => empty_map_val,
                    "context_weights" => empty_map_val,
                    "left_ctx" => 0u64,
                    "right_ctx" => 0u64,
                    "full_cell_llr" => 0.0,
                    "field_token_weights" => empty_map_val,
                    "peer_detector_weights" => empty_map_val,
                    "high_recall_threshold" => null,
                    "external_llr_weight" => 1.0,
                },
                "mask_default" => mask_val,
                "external" => null,
            })
            .unwrap()
        })
        .collect();

    let dictionaries = InMemoryDictionaryProvider::new();
    let payload_val = cbor!({
        "pack_version" => "1.0.0",
        "detectors" => det_values,
        "dictionaries" => ciborium::Value::serialized(&dictionaries).unwrap(),
        "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
    })
    .unwrap();

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload_val, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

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

    let trust = TrustStore::new(false, &[vk]).expect("trust store");
    Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).expect("valid pack"))
}

#[allow(clippy::too_many_lines)]
#[test]
fn parity_boundary_modes_case_folding_and_overlaps() {
    let pack = build_simple_pack(&[("pack.code", r"PACK-[0-9]{4}")]);
    let caps = BTreeSet::new();
    let opts = PlanOptions {
        user_dictionaries: vec![
            UserDictionaryRule {
                key: String::from("user.dict.whole"),
                entries: vec![
                    String::from("Проект Альфа"),
                    String::from("SecretCode-42"),
                    String::from("SecretCode-42"), // duplicate entry
                ],
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: default_mask(),
            },
            UserDictionaryRule {
                key: String::from("user.dict.prefix"),
                entries: vec![String::from("код"), String::from("кодовый")],
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WordPrefix,
                case_insensitive: true,
                mask_default: default_mask(),
            },
            UserDictionaryRule {
                key: String::from("user.dict.sub"),
                entries: vec![String::from("alpha"), String::from("alphabet")],
                severity: Severity::Low,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive: true,
                mask_default: default_mask(),
            },
        ],
        ..Default::default()
    };

    let sources = [(PackSourceKind::Builtin, Arc::clone(&pack))];
    let det_plan =
        DetectionPlan::from_sources_with_options(sources.clone(), &caps, &opts).expect("det plan");
    let ref_plan =
        ReferencePlan::from_sources_with_options(sources, &caps, &opts).expect("ref plan");

    // Exactly 1 DetectorId per dictionary
    assert_eq!(det_plan.detector_count(), 4);
    assert_eq!(ref_plan.detector_count(), 4);
    assert_eq!(det_plan.user_dictionaries().len(), 3);
    assert_eq!(ref_plan.user_dictionaries().len(), 3);

    let whole_id = det_plan.find_detector("user.dict.whole").expect("whole id");
    assert_eq!(ref_plan.find_detector("user.dict.whole"), Some(whole_id));
    assert_eq!(det_plan.detector_key(whole_id), Some("user.dict.whole"));
    assert_eq!(ref_plan.detector_key(whole_id), Some("user.dict.whole"));
    assert_eq!(
        det_plan.user_dictionary(whole_id).map(|d| d.key.as_str()),
        Some("user.dict.whole")
    );
    assert_eq!(
        ref_plan.user_dictionary(whole_id).map(|d| d.key.as_str()),
        Some("user.dict.whole")
    );

    let mut det_scratch = det_plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();
    let ref_engine = ReferenceEngine::new();
    let mut ref_scratch = ref_engine
        .new_scratch(
            &ref_plan,
            ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap(),
        )
        .unwrap();

    let text = "PACK-1234 проект альфа SECRETCODE-42 неSecretCode-42x Кодовый перекод xALPHABETy";
    let det_out = scan_text(&det_plan, &mut det_scratch, text, None).unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();
    assert_eq!(det_out.findings, ref_out.findings);

    // Different words in the same dictionary share the same DetectorId
    let whole_findings: Vec<&str> = det_out
        .findings
        .iter()
        .filter(|f| f.detector_id == whole_id)
        .map(|f| &text[f.start..f.end])
        .collect();
    assert_eq!(whole_findings, vec!["проект альфа", "SECRETCODE-42"]);

    // Verify USER_RULE_RAW_LOGIT and confidence_bp == 10_000
    let cand_out = scan_text_with_candidates(
        &det_plan,
        &mut det_scratch,
        text,
        ScanProfile::Balanced,
        None,
    )
    .unwrap();
    let ref_cand_out = ref_engine
        .scan_text_with_candidates(
            &ref_plan,
            &mut ref_scratch,
            text,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
    assert_eq!(cand_out.candidates, ref_cand_out.candidates);
    for c in cand_out
        .candidates
        .iter()
        .filter(|c| c.detector_key.starts_with("user.dict."))
    {
        assert_eq!(c.confidence_bp, 10_000);
        assert_eq!(c.raw_logit, USER_RULE_RAW_LOGIT);
        assert!(c.passed_threshold);
    }

    // Striped parity (small stripe size crossing UTF-8 and word boundaries)
    for stripe_size in [16, 29, 64] {
        let det_striped =
            scan_text_striped(&det_plan, &mut det_scratch, text, stripe_size, None).unwrap();
        let ref_striped = ref_engine
            .scan_text_striped(&ref_plan, &mut ref_scratch, text, stripe_size, None)
            .unwrap();
        assert_eq!(det_striped.findings, det_out.findings);
        assert_eq!(ref_striped.findings, ref_out.findings);
    }

    // Record scan parity
    let fields = [
        RecordField {
            name: "title",
            value: "Проект Альфа",
        },
        RecordField {
            name: "body",
            value: "SECRETCODE-42 и Кодовый",
        },
    ];
    let det_rec = scan_record(&det_plan, &mut det_scratch, &fields, None).unwrap();
    let ref_rec = ref_engine
        .scan_record(&ref_plan, &mut ref_scratch, &fields, None)
        .unwrap();
    assert_eq!(det_rec.findings, ref_rec.findings);
}

#[test]
fn parity_4096_byte_ci_entry_under_min_scratch_and_stream_windows() {
    let pack = build_simple_pack(&[]);
    let caps = BTreeSet::new();
    let cyrillic_4096 = "П".repeat(2048);
    assert_eq!(cyrillic_4096.len(), MAX_USER_DICTIONARY_ENTRY_BYTES);

    let opts = PlanOptions {
        user_dictionaries: vec![UserDictionaryRule {
            key: String::from("user.dict.max_entry"),
            entries: vec![cyrillic_4096.clone()],
            severity: Severity::Critical,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: true,
            mask_default: default_mask(),
        }],
        ..Default::default()
    };

    let sources = [(PackSourceKind::Builtin, Arc::clone(&pack))];
    let det_plan =
        DetectionPlan::from_sources_with_options(sources.clone(), &caps, &opts).expect("det plan");
    let ref_plan =
        ReferencePlan::from_sources_with_options(sources, &caps, &opts).expect("ref plan");
    assert_eq!(det_plan.max_match_bytes(), 4096);
    assert_eq!(ref_plan.max_match_bytes(), 4096);

    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut det_scratch = det_plan.new_scratch(min_budget).unwrap();
    let ref_engine = ReferenceEngine::new();
    let mut ref_scratch = ref_engine.new_scratch(&ref_plan, min_budget).unwrap();

    let text = format!(
        "{} {} {}",
        "я".repeat(150),
        "п".repeat(2048),
        "я".repeat(150)
    );
    let det_out = scan_text(&det_plan, &mut det_scratch, &text, None).unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    assert_eq!(det_out.findings.len(), 1);
    assert_eq!(det_out.findings, ref_out.findings);
    assert!(det_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // Streaming windows with overlap across the 4096-byte Cyrillic match
    let windows = split_utf8_overlap_windows(
        text.as_bytes(),
        512,
        det_plan.max_left_ctx(),
        det_plan.max_match_bytes(),
        det_plan.max_right_ctx(),
    );
    let mut stream_buf = Vec::new();
    let mut stream_findings = Vec::new();
    for (idx, w) in windows.iter().enumerate() {
        let slice = WindowSlice {
            bytes: &text[w.window_start..w.window_end],
            window: StreamOverlapWindow {
                core_start: w.core_start as u64,
                core_end: w.core_end as u64,
                window_start: w.window_start as u64,
                window_end: w.window_end as u64,
                is_bof: w.is_bof,
                is_eof: w.is_eof,
            },
        };
        let win_out = scan_window_candidates(
            &det_plan,
            &mut det_scratch,
            slice,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        stream_buf.extend(win_out.candidates);
        let cutoff = (idx + 1 < windows.len()).then_some(w.core_end as u64);
        let flushed = resolve_closed_stream_components_before(&mut stream_buf, cutoff, |id| {
            det_plan.detector_key(id)
        });
        stream_findings.extend(flushed.findings);
    }
    assert_eq!(stream_findings.len(), 1);
    assert_eq!(
        stream_findings[0].start,
        u64::try_from(det_out.findings[0].start).unwrap()
    );
    assert_eq!(
        stream_findings[0].end,
        u64::try_from(det_out.findings[0].end).unwrap()
    );
    assert_eq!(
        stream_findings[0].detector_id,
        det_out.findings[0].detector_id
    );
}

#[test]
fn user_dictionary_100k_entries_compiles_and_matches() {
    let pack = build_simple_pack(&[]);
    let caps = BTreeSet::new();
    let entries: Vec<String> = (0..MAX_USER_DICTIONARY_ENTRIES)
        .map(|i| format!("entry_{i:06}"))
        .collect();
    let opts = PlanOptions {
        user_dictionaries: vec![UserDictionaryRule {
            key: String::from("user.dict.large"),
            entries,
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: true,
            mask_default: default_mask(),
        }],
        ..Default::default()
    };

    let sources = [(PackSourceKind::Builtin, Arc::clone(&pack))];
    let det_plan =
        DetectionPlan::from_sources_with_options(sources.clone(), &caps, &opts).expect("det plan");
    let ref_plan =
        ReferencePlan::from_sources_with_options(sources, &caps, &opts).expect("ref plan");
    assert_eq!(det_plan.detector_count(), 1);
    assert_eq!(ref_plan.detector_count(), 1);

    let budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();
    let mut det_scratch = det_plan.new_scratch(budget).unwrap();
    let ref_engine = ReferenceEngine::new();
    let mut ref_scratch = ref_engine.new_scratch(&ref_plan, budget).unwrap();

    let text = "start ENTRY_000001 middle Entry_099999 end";
    let det_out = scan_text(&det_plan, &mut det_scratch, text, None).unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();
    assert_eq!(det_out.findings.len(), 2);
    assert_eq!(det_out.findings, ref_out.findings);
    assert_eq!(
        det_out.findings[0].detector_id,
        det_out.findings[1].detector_id
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn validation_rejects_invalid_user_dictionaries() {
    let pack = build_simple_pack(&[("pack.existing", r"EX-[0-9]{4}")]);
    let caps = BTreeSet::new();
    let sources = [(PackSourceKind::Builtin, Arc::clone(&pack))];

    let make_dict = |key: &str, entries: Vec<String>| UserDictionaryRule {
        key: key.to_owned(),
        entries,
        severity: Severity::Medium,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: false,
        mask_default: default_mask(),
    };

    let invalid_cases: Vec<(&str, PlanOptions)> = vec![
        (
            "collision with pack detector",
            PlanOptions {
                user_dictionaries: vec![make_dict("pack.existing", vec![String::from("foo")])],
                ..Default::default()
            },
        ),
        (
            "collision with user_signature",
            PlanOptions {
                user_signatures: vec![UserSignature {
                    key: String::from("user.shared"),
                    literal: String::from("sig"),
                    severity: Severity::Low,
                    boundary_mode: UserSigBoundary::WholeWord,
                    case_insensitive: false,
                    mask_default: default_mask(),
                }],
                user_dictionaries: vec![make_dict("user.shared", vec![String::from("foo")])],
                ..Default::default()
            },
        ),
        (
            "collision with user_regex",
            PlanOptions {
                user_regexes: vec![UserRegexRule {
                    key: String::from("user.rx"),
                    pattern: String::from("RX-[0-9]{3}"),
                    severity: Severity::Low,
                    boundary_mode: UserSigBoundary::WholeWord,
                    case_insensitive: false,
                    mask_default: default_mask(),
                }],
                user_dictionaries: vec![make_dict("user.rx", vec![String::from("foo")])],
                ..Default::default()
            },
        ),
        (
            "collision with another user_dictionary",
            PlanOptions {
                user_dictionaries: vec![
                    make_dict("user.dup", vec![String::from("foo")]),
                    make_dict("user.dup", vec![String::from("bar")]),
                ],
                ..Default::default()
            },
        ),
        (
            "empty key",
            PlanOptions {
                user_dictionaries: vec![make_dict("", vec![String::from("foo")])],
                ..Default::default()
            },
        ),
        (
            "whitespace-only key",
            PlanOptions {
                user_dictionaries: vec![make_dict("   \t ", vec![String::from("foo")])],
                ..Default::default()
            },
        ),
        (
            "empty entries list",
            PlanOptions {
                user_dictionaries: vec![make_dict("user.empty_list", vec![])],
                ..Default::default()
            },
        ),
        (
            "empty string in entries",
            PlanOptions {
                user_dictionaries: vec![make_dict(
                    "user.empty_entry",
                    vec![String::from("ok"), String::new()],
                )],
                ..Default::default()
            },
        ),
        (
            "entry exceeds 4096 bytes",
            PlanOptions {
                user_dictionaries: vec![make_dict(
                    "user.too_long",
                    vec!["a".repeat(MAX_USER_DICTIONARY_ENTRY_BYTES + 1)],
                )],
                ..Default::default()
            },
        ),
        (
            "more than 100_000 entries",
            PlanOptions {
                user_dictionaries: vec![make_dict(
                    "user.too_many",
                    (0..=MAX_USER_DICTIONARY_ENTRIES)
                        .map(|i| format!("w{i}"))
                        .collect(),
                )],
                ..Default::default()
            },
        ),
    ];

    for (label, opts) in invalid_cases {
        let det_err = DetectionPlan::from_sources_with_options(sources.clone(), &caps, &opts)
            .expect_err(label);
        assert!(
            matches!(det_err, DetectError::InvalidArgument(_)),
            "{label}: expected InvalidArgument from DetectionPlan, got {det_err:?}"
        );
        let ref_err = ReferencePlan::from_sources_with_options(sources.clone(), &caps, &opts)
            .expect_err(label);
        assert!(
            matches!(ref_err, DetectError::InvalidArgument(_)),
            "{label}: expected InvalidArgument from ReferencePlan, got {ref_err:?}"
        );
    }
}

struct ClaimSelectedBackend {
    claimed_keys: BTreeSet<String>,
}

struct MockProgram {
    patterns: Vec<LinearPattern>,
}

struct MockScratch;

impl CandidateScratch for MockScratch {
    fn memory_bytes(&self) -> usize {
        0
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

impl CandidateProgram for MockProgram {
    fn new_scratch(
        &self,
        _budget: ScratchBudget,
    ) -> Result<Box<dyn CandidateScratch>, DetectError> {
        Ok(Box::new(MockScratch))
    }

    fn scratch_bytes(&self) -> usize {
        0
    }

    fn scan_window(
        &self,
        _scratch: &mut dyn CandidateScratch,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        for (rule_index, pat) in self.patterns.iter().enumerate() {
            for span in pat.find_overlapping_matches(ctx.text) {
                out.push(CandidateSpan {
                    rule_index,
                    start: span.start,
                    end: span.end,
                });
            }
        }
        Ok(())
    }
}

impl CandidateBackend for ClaimSelectedBackend {
    fn backend_id(&self) -> &'static str {
        "mock-ext"
    }

    fn supported_capabilities(&self) -> &[&str] {
        &[]
    }

    fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
        self.claimed_keys.contains(rule.key())
    }

    fn compile(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        let mut patterns = Vec::with_capacity(rules.len());
        for &rule in rules {
            let pat = match rule {
                CandidateRule::Pack(r) => r.detector.pattern.as_linear().unwrap().clone(),
                CandidateRule::UserRegex(rx) => rx.pattern.clone(),
            };
            patterns.push(pat);
        }
        Ok(Box::new(MockProgram { patterns }))
    }
}

#[test]
fn rust_span_to_plan_index_with_pack_sigs_regexes_dicts_and_external_backend() {
    let pack = build_simple_pack(&[
        ("pack.alpha", r"PA-[0-9]{3}"),
        ("pack.beta", r"PB-[0-9]{3}"),
    ]);
    let caps = BTreeSet::new();
    let opts = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.sig.one"),
            literal: String::from("SIG_ALPHA"),
            severity: Severity::Low,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: default_mask(),
        }],
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.rx.one"),
                pattern: String::from("RX1-[0-9]{3}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.rx.two"),
                pattern: String::from("RX2-[0-9]{3}"),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        user_dictionaries: vec![
            UserDictionaryRule {
                key: String::from("user.dict.first"),
                entries: vec![String::from("DictWordA")],
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: default_mask(),
            },
            UserDictionaryRule {
                key: String::from("user.dict.second"),
                entries: vec![String::from("DictWordB")],
                severity: Severity::Critical,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..Default::default()
    };

    let sources = [(PackSourceKind::Builtin, Arc::clone(&pack))];
    let ref_plan =
        ReferencePlan::from_sources_with_options(sources.clone(), &caps, &opts).expect("ref plan");
    let rust_only_plan =
        DetectionPlan::from_sources_with_options(sources.clone(), &caps, &opts).expect("rust plan");

    let ext_backend: Arc<dyn CandidateBackend> = Arc::new(ClaimSelectedBackend {
        claimed_keys: BTreeSet::from([String::from("pack.alpha"), String::from("user.rx.one")]),
    });
    let hybrid_plan =
        DetectionPlan::from_sources_with_backends(sources, &caps, &opts, &[ext_backend])
            .expect("hybrid plan");

    assert_eq!(rust_only_plan.detector_count(), 7);
    assert_eq!(hybrid_plan.detector_count(), 7);
    assert_eq!(ref_plan.detector_count(), 7);

    let budget = ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap();
    let mut rust_scratch = rust_only_plan.new_scratch(budget).unwrap();
    let mut hybrid_scratch = hybrid_plan.new_scratch(budget).unwrap();
    let ref_engine = ReferenceEngine::new();
    let mut ref_scratch = ref_engine.new_scratch(&ref_plan, budget).unwrap();

    let text = "PA-111 PB-222 SIG_ALPHA RX1-333 RX2-444 dictworda DictWordB";
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();
    let rust_out = scan_text(&rust_only_plan, &mut rust_scratch, text, None).unwrap();
    let hybrid_out = scan_text(&hybrid_plan, &mut hybrid_scratch, text, None).unwrap();

    assert_eq!(ref_out.findings.len(), 7);
    assert_eq!(rust_out.findings, ref_out.findings);
    assert_eq!(hybrid_out.findings, ref_out.findings);

    let dict1_finding = hybrid_out
        .findings
        .iter()
        .find(|f| f.detector_key == "user.dict.first")
        .expect("dict1 finding");
    assert_eq!(dict1_finding.severity, Severity::Medium);
    assert_eq!(
        Some(dict1_finding.detector_id),
        hybrid_plan.find_detector("user.dict.first")
    );

    let dict2_finding = hybrid_out
        .findings
        .iter()
        .find(|f| f.detector_key == "user.dict.second")
        .expect("dict2 finding");
    assert_eq!(dict2_finding.severity, Severity::Critical);
    assert_eq!(
        Some(dict2_finding.detector_id),
        hybrid_plan.find_detector("user.dict.second")
    );
}

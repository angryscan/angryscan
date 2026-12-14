use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, CandidateBackend, CandidateProgram, CandidateRule, CandidateScratch,
    CandidateSpan, CompiledUserRegex, DEFAULT_SCRATCH_MAX_BYTES, DetectError, DetectionPlan,
    PlanOptions, RecordField, RustCandidateBackend, ScanProfile, ScanWindowContext,
    ScratchBudget, UserRegexRule, UserSigBoundary, UserSignature, filter_pure_rust_capabilities,
    resolve_closed_stream_components_before, scan_record, scan_text, scan_text_striped,
    scan_window_candidates,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, OverlayDiagnostic, OverlayResolver, Pack, PackLoadLimits, PackSourceKind,
    RecognizerSpec, TrustStore, compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternError, PatternScratch};
use ads_types::{Normalizer, Severity, StreamOverlapWindow, split_utf8_overlap_windows};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, WeightedCharMap};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[allow(clippy::too_many_arguments)]
fn cbor_detector_with_recognizer(
    key: &str,
    version: &str,
    pattern: &str,
    capabilities_required: &[&str],
    max_match_bytes: Option<u64>,
    boundary: &BoundaryRule,
    normalizer: Normalizer,
    validators: &[ValidatorSpec],
    recognizer: &RecognizerSpec,
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    field_weights: &[(&str, f64)],
    context_weights: &[(&str, f64)],
    peer_weights: &[(&str, f64)],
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
    let recognizer_val = ciborium::Value::serialized(recognizer).unwrap();
    let max_mb_val = match max_match_bytes {
        Some(n) => ciborium::Value::Integer(n.into()),
        None => ciborium::Value::Null,
    };
    let mask_val = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::PreserveFormat,
        keep_first: 2,
        keep_last: 2,
        mask_char: '*',
    })
    .unwrap();
    let fw: BTreeMap<String, f64> = field_weights
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect();
    let cw: BTreeMap<String, f64> = context_weights
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect();
    let pw: BTreeMap<String, f64> = peer_weights
        .iter()
        .map(|(k, v)| ((*k).to_owned(), *v))
        .collect();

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
        "recognizer" => recognizer_val,
        "scoring" => {
            "prior" => prior,
            "report_threshold" => report_threshold,
            "pattern_llr" => pattern_llr,
            "field_weights" => ciborium::Value::serialized(&fw).unwrap(),
            "context_weights" => ciborium::Value::serialized(&cw).unwrap(),
            "peer_detector_weights" => ciborium::Value::serialized(&pw).unwrap(),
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
    let payload = cbor!({
        "pack_version" => "1.0.0",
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

struct MockVectorscanBackend {
    id: &'static str,
    caps: &'static [&'static str],
    claimed_keys: Mutex<Vec<String>>,
    compile_calls: Mutex<usize>,
    scratch_bytes: usize,
    dynamic_scan_bytes: usize,
    only_key: Option<&'static str>,
    observed_budgets: Arc<Mutex<Vec<usize>>>,
}

impl MockVectorscanBackend {
    fn new(id: &'static str, scratch_bytes: usize) -> Self {
        Self {
            id,
            caps: &["simd_ascii", "pcre2"],
            claimed_keys: Mutex::new(Vec::new()),
            compile_calls: Mutex::new(0),
            scratch_bytes,
            dynamic_scan_bytes: 0,
            only_key: None,
            observed_budgets: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_dynamic_scan_bytes(mut self, dynamic_scan_bytes: usize) -> Self {
        self.dynamic_scan_bytes = dynamic_scan_bytes;
        self
    }

    fn with_only_key(mut self, key: &'static str) -> Self {
        self.only_key = Some(key);
        self
    }

    fn observed_budgets(&self) -> Vec<usize> {
        self.observed_budgets.lock().unwrap().clone()
    }

    fn claimed(&self) -> Vec<String> {
        self.claimed_keys.lock().unwrap().clone()
    }

    fn compile_count(&self) -> usize {
        *self.compile_calls.lock().unwrap()
    }
}

struct MockVectorscanProgram {
    patterns: Vec<LinearPattern>,
    scratch_bytes: usize,
    dynamic_scan_bytes: usize,
    observed_budgets: Arc<Mutex<Vec<usize>>>,
}

struct MockVectorscanScratch {
    pattern_scratch: PatternScratch,
    base_bytes: usize,
    extra_bytes: usize,
    dynamic_scan_bytes: usize,
}

impl CandidateScratch for MockVectorscanScratch {
    fn memory_bytes(&self) -> usize {
        self.base_bytes
            .saturating_add(self.extra_bytes)
            .saturating_add(self.pattern_scratch.total_bytes())
    }

    fn reset(&mut self) {
        self.extra_bytes = 0;
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

impl CandidateBackend for MockVectorscanBackend {
    fn backend_id(&self) -> &str {
        self.id
    }

    fn supported_capabilities(&self) -> &[&str] {
        self.caps
    }

    fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
        if let Some(only) = self.only_key
            && rule.key() != only
        {
            return false;
        }
        match rule {
            CandidateRule::Pack(resolved) => {
                if !matches!(resolved.detector.recognizer, RecognizerSpec::Regex) {
                    return false;
                }
                let Some(linear) = resolved.detector.pattern.as_linear() else {
                    return false;
                };
                let src = linear.as_str();
                src.is_ascii() && !src.contains("\\p{")
            }
            CandidateRule::UserRegex(compiled) => {
                let src = compiled.rule.pattern.as_str();
                src.is_ascii() && !src.contains("\\p{")
            }
        }
    }

    fn compile(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        *self.compile_calls.lock().unwrap() += 1;
        let mut claimed = self.claimed_keys.lock().unwrap();
        let mut patterns = Vec::with_capacity(rules.len());
        for &rule in rules {
            claimed.push(rule.key().to_owned());
            match rule {
                CandidateRule::Pack(resolved) => {
                    let linear = resolved
                        .detector
                        .pattern
                        .as_linear()
                        .ok_or_else(|| DetectError::UnsupportedCapability(String::from("pcre2")))?;
                    patterns.push(linear.clone());
                }
                CandidateRule::UserRegex(compiled) => {
                    patterns.push(compiled.pattern.clone());
                }
            }
        }
        Ok(Box::new(MockVectorscanProgram {
            patterns,
            scratch_bytes: self.scratch_bytes,
            dynamic_scan_bytes: self.dynamic_scan_bytes,
            observed_budgets: Arc::clone(&self.observed_budgets),
        }))
    }
}

impl CandidateProgram for MockVectorscanProgram {
    fn new_scratch(&self, budget: ScratchBudget) -> Result<Box<dyn CandidateScratch>, DetectError> {
        self.observed_budgets.lock().unwrap().push(budget.max_bytes);
        Ok(Box::new(MockVectorscanScratch {
            pattern_scratch: PatternScratch::with_max_bytes(budget.max_bytes),
            base_bytes: self.scratch_bytes,
            extra_bytes: 0,
            dynamic_scan_bytes: self.dynamic_scan_bytes,
        }))
    }

    fn scratch_bytes(&self) -> usize {
        self.scratch_bytes
    }

    fn scan_window(
        &self,
        scratch: &mut dyn CandidateScratch,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        let Some(ms) = scratch
            .as_any_mut()
            .and_then(|a| a.downcast_mut::<MockVectorscanScratch>())
        else {
            return Err(DetectError::InvalidArgument(String::from(
                "unexpected scratch type",
            )));
        };
        ms.extra_bytes = ms.dynamic_scan_bytes;
        // Deliberately scan the entire `ctx.text` without checking `core_range` or `BoundaryRule`
        // so tests also prove `DetectionPlan` enforces ownership and boundary invariants on external matches.
        for (rule_index, pat) in self.patterns.iter().enumerate() {
            pat.for_each_overlapping_match_with_scratch(
                ctx.text,
                &mut ms.pattern_scratch,
                |span| {
                    out.push(CandidateSpan {
                        rule_index,
                        start: span.start,
                        end: span.end,
                    });
                },
            )
            .map_err(|e| DetectError::ScratchLimitExceeded {
                used_or_requested: e.required_bytes,
                limit: 0,
            })?;
        }
        Ok(())
    }
}

struct BadSpanBackend {
    emit_out_of_range_rule: bool,
}

impl CandidateBackend for BadSpanBackend {
    fn backend_id(&self) -> &'static str {
        "bad-span"
    }

    fn supported_capabilities(&self) -> &[&str] {
        &[]
    }

    fn claim_rule(&self, _rule: CandidateRule<'_>) -> bool {
        true
    }

    fn compile(
        &self,
        _rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        Ok(Box::new(BadSpanProgram {
            emit_out_of_range_rule: self.emit_out_of_range_rule,
        }))
    }
}

struct BadSpanProgram {
    emit_out_of_range_rule: bool,
}

struct DummyScratch;

impl CandidateScratch for DummyScratch {
    fn memory_bytes(&self) -> usize {
        0
    }
}

impl CandidateProgram for BadSpanProgram {
    fn new_scratch(
        &self,
        _budget: ScratchBudget,
    ) -> Result<Box<dyn CandidateScratch>, DetectError> {
        Ok(Box::new(DummyScratch))
    }

    fn scratch_bytes(&self) -> usize {
        0
    }

    fn scan_window(
        &self,
        _scratch: &mut dyn CandidateScratch,
        _ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        if self.emit_out_of_range_rule {
            out.push(CandidateSpan {
                rule_index: 99,
                start: 0,
                end: 1,
            });
        } else {
            // Byte offset 1 inside a 2-byte Cyrillic character is not a UTF-8 char boundary.
            out.push(CandidateSpan {
                rule_index: 0,
                start: 0,
                end: 1,
            });
        }
        Ok(())
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn hybrid_backend_partitioning_merges_ascii_cyrillic_tokens_and_scoring() {
    let sk = signing_key(7);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("words", ads_validate::FstSet::from_entries(["alpha", "beta"]));

    let cyr_det = cbor_detector_with_recognizer(
        "aa.cyrillic_ref",
        "1.0.0",
        r"[\p{Cyrillic}]{4}-\d{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[("секрет", 1.5)],
        &[],
        24,
        24,
    );
    let inn_det = cbor_detector_with_recognizer(
        "bb.ru_inn_12",
        "1.0.0",
        r"\d{12}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &inn12_validators(),
        &RecognizerSpec::Regex,
        -1.5,
        0.5,
        2.0,
        &[("inn", 2.0)],
        &[("инн", 2.0)],
        &[("aa.cyrillic_ref", 2.0)],
        24,
        24,
    );
    let token_det = cbor_detector_with_recognizer(
        "cc.token_seq",
        "1.0.0",
        r"[a-z]{4,5} [a-z]{4,5}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::TokenSequence {
            alphabet: ads_pack::TokenAlphabet::AsciiLower,
            word_counts: vec![2],
            min_word_len: 4,
            max_word_len: 5,
            token_rules: vec![ads_pack::TokenRule::Dict {
                dict_ref: String::from("words"),
            }],
            stop_dict_ref: None,
            allow_all_caps: false,
            allow_initials: false,
        },
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let ascii_tag_det = cbor_detector_with_recognizer(
        "dd.ascii_tag",
        "1.0.0",
        r"TAG-[0-9]{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordAscii),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );

    let pack = build_signed_pack(&sk, &[cyr_det, inn_det, token_det, ascii_tag_det], &dicts);
    let sources = vec![(PackSourceKind::Builtin, Arc::clone(&pack))];

    let primary_mock = Arc::new(MockVectorscanBackend::new("mock-vectorscan", 512));
    let secondary_mock = Arc::new(MockVectorscanBackend::new("mock-secondary", 256));
    let backends: Vec<Arc<dyn CandidateBackend>> = vec![
        Arc::clone(&primary_mock) as Arc<dyn CandidateBackend>,
        Arc::clone(&secondary_mock) as Arc<dyn CandidateBackend>,
    ];

    let plan_options = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.marker"),
            literal: String::from("MARKER_XYZ"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        ..PlanOptions::default()
    };

    let hybrid_plan = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &BTreeSet::new(),
        &plan_options,
        &backends,
    )
    .unwrap();
    let rust_plan =
        DetectionPlan::from_sources_with_options(sources.clone(), &BTreeSet::new(), &plan_options)
            .unwrap();

    // First-claim wins: primary mock claimed bb.ru_inn_12 and dd.ascii_tag; secondary got nothing;
    // aa.cyrillic_ref (Unicode \p{Cyrillic}) and cc.token_seq (TokenSequence) remained in Rust.
    assert_eq!(primary_mock.claimed(), vec!["bb.ru_inn_12", "dd.ascii_tag"]);
    assert_eq!(primary_mock.compile_count(), 1);
    assert_eq!(secondary_mock.claimed(), Vec::<String>::new());
    assert_eq!(secondary_mock.compile_count(), 0);

    // Notice invalid INN 111111111111 must be filtered out by L0 validator even when emitted by mock!
    // Also boundary-violating xTAG-1234 must be rejected by DetectionPlan!
    let text = "секрет тест-1234 инн 500100732259 bad 111111111111 alpha beta TAG-9999 xTAG-1234 MARKER_XYZ";
    let mut hybrid_scratch = hybrid_plan.new_scratch(ScratchBudget::default()).unwrap();
    let mut rust_scratch = rust_plan.new_scratch(ScratchBudget::default()).unwrap();
    assert!(hybrid_scratch.peak_bytes() >= 512);
    assert!(hybrid_scratch.memory_bytes() >= 512);

    let hybrid_out = scan_text(&hybrid_plan, &mut hybrid_scratch, text, None).unwrap();
    let rust_out = scan_text(&rust_plan, &mut rust_scratch, text, None).unwrap();
    assert_eq!(hybrid_out, rust_out);
    assert_eq!(hybrid_out.findings.len(), 5);
    assert_eq!(
        hybrid_out
            .findings
            .iter()
            .map(|f| f.detector_key.as_str())
            .collect::<Vec<_>>(),
        vec![
            "aa.cyrillic_ref",
            "bb.ru_inn_12",
            "cc.token_seq",
            "dd.ascii_tag",
            "user.marker"
        ]
    );
    // Verify detector_id matches DetectionPlan::find_detector for every finding!
    for f in &hybrid_out.findings {
        assert_eq!(hybrid_plan.find_detector(&f.detector_key), Some(f.detector_id));
    }

    // Striped text scan must match unstriped byte-for-byte without duplicate mock emissions.
    let hybrid_striped =
        scan_text_striped(&hybrid_plan, &mut hybrid_scratch, text, 16, None).unwrap();
    assert_eq!(hybrid_striped, rust_out);

    // Streaming window scan + incremental component flush must also match.
    let windows = split_utf8_overlap_windows(
        text.as_bytes(),
        16,
        hybrid_plan.max_left_ctx(),
        hybrid_plan.max_match_bytes(),
        hybrid_plan.max_right_ctx(),
    );
    let mut stream_cands = Vec::new();
    let mut stream_findings = Vec::new();
    let win_count = windows.len();
    for (idx, w) in windows.iter().enumerate() {
        let stream_win = StreamOverlapWindow {
            window_start: w.window_start as u64,
            window_end: w.window_end as u64,
            core_start: w.core_start as u64,
            core_end: w.core_end as u64,
            is_bof: w.is_bof,
            is_eof: w.is_eof,
        };
        let win_out = scan_window_candidates(
            &hybrid_plan,
            &mut hybrid_scratch,
            ads_detect::WindowSlice {
                bytes: &text[w.window_start..w.window_end],
                window: stream_win,
            },
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        stream_cands.extend(win_out.candidates);
        let cutoff = (idx + 1 < win_count).then_some(w.core_end as u64);
        let flushed = resolve_closed_stream_components_before(&mut stream_cands, cutoff, |id| {
            hybrid_plan.detector_key(id)
        });
        stream_findings.extend(flushed.findings);
    }
    assert_eq!(stream_findings.len(), rust_out.findings.len());
    for (sf, rf) in stream_findings.iter().zip(&rust_out.findings) {
        assert_eq!(sf.detector_id, rf.detector_id);
        assert_eq!(sf.start, rf.start as u64);
        assert_eq!(sf.end, rf.end as u64);
        assert_eq!(sf.confidence_bp, rf.confidence_bp);
    }

    // Two-phase record scan (`peer_detector_weights` between Rust Cyrillic detector and Mock INN detector).
    let fields = [
        RecordField {
            name: "ref",
            value: "тест-1234",
        },
        RecordField {
            name: "num",
            value: "500100732259",
        },
    ];
    let hybrid_rec = scan_record(&hybrid_plan, &mut hybrid_scratch, &fields, None).unwrap();
    let rust_rec = scan_record(&rust_plan, &mut rust_scratch, &fields, None).unwrap();
    assert_eq!(hybrid_rec, rust_rec);
    assert_eq!(hybrid_rec.findings.len(), 2);

    // Verify `from_catalog_with_backends` matches too.
    let catalog = Arc::new(OverlayResolver::resolve(sources, &BTreeSet::new()).unwrap());
    let cat_plan = DetectionPlan::from_catalog_with_backends(catalog, &backends).unwrap();
    let mut cat_scratch = cat_plan.new_scratch(ScratchBudget::default()).unwrap();
    let cat_out = scan_text(
        &cat_plan,
        &mut cat_scratch,
        "секрет тест-1234 инн 500100732259",
        None,
    )
    .unwrap();
    assert_eq!(cat_out.findings.len(), 2);
}

#[test]
fn scratch_budget_accounts_for_external_backend_scratches() {
    let sk = signing_key(11);
    let dicts = InMemoryDictionaryProvider::new();
    let det = cbor_detector_with_recognizer(
        "ascii.id",
        "1.0.0",
        r"ID-\d{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[det], &dicts);
    let sources = vec![(PackSourceKind::Builtin, pack)];
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).unwrap();

    // Fits within 4096 B budget (1024 B external base + pattern scratch + Rust overhead).
    let ok_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockVectorscanBackend::new("mock-ok", 1024));
    let plan_ok = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &BTreeSet::new(),
        &PlanOptions::default(),
        &[ok_backend],
    )
    .unwrap();
    let mut scratch_ok = plan_ok.new_scratch(min_budget).unwrap();
    assert!(scratch_ok.peak_bytes() >= 1024);
    let out = scan_text(&plan_ok, &mut scratch_ok, "ID-1234", None).unwrap();
    assert_eq!(out.findings.len(), 1);
    assert!(scratch_ok.peak_bytes() >= 1024);

    // Exceeds 4096 B budget at scratch allocation time.
    let over_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockVectorscanBackend::new("mock-over", 5000));
    let plan_over = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &BTreeSet::new(),
        &PlanOptions::default(),
        &[over_backend],
    )
    .unwrap();
    let err = plan_over.new_scratch(min_budget).unwrap_err();
    assert!(matches!(
        err,
        DetectError::ScratchLimitExceeded {
            used_or_requested,
            limit: ADS_SCRATCH_MIN_BYTES,
        } if used_or_requested >= 5000
    ));

    // Exceeds 4096 B budget dynamically during scan_window.
    let dyn_over_backend: Arc<dyn CandidateBackend> = Arc::new(
        MockVectorscanBackend::new("mock-dyn", 1024).with_dynamic_scan_bytes(3000),
    );
    let plan_dyn = DetectionPlan::from_sources_with_backends(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
        &[dyn_over_backend],
    )
    .unwrap();
    let mut scratch_dyn = plan_dyn.new_scratch(min_budget).unwrap();
    let scan_err = scan_text(&plan_dyn, &mut scratch_dyn, "ID-1234", None).unwrap_err();
    assert!(matches!(scan_err, DetectError::ScratchLimitExceeded { .. }));
}

#[test]
fn candidate_rule_user_regex_works_via_rust_and_mock_backends() {
    let emp_rule = CompiledUserRegex::compile(UserRegexRule {
        key: String::from("user.emp_id"),
        pattern: String::from(r"EMP-\d{6}"),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::default(),
    })
    .unwrap();

    let cyr_rule = CompiledUserRegex::compile(UserRegexRule {
        key: String::from("user.cyr_id"),
        pattern: String::from(r"[\p{Cyrillic}]{3}-\d{3}"),
        severity: Severity::Medium,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: false,
        mask_default: MaskConfig::default(),
    })
    .unwrap();

    let rust_backend = RustCandidateBackend::new();
    let mock_backend = MockVectorscanBackend::new("mock-vs", 128);

    assert!(rust_backend.claim_rule(CandidateRule::UserRegex(&emp_rule)));
    assert!(rust_backend.claim_rule(CandidateRule::UserRegex(&cyr_rule)));
    assert!(mock_backend.claim_rule(CandidateRule::UserRegex(&emp_rule)));
    assert!(!mock_backend.claim_rule(CandidateRule::UserRegex(&cyr_rule)));

    let budget = ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap();
    let win = ScanWindowContext {
        text: "bad xemp-123456 ok emp-123456 код-777",
        core_range: 0.."bad xemp-123456 ok emp-123456 код-777".len(),
        is_bof: true,
        is_eof: true,
        is_cell: false,
    };

    // RustCandidateBackend compiles both ASCII and Cyrillic UserRegex rules with exact rule_index mapping.
    let rust_prog = rust_backend
        .compile(&[
            CandidateRule::UserRegex(&emp_rule),
            CandidateRule::UserRegex(&cyr_rule),
        ])
        .unwrap();
    let mut rust_scratch = rust_prog.new_scratch(budget).unwrap();
    let mut rust_spans = Vec::new();
    rust_prog
        .scan_window(rust_scratch.as_mut(), &win, &mut rust_spans)
        .unwrap();
    assert_eq!(rust_spans.len(), 2);
    assert_eq!(rust_spans[0].rule_index, 0);
    assert_eq!(&win.text[rust_spans[0].start..rust_spans[0].end], "emp-123456");
    assert_eq!(rust_spans[1].rule_index, 1);
    assert_eq!(&win.text[rust_spans[1].start..rust_spans[1].end], "код-777");

    // MockVectorscanBackend compiles CandidateRule::UserRegex too.
    let mock_prog = mock_backend
        .compile(&[CandidateRule::UserRegex(&emp_rule)])
        .unwrap();
    let mut mock_scratch = mock_prog.new_scratch(budget).unwrap();
    let mut mock_spans = Vec::new();
    mock_prog
        .scan_window(mock_scratch.as_mut(), &win, &mut mock_spans)
        .unwrap();
    assert!(
        mock_spans
            .iter()
            .any(|s| s.rule_index == 0 && &win.text[s.start..s.end] == "emp-123456")
    );
}

#[test]
fn filter_pure_rust_capabilities_and_pcre2_rejection_remain_intact_with_backends() {
    let sk_builtin = signing_key(21);
    let sk_ext = signing_key(22);
    let dicts = InMemoryDictionaryProvider::new();

    let linear_det = cbor_detector_with_recognizer(
        "ru.passport",
        "1.0.0",
        r"\d{4} \d{6}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let pcre2_det = cbor_detector_with_recognizer(
        "ru.passport",
        "1.1.0",
        r"(?<=паспорт\s)\d{6}",
        &["pcre2"],
        Some(32),
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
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

    let host_caps = BTreeSet::from(["pcre2".to_owned(), "custom_cap".to_owned()]);
    assert!(!filter_pure_rust_capabilities(&host_caps).contains("pcre2"));

    let mock_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockVectorscanBackend::new("mock-vs", 64));
    let plan = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &host_caps,
        &PlanOptions::default(),
        &[Arc::clone(&mock_backend)],
    )
    .unwrap();
    assert_eq!(
        plan.diagnostics(),
        &[OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities {
            detector_key: "ru.passport".to_owned(),
            version: semver::Version::new(1, 1, 0),
            missing_capabilities: vec!["pcre2".to_owned()],
            source: PackSourceKind::External,
        }]
    );

    let pcre2_catalog = Arc::new(OverlayResolver::resolve(sources, &host_caps).unwrap());
    assert!(matches!(
        DetectionPlan::from_catalog_with_backends(Arc::clone(&pcre2_catalog), &[mock_backend]),
        Err(DetectError::UnsupportedCapability(ref cap)) if cap == "pcre2"
    ));

    let pcre2_resolved = pcre2_catalog
        .detectors()
        .iter()
        .find(|d| d.detector.pattern.is_pcre2())
        .unwrap();
    let rust_backend = RustCandidateBackend::new();
    assert!(!rust_backend.claim_rule(CandidateRule::Pack(pcre2_resolved)));
    assert!(matches!(
        rust_backend.compile(&[CandidateRule::Pack(pcre2_resolved)]),
        Err(DetectError::UnsupportedCapability(ref cap)) if cap == "pcre2"
    ));
}

#[test]
fn external_backend_invalid_rule_index_and_non_utf8_span_fail_loudly() {
    let sk = signing_key(33);
    let dicts = InMemoryDictionaryProvider::new();
    let det = cbor_detector_with_recognizer(
        "ascii.rule",
        "1.0.0",
        r"\d{4}",
        &[],
        None,
        &BoundaryRule::default(),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[det], &dicts);
    let sources = vec![(PackSourceKind::Builtin, pack)];

    let bad_idx_backend: Arc<dyn CandidateBackend> = Arc::new(BadSpanBackend {
        emit_out_of_range_rule: true,
    });
    let plan_bad_idx = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &BTreeSet::new(),
        &PlanOptions::default(),
        &[bad_idx_backend],
    )
    .unwrap();
    let mut scratch_bad_idx = plan_bad_idx.new_scratch(ScratchBudget::default()).unwrap();
    assert!(matches!(
        scan_text(&plan_bad_idx, &mut scratch_bad_idx, "1234", None),
        Err(DetectError::InvalidArgument(_))
    ));

    let bad_utf8_backend: Arc<dyn CandidateBackend> = Arc::new(BadSpanBackend {
        emit_out_of_range_rule: false,
    });
    let plan_bad_utf8 = DetectionPlan::from_sources_with_backends(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
        &[bad_utf8_backend],
    )
    .unwrap();
    let mut scratch_bad_utf8 = plan_bad_utf8.new_scratch(ScratchBudget::default()).unwrap();
    assert!(matches!(
        scan_text(&plan_bad_utf8, &mut scratch_bad_utf8, "Ф", None),
        Err(DetectError::InvalidArgument(_))
    ));
}

#[test]
fn compiled_user_regex_validates_original_pattern_before_ci_wrapping() {
    for bad_pat in ["foo)(bar", "foo)bar(", ")foo(", ""] {
        for case_insensitive in [false, true] {
            let err = CompiledUserRegex::compile(UserRegexRule {
                key: String::from("user.bad"),
                pattern: String::from(bad_pat),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive,
                mask_default: MaskConfig::default(),
            })
            .unwrap_err();
            assert!(
                matches!(err, PatternError::SyntaxError { .. }),
                "expected SyntaxError for pattern={bad_pat:?} ci={case_insensitive}, got {err:?}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn two_active_external_backends_merge_disjoint_rules_with_remaining_budget_and_rust_fallback() {
    let sk = signing_key(41);
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("words", ads_validate::FstSet::from_entries(["alpha", "beta"]));

    let cyr_det = cbor_detector_with_recognizer(
        "aa.cyrillic_ref",
        "1.0.0",
        r"[\p{Cyrillic}]{4}-\d{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[("секрет", 1.5)],
        &[],
        24,
        24,
    );
    let inn_det = cbor_detector_with_recognizer(
        "bb.ru_inn_12",
        "1.0.0",
        r"\d{12}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &inn12_validators(),
        &RecognizerSpec::Regex,
        -1.5,
        0.5,
        2.0,
        &[("inn", 2.0)],
        &[("инн", 2.0)],
        &[("aa.cyrillic_ref", 2.0)],
        24,
        24,
    );
    let token_det = cbor_detector_with_recognizer(
        "cc.token_seq",
        "1.0.0",
        r"[a-z]{4,5} [a-z]{4,5}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::TokenSequence {
            alphabet: ads_pack::TokenAlphabet::AsciiLower,
            word_counts: vec![2],
            min_word_len: 4,
            max_word_len: 5,
            token_rules: vec![ads_pack::TokenRule::Dict {
                dict_ref: String::from("words"),
            }],
            stop_dict_ref: None,
            allow_all_caps: false,
            allow_initials: false,
        },
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let ascii_tag_det = cbor_detector_with_recognizer(
        "dd.ascii_tag",
        "1.0.0",
        r"TAG-[0-9]{4}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordAscii),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );

    let pack = build_signed_pack(&sk, &[cyr_det, inn_det, token_det, ascii_tag_det], &dicts);
    let sources = vec![(PackSourceKind::Builtin, pack)];
    let plan_options = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.marker"),
            literal: String::from("MARKER_XYZ"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        ..PlanOptions::default()
    };

    let backend_inn = Arc::new(MockVectorscanBackend::new("mock-inn", 512).with_only_key("bb.ru_inn_12"));
    let backend_tag =
        Arc::new(MockVectorscanBackend::new("mock-tag", 256).with_only_key("dd.ascii_tag"));
    let backends: Vec<Arc<dyn CandidateBackend>> = vec![
        Arc::clone(&backend_inn) as Arc<dyn CandidateBackend>,
        Arc::clone(&backend_tag) as Arc<dyn CandidateBackend>,
    ];

    let hybrid_plan = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &BTreeSet::new(),
        &plan_options,
        &backends,
    )
    .unwrap();
    let rust_plan =
        DetectionPlan::from_sources_with_options(sources, &BTreeSet::new(), &plan_options).unwrap();

    assert_eq!(backend_inn.claimed(), vec!["bb.ru_inn_12"]);
    assert_eq!(backend_inn.compile_count(), 1);
    assert_eq!(backend_tag.claimed(), vec!["dd.ascii_tag"]);
    assert_eq!(backend_tag.compile_count(), 1);

    let budget = ScratchBudget::new(16_384).unwrap();
    let mut hybrid_scratch = hybrid_plan.new_scratch(budget).unwrap();
    let mut rust_scratch = rust_plan.new_scratch(budget).unwrap();

    // Verify second external backend received remaining budget after first external backend.
    let inn_budgets = backend_inn.observed_budgets();
    let tag_budgets = backend_tag.observed_budgets();
    assert_eq!(inn_budgets, vec![16_384]);
    assert_eq!(tag_budgets.len(), 1);
    assert!(tag_budgets[0] < 16_384);

    let text = "секрет тест-1234 инн 500100732259 alpha beta TAG-9999 MARKER_XYZ";
    let hybrid_out = scan_text(&hybrid_plan, &mut hybrid_scratch, text, None).unwrap();
    let rust_out = scan_text(&rust_plan, &mut rust_scratch, text, None).unwrap();
    assert_eq!(hybrid_out, rust_out);
    assert_eq!(hybrid_out.findings.len(), 5);
    for f in &hybrid_out.findings {
        assert_eq!(hybrid_plan.find_detector(&f.detector_key), Some(f.detector_id));
    }
    assert!(hybrid_scratch.peak_bytes() >= 512 + 256);

    let fields = [
        RecordField {
            name: "ref",
            value: "тест-1234",
        },
        RecordField {
            name: "num",
            value: "500100732259",
        },
        RecordField {
            name: "tag",
            value: "TAG-9999",
        },
    ];
    let hybrid_rec = scan_record(&hybrid_plan, &mut hybrid_scratch, &fields, None).unwrap();
    let rust_rec = scan_record(&rust_plan, &mut rust_scratch, &fields, None).unwrap();
    assert_eq!(hybrid_rec, rust_rec);
    assert_eq!(hybrid_rec.findings.len(), 3);
}

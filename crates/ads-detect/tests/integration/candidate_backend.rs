use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ads_detect::scorer::sigmoid;
use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, AnalyzerBackend, AnalyzerOutput, CandidateBackend, CandidateProgram,
    CandidateRule, CandidateScratch, CandidateSpan, CompiledUserRegex, DEFAULT_SCRATCH_MAX_BYTES,
    DetectError, DetectionPlan, ExternalSpanSignal, PlanOptions, RecordField, RustCandidateBackend,
    ScanProfile, ScanWindowContext, ScratchBudget, UserRegexRule, UserSigBoundary, UserSignature,
    WindowSlice, filter_pure_rust_capabilities, resolve_closed_stream_components_before,
    scan_record, scan_record_with_analyzers, scan_text, scan_text_striped,
    scan_text_striped_with_analyzers, scan_text_with_analyzers, scan_window_candidates,
    scan_window_candidates_with_analyzers,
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
                    let linear =
                        resolved.detector.pattern.as_linear().ok_or_else(|| {
                            DetectError::UnsupportedCapability(String::from("pcre2"))
                        })?;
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
    dicts.insert_fst_set(
        "words",
        ads_validate::FstSet::from_entries(["alpha", "beta"]),
    );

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
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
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
        assert_eq!(
            hybrid_plan.find_detector(&f.detector_key),
            Some(f.detector_id)
        );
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
    let dyn_over_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockVectorscanBackend::new("mock-dyn", 1024).with_dynamic_scan_bytes(3000));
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
    assert_eq!(
        &win.text[rust_spans[0].start..rust_spans[0].end],
        "emp-123456"
    );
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
    dicts.insert_fst_set(
        "words",
        ads_validate::FstSet::from_entries(["alpha", "beta"]),
    );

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
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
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

    let backend_inn =
        Arc::new(MockVectorscanBackend::new("mock-inn", 512).with_only_key("bb.ru_inn_12"));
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
        assert_eq!(
            hybrid_plan.find_detector(&f.detector_key),
            Some(f.detector_id)
        );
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

#[allow(clippy::type_complexity)]
struct MockAnalyzerBackend {
    id: &'static str,
    text_fn: Box<dyn Fn(&str) -> AnalyzerOutput + Send + Sync>,
}

impl AnalyzerBackend for MockAnalyzerBackend {
    fn backend_id(&self) -> &str {
        self.id
    }

    fn analyze_text(&self, text: &str) -> AnalyzerOutput {
        (self.text_fn)(text)
    }
}

fn cbor_detector_with_ext_weight(
    key: &str,
    pattern: &str,
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    external_llr_weight: f64,
    peer_weights: &[(&str, f64)],
) -> ciborium::Value {
    let mut det = cbor_detector_with_recognizer(
        key,
        "1.0.0",
        pattern,
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        prior,
        report_threshold,
        pattern_llr,
        &[],
        &[],
        peer_weights,
        0,
        0,
    );
    let map = det.as_map_mut().unwrap();
    let idx = map
        .iter()
        .position(|(k, _)| k.as_text() == Some("scoring"))
        .unwrap();
    let scoring_map = map[idx].1.as_map_mut().unwrap();
    scoring_map.push((
        ciborium::Value::Text(String::from("external_llr_weight")),
        ciborium::Value::Float(external_llr_weight),
    ));
    det
}

#[allow(clippy::too_many_arguments)]
fn cbor_detector_with_ext_weight_and_standalone(
    key: &str,
    pattern: &str,
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    external_llr_weight: f64,
    peer_weights: &[(&str, f64)],
    allow_standalone: bool,
) -> ciborium::Value {
    let mut det = cbor_detector_with_ext_weight(
        key,
        pattern,
        prior,
        report_threshold,
        pattern_llr,
        external_llr_weight,
        peer_weights,
    );
    if allow_standalone {
        let ext = ads_pack::ExternalPolicy {
            allow_standalone: true,
            ..ads_pack::ExternalPolicy::default()
        };
        det.as_map_mut().unwrap().push((
            ciborium::Value::Text(String::from("external")),
            ciborium::Value::serialized(&ext).unwrap(),
        ));
    }
    det
}

#[test]
#[allow(clippy::too_many_lines)]
fn analyzer_backend_external_llr_weight_boosts_standalone_and_collects_faults() {
    let sk = signing_key(77);
    let dicts = InMemoryDictionaryProvider::new();

    // 1. `ner.boosted`: regex matches "BOOST-1234", base logit = -3.0 + (-1.0) = -4.0 (sigmoid = 0.018 < 0.6).
    //    With external_llr = 3.0 and external_llr_weight = 1.5 -> +4.5 => logit = +0.5 (sigmoid = 0.6224 >= 0.6).
    let d_boosted =
        cbor_detector_with_ext_weight("ner.boosted", r"BOOST-\d{4}", -3.0, 0.6, -1.0, 1.5, &[]);
    // 2. `ner.person`: linear regex NEVER matches "Alice Smith", standalone Analyzer span with
    //    prior = -2.0, external_llr = 3.0, weight = 1.5 => logit = -2.0 + 4.5 = 2.5 (sigmoid = 0.924 >= 0.7).
    let d_person = cbor_detector_with_ext_weight_and_standalone(
        "ner.person",
        r"NEVER_MATCH_LITERAL_XYZ",
        -2.0,
        0.7,
        0.0,
        1.5,
        &[],
        true,
    );
    // 3. `ner.weak_overlap`: linear regex matches "Alice", prior = -1.0, pattern_llr = 1.2 -> logit = 0.2 (sigmoid = 0.55 >= 0.5).
    //    Overlaps standalone `ner.person` on "Alice Smith" (higher confidence + longer span wins!).
    let d_overlap =
        cbor_detector_with_ext_weight("ner.weak_overlap", r"Alice", -1.0, 0.5, 1.2, 1.0, &[]);

    let pack = build_signed_pack(&sk, &[d_boosted, d_person, d_overlap], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "id=BOOST-1234 name=Alice Smith";
    // Baseline without analyzer: only `ner.weak_overlap` ("Alice") passes threshold; `ner.boosted` fails.
    let base_out = scan_text(&plan, &mut scratch, text, None).unwrap();
    assert_eq!(base_out.findings.len(), 1);
    assert_eq!(base_out.findings[0].detector_key, "ner.weak_overlap");
    assert_eq!(base_out.plugin_faults.len(), 0);

    let boost_pos = text.find("BOOST-1234").unwrap();
    let alice_pos = text.find("Alice Smith").unwrap();

    let analyzer_main = Arc::new(MockAnalyzerBackend {
        id: "mock-ner",
        text_fn: Box::new(move |t| {
            let mut signals = Vec::new();
            if let Some(p) = t.find("BOOST-1234") {
                signals.push(ExternalSpanSignal {
                    detector_key: String::from("ner.boosted"),
                    start: p,
                    end: p + "BOOST-1234".len(),
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                });
            }
            if let Some(p) = t.find("Alice Smith") {
                signals.push(ExternalSpanSignal {
                    detector_key: String::from("ner.person"),
                    start: p,
                    end: p + "Alice Smith".len(),
                    field_index: None,
                    confidence_bp: 9200,
                    external_llr: 3.0,
                    boost_only: false,
                });
            }
            // Unregistered detector & out-of-bounds span must be ignored safely without panic.
            signals.push(ExternalSpanSignal {
                detector_key: String::from("unknown.detector"),
                start: 0,
                end: t.len().min(3),
                field_index: None,
                confidence_bp: 9999,
                external_llr: 10.0,
                boost_only: false,
            });
            signals.push(ExternalSpanSignal {
                detector_key: String::from("ner.person"),
                start: 0,
                end: t.len() + 100,
                field_index: None,
                confidence_bp: 9999,
                external_llr: 10.0,
                boost_only: false,
            });
            AnalyzerOutput {
                signals,
                fault: Some(ads_types::PluginFaultSummary {
                    plugin_id: String::from("ner.mock"),
                    fault_count: 1,
                    disabled_faulted: true,
                    last_error: Some(String::from("ner batch warning")),
                }),
            }
        }),
    });

    // Non-finite external_llr analyzer must be ignored safely (no NaN poisoning).
    let analyzer_nan = Arc::new(MockAnalyzerBackend {
        id: "mock-nan",
        text_fn: Box::new(move |t| {
            let mut signals = Vec::new();
            if let Some(p) = t.find("BOOST-1234") {
                signals.push(ExternalSpanSignal {
                    detector_key: String::from("ner.boosted"),
                    start: p,
                    end: p + 4,
                    field_index: None,
                    confidence_bp: 0,
                    external_llr: f64::NAN,
                    boost_only: false,
                });
            }
            AnalyzerOutput {
                signals,
                fault: Some(ads_types::PluginFaultSummary {
                    plugin_id: String::from("ner.aux"),
                    fault_count: 2,
                    disabled_faulted: false,
                    last_error: Some(String::from("aux timeout")),
                }),
            }
        }),
    });

    let analyzers: Vec<Arc<dyn AnalyzerBackend>> = vec![analyzer_main, analyzer_nan];
    let out = scan_text_with_analyzers(
        &plan,
        &mut scratch,
        text,
        ScanProfile::Balanced,
        None,
        &analyzers,
    )
    .unwrap();

    assert_eq!(out.findings.len(), 2);
    assert_eq!(out.findings[0].detector_key, "ner.boosted");
    assert_eq!(out.findings[0].start, boost_pos);
    assert_eq!(out.findings[0].end, boost_pos + "BOOST-1234".len());
    assert!((out.findings[0].confidence - sigmoid(0.5)).abs() < 1e-12);

    assert_eq!(out.findings[1].detector_key, "ner.person");
    assert_eq!(out.findings[1].start, alice_pos);
    assert_eq!(out.findings[1].end, alice_pos + "Alice Smith".len());
    assert!((out.findings[1].confidence - sigmoid(2.5)).abs() < 1e-12);

    assert_eq!(out.plugin_faults.len(), 2);
    assert_eq!(out.plugin_faults[0].plugin_id, "ner.aux");
    assert_eq!(out.plugin_faults[0].fault_count, 2);
    assert_eq!(out.plugin_faults[1].plugin_id, "ner.mock");
    assert_eq!(out.plugin_faults[1].fault_count, 1);
    assert!(out.plugin_faults[1].disabled_faulted);
    assert_eq!(
        out.plugin_faults[1].last_error.as_deref(),
        Some("ner batch warning")
    );

    // Non-finite standalone signal does NOT trigger false positive even when prior + context >= threshold.
    let d_high_prior = cbor_detector_with_ext_weight_and_standalone(
        "ner.high_prior",
        r"NEVER_MATCH_HIGH_PRIOR",
        1.5, // sigmoid(1.5) = 0.817 >= 0.6 without any external_llr
        0.6,
        0.0,
        1.0,
        &[],
        true,
    );
    let d_neg_suppression = cbor_detector_with_ext_weight(
        "ner.neg_suppressed",
        r"SUPPRESS-\d{4}",
        0.5,
        0.6,
        0.5, // base logit = 1.0 (0.731 >= 0.6); negative external_llr = -2.0 must NOT penalize regex
        1.0,
        &[],
    );
    let d_boosted_2 =
        cbor_detector_with_ext_weight("ner.boosted", r"BOOST-\d{4}", -3.0, 0.6, -1.0, 1.5, &[]);
    let reg_pack = build_signed_pack(
        &signing_key(79),
        &[d_high_prior, d_neg_suppression, d_boosted_2],
        &dicts,
    );
    let reg_plan = DetectionPlan::from_pack(reg_pack, &BTreeSet::new()).unwrap();
    let mut reg_scratch = reg_plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let reg_text = "BOOST-1234 SUPPRESS-5678 HighPriorSpan";
    let boost_s = reg_text.find("BOOST-1234").unwrap();
    let boost_e = boost_s + "BOOST-1234".len();
    let sup_s = reg_text.find("SUPPRESS-5678").unwrap();
    let sup_e = sup_s + "SUPPRESS-5678".len();
    let hp_s = reg_text.find("HighPriorSpan").unwrap();
    let hp_e = hp_s + "HighPriorSpan".len();

    let reg_analyzer: Vec<Arc<dyn AnalyzerBackend>> = vec![Arc::new(MockAnalyzerBackend {
        id: "non-finite-regression",
        text_fn: Box::new(move |_| AnalyzerOutput {
            signals: vec![
                // (a1) Valid overlapping sub-span signal (+3.0) + exact NaN signal: NaN must NOT overwrite +3.0.
                ExternalSpanSignal {
                    detector_key: String::from("ner.boosted"),
                    start: boost_s,
                    end: boost_s + 5,
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.boosted"),
                    start: boost_s,
                    end: boost_e,
                    field_index: None,
                    confidence_bp: 0,
                    external_llr: f64::NAN,
                    boost_only: false,
                },
                // (a2) Valid negative signal (-2.0) + NaN signal on exact same span: NaN must NOT overwrite -2.0.
                ExternalSpanSignal {
                    detector_key: String::from("ner.neg_suppressed"),
                    start: sup_s,
                    end: sup_e,
                    field_index: None,
                    confidence_bp: 1000,
                    external_llr: -2.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.neg_suppressed"),
                    start: sup_s,
                    end: sup_e,
                    field_index: None,
                    confidence_bp: 0,
                    external_llr: f64::NAN,
                    boost_only: false,
                },
                // (b) Standalone NaN / -inf / +inf signals must NOT produce findings even with prior > threshold.
                ExternalSpanSignal {
                    detector_key: String::from("ner.high_prior"),
                    start: hp_s,
                    end: hp_s + 4,
                    field_index: None,
                    confidence_bp: 9900,
                    external_llr: f64::NAN,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.high_prior"),
                    start: hp_s + 4,
                    end: hp_e,
                    field_index: None,
                    confidence_bp: 9900,
                    external_llr: f64::NEG_INFINITY,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.high_prior"),
                    start: hp_s,
                    end: hp_e,
                    field_index: None,
                    confidence_bp: 9900,
                    external_llr: f64::INFINITY,
                    boost_only: false,
                },
            ],
            fault: None,
        }),
    })];
    let reg_out = scan_text_with_analyzers(
        &reg_plan,
        &mut reg_scratch,
        reg_text,
        ScanProfile::Balanced,
        None,
        &reg_analyzer,
    )
    .unwrap();
    assert_eq!(reg_out.findings.len(), 2);
    assert_eq!(reg_out.findings[0].detector_key, "ner.boosted");
    assert!((reg_out.findings[0].confidence - sigmoid(0.5)).abs() < 1e-12);
    assert_eq!(reg_out.findings[1].detector_key, "ner.neg_suppressed");
    assert!((reg_out.findings[1].confidence - sigmoid(1.0)).abs() < 1e-12);
}

#[test]
#[allow(clippy::too_many_lines)]
fn analyzer_backend_record_and_striped_window_dedup_and_faults() {
    let sk = signing_key(78);
    let dicts = InMemoryDictionaryProvider::new();

    // `ner.person` standalone in field 0 boosts `ner.phone_peer` in field 1 via `peer_detector_weights`!
    let d_person = cbor_detector_with_ext_weight_and_standalone(
        "ner.person",
        r"NEVER_MATCH_XYZ",
        -2.0,
        0.7,
        0.0,
        1.5,
        &[],
        true,
    );
    let d_phone_peer = cbor_detector_with_ext_weight(
        "ner.phone_peer",
        r"\d{7}",
        -2.5,
        0.65,
        2.0, // base logit = -0.5 -> sigmoid = 0.377 < 0.65; with peer +2.0 -> logit = +1.5 -> 0.817 >= 0.65
        1.0,
        &[("ner.person", 2.0)],
    );

    let pack = build_signed_pack(&sk, &[d_person, d_phone_peer], &dicts);
    let plan = DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let rec_analyzer: Arc<dyn AnalyzerBackend> = Arc::new(MockAnalyzerBackend {
        id: "rec-ner",
        text_fn: Box::new(|t| AnalyzerOutput {
            signals: t
                .find("Иван Петров")
                .map(|p| ExternalSpanSignal {
                    detector_key: String::from("ner.person"),
                    start: p,
                    end: p + "Иван Петров".len(),
                    field_index: None,
                    confidence_bp: 9200,
                    external_llr: 3.0,
                    boost_only: false,
                })
                .into_iter()
                .collect(),
            fault: Some(ads_types::PluginFaultSummary {
                plugin_id: String::from("ner.record"),
                fault_count: 1,
                disabled_faulted: false,
                last_error: Some(String::from("row warning")),
            }),
        }),
    });

    let fields = [
        RecordField {
            name: "holder",
            value: "клиент: Иван Петров",
        },
        RecordField {
            name: "phone",
            value: "1234567",
        },
    ];
    let rec_out = scan_record_with_analyzers(
        &plan,
        &mut scratch,
        &fields,
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&rec_analyzer)],
    )
    .unwrap();
    assert_eq!(rec_out.findings.len(), 2);
    assert_eq!(rec_out.findings[0].detector_key, "ner.person");
    assert_eq!(rec_out.findings[0].field_index, Some(0));
    assert_eq!(rec_out.findings[1].detector_key, "ner.phone_peer");
    assert_eq!(rec_out.findings[1].field_index, Some(1));
    assert_eq!(rec_out.plugin_faults.len(), 1);
    assert_eq!(rec_out.plugin_faults[0].plugin_id, "ner.record");
    assert_eq!(rec_out.plugin_faults[0].fault_count, 2);

    // Striped scan & scan_window_candidates_with_analyzers: standalone span spanning stripe boundary
    // is emitted once and faults are propagated in WindowScanOutput.
    let long_text = format!("{}Иван Петров{}", "a ".repeat(64), " b".repeat(64));
    let striped_out = scan_text_striped_with_analyzers(
        &plan,
        &mut scratch,
        &long_text,
        64,
        ScanProfile::Balanced,
        None,
        &[Arc::clone(&rec_analyzer)],
    )
    .unwrap();
    assert_eq!(striped_out.findings.len(), 1);
    assert_eq!(striped_out.findings[0].detector_key, "ner.person");
    assert_eq!(
        &long_text[striped_out.findings[0].start..striped_out.findings[0].end],
        "Иван Петров"
    );
    assert_eq!(striped_out.plugin_faults.len(), 1);
    assert_eq!(striped_out.plugin_faults[0].plugin_id, "ner.record");

    let win = WindowSlice {
        bytes: "клиент: Иван Петров",
        window: StreamOverlapWindow {
            window_start: 0,
            window_end: "клиент: Иван Петров".len() as u64,
            core_start: 0,
            core_end: "клиент: Иван Петров".len() as u64,
            is_bof: true,
            is_eof: true,
        },
    };
    let win_out = scan_window_candidates_with_analyzers(
        &plan,
        &mut scratch,
        win,
        ScanProfile::Balanced,
        None,
        &[rec_analyzer],
    )
    .unwrap();
    assert_eq!(win_out.candidates.len(), 1);
    assert_eq!(win_out.plugin_faults.len(), 1);
    assert_eq!(win_out.plugin_faults[0].plugin_id, "ner.record");
}

#[test]
#[allow(clippy::too_many_lines)]
fn plan_options_user_regexes_work_in_rust_mock_backend_and_reference_plan() {
    use ads_detect::{Engine, ReferenceEngine, scan_record, scan_text_striped};

    let sk = signing_key(77);
    let dicts = InMemoryDictionaryProvider::new();
    let inn_det = cbor_detector_with_recognizer(
        "ru.inn.12",
        "1.0.0",
        r"\d{12}",
        &[],
        None,
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &inn12_validators(),
        &RecognizerSpec::Regex,
        -1.0,
        0.5,
        2.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[inn_det], &dicts);
    let sources = vec![(PackSourceKind::Builtin, pack)];

    let opts = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.marker"),
            literal: String::from("SECRET"),
            severity: Severity::Low,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.emp_id"),
                pattern: String::from(r"EMP-\d{6}"),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::keep_first(4, '#'),
            },
            UserRegexRule {
                key: String::from("user.cyr_ref"),
                pattern: String::from(r"[\p{Cyrillic}]{3}-\d{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
            },
        ],
        ..PlanOptions::default()
    };

    let rust_plan =
        DetectionPlan::from_sources_with_options(sources.clone(), &BTreeSet::new(), &opts).unwrap();
    let mock_backend =
        Arc::new(MockVectorscanBackend::new("mock-vs", 128).with_only_key("user.emp_id"));
    let hybrid_plan = DetectionPlan::from_sources_with_backends(
        sources.clone(),
        &BTreeSet::new(),
        &opts,
        &[Arc::clone(&mock_backend) as Arc<dyn CandidateBackend>],
    )
    .unwrap();
    let ref_plan = ReferenceEngine::new()
        .compile_sources_with_options(&sources, &BTreeSet::new(), &opts)
        .unwrap();

    assert_eq!(mock_backend.claimed(), vec!["user.emp_id"]);
    assert_eq!(rust_plan.detector_count(), 4);
    assert_eq!(hybrid_plan.detector_count(), 4);
    assert_eq!(ref_plan.detector_count(), 4);

    let emp_id = rust_plan.find_detector("user.emp_id").unwrap();
    let marker_id = rust_plan.find_detector("user.marker").unwrap();
    let cyr_id = rust_plan.find_detector("user.cyr_ref").unwrap();
    assert!(emp_id.as_u16() > marker_id.as_u16());
    assert!(cyr_id.as_u16() > emp_id.as_u16());
    assert_eq!(rust_plan.detector_key(emp_id), Some("user.emp_id"));
    assert_eq!(rust_plan.user_regexes().len(), 2);
    assert_eq!(
        rust_plan.user_regex(emp_id).unwrap().rule.key,
        "user.emp_id"
    );
    assert!(rust_plan.user_regex(marker_id).is_none());
    assert!(rust_plan.max_match_bytes() >= 12);

    let text = "bad xemp-123456 ok emp-123456 and SECRET plus код-9012";
    let budget = ScratchBudget::default();
    let mut rust_scratch = rust_plan.new_scratch(budget).unwrap();
    let mut hybrid_scratch = hybrid_plan.new_scratch(budget).unwrap();
    let mut ref_scratch = ReferenceEngine::new()
        .new_scratch(&ref_plan, budget)
        .unwrap();

    let out_rust = scan_text(&rust_plan, &mut rust_scratch, text, None).unwrap();
    let out_hybrid = scan_text(&hybrid_plan, &mut hybrid_scratch, text, None).unwrap();
    let out_ref = ReferenceEngine::new()
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();

    assert_eq!(out_rust, out_hybrid);
    assert_eq!(out_rust, out_ref);
    assert_eq!(out_rust.findings.len(), 3);
    assert_eq!(out_rust.findings[0].detector_key, "user.emp_id");
    assert_eq!(
        &text[out_rust.findings[0].start..out_rust.findings[0].end],
        "emp-123456"
    );
    assert_eq!(out_rust.findings[1].detector_key, "user.marker");
    assert_eq!(out_rust.findings[2].detector_key, "user.cyr_ref");

    let rec_fields = [RecordField {
        name: "employee",
        value: "id=emp-654321",
    }];
    let rec_rust = scan_record(&rust_plan, &mut rust_scratch, &rec_fields, None).unwrap();
    let rec_hybrid = scan_record(&hybrid_plan, &mut hybrid_scratch, &rec_fields, None).unwrap();
    let rec_ref = ReferenceEngine::new()
        .scan_record(&ref_plan, &mut ref_scratch, &rec_fields, None)
        .unwrap();
    assert_eq!(rec_rust, rec_hybrid);
    assert_eq!(rec_rust, rec_ref);
    assert_eq!(rec_rust.findings.len(), 1);
    assert_eq!(rec_rust.findings[0].detector_key, "user.emp_id");

    let striped_rust = scan_text_striped(&rust_plan, &mut rust_scratch, text, 24, None).unwrap();
    let striped_hybrid =
        scan_text_striped(&hybrid_plan, &mut hybrid_scratch, text, 24, None).unwrap();
    let striped_ref = ReferenceEngine::new()
        .scan_text_striped(&ref_plan, &mut ref_scratch, text, 24, None)
        .unwrap();
    assert_eq!(striped_rust, striped_hybrid);
    assert_eq!(striped_rust, striped_ref);
}

#[test]
fn plan_options_user_regexes_reject_nonlinear_patterns_and_key_collisions() {
    use ads_detect::ReferencePlan;

    let sk = signing_key(78);
    let dicts = InMemoryDictionaryProvider::new();
    let det = cbor_detector_with_recognizer(
        "pack.rule",
        "1.0.0",
        r"\d{6}",
        &[],
        None,
        &BoundaryRule::default(),
        Normalizer::Raw,
        &[],
        &RecognizerSpec::Regex,
        0.0,
        0.5,
        1.0,
        &[],
        &[],
        &[],
        0,
        0,
    );
    let pack = build_signed_pack(&sk, &[det], &dicts);
    let sources = vec![(PackSourceKind::Builtin, pack)];

    for bad_pat in [r"(?<=id:)\d+", r".+", r"(a+)\1"] {
        let opts = PlanOptions {
            user_regexes: vec![UserRegexRule {
                key: String::from("user.redos"),
                pattern: String::from(bad_pat),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive: false,
                mask_default: MaskConfig::default(),
            }],
            ..PlanOptions::default()
        };
        let err =
            DetectionPlan::from_sources_with_options(sources.clone(), &BTreeSet::new(), &opts)
                .unwrap_err();
        assert!(
            matches!(err, DetectError::InvalidPattern { ref key, .. } if key == "user.redos"),
            "expected DetectError::InvalidPattern for {bad_pat:?}, got {err:?}"
        );
        let ref_err =
            ReferencePlan::from_sources_with_options(sources.clone(), &BTreeSet::new(), &opts)
                .unwrap_err();
        assert!(matches!(ref_err, DetectError::InvalidPattern { .. }));
    }

    // Collision with pack key
    let pack_collide = PlanOptions {
        user_regexes: vec![UserRegexRule {
            key: String::from("pack.rule"),
            pattern: String::from(r"ID-\d{4}"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        ..PlanOptions::default()
    };
    assert!(matches!(
        DetectionPlan::from_sources_with_options(sources.clone(), &BTreeSet::new(), &pack_collide),
        Err(DetectError::InvalidArgument(_))
    ));

    // Collision with user_signature key
    let sig_collide = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.dup"),
            literal: String::from("TOKEN"),
            severity: Severity::Low,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        user_regexes: vec![UserRegexRule {
            key: String::from("user.dup"),
            pattern: String::from(r"TOK-\d{4}"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        ..PlanOptions::default()
    };
    assert!(matches!(
        DetectionPlan::from_sources_with_options(sources, &BTreeSet::new(), &sig_collide),
        Err(DetectError::InvalidArgument(_))
    ));
}

struct RecF1Analyzer;

impl AnalyzerBackend for RecF1Analyzer {
    fn backend_id(&self) -> &'static str {
        "f1-rec"
    }

    fn analyze_text(&self, _text: &str) -> AnalyzerOutput {
        AnalyzerOutput::default()
    }

    fn analyze_record(&self, _fields: &[RecordField<'_>]) -> AnalyzerOutput {
        AnalyzerOutput {
            signals: vec![
                ExternalSpanSignal {
                    detector_key: String::from("ner.zero_weight"),
                    start: 0,
                    end: "ZeroWeightSpan".len(),
                    field_index: Some(0),
                    confidence_bp: 9900,
                    external_llr: 5.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.active_weight"),
                    start: 0,
                    end: "NonPosZeroSpan".len(),
                    field_index: Some(1),
                    confidence_bp: 5000,
                    external_llr: 0.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.active_weight"),
                    start: 0,
                    end: "NonPosNegSpan".len(),
                    field_index: Some(2),
                    confidence_bp: 1000,
                    external_llr: -2.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.active_weight"),
                    start: 0,
                    end: "PositiveSpan".len(),
                    field_index: Some(3),
                    confidence_bp: 9000,
                    external_llr: 0.5,
                    boost_only: false,
                },
            ],
            fault: None,
        }
    }
}

fn build_f1_plan() -> DetectionPlan {
    let sk = signing_key(88);
    let dicts = InMemoryDictionaryProvider::new();
    let d_zero_weight = cbor_detector_with_ext_weight(
        "ner.zero_weight",
        r"NEVER_MATCH_ZERO_WEIGHT",
        2.0,
        0.6,
        0.0,
        0.0,
        &[],
    );
    let d_active_weight = cbor_detector_with_ext_weight_and_standalone(
        "ner.active_weight",
        r"NEVER_MATCH_ACTIVE_WEIGHT",
        2.0,
        0.6,
        0.0,
        1.0,
        &[],
        true,
    );
    let pack = build_signed_pack(&sk, &[d_zero_weight, d_active_weight], &dicts);
    DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_llr_zero_weight_and_non_positive_standalone_signals_do_not_emit_findings() {
    let plan = build_f1_plan();
    let mut scratch = plan
        .new_scratch(ScratchBudget::new(DEFAULT_SCRATCH_MAX_BYTES).unwrap())
        .unwrap();

    let text = "ZeroWeightSpan NonPosZeroSpan NonPosNegSpan PositiveSpan";
    let zw_start = text.find("ZeroWeightSpan").unwrap();
    let zw_end = zw_start + "ZeroWeightSpan".len();
    let zero_sig_start = text.find("NonPosZeroSpan").unwrap();
    let zero_sig_end = zero_sig_start + "NonPosZeroSpan".len();
    let neg_sig_start = text.find("NonPosNegSpan").unwrap();
    let neg_sig_end = neg_sig_start + "NonPosNegSpan".len();
    let pos_start = text.find("PositiveSpan").unwrap();
    let pos_end = pos_start + "PositiveSpan".len();

    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(MockAnalyzerBackend {
        id: "f1-gate3",
        text_fn: Box::new(move |_| AnalyzerOutput {
            signals: vec![
                ExternalSpanSignal {
                    detector_key: String::from("ner.zero_weight"),
                    start: zw_start,
                    end: zw_end,
                    field_index: None,
                    confidence_bp: 9900,
                    external_llr: 5.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.active_weight"),
                    start: zero_sig_start,
                    end: zero_sig_end,
                    field_index: None,
                    confidence_bp: 5000,
                    external_llr: 0.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.active_weight"),
                    start: neg_sig_start,
                    end: neg_sig_end,
                    field_index: None,
                    confidence_bp: 1000,
                    external_llr: -2.0,
                    boost_only: false,
                },
                ExternalSpanSignal {
                    detector_key: String::from("ner.active_weight"),
                    start: pos_start,
                    end: pos_end,
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 0.5,
                    boost_only: false,
                },
            ],
            fault: None,
        }),
    });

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
    assert_eq!(out_text.findings[0].detector_key, "ner.active_weight");
    assert_eq!(out_text.findings[0].start, pos_start);
    assert_eq!(out_text.findings[0].end, pos_end);

    let rec_fields = [
        RecordField {
            name: "f0",
            value: "ZeroWeightSpan",
        },
        RecordField {
            name: "f1",
            value: "NonPosZeroSpan",
        },
        RecordField {
            name: "f2",
            value: "NonPosNegSpan",
        },
        RecordField {
            name: "f3",
            value: "PositiveSpan",
        },
    ];
    let rec_analyzers: Vec<Arc<dyn AnalyzerBackend>> = vec![Arc::new(RecF1Analyzer)];
    let out_rec = scan_record_with_analyzers(
        &plan,
        &mut scratch,
        &rec_fields,
        ScanProfile::Balanced,
        None,
        &rec_analyzers,
    )
    .unwrap();
    assert_eq!(out_rec.findings.len(), 1);
    assert_eq!(out_rec.findings[0].field_index, Some(3));
    assert_eq!(out_rec.findings[0].detector_key, "ner.active_weight");
}

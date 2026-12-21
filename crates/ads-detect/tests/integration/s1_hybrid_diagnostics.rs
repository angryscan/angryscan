use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ads_detect::{
    BackendDiagnostics, BackendEngineMeta, CandidateBackend, CandidateCompileOutput,
    CandidateCompileWarning, CandidateProgram, CandidateRule, CandidateScratch, CandidateSpan,
    DenseDfaStatus, DetectError, DetectionPlan, Engine, EngineTier, PlanOptions, ReferenceEngine,
    RuleEnginePlacement, ScanWindowContext, ScratchBudget, UserRegexRule, UserSigBoundary,
    UserSignature, scan_text, scan_text_striped,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternScratch, SuffixOverlapClass};
use ads_types::{Normalizer, Severity};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn default_mask() -> MaskConfig {
    MaskConfig {
        strategy: MaskStrategy::PreserveFormat,
        keep_first: 2,
        keep_last: 2,
        mask_char: '*',
    }
}

fn cbor_detector(
    key: &str,
    pattern: &str,
    boundary: &BoundaryRule,
    recognizer: &RecognizerSpec,
) -> ciborium::Value {
    let validators_val = ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap();
    let boundary_val = ciborium::Value::serialized(boundary).unwrap();
    let normalizer_val = ciborium::Value::serialized(&Normalizer::Raw).unwrap();
    let recognizer_val = ciborium::Value::serialized(recognizer).unwrap();
    let mask_val = ciborium::Value::serialized(&default_mask()).unwrap();
    let empty_map = ciborium::Value::serialized(&BTreeMap::<String, f64>::new()).unwrap();

    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => boundary_val,
        "normalizer" => normalizer_val,
        "normalizer_version" => 1u64,
        "validators" => validators_val,
        "recognizer" => recognizer_val,
        "scoring" => {
            "prior" => 0.0,
            "report_threshold" => 0.5,
            "pattern_llr" => 4.0,
            "field_weights" => empty_map.clone(),
            "context_weights" => empty_map.clone(),
            "peer_detector_weights" => empty_map,
            "left_ctx" => 0u64,
            "right_ctx" => 0u64
        },
        "mask_default" => mask_val
    })
    .unwrap()
}

fn build_signed_pack(detectors: &[ciborium::Value]) -> Arc<Pack> {
    let sk = signing_key(42);
    let dictionaries = InMemoryDictionaryProvider::default();
    let payload = cbor!({
        "pack_version" => "1.0.0",
        "detectors" => detectors,
        "dictionaries" => ciborium::Value::serialized(&dictionaries).unwrap(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockRuleMode {
    Som,
    SomInnerCheck,
    EndOnly,
    Rejected,
}

#[derive(Debug, Clone)]
struct MockRuleEntry {
    pattern: LinearPattern,
    boundary: BoundaryRule,
    mode: MockRuleMode,
}

struct MockS1VectorscanBackend {
    backend_id: &'static str,
    meta: Option<BackendEngineMeta>,
    database_bytes: u64,
    scratch_bytes: usize,
    reject_keys: BTreeSet<String>,
    force_end_only_keys: BTreeSet<String>,
    force_all_end_only: bool,
    inject_rejected_indices: Option<Vec<usize>>,
    decline_with_warning: Option<CandidateCompileWarning>,
    emit_rejected_rule_index: Option<usize>,
    inject_scan_error: Option<String>,
}

impl Default for MockS1VectorscanBackend {
    fn default() -> Self {
        Self {
            backend_id: "vectorscan",
            meta: Some(BackendEngineMeta {
                plugin_id: String::from("ads-engine-vectorscan"),
                version: String::from("0.1.0"),
            }),
            database_bytes: 32 * 1024,
            scratch_bytes: 512,
            reject_keys: BTreeSet::new(),
            force_end_only_keys: BTreeSet::new(),
            force_all_end_only: false,
            inject_rejected_indices: None,
            decline_with_warning: None,
            emit_rejected_rule_index: None,
            inject_scan_error: None,
        }
    }
}

impl MockS1VectorscanBackend {
    fn with_rejected_keys(mut self, keys: &[&str]) -> Self {
        self.reject_keys = keys.iter().map(|k| (*k).to_owned()).collect();
        self
    }

    fn with_force_end_only_keys(mut self, keys: &[&str]) -> Self {
        self.force_end_only_keys = keys.iter().map(|k| (*k).to_owned()).collect();
        self
    }

    fn with_force_all_end_only(mut self) -> Self {
        self.force_all_end_only = true;
        self
    }

    fn with_injected_rejected_indices(mut self, indices: Vec<usize>) -> Self {
        self.inject_rejected_indices = Some(indices);
        self
    }

    fn with_decline_warning(mut self, warning: CandidateCompileWarning) -> Self {
        self.decline_with_warning = Some(warning);
        self
    }

    fn with_emit_rejected_rule_index(mut self, idx: usize) -> Self {
        self.emit_rejected_rule_index = Some(idx);
        self
    }

    fn with_scan_error(mut self, msg: &str) -> Self {
        self.inject_scan_error = Some(msg.to_owned());
        self
    }
}

struct MockS1Program {
    backend_id: String,
    database_bytes: u64,
    scratch_bytes: usize,
    entries: Vec<MockRuleEntry>,
    som_rule_count: usize,
    end_only_rule_count: usize,
    fallback_rule_count: usize,
    emit_rejected_rule_index: Option<usize>,
    inject_scan_error: Option<String>,
}

struct MockS1Scratch {
    pattern_scratch: PatternScratch,
    base_bytes: usize,
}

impl CandidateScratch for MockS1Scratch {
    fn memory_bytes(&self) -> usize {
        self.base_bytes
            .saturating_add(self.pattern_scratch.total_bytes())
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

impl CandidateBackend for MockS1VectorscanBackend {
    fn backend_id(&self) -> &str {
        self.backend_id
    }

    fn supported_capabilities(&self) -> &[&str] {
        &["simd_ascii"]
    }

    fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
        match rule {
            CandidateRule::Pack(resolved) => {
                if !matches!(resolved.detector.recognizer, RecognizerSpec::Regex) {
                    return false;
                }
                let Some(linear) = resolved.detector.pattern.as_linear() else {
                    return false;
                };
                !linear.can_match_non_ascii() && linear.min_match_bytes() > 0
            }
            CandidateRule::UserRegex(compiled) => {
                !compiled.pattern.can_match_non_ascii() && compiled.pattern.min_match_bytes() > 0
            }
        }
    }

    fn compile(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        self.compile_with_fallback(rules)?
            .program
            .ok_or_else(|| DetectError::InvalidArgument(String::from("backend declined program")))
    }

    fn compile_with_fallback(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<CandidateCompileOutput, DetectError> {
        if let Some(warning) = &self.decline_with_warning {
            return Ok(CandidateCompileOutput {
                program: None,
                rejected_indices: Vec::new(),
                warnings: vec![warning.clone()],
            });
        }

        let mut entries = Vec::with_capacity(rules.len());
        let mut rejected_indices = Vec::new();
        let mut som_rule_count = 0usize;
        let mut end_only_rule_count = 0usize;

        for (idx, &rule) in rules.iter().enumerate() {
            let (pattern, boundary, key) = match rule {
                CandidateRule::Pack(resolved) => (
                    resolved
                        .detector
                        .pattern
                        .as_linear()
                        .expect("claimed pack rule must be linear")
                        .clone(),
                    resolved.detector.boundary.clone(),
                    resolved.detector.key.as_str(),
                ),
                CandidateRule::UserRegex(compiled) => (
                    compiled.pattern.clone(),
                    compiled.boundary.clone(),
                    compiled.rule.key.as_str(),
                ),
            };

            let is_rejected = if let Some(injected) = &self.inject_rejected_indices {
                injected.contains(&idx)
            } else {
                self.reject_keys.contains(key)
            };

            let mode = if is_rejected {
                rejected_indices.push(idx);
                MockRuleMode::Rejected
            } else if self.force_all_end_only || self.force_end_only_keys.contains(key) {
                end_only_rule_count += 1;
                MockRuleMode::EndOnly
            } else {
                som_rule_count += 1;
                match pattern.classify_suffix_overlap(&boundary) {
                    SuffixOverlapClass::FixedLength | SuffixOverlapClass::SafeUniqueStart => {
                        MockRuleMode::Som
                    }
                    SuffixOverlapClass::MayHaveLeftOkOverlap => MockRuleMode::SomInnerCheck,
                }
            };

            entries.push(MockRuleEntry {
                pattern,
                boundary,
                mode,
            });
        }

        let returned_rejected = self
            .inject_rejected_indices
            .clone()
            .unwrap_or(rejected_indices);
        let unique_rejected_count: usize = returned_rejected
            .iter()
            .copied()
            .filter(|&i| i < rules.len())
            .collect::<BTreeSet<_>>()
            .len();

        Ok(CandidateCompileOutput {
            program: Some(Box::new(MockS1Program {
                backend_id: self.backend_id.to_owned(),
                database_bytes: self.database_bytes,
                scratch_bytes: self.scratch_bytes,
                entries,
                som_rule_count,
                end_only_rule_count,
                fallback_rule_count: unique_rejected_count,
                emit_rejected_rule_index: self.emit_rejected_rule_index,
                inject_scan_error: self.inject_scan_error.clone(),
            })),
            rejected_indices: returned_rejected,
            warnings: Vec::new(),
        })
    }

    fn engine_meta(&self) -> Option<BackendEngineMeta> {
        self.meta.clone()
    }
}

impl CandidateProgram for MockS1Program {
    fn new_scratch(&self, budget: ScratchBudget) -> Result<Box<dyn CandidateScratch>, DetectError> {
        let validated = ScratchBudget::new(budget.max_bytes)?;
        if self.scratch_bytes > validated.max_bytes {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: self.scratch_bytes,
                limit: validated.max_bytes,
            });
        }
        Ok(Box::new(MockS1Scratch {
            pattern_scratch: PatternScratch::default(),
            base_bytes: self.scratch_bytes,
        }))
    }

    fn scratch_bytes(&self) -> usize {
        self.scratch_bytes
    }

    #[allow(clippy::too_many_lines)]
    fn scan_window(
        &self,
        scratch: &mut dyn CandidateScratch,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        if let Some(msg) = &self.inject_scan_error {
            return Err(DetectError::InvalidArgument(msg.clone()));
        }
        if let Some(bad_idx) = self.emit_rejected_rule_index {
            out.push(CandidateSpan {
                rule_index: bad_idx,
                start: 0,
                end: ctx.text.len().min(1),
            });
            return Ok(());
        }

        let Some(mock_scratch) = scratch
            .as_any_mut()
            .and_then(|a| a.downcast_mut::<MockS1Scratch>())
        else {
            return Err(DetectError::InvalidArgument(String::from(
                "mismatched scratch for MockS1Program",
            )));
        };

        for (rule_index, entry) in self.entries.iter().enumerate() {
            if entry.mode == MockRuleMode::Rejected {
                continue;
            }

            // Collect all true pattern spans grouped by `end` to faithfully simulate
            // Vectorscan's end-offset / leftmost-SOM callback stream.
            let mut end_to_leftmost_start: BTreeMap<usize, usize> = BTreeMap::new();
            entry
                .pattern
                .for_each_overlapping_match_with_scratch(
                    ctx.text,
                    &mut mock_scratch.pattern_scratch,
                    |m| {
                        end_to_leftmost_start
                            .entry(m.end)
                            .and_modify(|cur| *cur = (*cur).min(m.start))
                            .or_insert(m.start);
                    },
                )
                .map_err(|e| DetectError::ScratchLimitExceeded {
                    used_or_requested: e.required_bytes,
                    limit: 0,
                })?;

            match entry.mode {
                MockRuleMode::Som => {
                    for (end, som_start) in end_to_leftmost_start {
                        if !entry
                            .boundary
                            .check_right_boundary(ctx.text, end, ctx.is_eof)
                        {
                            continue;
                        }
                        if entry
                            .boundary
                            .check_left_boundary(ctx.text, som_start, ctx.is_bof)
                        {
                            out.push(CandidateSpan {
                                rule_index,
                                start: som_start,
                                end,
                            });
                        }
                    }
                }
                MockRuleMode::SomInnerCheck => {
                    // Simulate S1 SOM_LEFTMOST + inner-start check for MayHaveLeftOkOverlap.
                    for (end, som_start) in end_to_leftmost_start {
                        if !entry
                            .boundary
                            .check_right_boundary(ctx.text, end, ctx.is_eof)
                        {
                            continue;
                        }
                        let mut s = som_start;
                        while s < end {
                            if ctx.text.is_char_boundary(s)
                                && entry.boundary.check_left_boundary(ctx.text, s, ctx.is_bof)
                                && entry.pattern.is_anchored_match(&ctx.text[s..end])
                            {
                                out.push(CandidateSpan {
                                    rule_index,
                                    start: s,
                                    end,
                                });
                            }
                            s += 1;
                        }
                    }
                }
                MockRuleMode::EndOnly => {
                    // Simulate S1 EndOnly: only `end` is received from Vectorscan; recover all
                    // valid starts in `[end - max_match_bytes, end)` with boundary + anchored check.
                    let max_len = entry.pattern.max_match_bytes();
                    for end in end_to_leftmost_start.into_keys() {
                        if !entry
                            .boundary
                            .check_right_boundary(ctx.text, end, ctx.is_eof)
                        {
                            continue;
                        }
                        let window_lo = end.saturating_sub(max_len);
                        for s in window_lo..end {
                            if ctx.text.is_char_boundary(s)
                                && entry.boundary.check_left_boundary(ctx.text, s, ctx.is_bof)
                                && entry.pattern.is_anchored_match(&ctx.text[s..end])
                            {
                                out.push(CandidateSpan {
                                    rule_index,
                                    start: s,
                                    end,
                                });
                            }
                        }
                    }
                }
                MockRuleMode::Rejected => {}
            }
        }

        Ok(())
    }

    fn program_diagnostics(&self, _budget: ScratchBudget) -> Option<BackendDiagnostics> {
        Some(BackendDiagnostics {
            backend_id: self.backend_id.clone(),
            database_bytes: self.database_bytes,
            scratch_bytes: self.scratch_bytes as u64,
            claimed_rule_count: self.entries.len(),
            som_rule_count: self.som_rule_count,
            end_only_rule_count: self.end_only_rule_count,
            fallback_rule_count: self.fallback_rule_count,
            compact_fallback_active: false,
        })
    }

    fn rule_placement(&self, rule_index: usize) -> Option<RuleEnginePlacement> {
        self.entries.get(rule_index).map(|entry| match entry.mode {
            MockRuleMode::Som => RuleEnginePlacement::ExternalEngineSom,
            MockRuleMode::SomInnerCheck => RuleEnginePlacement::ExternalEngineSomInnerCheck,
            MockRuleMode::EndOnly => RuleEnginePlacement::ExternalEngineEndOnly,
            MockRuleMode::Rejected => RuleEnginePlacement::RustFallbackFromBackend,
        })
    }
}

fn finding_tuples(findings: &[ads_detect::Finding]) -> Vec<(String, usize, usize)> {
    findings
        .iter()
        .map(|f| (f.detector_key.clone(), f.start, f.end))
        .collect()
}

fn six_left_ok_overlap_pack() -> Arc<Pack> {
    let digit_b = BoundaryRule::symmetric(BoundarySpec::Digit);
    let alnum_b = BoundaryRule::symmetric(BoundarySpec::Alnum);
    let word_b = BoundaryRule::symmetric(BoundarySpec::WordAscii);

    let detectors = vec![
        // 1. card.pan: optional separators with variable digit groups under Digit boundary
        cbor_detector(
            "card.pan",
            r"[0-9]{4}(?:[ -]?[0-9]{4}){2,3}|[0-9]{4}[ -]?[0-9]{6}[ -]?[0-9]{5}",
            &digit_b,
            &RecognizerSpec::Regex,
        ),
        // 2. finance.iban: optional spaces between 2-4 alnum groups under Alnum boundary
        cbor_detector(
            "finance.iban",
            r"[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){3,5}",
            &alnum_b,
            &RecognizerSpec::Regex,
        ),
        // 3. pii.email: local part allows dots/hyphens/pluses, domain has dots under WordAscii
        cbor_detector(
            "pii.email",
            r"[a-zA-Z0-9._+-]{1,32}@[a-zA-Z0-9-]{1,32}(?:\.[a-zA-Z]{2,6}){1,2}",
            &word_b,
            &RecognizerSpec::Regex,
        ),
        // 4. pii.geo_coords: optional sign + decimal lat/lon separated by comma/space under Digit
        cbor_detector(
            "pii.geo_coords",
            r"-?[0-9]{1,2}\.[0-9]{2,6}, ?-?[0-9]{1,3}\.[0-9]{2,6}",
            &digit_b,
            &RecognizerSpec::Regex,
        ),
        // 5. ru.phone: optional +7/8 prefix + separators under Digit boundary
        cbor_detector(
            "ru.phone",
            r"(?:\+7|8)?[ -]?[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2}",
            &digit_b,
            &RecognizerSpec::Regex,
        ),
        // 6. us.phone: optional 1 prefix + area code + separators under Digit boundary
        cbor_detector(
            "us.phone",
            r"(?:1[ -]?)?(?:\([0-9]{3}\)|[0-9]{3})[ -]?[0-9]{3}[ -]?[0-9]{4}",
            &digit_b,
            &RecognizerSpec::Regex,
        ),
    ];

    build_signed_pack(&detectors)
}

#[test]
fn rejected_indices_validation_dedup_non_compaction_and_rejected_span_error() {
    let pack = build_signed_pack(&[
        cbor_detector(
            "rule.a",
            r"AAA[0-9]{4}",
            &BoundaryRule::symmetric(BoundarySpec::Alnum),
            &RecognizerSpec::Regex,
        ),
        cbor_detector(
            "rule.b",
            r"BBB[0-9]{4}",
            &BoundaryRule::symmetric(BoundarySpec::Alnum),
            &RecognizerSpec::Regex,
        ),
        cbor_detector(
            "rule.c",
            r"CCC[0-9]{4}",
            &BoundaryRule::symmetric(BoundarySpec::Alnum),
            &RecognizerSpec::Regex,
        ),
    ]);
    let caps = BTreeSet::new();

    // 1. Out-of-bounds rejected_indices -> Err(DetectError::InvalidArgument)
    let oob_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_injected_rejected_indices(vec![3]));
    let err = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &PlanOptions::default(),
        &[oob_backend],
    )
    .expect_err("out-of-bounds rejected index must fail compilation");
    assert!(
        matches!(err, DetectError::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );

    // 2. Duplicate rejected_indices [1, 1] -> deduplicated, non-compacted rule_to_plan preserves index 2
    let dup_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_injected_rejected_indices(vec![1, 1]));
    let plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &PlanOptions::default(),
        &[dup_backend],
    )
    .expect("duplicate rejected_indices must deduplicate cleanly");

    let diag = plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(diag.estimated_rust_fallback_rules, 1);
    assert_eq!(diag.active_backends.len(), 1);
    let bdiag = &diag.active_backends[0];
    assert_eq!(bdiag.claimed_rule_count, 3);
    assert_eq!(bdiag.fallback_rule_count, 1);
    assert_eq!(
        bdiag.claimed_rule_count,
        bdiag.som_rule_count + bdiag.end_only_rule_count + bdiag.fallback_rule_count
    );

    let text = "hit AAA1234 and BBB5678 and CCC9012 end";
    let mut scratch = plan.new_scratch(ScratchBudget::default()).unwrap();
    let out = scan_text(&plan, &mut scratch, text, None).unwrap();
    let tuples = finding_tuples(&out.findings);
    assert_eq!(
        tuples,
        vec![
            (String::from("rule.a"), 4, 11),
            (String::from("rule.b"), 16, 23),
            (String::from("rule.c"), 28, 35),
        ]
    );

    // 3. Buggy backend emitting a span for rejected rule_index 1 -> InvalidArgument
    let buggy_backend: Arc<dyn CandidateBackend> = Arc::new(
        MockS1VectorscanBackend::default()
            .with_rejected_keys(&["rule.b"])
            .with_emit_rejected_rule_index(1),
    );
    let buggy_plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &PlanOptions::default(),
        &[buggy_backend],
    )
    .unwrap();
    let mut buggy_scratch = buggy_plan.new_scratch(ScratchBudget::default()).unwrap();
    let scan_err = scan_text(&buggy_plan, &mut buggy_scratch, text, None)
        .expect_err("emitting a rejected rule_index must return InvalidArgument");
    assert!(
        matches!(scan_err, DetectError::InvalidArgument(_)),
        "expected InvalidArgument, got {scan_err:?}"
    );
}

#[test]
fn program_none_full_fallback_emits_typed_warnings_and_preserves_detection() {
    let pack = build_signed_pack(&[cbor_detector(
        "rule.pan_like",
        r"[0-9]{4}-[0-9]{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        &RecognizerSpec::Regex,
    )]);
    let caps = BTreeSet::new();
    let options = PlanOptions {
        user_regexes: vec![UserRegexRule {
            key: String::from("user.code"),
            pattern: String::from(r"[A-Z]{2}[0-9]{4}"),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: default_mask(),
        }],
        ..PlanOptions::default()
    };

    // Case A: EngineSkippedMemoryBudget (1 byte over 1 MiB -> div_ceil formats as 2 MiB)
    let mem_warning = CandidateCompileWarning::EngineSkippedMemoryBudget {
        backend_id: String::from("vectorscan"),
        plugin_id: String::from("ads-engine-vectorscan"),
        version: String::from("0.1.0"),
        database_bytes: 1024 * 1024 + 1,
        budget_bytes: 1024 * 1024,
    };
    let rendered = mem_warning.to_string();
    assert!(
        rendered.contains("2 MiB") && rendered.contains("1 MiB"),
        "Display must format bytes via div_ceil(1024*1024): {rendered}"
    );

    let skipped_mem_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_decline_warning(mem_warning.clone()));
    let plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &options,
        &[skipped_mem_backend],
    )
    .unwrap();

    assert_eq!(plan.backend_ids(), Vec::<&str>::new());
    assert_eq!(plan.active_engine_meta(), Vec::new());
    assert_eq!(plan.compile_warnings(), &[mem_warning]);

    let diag = plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(diag.active_backends, Vec::new());
    assert_eq!(diag.estimated_rust_fallback_rules, 2);
    assert_eq!(diag.user_regex_diagnostics.len(), 1);
    assert_eq!(
        diag.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::RustFallbackFromBackend
    );
    assert!(!diag.user_regex_diagnostics[0].triggers_dense_dfa_fallback);
    assert!(diag.warnings.iter().any(|w| w.contains("2 MiB")));

    let text = "num 1234-5678 and AB9999";
    let mut scratch = plan.new_scratch(ScratchBudget::default()).unwrap();
    let out = scan_text(&plan, &mut scratch, text, None).unwrap();
    assert_eq!(
        finding_tuples(&out.findings),
        vec![
            (String::from("rule.pan_like"), 4, 13),
            (String::from("user.code"), 18, 24),
        ]
    );

    // Case B: EngineProgramInfoUnsupported
    let info_warning = CandidateCompileWarning::EngineProgramInfoUnsupported {
        backend_id: String::from("vectorscan"),
        plugin_id: String::from("ads-engine-vectorscan"),
        version: String::from("0.1.0"),
    };
    let skipped_info_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_decline_warning(info_warning.clone()));
    let plan_b = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &options,
        &[skipped_info_backend],
    )
    .unwrap();
    assert_eq!(plan_b.backend_ids(), Vec::<&str>::new());
    assert_eq!(plan_b.compile_warnings(), &[info_warning]);
    assert_eq!(
        plan_b
            .plan_diagnostics(ScratchBudget::default())
            .estimated_rust_fallback_rules,
        2
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pure_rust_plan_diagnostics_dense_hybrid_and_compact_tiers() {
    let caps = BTreeSet::new();

    // 1. Small pure-Rust plan -> DenseDfa (Built)
    let small_pack = build_signed_pack(&[cbor_detector(
        "small.num",
        r"[0-9]{6}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        &RecognizerSpec::Regex,
    )]);
    let small_opts = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.prefixless"),
                pattern: String::from(r"[A-Z]{2}[0-9]{3}"),
                severity: Severity::Low,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.prefixed"),
                pattern: String::from(r"TOK_[0-9]{4}"),
                severity: Severity::Low,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..PlanOptions::default()
    };
    let small_plan = DetectionPlan::from_sources_with_options(
        [(PackSourceKind::Builtin, small_pack)],
        &caps,
        &small_opts,
    )
    .unwrap();
    let small_diag = small_plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(small_diag.rust_tier, EngineTier::DenseDfa);
    assert!(matches!(
        small_diag.dense_dfa_status,
        DenseDfaStatus::Built {
            limit_bytes: 262_144,
            ..
        }
    ));
    assert_eq!(small_diag.total_rules, 3);
    assert_eq!(small_diag.user_regex_diagnostics.len(), 2);
    assert_eq!(
        small_diag.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::RustDenseDfa
    );
    assert!(!small_diag.user_regex_diagnostics[0].triggers_dense_dfa_fallback);
    assert_eq!(
        small_diag.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::AnchorLanePrefix
    );
    assert!(!small_diag.user_regex_diagnostics[1].triggers_dense_dfa_fallback);
    assert_eq!(small_diag.warnings, Vec::<String>::new());

    // 2. Large pure-Rust plan exceeding 256 KiB dense DFA limit -> HybridDfa at Balanced, CompactFallback at 4096 B
    let mut big_detectors = Vec::new();
    for i in 0..80u32 {
        let c1 = char::from(b'a' + (i % 26) as u8);
        let c2 = char::from(b'A' + ((i / 26) % 26) as u8);
        let c3 = char::from(b'0' + (i % 10) as u8);
        let pat = format!(r"[{c1}0-9]{{2,5}}[-_:.]?[{c2}A-F]{{2,4}}[-_:.]?[{c3}a-f0-9]{{2,5}}");
        big_detectors.push(cbor_detector(
            &format!("big.rule.{i:02}"),
            &pat,
            &BoundaryRule::default(),
            &RecognizerSpec::Regex,
        ));
    }
    let big_pack = build_signed_pack(&big_detectors);
    let big_plan = DetectionPlan::from_sources_with_options(
        [(PackSourceKind::Builtin, big_pack)],
        &caps,
        &small_opts,
    )
    .unwrap();

    let balanced_diag = big_plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(balanced_diag.rust_tier, EngineTier::HybridDfa);
    assert_eq!(
        balanced_diag.dense_dfa_status,
        DenseDfaStatus::ExceededSizeLimit {
            limit_bytes: 262_144
        }
    );
    assert_eq!(
        balanced_diag.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::RustHybridDfa
    );
    assert!(balanced_diag.user_regex_diagnostics[0].triggers_dense_dfa_fallback);
    assert_eq!(
        balanced_diag.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::AnchorLanePrefix
    );
    assert!(!balanced_diag.user_regex_diagnostics[1].triggers_dense_dfa_fallback);
    assert_ne!(balanced_diag.warnings, Vec::<String>::new());

    let compact_diag = big_plan.plan_diagnostics(ScratchBudget::new(4096).unwrap());
    assert_eq!(compact_diag.rust_tier, EngineTier::CompactFallback);
    assert_eq!(
        compact_diag.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::RustCompactFallback
    );
    assert!(compact_diag.user_regex_diagnostics[0].triggers_dense_dfa_fallback);
    assert_eq!(
        compact_diag.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::AnchorLanePrefix
    );
    assert!(!compact_diag.user_regex_diagnostics[1].triggers_dense_dfa_fallback);
}

#[test]
#[allow(clippy::too_many_lines)]
fn hybrid_plan_diagnostics_active_unclaimed_and_rejected_rules() {
    let caps = BTreeSet::new();

    // (a) Hybrid plan with 0 rejected rules, PrefixAnchored detector + UserSignature + 3 UserRegex modes
    let pack_a = build_signed_pack(&[cbor_detector(
        "anchor.prefixed",
        r"SECRET_[0-9]{6}",
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        &RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("SECRET_")],
            case_insensitive: false,
        },
    )]);
    let opts_a = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("sig.marker"),
            literal: String::from("CONFIDENTIAL"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: default_mask(),
        }],
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.som"),
                pattern: String::from(r"[A-Z]{3}[0-9]{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.som_inner"),
                pattern: String::from(r"[0-9]{4}(?:-[0-9]{4}){1,2}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.end_only"),
                pattern: String::from(r"[a-z]{2,4}-[0-9]{3}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..PlanOptions::default()
    };
    let backend_a: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_force_end_only_keys(&["user.end_only"]));
    let plan_a = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack_a))],
        &caps,
        &opts_a,
        &[backend_a],
    )
    .unwrap();

    assert_eq!(plan_a.backend_ids(), vec!["vectorscan"]);
    let metas = plan_a.active_engine_meta();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].0, "vectorscan");
    assert_eq!(metas[0].1.plugin_id, "ads-engine-vectorscan");
    assert_eq!(metas[0].1.version, "0.1.0");

    let diag_a = plan_a.plan_diagnostics(ScratchBudget::default());
    assert_eq!(diag_a.rust_tier, EngineTier::Empty);
    assert!(diag_a.anchor_lane_rule_count > 0);
    assert_eq!(diag_a.regex_lane_rule_count, 0);
    assert_eq!(diag_a.estimated_rust_fallback_rules, 0);
    assert_eq!(diag_a.active_backends.len(), 1);
    let bdiag = &diag_a.active_backends[0];
    assert_eq!(bdiag.claimed_rule_count, 3);
    assert_eq!(bdiag.som_rule_count, 2);
    assert_eq!(bdiag.end_only_rule_count, 1);
    assert_eq!(bdiag.fallback_rule_count, 0);
    assert_eq!(
        diag_a.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::ExternalEngineSom
    );
    assert_eq!(
        diag_a.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::ExternalEngineSomInnerCheck
    );
    assert_eq!(
        diag_a.user_regex_diagnostics[2].placement,
        RuleEnginePlacement::ExternalEngineEndOnly
    );
    assert!(
        diag_a
            .user_regex_diagnostics
            .iter()
            .all(|d| !d.triggers_dense_dfa_fallback)
    );

    // (b) Un-claimed Cyrillic rules + (c) backend-rejected ASCII rule
    let opts_bc = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.cyr_prefixless"),
                pattern: String::from(r"\p{Cyrillic}{3,6}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.cyr_prefixed"),
                pattern: String::from(r"ABC\p{Cyrillic}{3}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.rejected_ascii"),
                pattern: String::from(r"[A-Z]{2}-[0-9]{5}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.claimed_ascii"),
                pattern: String::from(r"[0-9]{3}-[A-Z]{3}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..PlanOptions::default()
    };
    let backend_bc: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_rejected_keys(&["user.rejected_ascii"]));
    let plan_bc = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, pack_a)],
        &caps,
        &opts_bc,
        &[backend_bc],
    )
    .unwrap();

    let diag_bc = plan_bc.plan_diagnostics(ScratchBudget::default());
    assert_eq!(diag_bc.estimated_rust_fallback_rules, 1);
    assert_eq!(diag_bc.active_backends[0].fallback_rule_count, 1);
    assert_eq!(diag_bc.active_backends[0].claimed_rule_count, 2);
    assert_eq!(diag_bc.active_backends[0].som_rule_count, 1);
    assert_eq!(
        diag_bc.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::RustDenseDfa
    );
    assert_eq!(
        diag_bc.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::AnchorLanePrefix
    );
    assert_eq!(
        diag_bc.user_regex_diagnostics[2].placement,
        RuleEnginePlacement::RustFallbackFromBackend
    );
    assert_eq!(
        diag_bc.user_regex_diagnostics[3].placement,
        RuleEnginePlacement::ExternalEngineSom
    );
}

#[test]
fn s1_parity_six_left_ok_overlap_witnesses() {
    let pack = six_left_ok_overlap_pack();
    let caps = BTreeSet::new();

    // Verify all 6 detectors actually classify as MayHaveLeftOkOverlap.
    for det in pack.detectors() {
        let linear = det.pattern.as_linear().unwrap();
        assert_eq!(
            linear.classify_suffix_overlap(&det.boundary),
            SuffixOverlapClass::MayHaveLeftOkOverlap,
            "detector '{}' must classify as MayHaveLeftOkOverlap",
            det.key
        );
    }

    let long_email_witness = format!("{}.b@c.de", "a".repeat(31));
    let witness_text = format!(
        concat!(
            "pan: 9999 |378282246310005 and 91111-4111-1111-1111; ",
            "iban: xAA12 DE89 3704 0044 0532 0130; ",
            "email: {email}; ",
            "geo: 9-12.34, 56.78; ",
            "ru: 98 999 123-45-67; ",
            "us: 91 (800) 555-0199."
        ),
        email = long_email_witness
    );

    // Pure Rust plan
    let rust_plan = DetectionPlan::from_pack(Arc::clone(&pack), &caps).unwrap();
    let mut rust_scratch = rust_plan.new_scratch(ScratchBudget::default()).unwrap();
    let rust_out = scan_text(&rust_plan, &mut rust_scratch, &witness_text, None).unwrap();

    // Reference plan
    let ref_engine = ReferenceEngine::new();
    let ref_plan = ref_engine.compile_pack(Arc::clone(&pack), &caps).unwrap();
    let mut ref_scratch = ref_engine
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, &witness_text, None)
        .unwrap();

    // Hybrid S1 (SomInnerCheck)
    let som_backend: Arc<dyn CandidateBackend> = Arc::new(MockS1VectorscanBackend::default());
    let som_plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &PlanOptions::default(),
        &[som_backend],
    )
    .unwrap();
    let mut som_scratch = som_plan.new_scratch(ScratchBudget::default()).unwrap();
    let som_out = scan_text(&som_plan, &mut som_scratch, &witness_text, None).unwrap();

    // Hybrid S1 (EndOnly)
    let end_backend: Arc<dyn CandidateBackend> =
        Arc::new(MockS1VectorscanBackend::default().with_force_all_end_only());
    let end_plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &PlanOptions::default(),
        &[end_backend],
    )
    .unwrap();
    let mut end_scratch = end_plan.new_scratch(ScratchBudget::default()).unwrap();
    let end_out = scan_text(&end_plan, &mut end_scratch, &witness_text, None).unwrap();

    let rust_tuples = finding_tuples(&rust_out.findings);
    let ref_tuples = finding_tuples(&ref_out.findings);
    let som_tuples = finding_tuples(&som_out.findings);
    let end_tuples = finding_tuples(&end_out.findings);

    assert_ne!(rust_tuples, Vec::new());
    assert_eq!(rust_tuples, ref_tuples, "Rust vs Reference parity");
    assert_eq!(
        som_tuples, ref_tuples,
        "S1 SomInnerCheck vs Reference parity"
    );
    assert_eq!(end_tuples, ref_tuples, "S1 EndOnly vs Reference parity");

    // Verify exact inner-start recovered matches for all 6 blocked-SOM witnesses.
    let matched_slices: Vec<(&str, &str)> = som_tuples
        .iter()
        .map(|(k, s, e)| (k.as_str(), &witness_text[*s..*e]))
        .collect();
    for expected in [
        ("card.pan", "378282246310005"),
        ("card.pan", "4111-1111-1111"),
        ("finance.iban", "DE89 3704 0044 0532 0130"),
        ("pii.email", "b@c.de"),
        ("pii.geo_coords", "12.34, 56.78"),
        ("ru.phone", "999 123-45-67"),
        ("us.phone", "(800) 555-0199"),
    ] {
        assert!(
            matched_slices.contains(&expected),
            "expected blocked-SOM inner match {expected:?}; got {matched_slices:?}"
        );
    }
}

#[test]
fn s1_parity_user_regex_case_insensitive_and_negated_class_on_cyrillic() {
    let pack = build_signed_pack(&[]);
    let caps = BTreeSet::new();
    let options = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.ci_token"),
                pattern: String::from(r"token-[a-z]{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.non_digit_pair"),
                pattern: String::from(r"[^0-9]{2}"),
                severity: Severity::Low,
                boundary_mode: UserSigBoundary::Substring,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..PlanOptions::default()
    };

    let text = "привет 123 ToKeN-AbCd 456 мир";

    let rust_plan = DetectionPlan::from_sources_with_options(
        [(PackSourceKind::Builtin, Arc::clone(&pack))],
        &caps,
        &options,
    )
    .unwrap();
    let mut rust_scratch = rust_plan.new_scratch(ScratchBudget::default()).unwrap();
    let rust_out = scan_text(&rust_plan, &mut rust_scratch, text, None).unwrap();

    let ref_engine = ReferenceEngine::new();
    let ref_plan = ref_engine
        .compile_sources_with_options(
            &[(PackSourceKind::Builtin, Arc::clone(&pack))],
            &caps,
            &options,
        )
        .unwrap();
    let mut ref_scratch = ref_engine
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, text, None)
        .unwrap();

    let backend: Arc<dyn CandidateBackend> = Arc::new(MockS1VectorscanBackend::default());
    let hybrid_plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, pack)],
        &caps,
        &options,
        &[backend],
    )
    .unwrap();
    let hybrid_diag = hybrid_plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(
        hybrid_diag.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::ExternalEngineSom
    );
    assert_eq!(
        hybrid_diag.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::RustDenseDfa
    );

    let mut hybrid_scratch = hybrid_plan.new_scratch(ScratchBudget::default()).unwrap();
    let hybrid_out = scan_text(&hybrid_plan, &mut hybrid_scratch, text, None).unwrap();

    let rust_tuples = finding_tuples(&rust_out.findings);
    let ref_tuples = finding_tuples(&ref_out.findings);
    let hybrid_tuples = finding_tuples(&hybrid_out.findings);

    assert_ne!(rust_tuples, Vec::new());
    assert_eq!(rust_tuples, ref_tuples);
    assert_eq!(hybrid_tuples, ref_tuples);

    let ci_matches: Vec<&str> = hybrid_tuples
        .iter()
        .filter(|(k, _, _)| k == "user.ci_token")
        .map(|(_, s, e)| &text[*s..*e])
        .collect();
    assert_eq!(ci_matches, vec!["ToKeN-AbCd"]);
    assert!(
        hybrid_tuples
            .iter()
            .any(|(k, _, _)| k == "user.non_digit_pair"),
        "expected user.non_digit_pair to fire on Cyrillic text"
    );
}

#[test]
fn s1_parity_striped_scan_across_stripe_sizes() {
    let pack = six_left_ok_overlap_pack();
    let caps = BTreeSet::new();

    // Place the `"9999 |378282246310005"` witness across stripe boundaries for 64, 128, 256.
    let mut text = String::new();
    text.push_str(&"x".repeat(58));
    text.push_str(" 9999 |378282246310005 ");
    text.push_str(&"y".repeat(42));
    text.push_str(" 9999 |378282246310005 ");
    text.push_str(&"z".repeat(100));
    text.push_str(" AA12 DE89 3704 0044 0532 0130 00 user@example.com +7 999 123-45-67 ");
    text.push_str(&"w".repeat(300));
    text.push_str(" 9999 |378282246310005");

    let ref_engine = ReferenceEngine::new();
    let ref_plan = ref_engine.compile_pack(Arc::clone(&pack), &caps).unwrap();
    let mut ref_scratch = ref_engine
        .new_scratch(&ref_plan, ScratchBudget::default())
        .unwrap();
    let ref_out = ref_engine
        .scan_text(&ref_plan, &mut ref_scratch, &text, None)
        .unwrap();
    let expected = finding_tuples(&ref_out.findings);
    assert_ne!(expected, Vec::new());

    let backend: Arc<dyn CandidateBackend> = Arc::new(MockS1VectorscanBackend::default());
    let hybrid_plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, pack)],
        &caps,
        &PlanOptions::default(),
        &[backend],
    )
    .unwrap();
    let mut scratch = hybrid_plan.new_scratch(ScratchBudget::default()).unwrap();
    let full_out = scan_text(&hybrid_plan, &mut scratch, &text, None).unwrap();
    assert_eq!(finding_tuples(&full_out.findings), expected);

    for stripe_size in [64usize, 128, 256, 4096, 65536] {
        let striped_out =
            scan_text_striped(&hybrid_plan, &mut scratch, &text, stripe_size, None).unwrap();
        assert_eq!(
            finding_tuples(&striped_out.findings),
            expected,
            "striped scan parity failed at stripe_size={stripe_size}"
        );
    }
}

#[test]
fn s1_scan_time_ffi_error_propagation() {
    let pack = build_signed_pack(&[cbor_detector(
        "rule.err",
        r"[0-9]{6}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        &RecognizerSpec::Regex,
    )]);
    let caps = BTreeSet::new();
    let backend: Arc<dyn CandidateBackend> = Arc::new(
        MockS1VectorscanBackend::default().with_scan_error("invalid som_start > end from FFI"),
    );
    let plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, pack)],
        &caps,
        &PlanOptions::default(),
        &[backend],
    )
    .unwrap();
    let mut scratch = plan.new_scratch(ScratchBudget::default()).unwrap();

    let err = scan_text(&plan, &mut scratch, "123456", None)
        .expect_err("FFI scan error must propagate from scan_text");
    assert!(
        matches!(&err, DetectError::InvalidArgument(msg) if msg.contains("som_start")),
        "unexpected error: {err:?}"
    );

    let striped_err = scan_text_striped(&plan, &mut scratch, "123456", 64, None)
        .expect_err("FFI scan error must propagate from scan_text_striped");
    assert!(
        matches!(&striped_err, DetectError::InvalidArgument(msg) if msg.contains("som_start")),
        "unexpected error: {striped_err:?}"
    );
}

#[test]
fn hybrid_plan_diagnostics_rejected_user_regex_triggers_dense_dfa_fallback_on_large_plan() {
    let caps = BTreeSet::new();
    let mut big_detectors = Vec::new();
    for i in 0..80u32 {
        let c1 = char::from(b'a' + (i % 26) as u8);
        let c2 = char::from(b'A' + ((i / 26) % 26) as u8);
        let c3 = char::from(b'0' + (i % 10) as u8);
        // Include Cyrillic to ensure rules stay in pure-Rust RegexLane and exceed 256 KiB dense DFA.
        let pat = format!(
            r"[\p{{Cyrillic}}{c1}0-9]{{2,5}}[-_:.]?[{c2}A-F]{{2,4}}[-_:.]?[{c3}a-f0-9]{{2,5}}"
        );
        big_detectors.push(cbor_detector(
            &format!("big.cyr.rule.{i:02}"),
            &pat,
            &BoundaryRule::default(),
            &RecognizerSpec::Regex,
        ));
    }
    let big_pack = build_signed_pack(&big_detectors);
    let options = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.rejected_prefixless"),
                pattern: String::from(r"[A-Z]{2}[0-9]{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("user.rejected_prefixed"),
                pattern: String::from(r"PRFX_[0-9]{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..PlanOptions::default()
    };
    let backend: Arc<dyn CandidateBackend> = Arc::new(
        MockS1VectorscanBackend::default()
            .with_rejected_keys(&["user.rejected_prefixless", "user.rejected_prefixed"]),
    );
    let plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, big_pack)],
        &caps,
        &options,
        &[backend],
    )
    .unwrap();

    let diag = plan.plan_diagnostics(ScratchBudget::default());
    assert_eq!(diag.rust_tier, EngineTier::HybridDfa);
    assert_eq!(
        diag.dense_dfa_status,
        DenseDfaStatus::ExceededSizeLimit {
            limit_bytes: 262_144
        }
    );
    assert_eq!(diag.estimated_rust_fallback_rules, 2);
    assert_eq!(
        diag.user_regex_diagnostics[0].placement,
        RuleEnginePlacement::RustFallbackFromBackend
    );
    assert!(diag.user_regex_diagnostics[0].triggers_dense_dfa_fallback);
    assert_eq!(
        diag.user_regex_diagnostics[1].placement,
        RuleEnginePlacement::RustFallbackFromBackend
    );
    assert!(!diag.user_regex_diagnostics[1].triggers_dense_dfa_fallback);
}

#[test]
fn s1_scratch_budget_4096_sparse_passes_dense_exceeds() {
    let pack = build_signed_pack(&[cbor_detector(
        "rule.pin",
        r"[0-9]{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        &RecognizerSpec::Regex,
    )]);
    let caps = BTreeSet::new();
    let backend: Arc<dyn CandidateBackend> = Arc::new(MockS1VectorscanBackend::default());
    let plan = DetectionPlan::from_sources_with_backends(
        [(PackSourceKind::Builtin, pack)],
        &caps,
        &PlanOptions::default(),
        &[backend],
    )
    .unwrap();

    let budget = ScratchBudget::new(4096).unwrap();
    let mut scratch = plan.new_scratch(budget).unwrap();

    // Sparse text passes cleanly under 4096 B budget.
    let sparse = "pin 1234 and 5678 ok";
    let sparse_out = scan_text(&plan, &mut scratch, sparse, None).unwrap();
    assert_eq!(sparse_out.findings.len(), 2);

    // Dense text (>= 256 candidates) exceeds 4096 B scratch budget.
    let dense = "1234 ".repeat(300);
    let err = scan_text(&plan, &mut scratch, &dense, None)
        .expect_err("dense input with >= 256 candidates must exceed 4096 B scratch budget");
    assert!(
        matches!(err, DetectError::ScratchLimitExceeded { limit: 4096, .. }),
        "expected ScratchLimitExceeded(limit=4096), got {err:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn plan_diagnostics_deducts_external_budget_sequentially_and_normalizes_zero_budget() {
    use std::sync::Mutex;

    struct BudgetRecordingBackend {
        backend_id: &'static str,
        claim_key: &'static str,
        scratch_bytes: usize,
        observed_budgets: Arc<Mutex<Vec<usize>>>,
    }

    struct BudgetRecordingProgram {
        backend_id: String,
        scratch_bytes: usize,
        observed_budgets: Arc<Mutex<Vec<usize>>>,
    }

    struct DummyScratch(usize);

    impl CandidateScratch for DummyScratch {
        fn memory_bytes(&self) -> usize {
            self.0
        }

        fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
            Some(self)
        }
    }

    impl CandidateProgram for BudgetRecordingProgram {
        fn new_scratch(
            &self,
            budget: ScratchBudget,
        ) -> Result<Box<dyn CandidateScratch>, DetectError> {
            let validated = ScratchBudget::new(budget.max_bytes)?;
            if self.scratch_bytes > validated.max_bytes {
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: self.scratch_bytes,
                    limit: validated.max_bytes,
                });
            }
            Ok(Box::new(DummyScratch(self.scratch_bytes)))
        }

        fn scratch_bytes(&self) -> usize {
            self.scratch_bytes
        }

        fn scan_window(
            &self,
            _scratch: &mut dyn CandidateScratch,
            _ctx: &ScanWindowContext<'_>,
            _out: &mut Vec<CandidateSpan>,
        ) -> Result<(), DetectError> {
            Ok(())
        }

        fn program_diagnostics(&self, budget: ScratchBudget) -> Option<BackendDiagnostics> {
            self.observed_budgets.lock().unwrap().push(budget.max_bytes);
            Some(BackendDiagnostics {
                backend_id: self.backend_id.clone(),
                database_bytes: 1024,
                scratch_bytes: self.scratch_bytes as u64,
                claimed_rule_count: 1,
                som_rule_count: 1,
                end_only_rule_count: 0,
                fallback_rule_count: 0,
                compact_fallback_active: false,
            })
        }
    }

    impl CandidateBackend for BudgetRecordingBackend {
        fn backend_id(&self) -> &str {
            self.backend_id
        }

        fn supported_capabilities(&self) -> &[&str] {
            &[]
        }

        fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
            rule.key() == self.claim_key
        }

        fn compile(
            &self,
            _rules: &[CandidateRule<'_>],
        ) -> Result<Box<dyn CandidateProgram>, DetectError> {
            Ok(Box::new(BudgetRecordingProgram {
                backend_id: self.backend_id.to_owned(),
                scratch_bytes: self.scratch_bytes,
                observed_budgets: Arc::clone(&self.observed_budgets),
            }))
        }
    }

    let obs_a = Arc::new(Mutex::new(Vec::new()));
    let obs_b = Arc::new(Mutex::new(Vec::new()));
    let backend_a: Arc<dyn CandidateBackend> = Arc::new(BudgetRecordingBackend {
        backend_id: "ext_a",
        claim_key: "u.a",
        scratch_bytes: 20_000,
        observed_budgets: Arc::clone(&obs_a),
    });
    let backend_b: Arc<dyn CandidateBackend> = Arc::new(BudgetRecordingBackend {
        backend_id: "ext_b",
        claim_key: "u.b",
        scratch_bytes: 12_000,
        observed_budgets: Arc::clone(&obs_b),
    });

    let options = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("u.a"),
                pattern: String::from("AAA[0-9]{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("u.b"),
                pattern: String::from("BBB[0-9]{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
            UserRegexRule {
                key: String::from("u.rust"),
                pattern: String::from(r"\p{Cyrillic}{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: default_mask(),
            },
        ],
        ..PlanOptions::default()
    };

    let plan = DetectionPlan::from_sources_with_backends(
        std::iter::empty(),
        &BTreeSet::new(),
        &options,
        &[backend_a, backend_b],
    )
    .unwrap();

    // 1. Explicit budget 50_000 -> ext_a gets 50_000, ext_b gets 30_000, Rust gets 18_000 -> DenseDfa
    let diag_50k = plan.plan_diagnostics(ScratchBudget::new(50_000).unwrap());
    assert_eq!(diag_50k.rust_tier, EngineTier::DenseDfa);
    assert_eq!(*obs_a.lock().unwrap(), vec![50_000]);
    assert_eq!(*obs_b.lock().unwrap(), vec![30_000]);

    // 2. Zero budget normalizes to DEFAULT_SCRATCH_MAX_BYTES before sequential deduction
    obs_a.lock().unwrap().clear();
    obs_b.lock().unwrap().clear();
    let diag_zero = plan.plan_diagnostics(ScratchBudget { max_bytes: 0 });
    assert_eq!(diag_zero.rust_tier, EngineTier::DenseDfa);
    assert_eq!(
        *obs_a.lock().unwrap(),
        vec![ads_detect::DEFAULT_SCRATCH_MAX_BYTES]
    );
    assert_eq!(
        *obs_b.lock().unwrap(),
        vec![ads_detect::DEFAULT_SCRATCH_MAX_BYTES - 20_000]
    );

    // 3. Tight budget 22_000 -> ext_b clamped to ADS_SCRATCH_MIN_BYTES (4096), Rust -> CompactFallback
    obs_a.lock().unwrap().clear();
    obs_b.lock().unwrap().clear();
    let diag_22k = plan.plan_diagnostics(ScratchBudget::new(22_000).unwrap());
    assert_eq!(diag_22k.rust_tier, EngineTier::CompactFallback);
    assert_eq!(*obs_a.lock().unwrap(), vec![22_000]);
    assert_eq!(
        *obs_b.lock().unwrap(),
        vec![ads_detect::ADS_SCRATCH_MIN_BYTES]
    );
}

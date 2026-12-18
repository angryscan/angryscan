//! Integration tests for Contour B (`RegexLane`): Tier 0 `dense::DFA`, Tier 1 `hybrid::dfa::DFA`
//! overlapping spans, `GaveUp` fallback, Tier 2 `CompactFallback` (`4096 B`), and `CellValueOnly`.

use std::collections::BTreeMap;

use ads_engine_rust::{
    ADS_SCRATCH_MIN_BYTES, EngineError, EngineProgram, EngineScratch, EngineTier, RuleInput,
    ScanWindowContext,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer, Severity};
use ads_validate::NoopDictionaryProvider;
use semver::Version;

fn make_regex_detector(
    id: u16,
    key: &str,
    pattern: &str,
    boundary: BoundaryRule,
    recognizer: RecognizerSpec,
) -> Detector {
    Detector {
        id: DetectorId(id),
        key: key.to_owned(),
        version: Version::new(1, 0, 0),
        severity: Severity::Medium,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(pattern, &[] as &[&str], None).expect("valid pattern"),
        capabilities_required: Vec::new(),
        boundary,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        },
        external: None,
    }
}

#[test]
fn tier0_dense_dfa_promotion_and_overlapping_spans() {
    let var_digits = make_regex_detector(
        0,
        "test.var_digits",
        r"\d{4,6}",
        BoundaryRule::default(),
        RecognizerSpec::Regex,
    );
    let fixed_snils = make_regex_detector(
        1,
        "ru.snils_compact",
        r"\d{11}",
        BoundaryRule::symmetric(BoundarySpec::Digit),
        RecognizerSpec::Regex,
    );
    let noop = NoopDictionaryProvider;
    let rules = [
        RuleInput {
            detector: &var_digits,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &fixed_snils,
            dictionaries: &noop,
        },
    ];

    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    assert!(program.has_dense_dfa());
    let mut scratch = EngineScratch::new(&program, 256 * 1024).expect("scratch");
    assert_eq!(scratch.tier(), EngineTier::DenseDfa);

    let text = "123456 98765432101";
    let spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text,
                core_range: 0..text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan");

    // On "123456" (0..6): \d{4,6} produces 0..4, 0..5, 0..6, 1..5, 1..6, 2..6 (6 overlapping spans)
    let first_chunk_spans: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 0 && s.end <= 6)
        .map(|s| &text[s.start..s.end])
        .collect();
    assert_eq!(
        first_chunk_spans,
        vec!["1234", "12345", "123456", "2345", "23456", "3456"]
    );
    assert!(
        spans
            .iter()
            .any(|s| s.rule_index == 1 && &text[s.start..s.end] == "98765432101")
    );
}

#[test]
fn tier1_hybrid_dfa_and_tier2_compact_fallback_at_4096_budget() {
    // Exponential state blowup forces dense::DFA > 256 KiB -> Tier 1 hybrid::dfa::DFA
    let blowup = make_regex_detector(
        0,
        "test.blowup",
        r"[01]{1,18}1[01]{1,18}",
        BoundaryRule::default(),
        RecognizerSpec::Regex,
    );
    let fixed = make_regex_detector(
        1,
        "test.fixed",
        r"\d{6}",
        BoundaryRule::symmetric(BoundarySpec::Digit),
        RecognizerSpec::Regex,
    );
    let noop = NoopDictionaryProvider;
    let rules = [
        RuleInput {
            detector: &blowup,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &fixed,
            dictionaries: &noop,
        },
    ];

    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    assert!(!program.has_dense_dfa());

    // Tier 1 with 4 MiB budget
    let mut hybrid_scratch = EngineScratch::new(&program, 4 * 1024 * 1024).expect("hybrid scratch");
    assert_eq!(hybrid_scratch.tier(), EngineTier::HybridDfa);

    // Tier 2 with 4096 B minimum budget -> 0 B lazy-DFA cache
    let mut compact_scratch =
        EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("compact scratch");
    assert_eq!(compact_scratch.tier(), EngineTier::CompactFallback);

    let text = "abc 010110 123456 xyz";
    let hybrid_spans = program
        .scan_window(
            &mut hybrid_scratch,
            &ScanWindowContext {
                text,
                core_range: 0..text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("hybrid scan")
        .to_vec();
    let compact_spans = program
        .scan_window(
            &mut compact_scratch,
            &ScanWindowContext {
                text,
                core_range: 0..text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("compact scan");

    assert_eq!(compact_spans, hybrid_spans.as_slice());
    assert!(compact_scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);

    // Dense stream of candidates on 4096 B budget must deterministically return ScratchLimitExceeded
    let dense_text = "1".repeat(80);
    let err = program
        .scan_window(
            &mut compact_scratch,
            &ScanWindowContext {
                text: &dense_text,
                core_range: 0..dense_text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .unwrap_err();
    assert!(matches!(err, EngineError::ScratchLimitExceeded { .. }));
}

#[test]
fn hybrid_dfa_gave_up_transparently_falls_back_without_missing_matches() {
    // Pattern with huge DFA state space triggers GaveUp under cache thrashing on pseudo-random [01] input.
    let blowup = make_regex_detector(
        0,
        "test.thrash",
        r"[01]{1,18}1[01]{1,18}",
        BoundaryRule::default(),
        RecognizerSpec::Regex,
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &blowup,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    // Small budget still >= min_dfa_caches + 16_384, or 4 MiB with thrashing input
    let mut scratch = EngineScratch::new(&program, 4 * 1024 * 1024).expect("scratch");

    let mut text = String::with_capacity(4096);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..256 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        text.push(if (state >> 63) == 1 { '1' } else { '0' });
    }
    let expected: Vec<(usize, usize)> = blowup
        .pattern
        .as_linear()
        .unwrap()
        .find_overlapping_matches(&text)
        .into_iter()
        .map(|m| (m.start, m.end))
        .collect();

    let spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &text,
                core_range: 0..text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan");
    let actual: Vec<(usize, usize)> = spans.iter().map(|s| (s.start, s.end)).collect();
    assert_eq!(actual, expected);
}

#[test]
fn cell_value_only_runs_only_in_cell_mode_and_checks_trimmed_cell() {
    let cvv = make_regex_detector(
        0,
        "card.cvv",
        r"\d{3,4}",
        BoundaryRule::symmetric(BoundarySpec::Digit),
        RecognizerSpec::CellValueOnly,
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &cvv,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text_mode = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: "123",
                core_range: 0..3,
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan text");
    assert_eq!(text_mode, []);

    let cell_trimmed = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: "  742  ",
                core_range: 0..7,
                is_bof: true,
                is_eof: true,
                is_cell: true,
            },
        )
        .expect("scan cell");
    assert_eq!(cell_trimmed.len(), 1);
    assert_eq!((cell_trimmed[0].start, cell_trimmed[0].end), (2, 5));

    let non_matching_cell = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: "cvv 742",
                core_range: 0..7,
                is_bof: true,
                is_eof: true,
                is_cell: true,
            },
        )
        .expect("scan cell");
    assert_eq!(non_matching_cell, []);
}

#[test]
fn f4_intermediate_64kib_budget_never_exceeds_budget_on_hybrid_pattern() {
    let blowup = make_regex_detector(
        0,
        "test.blowup",
        r"[01]{1,18}1[01]{1,18}",
        BoundaryRule::default(),
        RecognizerSpec::Regex,
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &blowup,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    assert!(!program.has_dense_dfa());

    let budget_64k = 64 * 1024;
    let mut scratch = EngineScratch::new(&program, budget_64k).expect("64k scratch");
    assert_eq!(scratch.tier(), EngineTier::CompactFallback);

    let mut text = "a".repeat(2048);
    text.push_str("0110");
    let spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &text,
                core_range: 0..text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan 64k");
    assert_ne!(spans, []);
    assert!(scratch.peak_bytes() <= budget_64k);
}

#[test]
fn tier1_hybrid_dfa_zero_matches_bills_fwd_cache_growth_into_peak_bytes() {
    let blowup = make_regex_detector(
        0,
        "test.blowup_no_match",
        r"[01]{1,18}1[01]{1,18}X",
        BoundaryRule::default(),
        RecognizerSpec::Regex,
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &blowup,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    assert!(!program.has_dense_dfa());

    let mut scratch = EngineScratch::new(&program, 4 * 1024 * 1024).expect("hybrid scratch");
    assert_eq!(scratch.tier(), EngineTier::HybridDfa);
    let initial_peak = scratch.peak_bytes();

    let mut text = String::with_capacity(1024);
    let mut state: u64 = 0xCAFE_BABE_1234_5678;
    for _ in 0..1024 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        text.push(if (state >> 63) == 1 { '1' } else { '0' });
    }
    let spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &text,
                core_range: 0..text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan");
    assert_eq!(spans, []);
    assert!(
        scratch.peak_bytes() > initial_peak,
        "expected peak_bytes ({}) > initial_peak ({initial_peak}) after fwd_cache growth",
        scratch.peak_bytes()
    );
}

#[test]
fn joint_anchor_candidates_and_hybrid_fwd_cache_respects_budget_limit() {
    use ads_engine_rust::{UserSigBoundary, UserSignatureInput};

    let blowup = make_regex_detector(
        0,
        "test.blowup_joint",
        r"[01]{1,18}1[01]{1,18}X",
        BoundaryRule::default(),
        RecognizerSpec::Regex,
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &blowup,
        dictionaries: &noop,
    }];
    let sigs = [UserSignatureInput {
        literal: "k",
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
    }];
    let program = EngineProgram::compile(&rules, &sigs).expect("compile");
    assert!(!program.has_dense_dfa());

    let budget = 3_500_000;
    let mut scratch = EngineScratch::new(&program, budget).expect("hybrid scratch");
    assert_eq!(scratch.tier(), EngineTier::HybridDfa);

    let mut prng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut noise = String::with_capacity(200);
    for _ in 0..200 {
        prng = prng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        noise.push(if (prng >> 63) == 1 { '1' } else { '0' });
    }
    noise.push('X');

    // 145_000 candidates * 24 B = 3_480_000 B, leaving ~15 KiB (< fwd_limit 1.16 MiB):
    // fwd_cache exceeds remaining budget -> resets cache -> falls back to PatternScratch within budget.
    let mut fallback_text = "k".repeat(145_000);
    fallback_text.push_str(&noise);
    let spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &fallback_text,
                core_range: 0..fallback_text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("fallback within budget");
    assert!(spans.len() > 145_000);
    assert!(scratch.peak_bytes() <= budget);

    // 145_550 candidates * 24 B = 3_493_200 B, leaving ~2 KiB:
    // even after resetting fwd_cache, PatternScratch candidates exceed budget -> ScratchLimitExceeded.
    let mut tight_text = "k".repeat(145_550);
    tight_text.push_str(&noise);
    tight_text.push_str(&noise);
    tight_text.push_str(&noise);
    let err = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &tight_text,
                core_range: 0..tight_text.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            EngineError::ScratchLimitExceeded {
                used_or_requested,
                limit
            } if used_or_requested > limit && limit == budget
        ),
        "expected ScratchLimitExceeded with used_or_requested > {budget}, got {err:?}"
    );
    assert!(scratch.peak_bytes() <= budget);
}

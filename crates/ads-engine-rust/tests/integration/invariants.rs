//! L0 span invariants, deduplication, `core_range` striping parity, and scratch budget/plan guards.

use std::collections::BTreeMap;

use ads_engine_rust::{
    ADS_SCRATCH_MIN_BYTES, CandidateSpan, EngineError, EngineProgram, EngineScratch, RuleInput,
    ScanWindowContext,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_types::{
    DetectorId, NORMALIZER_VERSION_V1, Normalizer, Severity, split_utf8_overlap_windows,
};
use ads_validate::NoopDictionaryProvider;
use semver::Version;

fn make_det(id: u16, key: &str, pattern: &str, rec: RecognizerSpec) -> Detector {
    Detector {
        id: DetectorId(id),
        key: key.to_owned(),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("test"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(pattern, &[] as &[&str], None).expect("pattern"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        normalizer: Normalizer::TrimWhitespace,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: rec,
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

#[allow(clippy::too_many_lines)]
#[test]
fn l0_invariant_striped_parity_and_dedup() {
    let kv = make_det(
        0,
        "auth.pass",
        r"[A-Za-z0-9!]{6,20}",
        RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password")],
            operators: vec![String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 8,
            also_cell_only: false,
        },
    );
    let prefix = make_det(
        1,
        "sec.key",
        r"sk_live_[A-Za-z0-9]{8}",
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("sk_live_"), String::from("sk_")],
            case_insensitive: false,
        },
    );
    let digits = make_det(2, "num.id", r"\d{5,8}", RecognizerSpec::Regex);
    let noop = NoopDictionaryProvider;
    let rules = [
        RuleInput {
            detector: &kv,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &prefix,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &digits,
            dictionaries: &noop,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, 64 * 1024).expect("scratch");

    let text = r#"{"password": "MyS3cr3t!"} sk_live_12345678 id=987654"#;
    let full: Vec<CandidateSpan> = program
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
        .expect("full scan")
        .to_vec();

    // Every emitted span must satisfy L0 is_anchored_match and boundary!
    for s in &full {
        let det = rules[s.rule_index].detector;
        assert!(
            det.pattern
                .as_linear()
                .unwrap()
                .is_anchored_match(&text[s.start..s.end]),
            "failed is_anchored_match for {s:?}"
        );
        assert!(
            det.boundary
                .check_boundaries(text, s.start, s.end, true, true),
            "failed boundary for {s:?}"
        );
    }

    // Check zero duplicates
    let mut deduped = full.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(deduped.len(), full.len());

    // Striped scan parity across boundary offsets (including S_i == val_start!)
    let left_ctx = rules
        .iter()
        .map(|r| r.detector.recognizer.max_left_lookback_bytes())
        .max()
        .unwrap();
    let max_match = rules
        .iter()
        .map(|r| r.detector.pattern.max_match_bytes())
        .max()
        .unwrap();
    let right_ctx = rules
        .iter()
        .map(|r| r.detector.recognizer.max_right_lookahead_bytes())
        .max()
        .unwrap();

    for stripe_size in [7usize, 14, 15, 24] {
        let windows = split_utf8_overlap_windows(
            text.as_bytes(),
            stripe_size,
            left_ctx,
            max_match,
            right_ctx,
        );
        let mut striped = Vec::new();
        for w in windows {
            let w_text = &text[w.window_start..w.window_end];
            let (cs, ce) = w.core_range_in_window();
            let spans = program
                .scan_window(
                    &mut scratch,
                    &ScanWindowContext {
                        text: w_text,
                        core_range: cs..ce,
                        is_bof: w.is_bof,
                        is_eof: w.is_eof,
                        is_cell: false,
                    },
                )
                .expect("striped scan");
            for s in spans {
                striped.push(CandidateSpan {
                    rule_index: s.rule_index,
                    start: w.window_start + s.start,
                    end: w.window_start + s.end,
                });
            }
        }
        striped.sort_unstable();
        let mut full_sorted = full.clone();
        full_sorted.sort_unstable();
        assert_eq!(striped, full_sorted, "stripe_size={stripe_size}");
    }
}

#[test]
fn budget_below_min_and_plan_mismatch_return_errors() {
    let program1 = EngineProgram::compile(&[], &[]).expect("p1");
    let program2 = EngineProgram::compile(&[], &[]).expect("p2");

    let err_budget = EngineScratch::new(&program1, ADS_SCRATCH_MIN_BYTES - 1).unwrap_err();
    assert!(matches!(
        err_budget,
        EngineError::ScratchLimitExceeded { .. }
    ));

    let mut scratch1 = EngineScratch::new(&program1, ADS_SCRATCH_MIN_BYTES).expect("s1");
    let err_mismatch = program2
        .scan_window(
            &mut scratch1,
            &ScanWindowContext {
                text: "abc",
                core_range: 0..3,
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .unwrap_err();
    assert!(matches!(err_mismatch, EngineError::PlanMismatch { .. }));
}

#[test]
fn f3_candidate_billing_does_not_double_count_at_4096_budget() {
    let det = make_det(
        0,
        "tok.fixed",
        r"tok_\d{2}",
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("tok_")],
            case_insensitive: false,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &det,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    // 100 candidates = 2400 B + 1088 B PatternScratch = 3488 B <= 4096 B.
    // Double-counting candidates would compute 1088 + 4800 = 5888 > 4096 and fail at candidate 64.
    let text = (0..100)
        .map(|i| format!("tok_{:02}", i % 100))
        .collect::<Vec<_>>()
        .join(" ");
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
        .expect("100 candidates must fit inside 4096 B budget");
    assert_eq!(spans.len(), 100);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn f3_pattern_scratch_limit_exceeded_reports_total_used_or_requested_above_limit() {
    use ads_engine_rust::{UserSigBoundary, UserSignatureInput};

    // Pattern with > 4096 NFA states (max_match_bytes = 204) requires > 1088 B (~2200 B) in PatternScratch.
    let branches: Vec<String> = (b'a'..=b'v')
        .map(|c| format!("{}{{200}}", c as char))
        .collect();
    let pat = format!("tok_(?:{})", branches.join("|"));
    let det = make_det(
        0,
        "tok.large_ps",
        &pat,
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("tok_")],
            case_insensitive: false,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &det,
        dictionaries: &noop,
    }];
    let sigs = [UserSignatureInput {
        literal: "x",
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
    }];
    let program = EngineProgram::compile(&rules, &sigs).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    // 100 user-signature candidates = 2400 B; remaining ps_limit = 1696 B < required (~2200 B).
    let text = format!("{} tok_{}", "x".repeat(100), "a".repeat(200));
    let err = program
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
        .unwrap_err();
    assert!(
        matches!(
            err,
            EngineError::ScratchLimitExceeded {
                used_or_requested,
                limit
            } if limit == ADS_SCRATCH_MIN_BYTES && used_or_requested > limit
        ),
        "expected used_or_requested > {ADS_SCRATCH_MIN_BYTES}, got {err:?}"
    );
}

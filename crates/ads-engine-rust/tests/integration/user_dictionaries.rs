//! Integration tests for `UserDictionaryInput`, streaming 1:1 folded anchors,
//! and linear compilation of large dictionaries in `ads-engine-rust`.

use std::collections::BTreeMap;

use ads_engine_rust::{
    ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, EngineProgram, EngineScratch, RuleInput,
    ScanWindowContext, UserDictionaryInput, UserSigBoundary, UserSignatureInput,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer, Severity};
use ads_validate::NoopDictionaryProvider;
use semver::Version;

fn make_regex_detector(id: u16, key: &str, pattern: &str) -> Detector {
    Detector {
        id: DetectorId(id),
        key: key.to_owned(),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("test"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(pattern, &[] as &[&str], None).expect("valid pattern"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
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
fn user_dictionary_boundary_modes_and_case_folding() {
    let entries_whole = vec![String::from("Проект Альфа"), String::from("SecretCode-42")];
    let entries_prefix = vec![String::from("код")];
    let entries_sub = vec![String::from("токен")];

    let dicts = [
        UserDictionaryInput {
            entries: &entries_whole,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: true,
        },
        UserDictionaryInput {
            entries: &entries_prefix,
            boundary_mode: UserSigBoundary::WordPrefix,
            case_insensitive: true,
        },
        UserDictionaryInput {
            entries: &entries_sub,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: true,
        },
    ];

    let sigs = [UserSignatureInput {
        literal: "SIG_ONE",
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: false,
    }];

    let program = EngineProgram::compile_with_dictionaries(&[], &sigs, &dicts).expect("compile");
    assert_eq!(program.detector_rule_count(), 0);
    assert_eq!(program.user_signature_count(), 1);
    assert_eq!(program.user_dictionary_count(), 3);
    assert_eq!(program.rule_count(), 4);

    let mut scratch = EngineScratch::new(&program, DEFAULT_SCRATCH_MAX_BYTES).expect("scratch");
    let text =
        "проект альфа и SECRETCODE-42 но неSecretCode-42x, Кодовый перекод и автотокен123 SIG_ONE";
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

    let matched: Vec<(usize, &str)> = spans
        .iter()
        .map(|s| (s.rule_index, &text[s.start..s.end]))
        .collect();

    assert!(matched.contains(&(0, "SIG_ONE")));
    assert!(matched.contains(&(1, "проект альфа")));
    assert!(matched.contains(&(1, "SECRETCODE-42")));
    assert!(
        !matched.iter().any(|(idx, s)| *idx == 1
            && s.eq_ignore_ascii_case("SecretCode-42")
            && *s != "SECRETCODE-42"),
        "whole_word must reject неSecretCode-42x: {matched:?}"
    );
    // WordPrefix matches "Код" in "Кодовый", not "код" inside "перекод"
    assert_eq!(
        matched.iter().filter(|(idx, _)| *idx == 2).count(),
        1,
        "word_prefix should match only Кодовый: {matched:?}"
    );
    assert!(matched.contains(&(2, "Код")));
    // Substring matches "токен" inside "автотокен123"
    assert!(matched.contains(&(3, "токен")));
}

#[test]
fn user_dictionary_overlapping_and_same_end_entries() {
    let entries_folded = vec![
        String::from("alpha"),
        String::from("alphabet"),
        String::from("bet"),
        String::from("код"),
        String::from("кодовый"),
        String::from("овый"),
    ];
    let entries_exact = vec![String::from("foo"), String::from("foobar")];
    let dicts = [
        UserDictionaryInput {
            entries: &entries_folded,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: true,
        },
        UserDictionaryInput {
            entries: &entries_exact,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
        },
    ];

    let program = EngineProgram::compile_with_dictionaries(&[], &[], &dicts).expect("compile");
    let mut scratch = EngineScratch::new(&program, DEFAULT_SCRATCH_MAX_BYTES).expect("scratch");
    let text = "ALPHABET и КОДОВЫЙ и foobar";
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

    let matched: Vec<(usize, &str)> = spans
        .iter()
        .map(|s| (s.rule_index, &text[s.start..s.end]))
        .collect();

    assert!(matched.contains(&(0, "ALPHA")));
    assert!(matched.contains(&(0, "ALPHABET")));
    assert!(matched.contains(&(0, "BET")));
    assert!(matched.contains(&(0, "КОД")));
    assert!(matched.contains(&(0, "КОДОВЫЙ")));
    assert!(matched.contains(&(0, "ОВЫЙ")));
    assert!(matched.contains(&(1, "foo")));
    assert!(matched.contains(&(1, "foobar")));
}

#[test]
fn user_dictionary_4096_byte_ci_under_min_scratch_budget() {
    // 2048 Cyrillic chars = 4096 UTF-8 bytes
    let cyrillic_4096 = "А".repeat(2048);
    assert_eq!(cyrillic_4096.len(), 4096);
    let ascii_4096 = "Z".repeat(4096);

    let entries = vec![cyrillic_4096.clone(), ascii_4096.clone()];
    let dicts = [UserDictionaryInput {
        entries: &entries,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
    }];

    // Also include a RegexLane rule to verify it is not starved under ADS_SCRATCH_MIN_BYTES.
    let regex_det = make_regex_detector(0, "test.num", r"[0-9]{6}");
    let rules = [RuleInput {
        detector: &regex_det,
        dictionaries: &NoopDictionaryProvider,
    }];

    let program = EngineProgram::compile_with_dictionaries(&rules, &[], &dicts).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("min scratch");

    // Place Cyrillic prefix so multi-byte characters cross the 252..256 stack chunk boundary.
    let text = format!(
        "{} {} 123456 {}",
        "б".repeat(127),
        "а".repeat(2048),
        "z".repeat(4096)
    );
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
        .expect("scan under 4096B budget must succeed");

    assert!(
        spans
            .iter()
            .any(|s| s.rule_index == 0 && &text[s.start..s.end] == "123456")
    );
    assert!(spans.iter().any(|s| s.rule_index == 1
        && s.end - s.start == 4096
        && text[s.start..s.end] == "а".repeat(2048)));
    assert!(spans.iter().any(|s| s.rule_index == 1
        && s.end - s.start == 4096
        && text[s.start..s.end] == "z".repeat(4096)));
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn user_dictionary_100k_entries_linear_compile_and_scan() {
    let entries: Vec<String> = (0..100_000).map(|i| format!("dict_word_{i:06}")).collect();
    let dicts = [UserDictionaryInput {
        entries: &entries,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
    }];

    let program = EngineProgram::compile_with_dictionaries(&[], &[], &dicts).expect("compile 100k");
    assert_eq!(program.user_dictionary_count(), 1);
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");
    let text = "prefix DICT_WORD_000000 middle Dict_Word_099999 suffix";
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
        .expect("scan 100k");

    let matched: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(matched, vec!["DICT_WORD_000000", "Dict_Word_099999"]);
    assert!(spans.iter().all(|s| s.rule_index == 0));
}

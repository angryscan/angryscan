//! Integration tests for Contour A (`AnchorLane`): SIMD Teddy / Aho-Corasick,
//! deduplication, `LiteralSet`, `UserSignature`, `KeyValueAssign`, `DelimitedPair`, `AnchoredWindow`.

use std::collections::BTreeMap;

use ads_engine_rust::{
    ADS_SCRATCH_MIN_BYTES, CandidateSpan, DEFAULT_SCRATCH_MAX_BYTES, EngineProgram, EngineScratch,
    RuleInput, ScanWindowContext, UserSigBoundary, UserSignatureInput,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{AnchorGroup, Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer, Severity};
use ads_validate::{BinTable, InMemoryDictionaryProvider, NoopDictionaryProvider};
use semver::Version;

fn make_detector(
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
        severity: Severity::High,
        category: String::from("test"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(pattern, &[] as &[&str], None).expect("valid pattern"),
        capabilities_required: Vec::new(),
        boundary,
        normalizer: Normalizer::TrimWhitespace,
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

#[allow(clippy::too_many_lines)]
#[test]
fn shared_and_nested_anchors_preserve_all_overlaps_in_teddy() {
    let pem_cert = make_detector(
        0,
        "it.pem_certificate",
        r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]{4,64}-----END CERTIFICATE-----",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("-----BEGIN ")],
            case_insensitive: false,
        },
    );
    let pem_key = make_detector(
        1,
        "secret.pem_private_key",
        r"-----BEGIN PRIVATE KEY-----[A-Za-z0-9+/=\s]{4,64}-----END PRIVATE KEY-----",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("-----BEGIN ")],
            case_insensitive: false,
        },
    );
    let prefix_ab = make_detector(
        2,
        "test.ab",
        r"ab[a-z]{1,4}",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("ab")],
            case_insensitive: false,
        },
    );
    let prefix_three = make_detector(
        3,
        "test.abc",
        r"abc[a-z]{1,3}",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("abc")],
            case_insensitive: false,
        },
    );
    let prefix_tail = make_detector(
        4,
        "test.bc",
        r"bc[a-z]{1,3}",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("bc")],
            case_insensitive: false,
        },
    );

    let noop = NoopDictionaryProvider;
    let rules = [
        RuleInput {
            detector: &pem_cert,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &pem_key,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &prefix_ab,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &prefix_three,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &prefix_tail,
            dictionaries: &noop,
        },
    ];

    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");
    let text = "-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE----- \
                -----BEGIN PRIVATE KEY-----BBBB-----END PRIVATE KEY----- abcd";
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

    assert!(spans.iter().any(|s| s.rule_index == 0));
    assert!(spans.iter().any(|s| s.rule_index == 1));
    assert!(
        spans
            .iter()
            .any(|s| s.rule_index == 2 && &text[s.start..s.end] == "abcd")
    );
    assert!(
        spans
            .iter()
            .any(|s| s.rule_index == 3 && &text[s.start..s.end] == "abcd")
    );
    assert!(
        spans
            .iter()
            .any(|s| s.rule_index == 4 && &text[s.start..s.end] == "bcd")
    );
}

#[test]
fn more_than_64_anchors_fallback_to_aho_corasick_without_losses() {
    let mut detectors = Vec::new();
    for i in 0..70u16 {
        let prefix = format!("TOK{i:02}_");
        let pattern = format!("{prefix}[0-9]{{4}}");
        detectors.push(make_detector(
            i,
            &format!("tok.{i}"),
            &pattern,
            BoundaryRule::default(),
            RecognizerSpec::PrefixAnchored {
                prefixes: vec![prefix],
                case_insensitive: false,
            },
        ));
    }
    let noop = NoopDictionaryProvider;
    let rules: Vec<RuleInput<'_>> = detectors
        .iter()
        .map(|d| RuleInput {
            detector: d,
            dictionaries: &noop,
        })
        .collect();

    let program = EngineProgram::compile(&rules, &[]).expect("compile >64 anchors");
    let mut scratch = EngineScratch::new(&program, 65_536).expect("scratch");
    let text = "TOK00_1234 TOK35_5678 TOK69_9999";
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

    assert_eq!(spans.len(), 3);
    assert_eq!(spans[0].rule_index, 0);
    assert_eq!(spans[1].rule_index, 35);
    assert_eq!(spans[2].rule_index, 69);
}

#[test]
fn literal_set_emits_overlapping_phrases_without_greedy_collapse() {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table(
        "phrases",
        BinTable::from_entries(["генерал", "генерал майор", "майор полиции"]),
    );
    let det = make_detector(
        0,
        "ru.rank",
        r"[\p{Cyrillic} ]{3,64}",
        BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        RecognizerSpec::LiteralSet {
            dict_ref: String::from("phrases"),
            case_insensitive: true,
            word_stem_ru: false,
        },
    );
    let rules = [RuleInput {
        detector: &det,
        dictionaries: &dicts,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");
    let text = "Генерал майор полиции";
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

    let matched: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert!(matched.contains(&"Генерал"));
    assert!(matched.contains(&"Генерал майор"));
    assert!(matched.contains(&"майор полиции"));
}

#[test]
fn user_signature_boundaries_and_cyrillic_case_folding() {
    let sigs = [
        UserSignatureInput {
            literal: "PIN",
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
        },
        UserSignatureInput {
            literal: "СЕКРЕТ",
            boundary_mode: UserSigBoundary::WordPrefix,
            case_insensitive: true,
        },
        UserSignatureInput {
            literal: "abc",
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: true,
        },
    ];
    let program = EngineProgram::compile(&[], &sigs).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");
    let text = "alpine ping PIN: 1234, совершенно секретно неусекретно xABCy";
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

    let collected: Vec<(usize, &str)> = spans
        .iter()
        .map(|s| (s.rule_index, &text[s.start..s.end]))
        .collect();
    assert_eq!(collected, vec![(0, "PIN"), (1, "секрет"), (2, "ABC")]);
}

#[test]
fn key_value_assign_json_env_quotes_word_boundary_and_cell_only() {
    let det = make_detector(
        0,
        "auth.password",
        r"[^\s]{6,64}",
        BoundaryRule::default(),
        RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password"), String::from("пароль")],
            operators: vec![String::from(":"), String::from("=")],
            allow_quoted: true,
            max_gap_bytes: 16,
            also_cell_only: true,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &det,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text = r#"{"password": "MyS3cr3t!"} ПАРОЛЬ = 'EnvPass9' mypassword = ignored foo"password": "ignored2""#;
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
    let vals: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(vals, vec!["MyS3cr3t!", "EnvPass9"]);

    // In cell mode (`also_cell_only: true`), bare cell value matches directly.
    let cell = "  BarePass123  ";
    let cell_spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: cell,
                core_range: 0..cell.len(),
                is_bof: true,
                is_eof: true,
                is_cell: true,
            },
        )
        .expect("scan cell");
    assert_eq!(
        cell_spans,
        &[CandidateSpan {
            rule_index: 0,
            start: 2,
            end: 13
        }]
    );
}

#[test]
fn delimited_pair_matches_email_password_and_respects_boundaries() {
    let det = make_detector(
        0,
        "auth.combo_pass",
        r"[^\s:]{6,32}",
        BoundaryRule::new(BoundarySpec::None, BoundarySpec::WordUnicode),
        RecognizerSpec::DelimitedPair {
            left_pattern: String::from(
                r"[A-Za-z0-9._%+-]{1,32}@[A-Za-z0-9.-]{1,32}\.[A-Za-z]{2,8}",
            ),
            left_boundary: BoundarySpec::WordUnicode,
            delimiters: vec![String::from(":"), String::from(";")],
            max_gap_bytes: 1,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &det,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, 65_536).expect("scratch");

    let text = "alice@example.com:S3cret! bob@test.org ; Hunter22";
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
    let vals: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(vals, vec!["S3cret", "S3cret!", "Hunter22"]);
}

#[test]
fn anchored_window_requires_min_distinct_groups_in_utf8_window() {
    let det = make_detector(
        0,
        "ru.address",
        r"\d{6}",
        BoundaryRule::symmetric(BoundarySpec::Digit),
        RecognizerSpec::AnchoredWindow {
            anchor_groups: vec![
                AnchorGroup {
                    literals: vec![String::from("ул."), String::from("пр.")],
                    case_insensitive: true,
                },
                AnchorGroup {
                    literals: vec![String::from("г. ")],
                    case_insensitive: false,
                },
            ],
            min_distinct_groups: 2,
            max_left_bytes: 40,
            max_right_bytes: 40,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [RuleInput {
        detector: &det,
        dictionaries: &noop,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, 65_536).expect("scratch");

    let text = "г. Москва, УЛ. Тверская 125009;                                                  только ул. 111222;                                                  г. Сочи 354000";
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
    let vals: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(vals, vec!["125009"]);
}

#[test]
fn f1_folded_aho_corasick_chunk_boundary_does_not_drop_long_anchor_after_short_overlap() {
    let mut detectors = Vec::new();
    for i in 0..68u16 {
        let prefix = format!("ci{i:02}_");
        let pattern = format!(r"(?i:{prefix}\d{{4}})");
        detectors.push(make_detector(
            i,
            &format!("ci.{i}"),
            &pattern,
            BoundaryRule::default(),
            RecognizerSpec::PrefixAnchored {
                prefixes: vec![prefix],
                case_insensitive: true,
            },
        ));
    }
    let long_det = make_detector(
        68,
        "ci.long",
        r"(?i:longanchor_zz_cross_\d{4})",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("LONGANCHOR_ZZ_CROSS_")],
            case_insensitive: true,
        },
    );
    let short_det = make_detector(
        69,
        "ci.short",
        r"(?i:zz\d{2})",
        BoundaryRule::default(),
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![String::from("ZZ")],
            case_insensitive: true,
        },
    );
    detectors.push(long_det);
    detectors.push(short_det);

    let noop = NoopDictionaryProvider;
    let rules: Vec<RuleInput<'_>> = detectors
        .iter()
        .map(|d| RuleInput {
            detector: d,
            dictionaries: &noop,
        })
        .collect();
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    // Sweep padding near the 4096 B `folded_buf` chunk boundary so `longanchor_zz_cross_`
    // starts before `own_rel_limit` while embedded `zz` falls inside the overlap tail and ends first.
    for pad in (1440..=1510).step_by(5) {
        let mut text = " ".repeat(pad);
        text.push_str("longanchor_zz_cross_1234");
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
        assert!(
            spans.iter().any(|s| s.rule_index == 68),
            "lost long anchor across chunk boundary at pad={pad}: {spans:?}"
        );
    }
}

#[test]
fn f2_key_value_assign_compact_json_stops_at_first_closing_quote() {
    let det = make_detector(
        0,
        "auth.password",
        r"[^\s]{6,64}",
        BoundaryRule::default(),
        RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password")],
            operators: vec![String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 16,
            also_cell_only: false,
        },
    );
    let exact_len_det = make_detector(
        1,
        "auth.pin6",
        r"\d{6}",
        BoundaryRule::default(),
        RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("pin")],
            operators: vec![String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 16,
            also_cell_only: false,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [
        RuleInput {
            detector: &det,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &exact_len_det,
            dictionaries: &noop,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text = r#"{"password":"MyS3cr3t!","username":"admin","pin":"123456"}"#;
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
    let vals: Vec<(usize, &str)> = spans
        .iter()
        .map(|s| (s.rule_index, &text[s.start..s.end]))
        .collect();
    assert_eq!(vals, vec![(0, "MyS3cr3t!"), (1, "123456")]);
}

#[test]
fn f5_sparse_text_with_folded_anchors_and_many_aw_triggers_fits_4096_budget() {
    let kv = make_detector(
        0,
        "auth.password",
        r"[^\s]{6,32}",
        BoundaryRule::default(),
        RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password")],
            operators: vec![String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 8,
            also_cell_only: false,
        },
    );
    let aw = make_detector(
        1,
        "ru.address",
        r"\d{6}",
        BoundaryRule::symmetric(BoundarySpec::Digit),
        RecognizerSpec::AnchoredWindow {
            anchor_groups: vec![AnchorGroup {
                literals: vec![String::from("ул.")],
                case_insensitive: true,
            }],
            min_distinct_groups: 1,
            max_left_bytes: 32,
            max_right_bytes: 32,
        },
    );
    let noop = NoopDictionaryProvider;
    let rules = [
        RuleInput {
            detector: &kv,
            dictionaries: &noop,
        },
        RuleInput {
            detector: &aw,
            dictionaries: &noop,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    // 200 AnchoredWindow triggers with 0 matching values + multi-byte UTF-8 padding
    let text = "Привет ул. мир! ".repeat(200);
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
        .expect("sparse scan at 4096 B must succeed");
    assert_eq!(spans, []);
    assert!(scratch.peak_bytes() <= ADS_SCRATCH_MIN_BYTES);
}

#[test]
fn f9_long_case_insensitive_user_signature_over_16kib_does_not_panic() {
    let long_sig = "A".repeat(17_000);
    let sigs = [UserSignatureInput {
        literal: &long_sig,
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: true,
    }];
    let program = EngineProgram::compile(&[], &sigs).expect("compile");
    let mut scratch = EngineScratch::new(&program, DEFAULT_SCRATCH_MAX_BYTES).expect("scratch");

    // 1-byte text + matching 17,000-byte lowercase text
    let small = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: "x",
                core_range: 0..1,
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("1-byte scan must not panic");
    assert_eq!(small, []);

    let matching = "a".repeat(17_000);
    let spans = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &matching,
                core_range: 0..matching.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("matching 17KiB CI signature must succeed");
    assert_eq!(
        spans,
        &[CandidateSpan {
            rule_index: 0,
            start: 0,
            end: 17_000,
        }]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn literal_set_and_gaps_support_unicode_nbsp_nnbsp_and_newlines() {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table(
        "agencies",
        BinTable::from_entries(["ФСБ России", "мвд россии"]),
    );

    let det_exact = make_detector(
        0,
        "ru.sec.exact",
        "[\\p{Cyrillic} \t\u{00A0}\u{202F}\n]{3,64}",
        BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        RecognizerSpec::LiteralSet {
            dict_ref: String::from("agencies"),
            case_insensitive: false,
            word_stem_ru: false,
        },
    );
    let det_ci = make_detector(
        1,
        "ru.sec.ci",
        "[\\p{Cyrillic} \t\u{00A0}\u{202F}\n]{3,64}",
        BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        RecognizerSpec::LiteralSet {
            dict_ref: String::from("agencies"),
            case_insensitive: true,
            word_stem_ru: false,
        },
    );
    let det_kv = make_detector(
        2,
        "secret.kv",
        r"[A-Za-z0-9]{4,16}",
        BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        RecognizerSpec::KeyValueAssign {
            keys: vec![String::from("password")],
            operators: vec![String::from("="), String::from(":")],
            allow_quoted: true,
            max_gap_bytes: 2,
            also_cell_only: false,
        },
    );
    let det_dp = make_detector(
        3,
        "auth.pair",
        r"[A-Za-z0-9]{4,16}",
        BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        RecognizerSpec::DelimitedPair {
            left_pattern: r"[a-z]{1,32}@[a-z]{1,32}\.[a-z]{1,8}".to_owned(),
            left_boundary: BoundarySpec::WordUnicode,
            delimiters: vec![String::from(":")],
            max_gap_bytes: 2,
        },
    );

    let rules = [
        RuleInput {
            detector: &det_exact,
            dictionaries: &dicts,
        },
        RuleInput {
            detector: &det_ci,
            dictionaries: &dicts,
        },
        RuleInput {
            detector: &det_kv,
            dictionaries: &dicts,
        },
        RuleInput {
            detector: &det_dp,
            dictionaries: &dicts,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text = "Сотрудник ФСБ\u{00A0}России, МВД\u{202F}\n\tРоссии, ФСБРоссии, password\u{202F}=\u{00A0}Secr3t1, user@mail.ru\u{00A0}:\u{202F}Passw0rd2";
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

    let exact_hits: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 0)
        .map(|s| &text[s.start..s.end])
        .collect();
    let ci_hits: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 1)
        .map(|s| &text[s.start..s.end])
        .collect();
    let kv_hits: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 2)
        .map(|s| &text[s.start..s.end])
        .collect();
    let dp_hits: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 3)
        .map(|s| &text[s.start..s.end])
        .collect();

    assert_eq!(exact_hits, vec!["ФСБ\u{00A0}России"]);
    assert_eq!(ci_hits, vec!["ФСБ\u{00A0}России", "МВД\u{202F}\n\tРоссии"]);
    assert_eq!(kv_hits, vec!["Secr3t1"]);
    assert_eq!(dp_hits, vec!["Passw0rd2"]);
}

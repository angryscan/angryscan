//! Integration tests for Contour C (`TokenLane`): streaming `TokenSequence`
//! for `BIP-39` (12 and 24 words) and `FIO` RU/US (normal, ALL CAPS, initials, stop-words, gaps).

use std::collections::BTreeMap;

use ads_engine_rust::{
    ADS_SCRATCH_MIN_BYTES, EngineError, EngineProgram, EngineScratch, RuleInput, ScanWindowContext,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{Detector, RecognizerSpec, ScoringConfig, TokenAlphabet, TokenRule};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer, Severity};
use ads_validate::{FstSet, InMemoryDictionaryProvider};
use semver::Version;

fn make_token_detector(id: u16, key: &str, pattern: &str, recognizer: RecognizerSpec) -> Detector {
    Detector {
        id: DetectorId(id),
        key: key.to_owned(),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(pattern, &[] as &[&str], None).expect("valid pattern"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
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

#[test]
fn token_lane_bip39_12_and_24_words() {
    let words = [
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
        "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic",
        "acquire", "across", "act", "action", "actor", "actress", "actual",
    ];
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("bip39_en", FstSet::from_entries(words));

    let bip39 = make_token_detector(
        0,
        "crypto.bip39_seed",
        r"[a-z]{2,12}(?:[ \t\r\n]{1,16}[a-z]{2,12}){11,23}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::AsciiLower,
            word_counts: vec![12, 24],
            min_word_len: 2,
            max_word_len: 12,
            token_rules: vec![TokenRule::Dict {
                dict_ref: String::from("bip39_en"),
            }],
            stop_dict_ref: None,
            allow_all_caps: false,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );
    let rules = [RuleInput {
        detector: &bip39,
        dictionaries: &dicts,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text12 = format!("\"{}\"", words[..12].join(" "));
    let spans12 = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &text12,
                core_range: 0..text12.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan 12");
    assert_eq!(spans12.len(), 1);
    assert_eq!(
        &text12[spans12[0].start..spans12[0].end],
        words[..12].join(" ")
    );

    let text24 = words.join("  \n");
    let spans24 = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: &text24,
                core_range: 0..text24.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan 24");
    assert!(
        spans24
            .iter()
            .any(|s| s.start == 0 && s.end == text24.len())
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn token_lane_fio_ru_normal_caps_initials_stopwords_and_separators() {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("ru_first", FstSet::from_entries(["иван", "сергей"]));
    dicts.insert_fst_set("ru_stop", FstSet::from_entries(["договор", "москва"]));

    let fio_ru = make_token_detector(
        0,
        "ru.full_name",
        r"[\p{Cyrillic}.]{2,40}(?:[ \t\r\n]{0,16}[\p{Cyrillic}.]{2,40}){1,2}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::CyrillicTitle,
            word_counts: vec![2, 3],
            min_word_len: 2,
            max_word_len: 32,
            token_rules: vec![TokenRule::AnyWord],
            stop_dict_ref: Some(String::from("ru_stop")),
            allow_all_caps: true,
            allow_initials: true,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );
    let fio_ru_positional = make_token_detector(
        1,
        "ru.full_name_positional",
        r"[\p{Cyrillic}.]{2,40}(?:[ \t\r\n]{0,16}[\p{Cyrillic}.]{2,40}){2}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::CyrillicTitle,
            word_counts: vec![3],
            min_word_len: 2,
            max_word_len: 32,
            token_rules: vec![
                TokenRule::AnyWord,
                TokenRule::Dict {
                    dict_ref: String::from("ru_first"),
                },
                TokenRule::SuffixAny {
                    suffixes: vec![String::from("ович"), String::from("евич")],
                },
            ],
            stop_dict_ref: Some(String::from("ru_stop")),
            allow_all_caps: true,
            allow_initials: true,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );
    let rules = [
        RuleInput {
            detector: &fio_ru,
            dictionaries: &dicts,
        },
        RuleInput {
            detector: &fio_ru_positional,
            dictionaries: &dicts,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    // 1. General FIO RU: normal 3-word, ALL CAPS, initials (`А. С. Пушкин`, `Иванов И.И.`), 16 spaces
    let ok_normal = "Петров Иван Сергеевич";
    let ok_caps = "ПЕТРОВ ИВАН СЕРГЕЕВИЧ";
    let ok_init1 = "А. С. Пушкин";
    let ok_init2 = "Иванов И.И.";
    let bad_stop = "Договор Иван Сергеевич";
    let gap_16 = format!("Петров{}Иван", " ".repeat(16));
    let gap_17 = format!("Петров{}Иван", " ".repeat(17));

    for text in [ok_normal, ok_caps, ok_init1, ok_init2, gap_16.as_str()] {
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
        assert!(
            spans
                .iter()
                .any(|s| s.rule_index == 0 && s.start == 0 && s.end == text.len()),
            "expected rule 0 full match for {text:?}, got {spans:?}"
        );
    }

    // Positional cyclic rules (`AnyWord`, `Dict`, `SuffixAny`) must match normal + ALL CAPS,
    // and reject non-matching patronymic suffix.
    for text in [ok_normal, ok_caps] {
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
        assert!(
            spans
                .iter()
                .any(|s| s.rule_index == 1 && s.start == 0 && s.end == text.len()),
            "expected rule 1 positional match for {text:?}, got {spans:?}"
        );
    }
    let bad_suffix = "Петров Иван Пушкин";
    let spans_bad_suffix = program
        .scan_window(
            &mut scratch,
            &ScanWindowContext {
                text: bad_suffix,
                core_range: 0..bad_suffix.len(),
                is_bof: true,
                is_eof: true,
                is_cell: false,
            },
        )
        .expect("scan");
    assert!(!spans_bad_suffix.iter().any(|s| s.rule_index == 1));

    for text in [bad_stop, gap_17.as_str()] {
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
        assert!(
            !spans.iter().any(|s| s.start == 0 && s.end == text.len()),
            "unexpected full match for {text:?}, got {spans:?}"
        );
    }
}

#[test]
fn token_lane_fio_us() {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("us_first", FstSet::from_entries(["john", "alice"]));

    let fio_us = make_token_detector(
        0,
        "us.full_name",
        r"[A-Za-z.]{2,32}(?:[ \t\r\n]{0,16}[A-Za-z.]{2,32}){1,2}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::LatinTitle,
            word_counts: vec![2, 3],
            min_word_len: 2,
            max_word_len: 24,
            token_rules: vec![
                TokenRule::Dict {
                    dict_ref: String::from("us_first"),
                },
                TokenRule::AnyWord,
                TokenRule::AnyWord,
            ],
            stop_dict_ref: None,
            allow_all_caps: true,
            allow_initials: true,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );
    let rules = [RuleInput {
        detector: &fio_us,
        dictionaries: &dicts,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text = "Alice M. Smith and JOHN DOE";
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
    assert!(matched.contains(&"Alice M. Smith"));
    assert!(matched.contains(&"JOHN DOE"));
}

#[test]
fn f6_invalid_token_sequence_returns_compile_error_instead_of_panicking() {
    let dicts = InMemoryDictionaryProvider::new();
    let empty_rules = make_token_detector(
        0,
        "bad.empty_rules",
        r"[a-z]{2,8}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::AsciiLower,
            word_counts: vec![1],
            min_word_len: 2,
            max_word_len: 8,
            token_rules: Vec::new(),
            stop_dict_ref: None,
            allow_all_caps: false,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );
    let zero_wc = make_token_detector(
        1,
        "bad.zero_wc",
        r"[a-z]{2,8}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::AsciiLower,
            word_counts: vec![0],
            min_word_len: 2,
            max_word_len: 8,
            token_rules: vec![TokenRule::AnyWord],
            stop_dict_ref: None,
            allow_all_caps: false,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );

    for det in [&empty_rules, &zero_wc] {
        let err = EngineProgram::compile(
            &[RuleInput {
                detector: det,
                dictionaries: &dicts,
            }],
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, EngineError::CompileError(_)));
    }
}

#[test]
fn token_lane_latin_title_diacritics_dict_stop_and_suffix() {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("latin_first", FstSet::from_entries(["élodie", "ömer"]));
    dicts.insert_fst_set("latin_stop", FstSet::from_entries(["müller"]));

    let with_stop = make_token_detector(
        0,
        "eu.full_name_stop",
        r"\p{L}{2,32}(?:[ \t\r\n]{1,16}\p{L}{2,32})",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::LatinTitle,
            word_counts: vec![2],
            min_word_len: 2,
            max_word_len: 24,
            token_rules: vec![
                TokenRule::Dict {
                    dict_ref: String::from("latin_first"),
                },
                TokenRule::SuffixAny {
                    suffixes: vec![String::from("Üller"), String::from("Änd")],
                },
            ],
            stop_dict_ref: Some(String::from("latin_stop")),
            allow_all_caps: true,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );
    let without_stop = make_token_detector(
        1,
        "eu.full_name_no_stop",
        r"\p{L}{2,32}(?:[ \t\r\n]{1,16}\p{L}{2,32})",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::LatinTitle,
            word_counts: vec![2],
            min_word_len: 2,
            max_word_len: 24,
            token_rules: vec![
                TokenRule::Dict {
                    dict_ref: String::from("latin_first"),
                },
                TokenRule::SuffixAny {
                    suffixes: vec![String::from("Üller"), String::from("Änd")],
                },
            ],
            stop_dict_ref: None,
            allow_all_caps: true,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    );

    let rules = [
        RuleInput {
            detector: &with_stop,
            dictionaries: &dicts,
        },
        RuleInput {
            detector: &without_stop,
            dictionaries: &dicts,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    let text = "Élodie Bränd, Ömer Bränd, Élodie MÜLLER";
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

    let r0: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 0)
        .map(|s| &text[s.start..s.end])
        .collect();
    let r1: Vec<&str> = spans
        .iter()
        .filter(|s| s.rule_index == 1)
        .map(|s| &text[s.start..s.end])
        .collect();

    assert_eq!(r0, vec!["Élodie Bränd", "Ömer Bränd"]);
    assert_eq!(r1, vec!["Élodie Bränd", "Ömer Bränd", "Élodie MÜLLER"]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn token_lane_unicode_spaces_allow_hyphenated_and_positional_sequences() {
    use ads_pack::TokenSequenceTemplate;

    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("ru_first", FstSet::from_entries(["иван", "сергей"]));
    dicts.insert_fst_set(
        "ru_last",
        FstSet::from_entries(["орлов", "денисов", "иванов"]),
    );
    dicts.insert_fst_set("ru_stop", FstSet::from_entries(["договор"]));

    dicts.insert_fst_set("us_first", FstSet::from_entries(["john", "bryan"]));
    dicts.insert_fst_set(
        "us_last",
        FstSet::from_entries(["smith", "jones", "brown", "grant"]),
    );

    let ru_fio = make_token_detector(
        0,
        "ru.full_name",
        "[\\p{Cyrillic}.-]{2,40}(?:[ \t\r\n\u{00A0}\u{202F}]{0,16}[\\p{Cyrillic}.-]{2,40}){1,2}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::CyrillicTitle,
            word_counts: vec![2, 3],
            min_word_len: 2,
            max_word_len: 32,
            token_rules: vec![
                TokenRule::Dict {
                    dict_ref: String::from("ru_last"),
                },
                TokenRule::Dict {
                    dict_ref: String::from("ru_first"),
                },
                TokenRule::SuffixAny {
                    suffixes: vec![String::from("ович"), String::from("евич")],
                },
            ],
            stop_dict_ref: Some(String::from("ru_stop")),
            allow_all_caps: true,
            allow_initials: true,
            allow_hyphenated: true,
            max_hyphen_parts: 3,
            sequences: vec![
                TokenSequenceTemplate {
                    rules: vec![0, 1],
                    allow_initials_mask: 0b10,
                    comma_after_index: None,
                },
                TokenSequenceTemplate {
                    rules: vec![1, 0],
                    allow_initials_mask: 0b01,
                    comma_after_index: None,
                },
                TokenSequenceTemplate {
                    rules: vec![1, 2, 0],
                    allow_initials_mask: 0b011,
                    comma_after_index: None,
                },
            ],
        },
    );

    let us_fio = make_token_detector(
        1,
        "us.full_name",
        "[A-Za-z.,-]{2,32}(?:,[ \t\r\n\u{00A0}\u{202F}]{1,16}|[ \t\r\n\u{00A0}\u{202F}]{1,16})[A-Za-z.-]{2,32}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::LatinTitle,
            word_counts: vec![2],
            min_word_len: 2,
            max_word_len: 24,
            token_rules: vec![
                TokenRule::Dict {
                    dict_ref: String::from("us_first"),
                },
                TokenRule::Dict {
                    dict_ref: String::from("us_last"),
                },
            ],
            stop_dict_ref: None,
            allow_all_caps: true,
            allow_initials: false,
            allow_hyphenated: true,
            max_hyphen_parts: 3,
            sequences: vec![
                TokenSequenceTemplate {
                    rules: vec![0, 1],
                    allow_initials_mask: 0,
                    comma_after_index: None,
                },
                TokenSequenceTemplate {
                    rules: vec![1, 0],
                    allow_initials_mask: 0,
                    comma_after_index: Some(0),
                },
            ],
        },
    );

    let rules = [
        RuleInput {
            detector: &ru_fio,
            dictionaries: &dicts,
        },
        RuleInput {
            detector: &us_fio,
            dictionaries: &dicts,
        },
    ];
    let program = EngineProgram::compile(&rules, &[]).expect("compile");
    let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

    // 1. Unicode spaces with initials (3-byte \u{202F} = 2 chars <= MAX_INITIAL_SEP_CHARS = 2, 6 bytes)
    let ok_ru_init = "И.\u{202F}И.\u{00A0}Иванов";
    let ok_ru_init2 = "И.\u{202F}\u{202F}И.\u{00A0}\u{202F}Иванов";
    let bad_ru_init3 = "И.\u{202F}\u{202F}\u{202F}И.\u{00A0}Иванов";
    let ok_ru_hyph = "В.Ю. Орлов-Денисов";
    let bad_ru_stop_hyph = "Иван Орлов-Договор";
    let bad_ru_all_init = "И. И. И.";
    let ok_16_nnbsp = format!("Иван{}Иванов", "\u{202F}".repeat(16));
    let bad_17_nnbsp = format!("Иван{}Иванов", "\u{202F}".repeat(17));

    for text in [ok_ru_init, ok_ru_init2, ok_ru_hyph, ok_16_nnbsp.as_str()] {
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
        assert!(
            spans
                .iter()
                .any(|s| s.rule_index == 0 && s.start == 0 && s.end == text.len()),
            "expected full RU match for {text:?}, got {spans:?}"
        );
    }

    for text in [
        bad_ru_init3,
        bad_ru_stop_hyph,
        bad_ru_all_init,
        bad_17_nnbsp.as_str(),
    ] {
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
        assert!(
            !spans
                .iter()
                .any(|s| s.rule_index == 0 && s.start == 0 && s.end == text.len()),
            "unexpected RU match for {text:?}, got {spans:?}"
        );
    }

    // 2. US FIO: hyphenated ("John Smith-Jones"), Last, First ("Brown, Bryan", "Smith, John"),
    //    and rejections ("John-Server Smith", "-John Smith", "John Smith-", "John Smith--Jones").
    for text in ["John Smith-Jones", "Brown, Bryan", "Smith,\u{00A0}John"] {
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
        assert!(
            spans
                .iter()
                .any(|s| s.rule_index == 1 && s.start == 0 && s.end == text.len()),
            "expected full US match for {text:?}, got {spans:?}"
        );
    }

    for text in [
        "John-Server Smith",
        "-John Smith",
        "John Smith-",
        "John Smith--Jones",
        "John Smith-Jones-Brown-Smith",
    ] {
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
        assert!(
            !spans.iter().any(|s| s.rule_index == 1),
            "unexpected US match for {text:?}, got {spans:?}"
        );
    }
}

#[test]
fn token_lane_oversized_tokens_over_128b_and_more_than_64_token_rules_respect_4096_budget() {
    use ads_engine_rust::DEFAULT_SCRATCH_MAX_BYTES;
    use ads_pack::TokenSequenceTemplate;

    // 100 Cyrillic chars = 200 UTF-8 bytes (> 128 B stack fold buffer)
    let long_surname_upper = format!("И{}", "в".repeat(99));
    let long_surname_lower = format!("и{}", "в".repeat(99));
    let long_given_upper = format!("А{}", "л".repeat(99));
    let long_given_lower = format!("а{}", "л".repeat(99));

    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("long_surnames", FstSet::from_entries([&long_surname_lower]));
    dicts.insert_fst_set("long_given", FstSet::from_entries([&long_given_lower]));

    // Build > 64 token_rules (70 rules), referencing rules 68 and 69 in template.
    let mut many_rules = vec![
        TokenRule::Dict {
            dict_ref: String::from("missing_dict"),
        };
        68
    ];
    many_rules.push(TokenRule::Dict {
        dict_ref: String::from("long_surnames"),
    }); // idx 68
    many_rules.push(TokenRule::Dict {
        dict_ref: String::from("long_given"),
    }); // idx 69

    let det = make_token_detector(
        0,
        "ru.oversized_and_64plus",
        r"[\p{Cyrillic}]{50,120}[ ][\p{Cyrillic}]{50,120}",
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::CyrillicTitle,
            word_counts: vec![2],
            min_word_len: 50,
            max_word_len: 120,
            token_rules: many_rules,
            stop_dict_ref: None,
            allow_all_caps: true,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 1,
            sequences: vec![TokenSequenceTemplate {
                rules: vec![68, 69],
                allow_initials_mask: 0,
                comma_after_index: None,
            }],
        },
    );

    let rules = [RuleInput {
        detector: &det,
        dictionaries: &dicts,
    }];
    let program = EngineProgram::compile(&rules, &[]).expect("compile >64 token_rules");

    let text = format!("{long_surname_upper} {long_given_upper}");

    // Verify at 4096 B minimum budget and at default 4 MiB budget.
    for budget in [ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES] {
        let mut scratch = EngineScratch::new(&program, budget).expect("scratch");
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
            .expect("scan oversized token");
        assert_eq!(spans.len(), 1, "budget={budget}");
        assert_eq!(&text[spans[0].start..spans[0].end], text, "budget={budget}");
        assert!(scratch.peak_bytes() <= budget, "budget={budget}");
        scratch.reset();
        if budget == ADS_SCRATCH_MIN_BYTES {
            assert!(scratch.current_used_bytes() < ADS_SCRATCH_MIN_BYTES / 2);
        }
    }
}

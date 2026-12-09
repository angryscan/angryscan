use ads_pattern::{
    BoundaryRule, BoundarySpec, Dialect, ExportedPattern, LinearPattern, MAX_MATCH_BYTES,
    MatchSpan, PatternError, PatternSpec,
};
use proptest::prelude::{prop_assert, proptest};

#[test]
fn constants_and_dialect_discriminants_match_c_header() {
    assert_eq!(MAX_MATCH_BYTES, 4096);

    assert_eq!(Dialect::RustRegex.as_u32(), 1);
    assert_eq!(Dialect::Vectorscan.as_u32(), 2);
    assert_eq!(Dialect::RE2.as_u32(), 3);
    assert_eq!(Dialect::PCRE2.as_u32(), 4);
    assert_eq!(Dialect::PostgreSQL.as_u32(), 5);
    assert_eq!(Dialect::ClickHouse.as_u32(), 6);

    assert_eq!(Dialect::from_u32(1), Some(Dialect::RustRegex));
    assert_eq!(Dialect::from_u32(2), Some(Dialect::Vectorscan));
    assert_eq!(Dialect::from_u32(3), Some(Dialect::RE2));
    assert_eq!(Dialect::from_u32(4), Some(Dialect::PCRE2));
    assert_eq!(Dialect::from_u32(5), Some(Dialect::PostgreSQL));
    assert_eq!(Dialect::from_u32(6), Some(Dialect::ClickHouse));
    assert_eq!(Dialect::from_u32(0), None);
    assert_eq!(Dialect::from_u32(7), None);

    assert!(Dialect::RustRegex.is_linear());
    assert!(Dialect::Vectorscan.is_linear());
    assert!(Dialect::RE2.is_linear());
    assert!(!Dialect::PCRE2.is_linear());
    assert!(Dialect::PostgreSQL.is_linear());
    assert!(Dialect::ClickHouse.is_linear());
}

#[test]
fn max_match_bytes_static_calculation_and_limits() {
    let pan = LinearPattern::parse(r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}")
        .expect("PAN pattern must parse");
    assert_eq!(pan.max_match_bytes(), 19);

    let dot = LinearPattern::parse(".").expect("dot must parse");
    assert_eq!(dot.max_match_bytes(), 4);

    let cyr = LinearPattern::parse(r"\p{Cyrillic}").expect("cyrillic class must parse");
    assert_eq!(cyr.max_match_bytes(), 4);

    let letter = LinearPattern::parse(r"\p{L}").expect("unicode letter class must parse");
    assert_eq!(letter.max_match_bytes(), 4);

    let number = LinearPattern::parse(r"\p{N}").expect("unicode number class must parse");
    assert_eq!(number.max_match_bytes(), 4);

    let non_digit = LinearPattern::parse(r"\D").expect("non-digit must parse");
    assert_eq!(non_digit.max_match_bytes(), 4);

    let non_word = LinearPattern::parse(r"\W").expect("non-word must parse");
    assert_eq!(non_word.max_match_bytes(), 4);

    let non_space = LinearPattern::parse(r"\S").expect("non-space must parse");
    assert_eq!(non_space.max_match_bytes(), 4);

    let cyr_range = LinearPattern::parse("[А-Я]").expect("cyrillic range must parse");
    assert_eq!(cyr_range.max_match_bytes(), 2);

    let negated = LinearPattern::parse("[^a]").expect("negated class must parse");
    assert_eq!(negated.max_match_bytes(), 4);

    let emoji_range = LinearPattern::parse("[😀-🙏]").expect("emoji range must parse");
    assert_eq!(emoji_range.max_match_bytes(), 4);

    let exact_limit = LinearPattern::parse("a{4096}").expect("4096 bytes must succeed");
    assert_eq!(exact_limit.max_match_bytes(), 4096);

    let err = LinearPattern::parse("a{4097}").unwrap_err();
    assert_eq!(
        err,
        PatternError::MaxMatchBytesExceeded {
            computed_or_declared: 4097,
            limit: 4096,
        }
    );

    let err_cyr = LinearPattern::parse(r"\p{Cyrillic}{1025}").unwrap_err();
    assert_eq!(
        err_cyr,
        PatternError::MaxMatchBytesExceeded {
            computed_or_declared: 4100,
            limit: 4096,
        }
    );

    let err_overflow = LinearPattern::parse("a{99999999999999999999}").unwrap_err();
    assert!(matches!(err_overflow, PatternError::SyntaxError { .. }));

    let err_zero_overflow = LinearPattern::parse("(?:){999999999999999999999}a").unwrap_err();
    assert!(matches!(
        err_zero_overflow,
        PatternError::SyntaxError { .. }
    ));

    let err_bounds_overflow =
        LinearPattern::parse("a{99999999999999999999,99999999999999999998}").unwrap_err();
    assert!(matches!(
        err_bounds_overflow,
        PatternError::SyntaxError { .. }
    ));

    let err_zero = LinearPattern::parse("a{0}").unwrap_err();
    assert_eq!(
        err_zero,
        PatternError::MaxMatchBytesExceeded {
            computed_or_declared: 0,
            limit: 4096,
        }
    );
}

#[test]
fn rejects_pcre2_constructs_without_capability() {
    let cases = [
        r"(?<=паспорт\s)\d{6}",
        r"(?<!abc)\d{4}",
        r"\d{4}(?=USD)",
        r"\d{4}(?!00)",
        r"(\d{2})\1",
        r"^\d{4}",
        r"\d{4}$",
        r"\b\d{4}\b",
        r"\B\d{4}\B",
        r"\d*",
        r"\d+",
        r"\d{2,}",
        r".+",
    ];

    for pat in cases {
        let err = LinearPattern::parse(pat).unwrap_err();
        assert!(
            matches!(err, PatternError::RequiresPcre2Capability { .. }),
            "expected RequiresPcre2Capability for `{pat}`, got {err:?}"
        );

        let spec_err = PatternSpec::parse(pat, &[] as &[&str], None).unwrap_err();
        assert!(
            matches!(spec_err, PatternError::RequiresPcre2Capability { .. }),
            "expected RequiresPcre2Capability in PatternSpec for `{pat}`, got {spec_err:?}"
        );
    }
}

#[test]
fn syntax_errors_on_malformed_linear_patterns() {
    let bad = [
        "",
        "(abc",
        "abc)",
        "[abc",
        "abc]",
        "a{3,1}",
        "a{,3}",
        "a{foo}",
        "{2}",
        "?abc",
        "[z-a]",
        r"\p{UnknownScript}",
        r"\q",
    ];
    for pat in bad {
        let err = LinearPattern::parse(pat).unwrap_err();
        assert!(
            matches!(err, PatternError::SyntaxError { .. }),
            "expected SyntaxError for `{pat}`, got {err:?}"
        );
    }
}

#[test]
fn pattern_spec_pcre2_validation_and_export_restrictions() {
    let pcre2_pat = r"(?<=паспорт\s)\d{6}";
    let caps = ["pcre2"];

    assert_eq!(
        PatternSpec::parse(pcre2_pat, &caps, None).unwrap_err(),
        PatternError::MissingMaxMatchBytes
    );
    assert_eq!(
        PatternSpec::parse(pcre2_pat, &caps, Some(0)).unwrap_err(),
        PatternError::MaxMatchBytesExceeded {
            computed_or_declared: 0,
            limit: 4096,
        }
    );
    assert_eq!(
        PatternSpec::parse(pcre2_pat, &caps, Some(4097)).unwrap_err(),
        PatternError::MaxMatchBytesExceeded {
            computed_or_declared: 4097,
            limit: 4096,
        }
    );

    let spec = PatternSpec::parse(pcre2_pat, &caps, Some(32))
        .expect("valid pcre2 pattern spec must parse");
    assert!(spec.is_pcre2());
    assert!(spec.as_linear().is_none());
    assert_eq!(spec.max_match_bytes(), 32);
    assert_eq!(spec.raw_pattern(), pcre2_pat);

    let boundary = BoundaryRule::symmetric(BoundarySpec::Digit);
    for linear_dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        let err = spec.export(linear_dialect, boundary.clone()).unwrap_err();
        assert!(
            matches!(err, PatternError::RequiresPcre2Capability { .. }),
            "expected RequiresPcre2Capability exporting PCRE2 spec to {linear_dialect:?}, got {err:?}"
        );
    }

    let exported_pcre2 = spec
        .export(Dialect::PCRE2, boundary.clone())
        .expect("export to PCRE2 dialect must succeed");
    assert_eq!(
        exported_pcre2,
        ExportedPattern {
            dialect: Dialect::PCRE2,
            core_pattern: String::from(pcre2_pat),
            boundary,
            max_match_bytes: 32,
        }
    );
}

#[test]
fn golden_export_across_all_six_dialects() {
    let pan = LinearPattern::parse(r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}")
        .expect("PAN pattern must parse");
    let boundary = BoundaryRule::symmetric(BoundarySpec::Digit);
    let expected_pan = r"[0-9]{4}[ \-]?[0-9]{4}[ \-]?[0-9]{4}[ \-]?[0-9]{4}";

    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        let exported = pan
            .export(dialect, boundary.clone())
            .expect("PAN must export to all 6 dialects");
        assert_eq!(exported.dialect, dialect);
        assert_eq!(exported.core_pattern, expected_pan);
        assert_eq!(exported.boundary, boundary);
        assert_eq!(exported.max_match_bytes, 19);
    }

    let shorthands = LinearPattern::parse(r"\d\w\s\D\W\S").expect("shorthands must parse");
    let expected_shorthands = r"[0-9][A-Za-z0-9_][ \t\r\n\f\v][^0-9][^A-Za-z0-9_][^ \t\r\n\f\v]";
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        let exported = shorthands
            .export(dialect, BoundaryRule::symmetric(BoundarySpec::None))
            .expect("shorthands must export to all 6 dialects");
        assert_eq!(exported.core_pattern, expected_shorthands);
    }

    let dot = LinearPattern::parse("a.b").expect("dot pattern must parse");
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            dot.export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            "a.b"
        );
    }
    assert_eq!(
        dot.export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        r"a[^\n]b"
    );
}

#[test]
fn dialect_scoped_ci_and_unicode_export_rules() {
    let scoped_ci = LinearPattern::parse(r"(?i:secret)_\d{4}").expect("scoped ci must parse");
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            scoped_ci
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"(?i:secret)_[0-9]{4}"
        );
    }
    assert!(matches!(
        scoped_ci.export(Dialect::PostgreSQL, BoundaryRule::default()),
        Err(PatternError::UnsupportedInDialect {
            dialect: Dialect::PostgreSQL,
            ..
        })
    ));

    let cyr = LinearPattern::parse(r"\p{Cyrillic}{3}").expect("cyrillic must parse");
    for dialect in [
        Dialect::RustRegex,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            cyr.export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"\p{Cyrillic}{3}"
        );
    }
    assert!(matches!(
        cyr.export(Dialect::PostgreSQL, BoundaryRule::default()),
        Err(PatternError::UnsupportedInDialect {
            dialect: Dialect::PostgreSQL,
            ..
        })
    ));
    assert!(matches!(
        cyr.export(Dialect::Vectorscan, BoundaryRule::default()),
        Err(PatternError::UnsupportedInDialect {
            dialect: Dialect::Vectorscan,
            ..
        })
    ));
}

#[test]
fn matcher_enforces_ascii_semantics_and_case_folding() {
    let digits = LinearPattern::parse(r"\d{2}").unwrap();
    assert!(digits.is_anchored_match("42"));
    // Arabic-Indic digits '٢' (U+0662) must NOT match ASCII \d.
    assert!(!digits.is_anchored_match("٢٢"));

    let word = LinearPattern::parse(r"\w{3}").unwrap();
    assert!(word.is_anchored_match("a_9"));
    assert!(!word.is_anchored_match("абв"));

    let space = LinearPattern::parse(r"\s").unwrap();
    for ascii_ws in [" ", "\t", "\r", "\n", "\x0C", "\x0B"] {
        assert!(space.is_anchored_match(ascii_ws));
    }
    // Non-breaking space U+00A0 must NOT match ASCII \s.
    assert!(!space.is_anchored_match("\u{00A0}"));

    let non_ascii_classes = LinearPattern::parse(r"\D\W\S").unwrap();
    assert!(non_ascii_classes.is_anchored_match("٢я\u{00A0}"));

    let ci_ascii = LinearPattern::parse(r"(?i:token)").unwrap();
    assert!(ci_ascii.is_anchored_match("token"));
    assert!(ci_ascii.is_anchored_match("TOKEN"));
    assert!(ci_ascii.is_anchored_match("ToKeN"));

    let ci_cyrillic = LinearPattern::parse(r"(?i:пароль)").unwrap();
    assert!(ci_cyrillic.is_anchored_match("пароль"));
    assert!(!ci_cyrillic.is_anchored_match("ПАРОЛЬ"));
    assert!(!ci_cyrillic.is_anchored_match("Пароль"));

    let ci_class = LinearPattern::parse(r"(?i:[a-c]{2})").unwrap();
    assert!(ci_class.is_anchored_match("Ab"));
    assert!(ci_class.is_anchored_match("cA"));
    assert!(!ci_class.is_anchored_match("dA"));
}

#[test]
fn matcher_dot_unicode_classes_and_overlapping_spans() {
    let dot = LinearPattern::parse(".").unwrap();
    assert!(dot.is_anchored_match("я"));
    assert!(dot.is_anchored_match("😀"));
    assert!(!dot.is_anchored_match("\n"));
    assert!(!dot.is_anchored_match("ab"));

    let cyr = LinearPattern::parse(r"\p{Cyrillic}{3}").unwrap();
    assert!(cyr.is_anchored_match("Ёжи"));
    assert!(!cyr.is_anchored_match("abc"));

    let uni_ln = LinearPattern::parse(r"\p{L}\p{N}").unwrap();
    assert!(uni_ln.is_anchored_match("я٢"));
    assert!(!uni_ln.is_anchored_match("9я"));

    let four_digits = LinearPattern::parse(r"\d{4}").unwrap();
    assert_eq!(
        four_digits.find_overlapping_matches("123456"),
        vec![
            MatchSpan { start: 0, end: 4 },
            MatchSpan { start: 1, end: 5 },
            MatchSpan { start: 2, end: 6 },
        ]
    );

    let nested = LinearPattern::parse(r"\d{4}(?:-\d{4})?").unwrap();
    assert_eq!(
        nested.find_overlapping_matches("1234-5678"),
        vec![
            MatchSpan { start: 0, end: 4 },
            MatchSpan { start: 0, end: 9 },
            MatchSpan { start: 5, end: 9 },
        ]
    );

    let utf8_overlap = LinearPattern::parse(r"\p{Cyrillic}{2}").unwrap();
    assert_eq!(
        utf8_overlap.find_overlapping_matches("абв"),
        vec![
            MatchSpan { start: 0, end: 4 },
            MatchSpan { start: 2, end: 6 },
        ]
    );

    // Must handle deep optional alternations without exponential backtracking.
    let deep_opt = LinearPattern::parse(r"(?:a?|b?){100}").unwrap();
    let input = "a".repeat(100);
    assert!(deep_opt.is_anchored_match(&input));
}

#[test]
fn boundary_spec_and_windowed_checks() {
    assert_eq!(BoundarySpec::None.kind_code(), 0);
    assert_eq!(BoundarySpec::Digit.kind_code(), 1);
    assert_eq!(BoundarySpec::Alnum.kind_code(), 2);
    assert_eq!(BoundarySpec::WordAscii.kind_code(), 3);
    assert_eq!(BoundarySpec::WordUnicode.kind_code(), 4);
    assert_eq!(BoundarySpec::CustomClass(vec!['-', ':']).kind_code(), 5);

    // Digit boundary
    let digit_rule = BoundaryRule::symmetric(BoundarySpec::Digit);
    assert!(digit_rule.check_boundaries("a1234b", 1, 5, true, true));
    assert!(!digit_rule.check_boundaries("01234b", 1, 5, true, true));
    assert!(!digit_rule.check_boundaries("a12349", 1, 5, true, true));
    // Arabic-Indic digit is not ASCII Digit
    assert!(digit_rule.check_boundaries("٢1234b", 2, 6, true, true));

    // Alnum boundary
    let alnum_rule = BoundaryRule::symmetric(BoundarySpec::Alnum);
    assert!(alnum_rule.check_boundaries("_1234_", 1, 5, true, true));
    assert!(!alnum_rule.check_boundaries("a1234_", 1, 5, true, true));
    assert!(!alnum_rule.check_boundaries("_1234Z", 1, 5, true, true));

    // WordAscii boundary
    let word_ascii = BoundaryRule::symmetric(BoundarySpec::WordAscii);
    assert!(!word_ascii.check_boundaries("_1234-", 1, 5, true, true));
    // Cyrillic 'я' is not ASCII word
    assert!(word_ascii.check_boundaries("я1234-", 2, 6, true, true));

    // WordUnicode boundary
    let word_unicode = BoundaryRule::symmetric(BoundarySpec::WordUnicode);
    assert!(!word_unicode.check_boundaries("я1234-", 2, 6, true, true));
    assert!(!word_unicode.check_boundaries("-1234_", 1, 5, true, true));
    assert!(word_unicode.check_boundaries("-1234:", 1, 5, true, true));

    // CustomClass boundary
    let custom = BoundaryRule::symmetric(BoundarySpec::CustomClass(vec!['/', '=']));
    assert!(!custom.check_boundaries("/1234 ", 1, 5, true, true));
    assert!(!custom.check_boundaries(" 1234=", 1, 5, true, true));
    assert!(custom.check_boundaries(" 1234 ", 1, 5, true, true));

    // BOF / EOF vs non-BOF / non-EOF window edges
    assert!(digit_rule.check_boundaries("1234", 0, 4, true, true));
    assert!(!digit_rule.check_boundaries("1234", 0, 4, false, true));
    assert!(!digit_rule.check_boundaries("1234", 0, 4, true, false));
    assert!(!digit_rule.check_boundaries("1234", 0, 4, false, false));

    let none_rule = BoundaryRule::symmetric(BoundarySpec::None);
    assert!(none_rule.check_boundaries("1234", 0, 4, false, false));

    let asym = BoundaryRule::new(BoundarySpec::Digit, BoundarySpec::None);
    assert!(asym.check_boundaries("1234", 0, 4, true, false));
    assert!(!asym.check_boundaries("1234", 0, 4, false, true));

    // Invalid UTF-8 boundaries or out-of-range indices
    assert!(!none_rule.check_boundaries("абв", 1, 4, true, true));
    assert!(!none_rule.check_boundaries("abc", 3, 2, true, true));
    assert!(!none_rule.check_boundaries("abc", 0, 4, true, true));
}

#[test]
fn serde_round_trip_for_boundary_dialect_and_exported_pattern() {
    let exported = ExportedPattern {
        dialect: Dialect::ClickHouse,
        core_pattern: String::from("[0-9]{4}"),
        boundary: BoundaryRule::new(
            BoundarySpec::WordAscii,
            BoundarySpec::CustomClass(vec!['-', ':']),
        ),
        max_match_bytes: 4,
    };

    let json = serde_json::to_string(&exported).expect("serialize");
    let decoded: ExportedPattern = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded, exported);
}

#[test]
fn class_shorthands_scoped_ci_boundaries_and_spec_linear_limit() {
    let hex_or_digit = LinearPattern::parse(r"[\da-f]{4}").unwrap();
    assert_eq!(hex_or_digit.max_match_bytes(), 4);
    assert!(hex_or_digit.is_anchored_match("9f0a"));
    assert!(!hex_or_digit.is_anchored_match("9F0A"));
    assert_eq!(
        hex_or_digit
            .export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        "[0-9a-f]{4}"
    );

    let neg_non_digit = LinearPattern::parse(r"[^a\D]").unwrap();
    assert!(neg_non_digit.is_anchored_match("7"));
    assert!(!neg_non_digit.is_anchored_match("a"));
    assert_eq!(
        neg_non_digit
            .export(Dialect::RE2, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        "[0-9]"
    );

    let scoped_only = LinearPattern::parse(r"(?i:ab)|cd").unwrap();
    assert!(scoped_only.is_anchored_match("AB"));
    assert!(scoped_only.is_anchored_match("cd"));
    assert!(!scoped_only.is_anchored_match("CD"));

    let alt_ends = LinearPattern::parse(r"(?:ab|a)").unwrap();
    assert_eq!(alt_ends.as_str(), r"(?:ab|a)");
    assert_eq!(alt_ends.find_matches_from("ab", 0), vec![1, 2]);
    // Out-of-bounds or mid-UTF-8 start offset returns empty without panicking.
    assert_eq!(alt_ends.find_matches_from("аб", 1), [] as [usize; 0]);
    assert_eq!(alt_ends.find_matches_from("ab", 99), [] as [usize; 0]);

    // Linear PatternSpec validates optional declared max_match_bytes against computed bound.
    let ok_spec = PatternSpec::parse(r"\d{4}", &[] as &[&str], Some(4)).unwrap();
    assert!(!ok_spec.is_pcre2());
    assert!(ok_spec.as_linear().is_some());
    assert_eq!(ok_spec.max_match_bytes(), 4);

    let too_tight = PatternSpec::parse(r"\d{4}", &[] as &[&str], Some(3)).unwrap_err();
    assert_eq!(
        too_tight,
        PatternError::MaxMatchBytesExceeded {
            computed_or_declared: 4,
            limit: 3,
        }
    );

    // Ensure Display implementations produce non-empty diagnostics.
    assert_ne!(too_tight.to_string(), "");
    assert_ne!(PatternError::MissingMaxMatchBytes.to_string(), "");
}

#[test]
fn nesting_depth_limit_and_unsatisfiable_class_rejected_at_parse() {
    let ok_depth = format!("{}a{}", "(".repeat(32), ")".repeat(32));
    let parsed = LinearPattern::parse(&ok_depth).expect("32-deep groups must parse");
    assert_eq!(parsed.max_match_bytes(), 1);
    assert!(parsed.is_anchored_match("a"));

    let too_deep = format!("{}a{}", "(".repeat(256), ")".repeat(256));
    let err = LinearPattern::parse(&too_deep).unwrap_err();
    assert!(matches!(err, PatternError::SyntaxError { .. }));

    for unsatisfiable in [r"[^\d\D]", r"[^\w\W]", r"[^\s\S]"] {
        let err = LinearPattern::parse(unsatisfiable).unwrap_err();
        assert!(
            matches!(err, PatternError::SyntaxError { .. }),
            "expected SyntaxError for unsatisfiable `{unsatisfiable}`, got {err:?}"
        );
    }
}

#[test]
fn export_escapes_open_bracket_control_chars_and_scoped_ci_negated_class() {
    let open_bracket = LinearPattern::parse(r"[\[]").unwrap();
    let posix_like = LinearPattern::parse(r"[\[:]").unwrap();
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            open_bracket
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"[\[]"
        );
        assert_eq!(
            posix_like
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"[\[:]"
        );
    }

    let ci_neg = LinearPattern::parse(r"(?i:[^a\W])").unwrap();
    assert!(!ci_neg.is_anchored_match("a"));
    assert!(!ci_neg.is_anchored_match("A"));
    assert!(ci_neg.is_anchored_match("b"));
    assert!(ci_neg.is_anchored_match("B"));
    assert!(ci_neg.is_anchored_match("5"));
    assert!(ci_neg.is_anchored_match("_"));

    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            ci_neg
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            "(?i:[0-9B-Z_b-z])"
        );
    }

    let ctrl = LinearPattern::parse(r"\x01a[\x01]\x0B[\x0B]").unwrap();
    assert_eq!(
        ctrl.export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        r"\u0001a[\u0001]\u000B[\u000B]"
    );
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            ctrl.export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"\x01a[\x01]\x0B[\x0B]"
        );
    }
}

#[test]
fn unicode_letter_property_matches_general_category_l_only() {
    let letter = LinearPattern::parse(r"\p{L}").unwrap();
    // Lu, Ll, Lt, Lm, Lo must match
    for ch in ["A", "a", "Я", "я", "ǅ", "ʰ", "中", "א", "カ"] {
        assert!(letter.is_anchored_match(ch), "\\p{{L}} must match {ch:?}");
    }
    // Other_Alphabetic characters outside General Category L must NOT match
    assert!(
        !letter.is_anchored_match("\u{24B6}"),
        "\\p{{L}} must not match circled letter U+24B6 (So)"
    );
    assert!(
        !letter.is_anchored_match("\u{0345}"),
        "\\p{{L}} must not match combining ypogegrammeni U+0345 (Mn)"
    );

    let number = LinearPattern::parse(r"\p{N}").unwrap();
    for ch in ["0", "٢", "Ⅳ", "½"] {
        assert!(number.is_anchored_match(ch), "\\p{{N}} must match {ch:?}");
    }
    assert!(!number.is_anchored_match("a"));
    assert!(!number.is_anchored_match("\u{24B6}"));
}

#[test]
fn boundary_spec_json_schema_format_and_empty_custom_class() {
    assert!(BoundarySpec::None.is_unrestricted());
    assert!(BoundarySpec::CustomClass(Vec::new()).is_unrestricted());
    assert!(!BoundarySpec::CustomClass(vec!['-']).is_unrestricted());
    assert!(!BoundarySpec::Digit.is_unrestricted());
    assert!(!BoundarySpec::Alnum.is_unrestricted());
    assert!(!BoundarySpec::WordAscii.is_unrestricted());
    assert!(!BoundarySpec::WordUnicode.is_unrestricted());

    // Empty CustomClass is unrestricted even at interior window edges (!is_bof / !is_eof).
    let empty_custom = BoundaryRule::symmetric(BoundarySpec::CustomClass(Vec::new()));
    assert!(empty_custom.check_boundaries("1234", 0, 4, false, false));

    // All BoundarySpec variants serialize/deserialize per detector.schema.json.
    let cases = [
        (BoundarySpec::None, r#""None""#),
        (BoundarySpec::Digit, r#""Digit""#),
        (BoundarySpec::Alnum, r#""Alnum""#),
        (BoundarySpec::WordAscii, r#""WordAscii""#),
        (BoundarySpec::WordUnicode, r#""WordUnicode""#),
        (
            BoundarySpec::CustomClass(vec!['-', ':']),
            r#"{"CustomClass":"-:"}"#,
        ),
    ];
    for (spec, expected_json) in cases {
        let json = serde_json::to_string(&spec).expect("serialize BoundarySpec");
        assert_eq!(json, expected_json);
        let decoded: BoundarySpec = serde_json::from_str(&json).expect("deserialize BoundarySpec");
        assert_eq!(decoded, spec);
    }

    let rule_json = r#"{"left":"WordAscii","right":{"CustomClass":"-:"}}"#;
    let decoded_rule: BoundaryRule =
        serde_json::from_str(rule_json).expect("deserialize BoundaryRule");
    assert_eq!(
        decoded_rule,
        BoundaryRule::new(
            BoundarySpec::WordAscii,
            BoundarySpec::CustomClass(vec!['-', ':']),
        )
    );
    assert_eq!(serde_json::to_string(&decoded_rule).unwrap(), rule_json);
}

#[test]
fn export_omits_zero_and_empty_repeats() {
    let zero_repeat = LinearPattern::parse("a{0}b").unwrap();
    let empty_repeat = LinearPattern::parse("(?:){10000}a").unwrap();

    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            zero_repeat
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            "b"
        );
        assert_eq!(
            empty_repeat
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            "a"
        );
    }
}

proptest! {
    #[test]
    fn overlapping_matches_are_sorted_unique_and_anchored(
        input in "[0-9a-zа-я\\- \n]{0,40}"
    ) {
        let pat = LinearPattern::parse(r"(?:\d{2}[ -]?){1,3}").unwrap();
        let spans = pat.find_overlapping_matches(&input);

        for window in spans.windows(2) {
            prop_assert!(window[0] < window[1]);
        }

        for span in spans {
            prop_assert!(span.start <= span.end);
            prop_assert!(span.end <= input.len());
            prop_assert!(input.is_char_boundary(span.start));
            prop_assert!(input.is_char_boundary(span.end));
            prop_assert!(span.end - span.start <= pat.max_match_bytes());
            prop_assert!(pat.is_anchored_match(&input[span.start..span.end]));
        }
    }
}

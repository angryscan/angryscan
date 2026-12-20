use ads_pattern::{
    BoundaryRule, BoundarySpec, CharClass, ClassItem, Dialect, ExportedPattern, Expr,
    LinearPattern, LiteralPrefix, MAX_MATCH_BYTES, MAX_NFA_STATES, MatchSpan, PatternError,
    PatternScratch, PatternSpec, ScratchBudgetExceeded, Shorthand, SuffixOverlapClass,
    UnicodeProperty,
};
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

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
    let expected_shorthands_hex =
        r"[0-9][A-Za-z0-9_][ \t\r\n\f\x0B][^0-9][^A-Za-z0-9_][^ \t\r\n\f\x0B]";
    let expected_shorthands_pg =
        r"[0-9][A-Za-z0-9_][ \t\r\n\f\u000B][^0-9][^A-Za-z0-9_][^ \t\r\n\f\u000B]";
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        let exported = shorthands
            .export(dialect, BoundaryRule::symmetric(BoundarySpec::None))
            .expect("shorthands must export to all 6 dialects");
        assert_eq!(exported.core_pattern, expected_shorthands_hex);
    }
    let exported_pg = shorthands
        .export(
            Dialect::PostgreSQL,
            BoundaryRule::symmetric(BoundarySpec::None),
        )
        .expect("shorthands must export to PostgreSQL");
    assert_eq!(exported_pg.core_pattern, expected_shorthands_pg);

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
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            scoped_ci
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"(?:[Ss][Ee][Cc][Rr][Ee][Tt])_[0-9]{4}"
        );
    }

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
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            ci_neg
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            "(?:[0-9B-Z_b-z])"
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

#[test]
fn ast_inspection_access_and_nfa_state_count() {
    assert_eq!(MAX_NFA_STATES, 262_144);

    let pat = LinearPattern::parse(r"(?i:a\d[x-z\p{Cyrillic}])").unwrap();
    let expr: &Expr = pat.expr();
    match expr {
        Expr::Group {
            case_insensitive,
            inner,
        } => {
            assert!(*case_insensitive);
            match inner.as_ref() {
                Expr::Concat(items) => {
                    assert_eq!(items.len(), 3);
                    assert_eq!(items[0], Expr::Literal('a'));
                    assert_eq!(items[1], Expr::Shorthand(Shorthand::Digit));
                    assert_eq!(
                        items[2],
                        Expr::CharClass(CharClass {
                            negated: false,
                            items: vec![
                                ClassItem::Range('x', 'z'),
                                ClassItem::Unicode {
                                    property: UnicodeProperty::Cyrillic,
                                    negated: false,
                                },
                            ],
                        })
                    );
                }
                other => panic!("expected Concat, got {other:?}"),
            }
        }
        other => panic!("expected Group, got {other:?}"),
    }

    assert!(pat.nfa_state_count() > 1);
    assert!(pat.nfa_state_count() <= MAX_NFA_STATES);

    // Ensure re-export via ads_pattern::ir also works.
    let _: &ads_pattern::ir::Expr = pat.expr();
}

#[test]
fn min_match_bytes_static_calculation_and_fixed_length_patterns() {
    let fixed_digits = LinearPattern::parse(r"\d{16}").unwrap();
    assert_eq!(fixed_digits.min_match_bytes(), 16);
    assert_eq!(fixed_digits.max_match_bytes(), 16);

    let akia = LinearPattern::parse(r"AKIA[0-9A-Z]{16}").unwrap();
    assert_eq!(akia.min_match_bytes(), 20);
    assert_eq!(akia.max_match_bytes(), 20);

    let pan = LinearPattern::parse(r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}").unwrap();
    assert_eq!(pan.min_match_bytes(), 16);
    assert_eq!(pan.max_match_bytes(), 19);

    let dot = LinearPattern::parse(".").unwrap();
    assert_eq!(dot.min_match_bytes(), 1);
    assert_eq!(dot.max_match_bytes(), 4);

    let shorthands = LinearPattern::parse(r"\d\D\w\W\s\S").unwrap();
    assert_eq!(shorthands.min_match_bytes(), 6);
    assert_eq!(shorthands.max_match_bytes(), 15);

    let cyr = LinearPattern::parse(r"\p{Cyrillic}").unwrap();
    assert_eq!(cyr.min_match_bytes(), 2);
    assert_eq!(cyr.max_match_bytes(), 4);

    let neg_cyr = LinearPattern::parse(r"\P{Cyrillic}").unwrap();
    assert_eq!(neg_cyr.min_match_bytes(), 1);
    assert_eq!(neg_cyr.max_match_bytes(), 4);

    let uni_l = LinearPattern::parse(r"\p{L}").unwrap();
    assert_eq!(uni_l.min_match_bytes(), 1);
    let uni_n = LinearPattern::parse(r"\p{N}").unwrap();
    assert_eq!(uni_n.min_match_bytes(), 1);

    let cyr_range = LinearPattern::parse("[А-Я]").unwrap();
    assert_eq!(cyr_range.min_match_bytes(), 2);
    assert_eq!(cyr_range.max_match_bytes(), 2);

    let mixed_class = LinearPattern::parse("[aА-Я]").unwrap();
    assert_eq!(mixed_class.min_match_bytes(), 1);
    assert_eq!(mixed_class.max_match_bytes(), 2);

    let emoji = LinearPattern::parse("[😀-🙏]").unwrap();
    assert_eq!(emoji.min_match_bytes(), 4);
    assert_eq!(emoji.max_match_bytes(), 4);

    let neg_ascii = LinearPattern::parse("[^a]").unwrap();
    assert_eq!(neg_ascii.min_match_bytes(), 1);
    assert_eq!(neg_ascii.max_match_bytes(), 4);

    let neg_all_ascii = LinearPattern::parse(r"[^\x00-\x7F]").unwrap();
    assert_eq!(neg_all_ascii.min_match_bytes(), 2);
    assert_eq!(neg_all_ascii.max_match_bytes(), 4);

    let neg_partial_ascii = LinearPattern::parse(r"[^\x00-\x7E]").unwrap();
    assert_eq!(neg_partial_ascii.min_match_bytes(), 1);
    assert_eq!(neg_partial_ascii.max_match_bytes(), 4);

    let alt = LinearPattern::parse("(?:а|abc|😀)").unwrap();
    assert_eq!(alt.min_match_bytes(), 2);
    assert_eq!(alt.max_match_bytes(), 4);

    let zero_repeat = LinearPattern::parse("a{0}б").unwrap();
    assert_eq!(zero_repeat.min_match_bytes(), 2);
    assert_eq!(zero_repeat.max_match_bytes(), 2);
    assert_eq!(Expr::Empty.min_bytes(), 0);

    let nullable = LinearPattern::parse("a?").unwrap();
    assert_eq!(nullable.min_match_bytes(), 0);
    assert_eq!(nullable.max_match_bytes(), 1);
}

#[test]
fn required_literal_prefixes_extraction_and_alternation() {
    let akia = LinearPattern::parse(r"AKIA[0-9A-Z]{16}").unwrap();
    assert_eq!(
        akia.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("AKIA"),
            ascii_case_insensitive: false,
        }]
    );

    let pem = LinearPattern::parse(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----").unwrap();
    assert_eq!(
        pem.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("-----BEGIN "),
            ascii_case_insensitive: false,
        }]
    );

    let alt = LinearPattern::parse(r"(?:ghp_|gho_|ghp_|ghu_)[A-Za-z0-9]{10}").unwrap();
    assert_eq!(
        alt.required_literal_prefixes(),
        vec![
            LiteralPrefix {
                text: String::from("gho_"),
                ascii_case_insensitive: false,
            },
            LiteralPrefix {
                text: String::from("ghp_"),
                ascii_case_insensitive: false,
            },
            LiteralPrefix {
                text: String::from("ghu_"),
                ascii_case_insensitive: false,
            },
        ]
    );

    let mixed_alt = LinearPattern::parse(r"(?:abc|\d{3})").unwrap();
    assert_eq!(
        mixed_alt.required_literal_prefixes(),
        [] as [LiteralPrefix; 0]
    );

    let empty_branch_alt = LinearPattern::parse(r"(?:abc|)def").unwrap();
    assert_eq!(
        empty_branch_alt.required_literal_prefixes(),
        [] as [LiteralPrefix; 0]
    );

    let many_branches = (0..65)
        .map(|i| format!("p{i:02}"))
        .collect::<Vec<_>>()
        .join("|");
    let too_many_alt = LinearPattern::parse(&format!("(?:{many_branches})")).unwrap();
    assert_eq!(
        too_many_alt.required_literal_prefixes(),
        [] as [LiteralPrefix; 0]
    );
}

#[test]
fn required_literal_prefixes_case_sensitivity() {
    let ci_prefix = LinearPattern::parse(r"(?i:bearer )\S{8}").unwrap();
    assert_eq!(
        ci_prefix.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("bearer "),
            ascii_case_insensitive: true,
        }]
    );

    let ci_then_cs = LinearPattern::parse(r"(?i:ab)cd").unwrap();
    assert_eq!(
        ci_then_cs.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("ab"),
            ascii_case_insensitive: true,
        }]
    );

    let cs_then_ci = LinearPattern::parse(r"ab(?i:cd)").unwrap();
    assert_eq!(
        cs_then_ci.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("ab"),
            ascii_case_insensitive: false,
        }]
    );

    let mixed_ci_concat = LinearPattern::parse(r"(?i:ab)(?:12|cd)").unwrap();
    assert_eq!(
        mixed_ci_concat.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("ab"),
            ascii_case_insensitive: true,
        }]
    );

    let mixed_ci_repeat = LinearPattern::parse(r"(?:(?i:a)|b){2}").unwrap();
    assert_eq!(
        mixed_ci_repeat.required_literal_prefixes(),
        vec![
            LiteralPrefix {
                text: String::from("a"),
                ascii_case_insensitive: true,
            },
            LiteralPrefix {
                text: String::from("b"),
                ascii_case_insensitive: false,
            },
        ]
    );

    let no_prefix = LinearPattern::parse(r"\d{4}").unwrap();
    assert_eq!(
        no_prefix.required_literal_prefixes(),
        [] as [LiteralPrefix; 0]
    );
}

#[test]
fn required_literal_prefixes_repeats() {
    let rep_exact = LinearPattern::parse(r"a{3}b").unwrap();
    assert_eq!(
        rep_exact.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("aaab"),
            ascii_case_insensitive: false,
        }]
    );

    let rep_range = LinearPattern::parse(r"a{2,4}b").unwrap();
    assert_eq!(
        rep_range.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("aa"),
            ascii_case_insensitive: false,
        }]
    );

    let rep_opt = LinearPattern::parse(r"a{0,3}b").unwrap();
    assert_eq!(
        rep_opt.required_literal_prefixes(),
        [] as [LiteralPrefix; 0]
    );

    let rep_alt = LinearPattern::parse(r"(?:a|b){2}c").unwrap();
    assert_eq!(
        rep_alt.required_literal_prefixes(),
        vec![
            LiteralPrefix {
                text: String::from("aac"),
                ascii_case_insensitive: false,
            },
            LiteralPrefix {
                text: String::from("abc"),
                ascii_case_insensitive: false,
            },
            LiteralPrefix {
                text: String::from("bac"),
                ascii_case_insensitive: false,
            },
            LiteralPrefix {
                text: String::from("bbc"),
                ascii_case_insensitive: false,
            },
        ]
    );

    let rep_non_exact = LinearPattern::parse(r"(?:ab\d){2}").unwrap();
    assert_eq!(
        rep_non_exact.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("ab"),
            ascii_case_insensitive: false,
        }]
    );

    let zero_rep = LinearPattern::parse(r"a{0}xyz\d").unwrap();
    assert_eq!(
        zero_rep.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: String::from("xyz"),
            ascii_case_insensitive: false,
        }]
    );

    let big_repeat = LinearPattern::parse("a{4096}").unwrap();
    assert_eq!(
        big_repeat.required_literal_prefixes(),
        vec![LiteralPrefix {
            text: "a".repeat(4096),
            ascii_case_insensitive: false,
        }]
    );

    let capped_product = LinearPattern::parse("(?:a|b){6}(?:c|d){6}").unwrap();
    let capped_prefixes = capped_product.required_literal_prefixes();
    assert_eq!(capped_prefixes.len(), 64);
    assert!(capped_prefixes.iter().all(|p| p.text.len() == 6));
}

#[test]
fn pattern_scratch_size_inline_dynamic_and_budget_enforcement() {
    assert!(core::mem::size_of::<PatternScratch>() <= 1536);

    // Exact inline boundary: Match (1) + 4095 steps = 4096 states.
    let inline_boundary = LinearPattern::parse("a{4095}").unwrap();
    assert_eq!(inline_boundary.nfa_state_count(), 4096);
    assert_eq!(PatternScratch::required_heap_bytes(4096), 0);

    let mut scratch = PatternScratch::new();
    assert_eq!(scratch.heap_bytes(), 0);
    assert_eq!(
        scratch.total_bytes(),
        core::mem::size_of::<PatternScratch>()
    );

    let input_4095 = "a".repeat(4095);
    assert_eq!(
        inline_boundary.is_anchored_match_with_scratch(&input_4095, &mut scratch),
        Ok(true)
    );
    assert_eq!(scratch.heap_bytes(), 0);
    assert_eq!(
        scratch.total_bytes(),
        core::mem::size_of::<PatternScratch>()
    );

    // Dynamic boundary: Match (1) + 4096 steps = 4097 states.
    let dyn_boundary = LinearPattern::parse("a{4096}").unwrap();
    assert_eq!(dyn_boundary.nfa_state_count(), 4097);
    let expected_heap_4097 = PatternScratch::required_heap_bytes(4097);
    assert_eq!(expected_heap_4097, 65 * 2 * core::mem::size_of::<u64>());

    let input_4096 = "a".repeat(4096);
    assert_eq!(
        dyn_boundary.is_anchored_match_with_scratch(&input_4096, &mut scratch),
        Ok(true)
    );
    assert_eq!(scratch.heap_bytes(), expected_heap_4097);
    assert_eq!(
        scratch.total_bytes(),
        core::mem::size_of::<PatternScratch>() + expected_heap_4097
    );

    // Larger dynamic pattern with splits: 1 + 4096 * (4 + 3) = 28_673 states <= 262_144.
    let dyn_alt = LinearPattern::parse("(?:a|b|c|d){4096}").unwrap();
    assert_eq!(dyn_alt.nfa_state_count(), 28_673);
    let alt_input = "abcd".repeat(1024);
    assert_eq!(
        dyn_alt.is_anchored_match_with_scratch(&alt_input, &mut scratch),
        Ok(true)
    );
    let dyn_split_overlap = LinearPattern::parse("(?:a?|b?|c?|d?){600}").unwrap();
    assert!(dyn_split_overlap.nfa_state_count() > 4096);
    let mut streamed = Vec::new();
    dyn_split_overlap
        .for_each_overlapping_match_with_scratch("abxcd", &mut scratch, |span| {
            streamed.push(span);
        })
        .unwrap();
    assert_eq!(
        streamed,
        dyn_split_overlap.find_overlapping_matches("abxcd")
    );

    // Budget enforcement.
    let mut tight = PatternScratch::with_max_bytes(2048);
    assert_eq!(
        inline_boundary.is_anchored_match_with_scratch(&input_4095, &mut tight),
        Ok(true)
    );
    let err = dyn_boundary
        .is_anchored_match_with_scratch(&input_4096, &mut tight)
        .unwrap_err();
    assert_eq!(
        err,
        ScratchBudgetExceeded {
            required_bytes: core::mem::size_of::<PatternScratch>() + expected_heap_4097,
            max_bytes: 2048,
        }
    );
    assert_ne!(err.to_string(), "");

    // Reusing dynamic scratch under a tighter prepare_for budget releases excess heap.
    assert!(scratch.prepare_for(&dyn_boundary, 2048).is_err());
    scratch.prepare_for(&inline_boundary, 2048).unwrap();
    assert_eq!(scratch.heap_bytes(), 0);
    assert!(scratch.total_bytes() <= 2048);
}

#[test]
fn streaming_scratch_methods_edge_cases_and_fallible_early_exit() {
    let mut scratch = PatternScratch::new();

    // Empty-matchable pattern including trailing boundary at input.len().
    let nullable = LinearPattern::parse(r"(?:ab)?").unwrap();
    let mut spans = Vec::new();
    nullable
        .for_each_overlapping_match_with_scratch("abx", &mut scratch, |s| spans.push(s))
        .unwrap();
    assert_eq!(spans, nullable.find_overlapping_matches("abx"));

    // Invalid UTF-8 boundary or out-of-range start in for_each_match_from_with_scratch.
    let mut ends = Vec::new();
    nullable
        .for_each_match_from_with_scratch("аб", 1, &mut scratch, |e| ends.push(e))
        .unwrap();
    assert_eq!(ends, [] as [usize; 0]);
    nullable
        .for_each_match_from_with_scratch("ab", 99, &mut scratch, |e| ends.push(e))
        .unwrap();
    assert_eq!(ends, [] as [usize; 0]);

    // Split chains with deep optional alternations.
    let deep_opt = LinearPattern::parse(r"(?:a?|b?){100}").unwrap();
    let deep_input = "ab".repeat(50);
    assert_eq!(
        deep_opt.is_anchored_match_with_scratch(&deep_input, &mut scratch),
        Ok(true)
    );
    let mut deep_spans = Vec::new();
    deep_opt
        .for_each_overlapping_match_with_scratch("ab", &mut scratch, |s| deep_spans.push(s))
        .unwrap();
    assert_eq!(deep_spans, deep_opt.find_overlapping_matches("ab"));

    // Fallible try_for_each_match_from_with_scratch stops on error.
    let alt_ends = LinearPattern::parse(r"(?:ab|a)").unwrap();
    let mut seen_ends = Vec::new();
    let res = alt_ends
        .try_for_each_match_from_with_scratch("ab", 0, &mut scratch, |end| {
            seen_ends.push(end);
            Err("stop_after_first")
        })
        .unwrap();
    assert_eq!(res, Err("stop_after_first"));
    assert_eq!(seen_ends, vec![1]);

    // Fallible try_for_each_overlapping_match_with_scratch stops on error.
    let four_digits = LinearPattern::parse(r"\d{4}").unwrap();
    let mut seen_spans = Vec::new();
    let res2 = four_digits
        .try_for_each_overlapping_match_with_scratch("123456", &mut scratch, |span| {
            seen_spans.push(span);
            if seen_spans.len() == 2 {
                Err(42u32)
            } else {
                Ok(())
            }
        })
        .unwrap();
    assert_eq!(res2, Err(42u32));
    assert_eq!(
        seen_spans,
        vec![
            MatchSpan { start: 0, end: 4 },
            MatchSpan { start: 1, end: 5 },
        ]
    );
}

fn matches_literal_prefix(s: &str, prefix: &LiteralPrefix) -> bool {
    if prefix.ascii_case_insensitive {
        let sb = s.as_bytes();
        let pb = prefix.text.as_bytes();
        sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)
    } else {
        s.starts_with(&prefix.text)
    }
}

proptest! {
    #[test]
    fn min_and_max_match_bytes_bound_all_matches_across_utf8(
        input in "[0-9a-zA-Zа-яА-Я😀🙏\\- \n]{0,36}"
    ) {
        let patterns = [
            r"\d{2}[ -]?\d{2}",
            r"\p{Cyrillic}{1,3}",
            r"[^\x00-\x7F]{1,2}",
            r"(?:ab|аб|😀){1,2}",
            r"(?i:[^a\W]){2,3}",
        ];
        for raw in patterns {
            let pat = LinearPattern::parse(raw).unwrap();
            let spans = pat.find_overlapping_matches(&input);
            for span in spans {
                let len = span.end - span.start;
                prop_assert!(
                    len >= pat.min_match_bytes(),
                    "pattern `{raw}` matched len {len} < min {}",
                    pat.min_match_bytes()
                );
                prop_assert!(
                    len <= pat.max_match_bytes(),
                    "pattern `{raw}` matched len {len} > max {}",
                    pat.max_match_bytes()
                );
            }
        }
    }

    #[test]
    fn required_literal_prefixes_are_sound_for_all_matches(
        input in "[a-zA-Z0-9_\\-:а-яА-Я ]{0,40}"
    ) {
        let patterns = [
            r"AKIA[0-9A-Z]{2,4}",
            r"(?i:bearer )(?:\w){1,4}",
            r"(?:ghp_|gho_)[a-z0-9]{2,4}",
            r"(?:a|b){2}c\d?",
            r"(?i:ab)cd",
            r"ab(?i:cd)",
            r"12(?i:ab)-?\d",
            r"(?i:ab)(?:12|cd)",
            r"(?:(?i:a)|b){2}",
            r"(?:(?i:ab)|12)cd",
            r"(?:ab\d){2}",
            r"a{2,4}b",
        ];
        for raw in patterns {
            let pat = LinearPattern::parse(raw).unwrap();
            let prefixes = pat.required_literal_prefixes();
            if !prefixes.is_empty() {
                for span in pat.find_overlapping_matches(&input) {
                    let slice = &input[span.start..span.end];
                    prop_assert!(
                        prefixes.iter().any(|p| matches_literal_prefix(slice, p)),
                        "pattern `{raw}` matched `{slice}` which does not start with any of {prefixes:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn scratch_streaming_matches_reference_oracle_byte_for_byte(
        input in "[0-9a-zA-Zа-яА-Я\\- \n]{0,36}"
    ) {
        let patterns = [
            r"(?:\d{2}[ -]?){1,3}",
            r"(?:ab)?(?:c|d)?",
            r"(?i:secret)_\w{1,3}",
            r"\p{Cyrillic}{1,2}(?:-\d)?",
            r"(?:a?|b?){12}",
        ];
        let mut scratch = PatternScratch::new();
        for raw in patterns {
            let pat = LinearPattern::parse(raw).unwrap();
            let expected = pat.find_overlapping_matches(&input);
            let mut actual = Vec::new();
            pat.for_each_overlapping_match_with_scratch(&input, &mut scratch, |span| {
                actual.push(span);
            }).unwrap();
            prop_assert_eq!(actual, expected);
            prop_assert_eq!(
                pat.is_anchored_match_with_scratch(&input, &mut scratch).unwrap(),
                pat.is_anchored_match(&input)
            );
        }
    }
}

#[test]
fn export_scoped_ci_uses_strict_ascii_semantics_across_all_six_dialects() {
    let all_dialects = [
        Dialect::RustRegex,
        Dialect::RE2,
        Dialect::Vectorscan,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ];

    let key_pat = LinearPattern::parse(r"(?i:key)_\d{4}").unwrap();
    assert_eq!(key_pat.max_match_bytes(), 8);
    for dialect in all_dialects {
        let exported = key_pat.export(dialect, BoundaryRule::default()).unwrap();
        assert!(!exported.core_pattern.contains("(?i"), "{dialect:?}");
        assert_eq!(exported.core_pattern, "(?:[Kk][Ee][Yy])_[0-9]{4}");
        assert_eq!(exported.max_match_bytes, 8);

        let reparsed = LinearPattern::parse(&exported.core_pattern).unwrap();
        assert_eq!(reparsed.max_match_bytes(), 8);
        assert!(reparsed.is_anchored_match("KEY_1234"));
        assert!(reparsed.is_anchored_match("key_1234"));
        assert!(reparsed.is_anchored_match("KeY_1234"));
        assert!(!reparsed.is_anchored_match("\u{212A}ey_1234"));
    }

    let test_pat = LinearPattern::parse(r"(?i:test)_\d{4}").unwrap();
    assert_eq!(test_pat.max_match_bytes(), 9);
    for dialect in all_dialects {
        let exported = test_pat.export(dialect, BoundaryRule::default()).unwrap();
        assert!(!exported.core_pattern.contains("(?i"), "{dialect:?}");
        assert_eq!(exported.core_pattern, "(?:[Tt][Ee][Ss][Tt])_[0-9]{4}");
        assert_eq!(exported.max_match_bytes, 9);

        let reparsed = LinearPattern::parse(&exported.core_pattern).unwrap();
        assert_eq!(reparsed.max_match_bytes(), 9);
        assert!(reparsed.is_anchored_match("TEST_1234"));
        assert!(reparsed.is_anchored_match("test_1234"));
        assert!(!reparsed.is_anchored_match("te\u{017F}t_1234"));
    }

    let cyr_pat = LinearPattern::parse("(?i:пароль)").unwrap();
    assert_eq!(cyr_pat.max_match_bytes(), 12);
    for dialect in all_dialects {
        let exported = cyr_pat.export(dialect, BoundaryRule::default()).unwrap();
        assert!(!exported.core_pattern.contains("(?i"), "{dialect:?}");
        assert_eq!(exported.core_pattern, "(?:пароль)");
        assert_eq!(exported.max_match_bytes, 12);

        let reparsed = LinearPattern::parse(&exported.core_pattern).unwrap();
        assert_eq!(reparsed.max_match_bytes(), 12);
        assert!(reparsed.is_anchored_match("пароль"));
        assert!(!reparsed.is_anchored_match("ПАРОЛЬ"));
        assert!(!reparsed.is_anchored_match("Пароль"));
    }

    let ci_with_unicode_prop = LinearPattern::parse(r"(?i:key)\p{Cyrillic}").unwrap();
    for dialect in [
        Dialect::RustRegex,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        let exported = ci_with_unicode_prop
            .export(dialect, BoundaryRule::default())
            .unwrap();
        assert!(!exported.core_pattern.contains("(?i"));
        assert_eq!(exported.core_pattern, r"(?:[Kk][Ee][Yy])\p{Cyrillic}");
    }
    for dialect in [Dialect::PostgreSQL, Dialect::Vectorscan] {
        assert!(matches!(
            ci_with_unicode_prop.export(dialect, BoundaryRule::default()),
            Err(PatternError::UnsupportedInDialect { dialect: d, .. }) if d == dialect
        ));
    }
}

#[test]
fn export_scoped_ci_char_classes_and_ranges() {
    let all_dialects = [
        Dialect::RustRegex,
        Dialect::RE2,
        Dialect::Vectorscan,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ];

    let mut test_chars: Vec<char> = (0u8..=127).map(char::from).collect();
    test_chars.extend([
        '\u{00A0}', '\u{017F}', // long-s ſ
        '\u{212A}', // Kelvin sign K
        'а', 'А', 'п', 'П', 'ё', 'Ё', 'я', 'Я', '😀',
    ]);

    let single_char_patterns = [
        r"(?i:[a-c])",
        r"(?i:[A-C])",
        r"(?i:[^a])",
        r"(?i:[^k])",
        r"(?i:[^s])",
        r"(?i:[^a-c])",
        r"(?i:[^a\W])",
        r"(?i:[a-c\D])",
        r"(?i:[Z-a])",
        r"(?i:[^Z-a])",
        r"(?i:[A-z])",
        r"(?i:[a-я])",
    ];

    for raw in single_char_patterns {
        let orig = LinearPattern::parse(raw).unwrap();
        for dialect in all_dialects {
            let exported = orig.export(dialect, BoundaryRule::default()).unwrap();
            assert!(
                !exported.core_pattern.contains("(?i"),
                "pattern `{raw}` exported `{}` with (?i in {dialect:?}",
                exported.core_pattern
            );
            assert_eq!(exported.max_match_bytes, orig.max_match_bytes());

            let reparsed = LinearPattern::parse(&exported.core_pattern).unwrap_or_else(|e| {
                panic!(
                    "re-parse failed for `{raw}` -> `{}` ({dialect:?}): {e}",
                    exported.core_pattern
                )
            });

            let mut buf = [0u8; 4];
            for &ch in &test_chars {
                let s = ch.encode_utf8(&mut buf);
                assert_eq!(
                    reparsed.is_anchored_match(s),
                    orig.is_anchored_match(s),
                    "mismatch for `{raw}` -> `{}` on char {ch:?} ({dialect:?})",
                    exported.core_pattern
                );
            }
        }
    }

    let ac = LinearPattern::parse("(?i:[a-c])").unwrap();
    let ac_reparsed = LinearPattern::parse(
        &ac.export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
    )
    .unwrap();
    assert_eq!(ac_reparsed.max_match_bytes(), 1);
    for m in ["a", "A", "b", "B", "c", "C"] {
        assert!(ac_reparsed.is_anchored_match(m));
    }
    for nm in ["d", "D", "\u{212A}", "\u{017F}", "а", "А"] {
        assert!(!ac_reparsed.is_anchored_match(nm));
    }

    let z_to_a = LinearPattern::parse("(?i:[Z-a])").unwrap();
    let z_to_a_reparsed = LinearPattern::parse(
        &z_to_a
            .export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
    )
    .unwrap();
    assert_eq!(z_to_a_reparsed.max_match_bytes(), 1);
    for m in ["A", "a", "Z", "z", "[", "\\", "]", "^", "_", "`"] {
        assert!(z_to_a_reparsed.is_anchored_match(m), "should match {m:?}");
    }
    for nm in ["B", "b", "Y", "y", "\u{212A}", "\u{017F}"] {
        assert!(
            !z_to_a_reparsed.is_anchored_match(nm),
            "should not match {nm:?}"
        );
    }
}

#[test]
fn export_scoped_ci_nested_groups_and_quantifiers() {
    let all_dialects = [
        Dialect::RustRegex,
        Dialect::RE2,
        Dialect::Vectorscan,
        Dialect::PCRE2,
        Dialect::PostgreSQL,
        Dialect::ClickHouse,
    ];

    let nested_cases: &[(&str, &[&str], &[&str], usize)] = &[
        (
            r"(?i:a(?:b|c)){2}",
            &["ABac", "abAC", "AbAb"],
            &["ab", "a", "ABad", "\u{212A}b"],
            4,
        ),
        (
            r"(?i:k{2})",
            &["kk", "KK", "Kk", "kK"],
            &["k", "\u{212A}k", "k\u{212A}"],
            2,
        ),
        (
            r"(?i:(?:ab|па)){1,2}",
            &["AB", "abпа", "паAb"],
            &["ПА", "Па", "abПА"],
            8,
        ),
        (
            r"(?i:a(?i:b))c",
            &["abc", "ABc", "aBc", "Abc"],
            &["abC", "ABC"],
            3,
        ),
    ];

    for &(raw, should_match, should_not_match, expected_max_bytes) in nested_cases {
        let orig = LinearPattern::parse(raw).unwrap();
        assert_eq!(orig.max_match_bytes(), expected_max_bytes);
        for dialect in all_dialects {
            let exported = orig.export(dialect, BoundaryRule::default()).unwrap();
            assert!(
                !exported.core_pattern.contains("(?i"),
                "{raw} / {dialect:?}"
            );
            assert_eq!(exported.max_match_bytes, expected_max_bytes);

            let reparsed = LinearPattern::parse(&exported.core_pattern).unwrap();
            assert_eq!(reparsed.max_match_bytes(), expected_max_bytes);
            for s in should_match {
                assert!(
                    reparsed.is_anchored_match(s),
                    "{raw} -> {} must match {s:?}",
                    exported.core_pattern
                );
            }
            for s in should_not_match {
                assert!(
                    !reparsed.is_anchored_match(s),
                    "{raw} -> {} must NOT match {s:?}",
                    exported.core_pattern
                );
            }
        }
    }
}

#[test]
fn boundary_left_and_right_helpers_match_check_boundaries() {
    let digit = BoundaryRule::symmetric(BoundarySpec::Digit);
    let asym = BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::Alnum);
    let none = BoundaryRule::default();
    let custom = BoundaryRule::new(
        BoundarySpec::CustomClass(vec!['/', '—']),
        BoundarySpec::CustomClass(vec!['=', '€']),
    );

    // Edge cases: is_bof / is_eof, non-UTF-8 char boundaries, out-of-range offsets.
    assert!(digit.check_left_boundary("1234", 0, true));
    assert!(!digit.check_left_boundary("1234", 0, false));
    assert!(digit.check_right_boundary("1234", 4, true));
    assert!(!digit.check_right_boundary("1234", 4, false));

    assert!(none.check_left_boundary("1234", 0, false));
    assert!(none.check_right_boundary("1234", 4, false));

    // Mid-UTF-8 byte offset and out-of-bounds must return false.
    assert!(!none.check_left_boundary("абв", 1, true));
    assert!(!none.check_right_boundary("абв", 1, true));
    assert!(!none.check_left_boundary("abc", 4, true));
    assert!(!none.check_right_boundary("abc", 4, true));

    // Custom non-ASCII forbidden characters.
    assert!(!custom.check_left_boundary("—1234€", "—".len(), true));
    assert!(!custom.check_right_boundary("—1234€", "—1234".len(), true));
    assert!(custom.check_left_boundary(" 1234 ", 1, true));
    assert!(custom.check_right_boundary(" 1234 ", 5, true));

    // Exhaustive equivalence with check_boundaries across rules, offsets, and BOF/EOF flags.
    let texts = ["", "1234", "a1234b", "012349", "я1234_", "—1234€", "абв"];
    let rules = [&digit, &asym, &none, &custom];
    for rule in rules {
        for text in texts {
            for start in 0..=text.len() + 1 {
                for end in 0..=text.len() + 1 {
                    for is_bof in [false, true] {
                        for is_eof in [false, true] {
                            let expected = start <= end
                                && rule.check_left_boundary(text, start, is_bof)
                                && rule.check_right_boundary(text, end, is_eof);
                            assert_eq!(
                                rule.check_boundaries(text, start, end, is_bof, is_eof),
                                expected,
                                "mismatch for rule={rule:?} text={text:?} [{start}..{end}] bof={is_bof} eof={is_eof}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn can_match_non_ascii_covers_all_expr_variants() {
    // Pure ASCII patterns -> false.
    for ascii_pat in [
        "abc",
        r"\d{4}",
        r"\w{1,8}",
        r"\s{1,3}",
        r"[a-z0-9_\-\s\d\w]",
        r"(?i:secret)_\d{4}",
        r"(?:б){0}a",
        r".{0}a",
        r"\D{0}[a-z]",
    ] {
        let pat = LinearPattern::parse(ascii_pat).unwrap();
        assert!(
            !pat.can_match_non_ascii(),
            "expected can_match_non_ascii() == false for `{ascii_pat}`"
        );
        assert!(!pat.expr().can_match_non_ascii());
    }

    // Patterns capable of matching non-ASCII -> true.
    for non_ascii_pat in [
        ".",
        r"a.b",
        r"\D",
        r"\W",
        r"\S",
        r"[^a-z]",
        r"[a\D]",
        r"[a\W]",
        r"[a\S]",
        r"[a\p{Cyrillic}]",
        r"[aб]",
        r"[а-я]",
        r"[a-я]",
        r"\p{Cyrillic}",
        r"\p{L}",
        r"\p{N}",
        r"\P{L}",
        "б",
        r"a|б",
        r"(?:a|.)",
    ] {
        let pat = LinearPattern::parse(non_ascii_pat).unwrap();
        assert!(
            pat.can_match_non_ascii(),
            "expected can_match_non_ascii() == true for `{non_ascii_pat}`"
        );
        assert!(pat.expr().can_match_non_ascii());
    }

    // Direct AST checks for Expr::Empty and zero-max Repeat.
    assert!(!Expr::Empty.can_match_non_ascii());
    assert!(
        !Expr::Repeat {
            atom: Box::new(Expr::Dot),
            min: 0,
            max: 0,
        }
        .can_match_non_ascii()
    );
    assert!(
        !Expr::Repeat {
            atom: Box::new(Expr::Literal('б')),
            min: 0,
            max: 0,
        }
        .can_match_non_ascii()
    );
}

#[test]
fn dialect_aware_space_shorthand_export_and_vertical_tab_semantics() {
    let in_class = LinearPattern::parse(r"[a\s]").unwrap();
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            in_class
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"[a \t\r\n\f\x0B]"
        );
    }
    assert_eq!(
        in_class
            .export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        r"[a \t\r\n\f\u000B]"
    );

    // Negated class containing \s shorthand: `[^\s]`
    let negated_space = LinearPattern::parse(r"[^\s]").unwrap();
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            negated_space
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"[^ \t\r\n\f\x0B]"
        );
    }
    assert_eq!(
        negated_space
            .export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        r"[^ \t\r\n\f\u000B]"
    );

    // Multi-branch class with negated \S shorthand.
    let mixed_non_space = LinearPattern::parse(r"[a\S]").unwrap();
    for dialect in [
        Dialect::RustRegex,
        Dialect::Vectorscan,
        Dialect::RE2,
        Dialect::PCRE2,
        Dialect::ClickHouse,
    ] {
        assert_eq!(
            mixed_non_space
                .export(dialect, BoundaryRule::default())
                .unwrap()
                .core_pattern,
            r"(?:[a]|[^ \t\r\n\f\x0B])"
        );
    }
    assert_eq!(
        mixed_non_space
            .export(Dialect::PostgreSQL, BoundaryRule::default())
            .unwrap()
            .core_pattern,
        r"(?:[a]|[^ \t\r\n\f\u000B])"
    );

    // Vertical-tab semantics: \s must NOT match U+0085 (NEL), U+2028 (LS), U+2029 (PS); \S MUST match them.
    let space = LinearPattern::parse(r"\s").unwrap();
    let non_space = LinearPattern::parse(r"\S").unwrap();
    for ch in ["\u{0085}", "\u{2028}", "\u{2029}"] {
        assert!(
            !space.is_anchored_match(ch),
            "\\s must not match Unicode vertical whitespace {ch:?}"
        );
        assert!(
            non_space.is_anchored_match(ch),
            "\\S must match Unicode vertical whitespace {ch:?}"
        );
    }
    assert!(space.is_anchored_match("\x0B"));
    assert!(!non_space.is_anchored_match("\x0B"));
}

#[test]
fn vectorscan_export_lowers_ascii_case_insensitive_groups() {
    let pat = LinearPattern::parse(r"(?i:bearer)\s+[a-z0-9]{4}").unwrap_err();
    assert!(matches!(pat, PatternError::RequiresPcre2Capability { .. }));

    let linear = LinearPattern::parse(r"(?i:bearer)\s{1,2}[a-z0-9]{4}").unwrap();
    let exported = linear
        .export(
            Dialect::Vectorscan,
            BoundaryRule::symmetric(BoundarySpec::WordAscii),
        )
        .unwrap();
    assert_eq!(exported.dialect, Dialect::Vectorscan);
    assert_eq!(
        exported.core_pattern,
        r"(?:[Bb][Ee][Aa][Rr][Ee][Rr])[ \t\r\n\f\x0B]{1,2}[a-z0-9]{4}"
    );
}

#[test]
fn suffix_overlap_classification_contracts() {
    // 1. FixedLength
    let fixed_digits = LinearPattern::parse(r"[0-9]{4}").unwrap();
    assert_eq!(
        fixed_digits.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::FixedLength
    );
    let fixed_ci = LinearPattern::parse(r"(?i:abc)").unwrap();
    assert_eq!(
        fixed_ci.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::FixedLength
    );

    // 2. SafeUniqueStart: disjoint prefix prevents any proper suffix in L(R)
    let prefixed = LinearPattern::parse(r"AB[0-9]{1,4}").unwrap();
    assert_eq!(
        prefixed.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::SafeUniqueStart
    );

    // 3. SafeUniqueStart (OverlapBlockedByLeft)
    let var_digits = LinearPattern::parse(r"[0-9]{1,4}").unwrap();
    assert_eq!(
        var_digits
            .classify_suffix_overlap(&BoundaryRule::new(BoundarySpec::Digit, BoundarySpec::None,)),
        SuffixOverlapClass::SafeUniqueStart
    );
    assert_eq!(
        var_digits.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Nullable variable-length pattern `a?`: empty suffix `""` is in L(R) after `"a"`.
    let nullable_a = LinearPattern::parse(r"a?").unwrap();
    assert_eq!(
        nullable_a.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    assert_eq!(
        nullable_a.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::WordAscii,
            BoundarySpec::None,
        )),
        SuffixOverlapClass::SafeUniqueStart
    );

    // Fixed 16-digit PAN has no proper suffix in L(R) because every match requires 16 digits.
    let fixed_group_pan = LinearPattern::parse(r"[0-9]{4}(?:[- ]?[0-9]{4}){3}").unwrap();
    assert_eq!(
        fixed_group_pan.classify_suffix_overlap(&BoundaryRule::symmetric(BoundarySpec::Digit)),
        SuffixOverlapClass::SafeUniqueStart
    );

    // 4. MayHaveLeftOkOverlap: variable-group PAN with optional separator under left = Digit
    let var_group_pan = LinearPattern::parse(r"[0-9]{4}(?:[- ]?[0-9]{4}){2,3}").unwrap();
    assert_eq!(
        var_group_pan.classify_suffix_overlap(&BoundaryRule::symmetric(BoundarySpec::Digit)),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Phone with optional country code + separator under left = Digit
    let phone =
        LinearPattern::parse(r"(?:\+7|8)?[ -]?[0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{2}[ -]?[0-9]{2}")
            .unwrap();
    assert_eq!(
        phone.classify_suffix_overlap(&BoundaryRule::symmetric(BoundarySpec::Digit)),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
}

#[test]
fn suffix_overlap_non_ascii_and_custom_class_contracts() {
    // `\p{L}` and `\p{N}` match only `char::is_alphanumeric()`, so `WordUnicode` blocks all overlaps.
    let letter_word = LinearPattern::parse(r"\p{L}{2,5}").unwrap();
    assert_eq!(
        letter_word.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::WordUnicode,
            BoundarySpec::None,
        )),
        SuffixOverlapClass::SafeUniqueStart
    );
    let number_word = LinearPattern::parse(r"\p{N}{2,5}").unwrap();
    assert_eq!(
        number_word.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::WordUnicode,
            BoundarySpec::None,
        )),
        SuffixOverlapClass::SafeUniqueStart
    );

    // `\p{Cyrillic}` includes non-alphanumeric symbols like U+0482 (CYRILLIC THOUSANDS SIGN),
    // which are NOT forbidden by `WordUnicode` -> soundness requires `MayHaveLeftOkOverlap`.
    let cyr_word = LinearPattern::parse(r"\p{Cyrillic}{2,5}").unwrap();
    assert!(cyr_word.is_anchored_match("а\u{0482}аа"));
    assert!(cyr_word.is_anchored_match("аа"));
    assert!(!BoundarySpec::WordUnicode.matches_forbidden('\u{0482}'));
    assert_eq!(
        cyr_word.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::WordUnicode,
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    let cyr_class = LinearPattern::parse(r"[\p{Cyrillic}]{2,5}").unwrap();
    assert_eq!(
        cyr_class.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::WordUnicode,
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Non-ASCII non-alphanumeric separator ('—', '€') allowed under left = WordUnicode
    let em_dash = LinearPattern::parse(r"(?:—|€)?[а-я]{2,4}").unwrap();
    assert_eq!(
        em_dash.classify_suffix_overlap(&BoundaryRule::symmetric(BoundarySpec::WordUnicode)),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    let class_with_em_dash = LinearPattern::parse(r"[а-я—]{2,4}").unwrap();
    assert_eq!(
        class_with_em_dash
            .classify_suffix_overlap(&BoundaryRule::symmetric(BoundarySpec::WordUnicode)),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Cyrillic transition is NOT forbidden by WordAscii -> MayHaveLeftOkOverlap
    assert_eq!(
        cyr_word.classify_suffix_overlap(&BoundaryRule::symmetric(BoundarySpec::WordAscii)),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Non-ASCII transition intersection: (?:а|б)[а-я]{1,3} and а[а-я]{1,3}
    let cyr_alt_prefix = LinearPattern::parse(r"(?:а|б)[а-я]{1,3}").unwrap();
    assert_eq!(
        cyr_alt_prefix.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    let cyr_lit_prefix = LinearPattern::parse(r"а[а-я]{1,3}").unwrap();
    assert_eq!(
        cyr_lit_prefix.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Disjoint Unicode properties: \p{N}\p{Cyrillic}{1,3} has no proper suffix in L(R)
    let disjoint_unicode = LinearPattern::parse(r"\p{N}\p{Cyrillic}{1,3}").unwrap();
    assert_eq!(
        disjoint_unicode.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::SafeUniqueStart
    );

    // Intersecting distinct Unicode properties: Cyrillic ∩ Letter != ∅ (both argument orders)
    let cyr_then_letter = LinearPattern::parse(r"\p{Cyrillic}\p{L}{1,3}").unwrap();
    assert_eq!(
        cyr_then_letter.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    let letter_then_cyr = LinearPattern::parse(r"\p{L}\p{Cyrillic}{1,3}").unwrap();
    assert_eq!(
        letter_then_cyr.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Left-hand Literal arm in `transitions_intersect`: `(Literal(ch), other)`
    // Matching case: `p` at `Literal('а')`, `q` at `\p{Cyrillic}` -> intersects.
    let cyr_suffix_lit = LinearPattern::parse(r"\p{Cyrillic}{1,2}а").unwrap();
    assert_eq!(
        cyr_suffix_lit.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    // Disjoint case: `p` at `Literal('а')`, `q` at `\p{N}` -> must NOT fall through to `_ => true`.
    let num_then_cyr_lit = LinearPattern::parse(r"\p{N}а{1,2}").unwrap();
    assert_eq!(
        num_then_cyr_lit.classify_suffix_overlap(&BoundaryRule::default()),
        SuffixOverlapClass::SafeUniqueStart
    );
}

#[test]
fn suffix_overlap_custom_class_and_range_cap_contracts() {
    // CustomClass left boundary blocking non-ASCII literal '—'
    let only_dash_prefix = LinearPattern::parse(r"—?[а-я]{2}").unwrap();
    assert_eq!(
        only_dash_prefix.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::CustomClass(vec!['—']),
            BoundarySpec::None,
        )),
        SuffixOverlapClass::SafeUniqueStart
    );
    assert_eq!(
        only_dash_prefix.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::CustomClass(vec!['€']),
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // CustomClass with non-ASCII Range and negated CharClass.
    let small_cyr_range = LinearPattern::parse(r"[а-в]{2,4}").unwrap();
    assert_eq!(
        small_cyr_range.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::CustomClass(vec!['а', 'б', 'в']),
            BoundarySpec::None,
        )),
        SuffixOverlapClass::SafeUniqueStart
    );
    assert_eq!(
        small_cyr_range.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::CustomClass(vec!['а', 'б']),
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    let negated_non_ascii = LinearPattern::parse(r"[^a-z]{2,4}").unwrap();
    assert_eq!(
        negated_non_ascii.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::CustomClass(vec!['—']),
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );

    // Large non-ASCII Range stays bounded (conservative fallback to MayHaveLeftOkOverlap).
    let large_cjk_range = LinearPattern::parse("[\u{20000}-\u{2A6DF}]{1,100}").unwrap();
    assert_eq!(
        large_cjk_range.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::WordUnicode,
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
    assert_eq!(
        large_cjk_range.classify_suffix_overlap(&BoundaryRule::new(
            BoundarySpec::CustomClass(vec!['а']),
            BoundarySpec::None,
        )),
        SuffixOverlapClass::MayHaveLeftOkOverlap
    );
}

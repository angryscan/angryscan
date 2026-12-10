//! Integration tests for direct `ads_pattern::Expr -> regex_syntax::hir::Hir` translation.

use ads_engine_rust::expr_to_hir;
use ads_pattern::LinearPattern;
use proptest::prelude::*;
use regex_automata::dfa::Automaton;
use regex_automata::hybrid::dfa::{DFA, OverlappingState};
use regex_automata::nfa::thompson::{NFA, WhichCaptures};
use regex_automata::{Anchored, Input, MatchKind};

fn hir_matches_anchored(pattern: &LinearPattern, input: &str) -> bool {
    let hir = expr_to_hir(pattern.expr());
    let nfa = NFA::compiler()
        .configure(NFA::config().utf8(true))
        .build_from_hir(&hir)
        .expect("NFA build from HIR");
    let dfa = DFA::builder()
        .configure(DFA::config().match_kind(MatchKind::All))
        .build_from_nfa(nfa)
        .expect("DFA build");
    let mut cache = dfa.create_cache();
    let inp = Input::new(input).anchored(Anchored::Yes);
    match dfa.try_search_fwd(&mut cache, &inp).expect("fwd search") {
        Some(hm) => hm.offset() == input.len(),
        None => false,
    }
}

fn hir_overlapping_matches(pattern: &LinearPattern, input: &str) -> Vec<(usize, usize)> {
    let hir = expr_to_hir(pattern.expr());
    let fwd_nfa = NFA::compiler()
        .configure(NFA::config().utf8(true))
        .build_from_hir(&hir)
        .expect("fwd NFA");
    let rev_nfa = NFA::compiler()
        .configure(
            NFA::config()
                .utf8(true)
                .reverse(true)
                .which_captures(WhichCaptures::None),
        )
        .build_from_hir(&hir)
        .expect("rev NFA");
    let fwd = DFA::builder()
        .configure(DFA::config().match_kind(MatchKind::All))
        .build_from_nfa(fwd_nfa)
        .expect("fwd DFA");
    let rev = DFA::builder()
        .configure(
            DFA::config()
                .match_kind(MatchKind::All)
                .starts_for_each_pattern(true),
        )
        .build_from_nfa(rev_nfa)
        .expect("rev DFA");

    let mut fwd_cache = fwd.create_cache();
    let mut rev_cache = rev.create_cache();
    let mut fwd_state = OverlappingState::start();
    let fwd_input = Input::new(input);
    let mut spans = Vec::new();

    loop {
        fwd.try_search_overlapping_fwd(&mut fwd_cache, &fwd_input, &mut fwd_state)
            .expect("fwd overlapping");
        let Some(hm) = fwd_state.get_match() else {
            break;
        };
        let end = hm.offset();
        let rev_input = Input::new(&input[..end]).anchored(Anchored::Pattern(hm.pattern()));
        let mut rev_state = OverlappingState::start();
        loop {
            rev.try_search_overlapping_rev(&mut rev_cache, &rev_input, &mut rev_state)
                .expect("rev overlapping");
            let Some(rhm) = rev_state.get_match() else {
                break;
            };
            spans.push((rhm.offset(), end));
        }
    }

    spans.sort_unstable();
    spans.dedup();
    spans
}

#[test]
fn ascii_case_insensitivity_rejects_kelvin_and_non_ascii() {
    let pat = LinearPattern::parse(r"(?i:kelvin|[a-f]{2}|[Z-a]|абв)").expect("valid pattern");
    assert!(hir_matches_anchored(&pat, "KELVIN"));
    assert!(hir_matches_anchored(&pat, "KeLvIn"));
    // Kelvin sign U+212A must NOT match ASCII 'k' under (?i:...)
    assert!(!hir_matches_anchored(&pat, "\u{212A}elvin"));
    // Long s U+017F must NOT match ASCII 's'
    let pat_s = LinearPattern::parse(r"(?i:test)").expect("valid pattern");
    assert!(!hir_matches_anchored(&pat_s, "te\u{017F}t"));
    // Partial ASCII range under (?i:...)
    assert!(hir_matches_anchored(&pat, "Af"));
    assert!(hir_matches_anchored(&pat, "Fa"));
    // Non-ASCII Cyrillic must remain case-sensitive even inside (?i:...)
    assert!(hir_matches_anchored(&pat, "абв"));
    assert!(!hir_matches_anchored(&pat, "АБВ"));
}

#[test]
fn shorthands_and_dot_match_strict_ascii_semantics() {
    let pat_d = LinearPattern::parse(r"\d").expect("digit");
    assert!(hir_matches_anchored(&pat_d, "5"));
    assert!(!hir_matches_anchored(&pat_d, "\u{0665}")); // Arabic-Indic digit 5

    let pat_w = LinearPattern::parse(r"\w").expect("word");
    assert!(hir_matches_anchored(&pat_w, "Z"));
    assert!(hir_matches_anchored(&pat_w, "_"));
    assert!(!hir_matches_anchored(&pat_w, "Д"));

    let pat_s = LinearPattern::parse(r"\s").expect("space");
    assert!(hir_matches_anchored(&pat_s, "\x0B"));
    assert!(hir_matches_anchored(&pat_s, "\x0C"));
    assert!(!hir_matches_anchored(&pat_s, "\u{00A0}")); // NBSP

    let pat_non = LinearPattern::parse(r"\D\W\S").expect("negated shorthands");
    assert!(hir_matches_anchored(&pat_non, "ДД\u{00A0}"));
    assert!(!hir_matches_anchored(&pat_non, "1a "));

    let pat_dot = LinearPattern::parse(r".").expect("dot");
    assert!(hir_matches_anchored(&pat_dot, "Ж"));
    assert!(!hir_matches_anchored(&pat_dot, "\n"));
}

#[test]
fn unicode_properties_match_ads_pattern_across_all_scalars() {
    let specs = [
        (
            r"\p{Cyrillic}",
            LinearPattern::parse(r"\p{Cyrillic}").unwrap(),
        ),
        (
            r"\P{Cyrillic}",
            LinearPattern::parse(r"\P{Cyrillic}").unwrap(),
        ),
        (r"\p{L}", LinearPattern::parse(r"\p{L}").unwrap()),
        (r"\P{L}", LinearPattern::parse(r"\P{L}").unwrap()),
        (r"\p{N}", LinearPattern::parse(r"\p{N}").unwrap()),
        (r"\P{N}", LinearPattern::parse(r"\P{N}").unwrap()),
    ];

    for (label, pat) in &specs {
        let hir = expr_to_hir(pat.expr());
        let nfa = NFA::compiler()
            .configure(NFA::config().utf8(true))
            .build_from_hir(&hir)
            .expect("NFA");
        let dfa = regex_automata::dfa::dense::DFA::builder()
            .configure(regex_automata::dfa::dense::DFA::config().match_kind(MatchKind::All))
            .build_from_nfa(&nfa)
            .expect("dense DFA");

        let mut buf = [0u8; 4];
        for cp in 0u32..=0x10_FFFF {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let s = ch.encode_utf8(&mut buf);
            let expected = pat.is_anchored_match(s);
            let actual = dfa
                .try_search_fwd(&Input::new(s).anchored(Anchored::Yes))
                .expect("search")
                .is_some_and(|hm| hm.offset() == s.len());
            assert_eq!(
                actual, expected,
                "mismatch for {label} on U+{cp:04X} ({ch:?})"
            );
        }
    }
}

#[test]
fn negated_char_class_with_shorthands_and_unicode_matches_linear_pattern() {
    let patterns = [
        r"[^\D]{1,4}",
        r"[^\W]{2,4}",
        r"(?i:[^\da-f]{2})",
        r"[\p{Cyrillic}\d]{2,5}",
        r"[^\n\r\p{N}]{1,3}",
    ];
    let inputs = ["12345", "ab_12", "XYZ\u{212A}xy", "Привет123мир", "a\nb123"];
    for raw in patterns {
        let pat = LinearPattern::parse(raw).expect("valid pattern");
        for inp in inputs {
            let expected: Vec<(usize, usize)> = pat
                .find_overlapping_matches(inp)
                .into_iter()
                .map(|m| (m.start, m.end))
                .collect();
            let actual = hir_overlapping_matches(&pat, inp);
            assert_eq!(actual, expected, "pattern={raw} input={inp:?}");
        }
    }
}

proptest! {
    #[test]
    fn proptest_hir_equivalence_on_overlapping_matches(
        pat_idx in 0usize..6,
        text in "[A-Za-z0-9_ \n\u{0410}-\u{044F}\u{0401}\u{0451}\u{212A}\u{00A0}]{0,40}"
    ) {
        let patterns = [
            r"\d{2,5}",
            r"(?i:[a-f0-9]{2,4})",
            r"(?i:k[a-z]{1,3})",
            r"\p{Cyrillic}{1,4}",
            r"\w{1,3}[^\s\n]?\p{N}{1,2}",
            r"(?:\p{L}{1,2}|[0-9]{2}){1,3}",
        ];
        let pat = LinearPattern::parse(patterns[pat_idx]).unwrap();
        let expected: Vec<(usize, usize)> = pat
            .find_overlapping_matches(&text)
            .into_iter()
            .map(|m| (m.start, m.end))
            .collect();
        let actual = hir_overlapping_matches(&pat, &text);
        prop_assert_eq!(actual, expected);
    }
}

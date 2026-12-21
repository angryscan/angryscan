//! Compile-time Thompson-NFA product-graph suffix-overlap classifier.

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::boundary::{BoundaryRule, BoundarySpec};
use crate::ir::{ClassItem, Shorthand, UnicodeProperty};
use crate::matcher::{CharMatcher, CompiledNfa, NfaState};

const SUFFIX_OVERLAP_PAIR_CAP: usize = 65_536;
const SUFFIX_OVERLAP_WORK_MULTIPLIER: usize = 16;
const RANGE_SCAN_CAP: u32 = 256;

/// Compile-time suffix-overlap classification for a [`crate::LinearPattern`] paired with a [`BoundaryRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SuffixOverlapClass {
    /// `min_match_bytes == max_match_bytes`; start offset is uniquely determined by end offset.
    FixedLength,
    /// Variable-length pattern, but no proper suffix `v` in `L(R)` inside `u·v` in `L(R)`
    /// (`|u| >= 1`) can have a left-boundary-permitted character `last_char(u)`.
    SafeUniqueStart,
    /// A proper suffix overlap with a left-boundary-permitted preceding character may exist,
    /// or product-graph exploration exceeded the state-pair cap.
    MayHaveLeftOkOverlap,
}

impl CompiledNfa {
    pub(crate) fn classify_suffix_overlap(
        &self,
        min_match_bytes: usize,
        max_match_bytes: usize,
        boundary: &BoundaryRule,
    ) -> SuffixOverlapClass {
        self.classify_suffix_overlap_with_cap(
            min_match_bytes,
            max_match_bytes,
            boundary,
            SUFFIX_OVERLAP_PAIR_CAP,
        )
    }

    pub(crate) fn classify_suffix_overlap_with_cap(
        &self,
        min_match_bytes: usize,
        max_match_bytes: usize,
        boundary: &BoundaryRule,
        max_pairs: usize,
    ) -> SuffixOverlapClass {
        if min_match_bytes == max_match_bytes {
            return SuffixOverlapClass::FixedLength;
        }

        let reachable = self.reachable_states();
        let mut search = ProductSearch::new(self.states.len(), max_pairs);

        // Seed product-graph BFS with `(eps_closure(p_after), eps_closure(entry))`
        // for every reachable character transition `t` that allows a left-boundary-permitted char.
        for (state_id, state) in self.states.iter().enumerate() {
            if !reachable[state_id] {
                continue;
            }
            if let NfaState::Step {
                matcher,
                case_insensitive,
                next: p_after,
            } = state
                && transition_allows_valid_left_char(matcher, *case_insensitive, &boundary.left)
                && search.enqueue_product_closures(self, *p_after, self.entry)
            {
                return SuffixOverlapClass::MayHaveLeftOkOverlap;
            }
        }

        // BFS over product states `(p, q)` where both `p` and `q` are `Step` states.
        while let Some((p, q)) = search.queue.pop_front() {
            let (
                NfaState::Step {
                    matcher: m_p,
                    case_insensitive: ci_p,
                    next: p_next,
                },
                NfaState::Step {
                    matcher: m_q,
                    case_insensitive: ci_q,
                    next: q_next,
                },
            ) = (&self.states[p], &self.states[q])
            else {
                continue;
            };

            if !transitions_intersect(m_p, *ci_p, m_q, *ci_q) {
                continue;
            }

            if search.enqueue_product_closures(self, *p_next, *q_next) {
                return SuffixOverlapClass::MayHaveLeftOkOverlap;
            }
        }

        SuffixOverlapClass::SafeUniqueStart
    }

    fn reachable_states(&self) -> Vec<bool> {
        let mut reachable = vec![false; self.states.len()];
        reachable[self.entry] = true;
        // Because the NFA is a reverse-topologically-ordered DAG (all edges point to `< id`),
        // a single descending pass computes exact reachability in O(|V|).
        for id in (0..=self.entry).rev() {
            if !reachable[id] {
                continue;
            }
            match &self.states[id] {
                NfaState::Match => {}
                NfaState::Split(left, right) => {
                    reachable[*left] = true;
                    reachable[*right] = true;
                }
                NfaState::Step { next, .. } => {
                    reachable[*next] = true;
                }
            }
        }
        reachable
    }
}

struct ProductSearch {
    eps_cache: Vec<Option<(bool, Vec<usize>)>>,
    eps_visited: Vec<u32>,
    eps_stamp: u32,
    eps_stack: Vec<usize>,
    expanded_closures: BTreeSet<(usize, usize)>,
    visited: BTreeSet<(usize, usize)>,
    queue: VecDeque<(usize, usize)>,
    work_steps: usize,
    max_pairs: usize,
    max_work: usize,
}

impl ProductSearch {
    fn new(num_states: usize, max_pairs: usize) -> Self {
        Self {
            eps_cache: vec![None; num_states],
            eps_visited: vec![0u32; num_states],
            eps_stamp: 0,
            eps_stack: Vec::with_capacity(32),
            expanded_closures: BTreeSet::new(),
            visited: BTreeSet::new(),
            queue: VecDeque::new(),
            work_steps: 0,
            max_pairs,
            max_work: max_pairs.saturating_mul(SUFFIX_OVERLAP_WORK_MULTIPLIER),
        }
    }

    fn ensure_eps_closure(&mut self, nfa: &CompiledNfa, start_state: usize) {
        if self.eps_cache[start_state].is_some() {
            return;
        }
        self.eps_stamp = self.eps_stamp.wrapping_add(1);
        if self.eps_stamp == 0 {
            self.eps_visited.fill(0);
            self.eps_stamp = 1;
        }
        let current_stamp = self.eps_stamp;
        let mut has_match = false;
        let mut steps = Vec::new();
        self.eps_stack.clear();
        self.eps_stack.push(start_state);

        while let Some(id) = self.eps_stack.pop() {
            if self.eps_visited[id] == current_stamp {
                continue;
            }
            self.eps_visited[id] = current_stamp;
            match &nfa.states[id] {
                NfaState::Match => has_match = true,
                NfaState::Split(left, right) => {
                    self.eps_stack.push(*right);
                    self.eps_stack.push(*left);
                }
                NfaState::Step { .. } => steps.push(id),
            }
        }

        self.eps_cache[start_state] = Some((has_match, steps));
    }

    /// Returns `true` if `eps_closure(p_state) × eps_closure(q_state)` contains `(Match, Match)`
    /// or inserting its pairs exceeds `max_pairs` / `max_work`.
    fn enqueue_product_closures(
        &mut self,
        nfa: &CompiledNfa,
        p_state: usize,
        q_state: usize,
    ) -> bool {
        if !self.expanded_closures.insert((p_state, q_state)) {
            return false;
        }

        self.ensure_eps_closure(nfa, p_state);
        self.ensure_eps_closure(nfa, q_state);

        let (Some((p_has_match, p_steps)), Some((q_has_match, q_steps))) =
            (&self.eps_cache[p_state], &self.eps_cache[q_state])
        else {
            debug_assert!(false, "ensure_eps_closure must populate cache");
            return true;
        };

        if *p_has_match && *q_has_match {
            return true;
        }

        for &p in p_steps {
            for &q in q_steps {
                self.work_steps = self.work_steps.saturating_add(1);
                if self.work_steps > self.max_work {
                    return true;
                }
                if self.visited.insert((p, q)) {
                    if self.visited.len() > self.max_pairs {
                        return true;
                    }
                    self.queue.push_back((p, q));
                }
            }
        }

        false
    }
}

/// Sound check: returns `true` if there may exist a character `ch` (ASCII or non-ASCII)
/// matched by `matcher` such that `!left.matches_forbidden(ch)`.
fn transition_allows_valid_left_char(
    matcher: &CharMatcher,
    case_insensitive: bool,
    left: &BoundarySpec,
) -> bool {
    if (0u8..=127)
        .map(char::from)
        .any(|ch| matcher.matches(ch, case_insensitive) && !left.matches_forbidden(ch))
    {
        return true;
    }

    if !matcher.can_match_non_ascii() {
        return false;
    }

    match left {
        BoundarySpec::None
        | BoundarySpec::Digit
        | BoundarySpec::Alnum
        | BoundarySpec::WordAscii => true,
        BoundarySpec::WordUnicode => {
            matcher_allows_non_ascii_matching(matcher, NonAsciiPolicy::NonAlnum)
        }
        BoundarySpec::CustomClass(forbidden) => {
            matcher_allows_non_ascii_matching(matcher, NonAsciiPolicy::Outside(forbidden))
        }
    }
}

#[derive(Clone, Copy)]
enum NonAsciiPolicy<'a> {
    NonAlnum,
    Outside(&'a [char]),
}

impl NonAsciiPolicy<'_> {
    fn allows_positive_unicode(&self, property: UnicodeProperty) -> bool {
        match self {
            // `is_cyrillic` includes non-alphanumeric symbols/marks (e.g. U+0482, U+0483, U+A673)
            // which are not forbidden by `BoundarySpec::WordUnicode`.
            // `Letter` (`L*`) and `Number` (`N*`) only match `char::is_alphanumeric()`.
            Self::NonAlnum => property == UnicodeProperty::Cyrillic,
            Self::Outside(_) => true,
        }
    }

    fn allows_char(&self, ch: char) -> bool {
        match self {
            Self::NonAlnum => !ch.is_alphanumeric(),
            Self::Outside(forbidden) => !forbidden.contains(&ch),
        }
    }

    fn allows_range(&self, start: u32, end: u32) -> bool {
        if start > end {
            return false;
        }
        match self {
            Self::NonAlnum => {
                if end - start > RANGE_SCAN_CAP {
                    return true;
                }
                (start..=end)
                    .filter_map(char::from_u32)
                    .any(|ch| !ch.is_alphanumeric())
            }
            Self::Outside(forbidden) => {
                if valid_scalar_count(start, end) > forbidden.len() || end - start > RANGE_SCAN_CAP
                {
                    return true;
                }
                (start..=end)
                    .filter_map(char::from_u32)
                    .any(|ch| !forbidden.contains(&ch))
            }
        }
    }
}

fn valid_scalar_count(start: u32, end: u32) -> usize {
    if start > end {
        return 0;
    }
    let total = (end - start) + 1;
    let surr_lo = start.max(0xD800);
    let surr_hi = end.min(0xDFFF);
    let surrogates = if surr_lo <= surr_hi {
        (surr_hi - surr_lo) + 1
    } else {
        0
    };
    (total - surrogates) as usize
}

fn matcher_allows_non_ascii_matching(matcher: &CharMatcher, policy: NonAsciiPolicy<'_>) -> bool {
    match matcher {
        CharMatcher::Dot
        | CharMatcher::Shorthand(Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace) => {
            true
        }
        CharMatcher::Shorthand(Shorthand::Digit | Shorthand::Word | Shorthand::Space) => false,
        CharMatcher::Literal(ch) => !ch.is_ascii() && policy.allows_char(*ch),
        CharMatcher::Unicode { property, negated } => {
            *negated || policy.allows_positive_unicode(*property)
        }
        CharMatcher::CharClass(class) => {
            if class.negated {
                return true;
            }
            class.items.iter().any(|item| match item {
                ClassItem::Char(ch) => !ch.is_ascii() && policy.allows_char(*ch),
                ClassItem::Range(lo, hi) => {
                    let start = (*lo as u32).max(0x80);
                    let end = *hi as u32;
                    policy.allows_range(start, end)
                }
                ClassItem::Shorthand(
                    Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace,
                ) => true,
                ClassItem::Shorthand(Shorthand::Digit | Shorthand::Word | Shorthand::Space) => {
                    false
                }
                ClassItem::Unicode { property, negated } => {
                    *negated || policy.allows_positive_unicode(*property)
                }
            })
        }
    }
}

/// Sound check: returns `true` if there may exist a character `ch` (ASCII or non-ASCII)
/// matched by both `(m1, ci1)` and `(m2, ci2)`.
fn transitions_intersect(m1: &CharMatcher, ci1: bool, m2: &CharMatcher, ci2: bool) -> bool {
    if (0u8..=127)
        .map(char::from)
        .any(|ch| m1.matches(ch, ci1) && m2.matches(ch, ci2))
    {
        return true;
    }

    if !m1.can_match_non_ascii() || !m2.can_match_non_ascii() {
        return false;
    }

    match (m1, m2) {
        (CharMatcher::Literal(ch), other) => !ch.is_ascii() && other.matches(*ch, ci2),
        (other, CharMatcher::Literal(ch)) => !ch.is_ascii() && other.matches(*ch, ci1),
        (
            CharMatcher::Unicode {
                property: p1,
                negated: false,
            },
            CharMatcher::Unicode {
                property: p2,
                negated: false,
            },
        ) => {
            p1 == p2
                || matches!(
                    (p1, p2),
                    (UnicodeProperty::Cyrillic, UnicodeProperty::Letter)
                        | (UnicodeProperty::Letter, UnicodeProperty::Cyrillic)
                )
        }
        // Conservatively treat remaining non-ASCII combinations as potentially intersecting.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::LinearPattern;
    use alloc::string::String;

    #[test]
    fn suffix_overlap_pair_cap_falls_back_conservatively() {
        let pat = LinearPattern::parse(r"AB[0-9]{1,8}").unwrap();
        let boundary = BoundaryRule::default();
        assert_eq!(
            pat.classify_suffix_overlap(&boundary),
            SuffixOverlapClass::SafeUniqueStart
        );
        // With a tiny pair cap (e.g. 2), BFS exceeds budget and must fall back conservatively.
        assert_eq!(
            pat.classify_suffix_overlap_with_cap(&boundary, 2),
            SuffixOverlapClass::MayHaveLeftOkOverlap
        );
    }

    #[test]
    fn high_fan_in_alternations_deduplicate_closure_expansions() {
        // Without `expanded_closures` deduplication, 140-branch alternations sharing
        // a single join target cause ~395M `BTreeSet::insert` calls under the 65_536 pair cap.
        let mut alt = String::from("(?:");
        for i in 0..140 {
            if i > 0 {
                alt.push('|');
            }
            alt.push('a');
        }
        alt.push(')');
        let mut pattern = String::new();
        pattern.push_str(&alt);
        pattern.push_str(&alt);
        pattern.push_str(&alt);
        pattern.push_str("cd?");

        let pat = LinearPattern::parse(&pattern).unwrap();
        assert_eq!(
            pat.classify_suffix_overlap(&BoundaryRule::default()),
            SuffixOverlapClass::SafeUniqueStart
        );
    }

    #[test]
    fn overlapping_optional_chains_respect_work_budget() {
        // Pathological chain of adjacent `a?` where distinct `(p_next, q_next)` pairs have
        // large overlapping epsilon-closures; the work budget guarantees fast conservative fallback.
        let mut chain = String::new();
        for _ in 0..80 {
            chain.push_str("a?");
        }
        let mut pattern = String::from("w");
        pattern.push_str(&chain);
        pattern.push('w');
        pattern.push_str(&chain);
        pattern.push('z');

        let pat = LinearPattern::parse(&pattern).unwrap();
        assert_eq!(
            pat.classify_suffix_overlap(&BoundaryRule::default()),
            SuffixOverlapClass::MayHaveLeftOkOverlap
        );
    }

    #[test]
    fn valid_scalar_count_excludes_surrogates() {
        assert_eq!(valid_scalar_count(0x0430, 0x0432), 3);
        assert_eq!(valid_scalar_count(0xD7FF, 0xE000), 2);
        assert_eq!(valid_scalar_count(0x20000, 0x2A6DF), 42_720);
        assert_eq!(valid_scalar_count(0x0432, 0x0430), 0);
    }
}

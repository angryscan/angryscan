//! Deterministic linear-time Thompson NFA matcher for linear `Pattern IR`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use unicode_general_category::{GeneralCategory, get_general_category};

use crate::error::{PatternError, ScratchBudgetExceeded};
use crate::ir::{CharClass, ClassItem, Expr, LinearPattern, Shorthand, UnicodeProperty};

/// Maximum permitted number of compiled Thompson NFA states for a [`crate::LinearPattern`].
pub const MAX_NFA_STATES: usize = 262_144;

const INLINE_NFA_STATES: usize = 4096;
const INLINE_BITSET_WORDS: usize = INLINE_NFA_STATES / 64;

/// Reusable compact streaming NFA execution buffer for [`LinearPattern`].
///
/// Uses an inline `[u64; 64]` bitset fast-path (zero heap allocations, `<= 1.5 KiB`)
/// for patterns with `<= 4096` NFA states, and bounded dynamic bit vectors for larger
/// NFAs up to [`MAX_NFA_STATES`].
#[derive(Debug, Clone)]
pub struct PatternScratch {
    inline_curr: [u64; INLINE_BITSET_WORDS],
    inline_next: [u64; INLINE_BITSET_WORDS],
    dyn_curr: Vec<u64>,
    dyn_next: Vec<u64>,
    max_bytes: Option<usize>,
}

impl PatternScratch {
    /// Creates an unbounded [`PatternScratch`] with zero heap allocations (`inline` fast-path).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inline_curr: [0; INLINE_BITSET_WORDS],
            inline_next: [0; INLINE_BITSET_WORDS],
            dyn_curr: Vec::new(),
            dyn_next: Vec::new(),
            max_bytes: None,
        }
    }

    /// Creates a [`PatternScratch`] enforcing a strict upper bound on [`Self::total_bytes`].
    #[must_use]
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            inline_curr: [0; INLINE_BITSET_WORDS],
            inline_next: [0; INLINE_BITSET_WORDS],
            dyn_curr: Vec::new(),
            dyn_next: Vec::new(),
            max_bytes: Some(max_bytes),
        }
    }

    /// Returns the configured maximum byte budget, if any.
    #[must_use]
    pub const fn max_bytes(&self) -> Option<usize> {
        self.max_bytes
    }

    /// Returns the heap bytes currently reserved by dynamic bitsets (`0` in inline mode).
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.dyn_curr
            .capacity()
            .saturating_add(self.dyn_next.capacity())
            .saturating_mul(core::mem::size_of::<u64>())
    }

    /// Returns the total byte footprint of this scratch (`size_of::<Self>() + heap_bytes()`).
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        core::mem::size_of::<Self>().saturating_add(self.heap_bytes())
    }

    /// Returns the heap bytes required to execute an NFA with `num_states` states.
    #[must_use]
    pub const fn required_heap_bytes(num_states: usize) -> usize {
        if num_states <= INLINE_NFA_STATES {
            0
        } else {
            num_states
                .div_ceil(64)
                .saturating_mul(2 * core::mem::size_of::<u64>())
        }
    }

    /// Returns the total scratch bytes required to execute an NFA with `num_states` states.
    #[must_use]
    pub const fn required_total_bytes(num_states: usize) -> usize {
        core::mem::size_of::<Self>().saturating_add(Self::required_heap_bytes(num_states))
    }

    /// Ensures this scratch is sized for `pattern` without exceeding `max_bytes`.
    pub fn prepare_for(
        &mut self,
        pattern: &LinearPattern,
        max_bytes: usize,
    ) -> Result<(), ScratchBudgetExceeded> {
        let limit = self
            .max_bytes
            .map_or(max_bytes, |configured| configured.min(max_bytes));
        self.prepare_for_states(pattern.nfa_state_count(), Some(limit))
    }

    fn prepare_for_nfa(&mut self, nfa: &CompiledNfa) -> Result<(), ScratchBudgetExceeded> {
        self.prepare_for_states(nfa.state_count(), self.max_bytes)
    }

    fn prepare_for_states(
        &mut self,
        num_states: usize,
        limit: Option<usize>,
    ) -> Result<(), ScratchBudgetExceeded> {
        let required_bytes = Self::required_total_bytes(num_states);
        if let Some(max_bytes) = limit
            && required_bytes > max_bytes
        {
            return Err(ScratchBudgetExceeded {
                required_bytes,
                max_bytes,
            });
        }

        if num_states <= INLINE_NFA_STATES {
            if let Some(max_bytes) = limit
                && self.total_bytes() > max_bytes
            {
                self.dyn_curr = Vec::new();
                self.dyn_next = Vec::new();
            }
            return Ok(());
        }

        let needed_words = num_states.div_ceil(64);
        let over_budget = limit.is_some_and(|max_bytes| self.total_bytes() > max_bytes);
        if self.dyn_curr.capacity() < needed_words
            || self.dyn_next.capacity() < needed_words
            || over_budget
        {
            self.dyn_curr = Vec::new();
            self.dyn_curr.reserve_exact(needed_words);
            self.dyn_curr.resize(needed_words, 0);

            self.dyn_next = Vec::new();
            self.dyn_next.reserve_exact(needed_words);
            self.dyn_next.resize(needed_words, 0);
        } else {
            self.dyn_curr.resize(needed_words, 0);
            self.dyn_next.resize(needed_words, 0);
        }

        if let Some(max_bytes) = limit {
            let actual = self.total_bytes();
            if actual > max_bytes {
                self.dyn_curr = Vec::new();
                self.dyn_next = Vec::new();
                return Err(ScratchBudgetExceeded {
                    required_bytes: actual,
                    max_bytes,
                });
            }
        }
        Ok(())
    }

    fn active_slices(&mut self, num_states: usize) -> (&mut [u64], &mut [u64]) {
        let num_words = num_states.div_ceil(64).max(1);
        if num_states <= INLINE_NFA_STATES {
            (
                &mut self.inline_curr[..num_words],
                &mut self.inline_next[..num_words],
            )
        } else {
            (
                &mut self.dyn_curr[..num_words],
                &mut self.dyn_next[..num_words],
            )
        }
    }
}

impl Default for PatternScratch {
    fn default() -> Self {
        Self::new()
    }
}

/// Byte range `[start, end)` of a match returned by [`crate::LinearPattern::find_overlapping_matches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MatchSpan {
    /// Inclusive UTF-8 start byte offset.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset.
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CharMatcher {
    Dot,
    Literal(char),
    Shorthand(Shorthand),
    Unicode {
        property: UnicodeProperty,
        negated: bool,
    },
    CharClass(CharClass),
}

impl CharMatcher {
    pub(crate) fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match self {
            Self::Dot => ch != '\n',
            Self::Literal(expected) => matches_literal(*expected, ch, case_insensitive),
            Self::Shorthand(shorthand) => matches_shorthand(*shorthand, ch),
            Self::Unicode { property, negated } => matches_unicode(*property, *negated, ch),
            Self::CharClass(class) => matches_char_class(class, ch, case_insensitive),
        }
    }

    pub(crate) fn can_match_non_ascii(&self) -> bool {
        match self {
            Self::Dot
            | Self::Unicode { .. }
            | Self::Shorthand(Shorthand::NonDigit | Shorthand::NonWord | Shorthand::NonSpace) => {
                true
            }
            Self::Literal(ch) => !ch.is_ascii(),
            Self::Shorthand(Shorthand::Digit | Shorthand::Word | Shorthand::Space) => false,
            Self::CharClass(class) => class.can_match_non_ascii(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NfaState {
    Match,
    Split(usize, usize),
    Step {
        matcher: CharMatcher,
        case_insensitive: bool,
        next: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompiledNfa {
    pub(crate) states: Vec<NfaState>,
    pub(crate) entry: usize,
}

impl CompiledNfa {
    pub(crate) fn compile(expr: &Expr) -> Result<Self, PatternError> {
        let mut builder = NfaBuilder {
            states: vec![NfaState::Match],
        };
        let entry = builder.compile_expr(expr, 0, false)?;
        let nfa = Self {
            states: builder.states,
            entry,
        };
        nfa.verify_topological_invariant()?;
        Ok(nfa)
    }

    pub(crate) fn state_count(&self) -> usize {
        self.states.len()
    }

    fn verify_topological_invariant(&self) -> Result<(), PatternError> {
        if !matches!(self.states.first(), Some(NfaState::Match)) || self.entry >= self.states.len()
        {
            return Err(PatternError::SyntaxError {
                position: 0,
                message: String::from("compiled NFA violates topological invariant"),
            });
        }
        for (id, state) in self.states.iter().enumerate() {
            let valid = match state {
                NfaState::Match => id == 0,
                NfaState::Split(left, right) => *left < id && *right < id,
                NfaState::Step { next, .. } => *next < id,
            };
            if !valid {
                return Err(PatternError::SyntaxError {
                    position: 0,
                    message: String::from("compiled NFA violates topological invariant"),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn is_anchored_match_with_scratch(
        &self,
        input: &str,
        max_match_bytes: usize,
        scratch: &mut PatternScratch,
    ) -> Result<bool, ScratchBudgetExceeded> {
        scratch.prepare_for_nfa(self)?;
        if input.len() > max_match_bytes {
            return Ok(false);
        }
        let (mut curr, mut next) = scratch.active_slices(self.states.len());
        let mut has_match = self.init_entry(curr);
        for ch in input.chars() {
            if !has_active_steps(curr) {
                return Ok(false);
            }
            has_match = self.step_char_bitset(ch, curr, next);
            core::mem::swap(&mut curr, &mut next);
        }
        Ok(has_match)
    }

    pub(crate) fn try_for_each_match_from_with_scratch<E>(
        &self,
        input: &str,
        start: usize,
        scratch: &mut PatternScratch,
        f: impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Result<(), E>, ScratchBudgetExceeded> {
        scratch.prepare_for_nfa(self)?;
        if start > input.len() || !input.is_char_boundary(start) {
            return Ok(Ok(()));
        }
        let (curr, next) = scratch.active_slices(self.states.len());
        Ok(self.try_collect_matches_from_bitset(input, start, curr, next, f))
    }

    pub(crate) fn try_for_each_overlapping_match_with_scratch<E>(
        &self,
        input: &str,
        scratch: &mut PatternScratch,
        mut f: impl FnMut(MatchSpan) -> Result<(), E>,
    ) -> Result<Result<(), E>, ScratchBudgetExceeded> {
        scratch.prepare_for_nfa(self)?;
        let (curr, next) = scratch.active_slices(self.states.len());
        for (start, _) in input.char_indices() {
            if let Err(err) =
                self.try_collect_matches_from_bitset(input, start, curr, next, |end| {
                    f(MatchSpan { start, end })
                })
            {
                return Ok(Err(err));
            }
        }
        let end_pos = input.len();
        if let Err(err) = self.try_collect_matches_from_bitset(input, end_pos, curr, next, |end| {
            f(MatchSpan {
                start: end_pos,
                end,
            })
        }) {
            return Ok(Err(err));
        }
        Ok(Ok(()))
    }

    fn try_collect_matches_from_bitset<'a, E>(
        &self,
        input: &str,
        start: usize,
        mut curr: &'a mut [u64],
        mut next: &'a mut [u64],
        mut f: impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        let has_match = self.init_entry(curr);
        if has_match {
            f(start)?;
        }
        for (rel_idx, ch) in input[start..].char_indices() {
            if !has_active_steps(curr) {
                break;
            }
            let step_match = self.step_char_bitset(ch, curr, next);
            core::mem::swap(&mut curr, &mut next);
            if step_match {
                f(start + rel_idx + ch.len_utf8())?;
            }
        }
        Ok(())
    }

    fn init_entry(&self, curr: &mut [u64]) -> bool {
        curr.fill(0);
        curr[self.entry >> 6] |= 1u64 << (self.entry & 63);
        self.propagate_splits(curr);
        let has_match = (curr[0] & 1) != 0;
        curr[0] &= !1;
        has_match
    }

    fn step_char_bitset(&self, ch: char, curr: &[u64], next_bits: &mut [u64]) -> bool {
        next_bits.fill(0);
        for (word_idx, &word) in curr.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let state_id = (word_idx << 6) + bit;
                if let NfaState::Step {
                    matcher,
                    case_insensitive,
                    next,
                } = &self.states[state_id]
                    && matcher.matches(ch, *case_insensitive)
                {
                    next_bits[*next >> 6] |= 1u64 << (*next & 63);
                }
            }
        }
        self.propagate_splits(next_bits);
        let has_match = (next_bits[0] & 1) != 0;
        next_bits[0] &= !1;
        has_match
    }

    fn propagate_splits(&self, bits: &mut [u64]) {
        for word_idx in (0..bits.len()).rev() {
            let mut pending = bits[word_idx];
            while pending != 0 {
                let bit = 63 - (pending.leading_zeros() as usize);
                pending &= !(1u64 << bit);
                let state_id = (word_idx << 6) + bit;
                if let Some(NfaState::Split(left, right)) = self.states.get(state_id) {
                    bits[word_idx] &= !(1u64 << bit);
                    for target in [*left, *right] {
                        let target_word = target >> 6;
                        let target_mask = 1u64 << (target & 63);
                        bits[target_word] |= target_mask;
                        if target_word == word_idx {
                            pending |= target_mask;
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn is_anchored_match(&self, input: &str) -> bool {
        let mut scratch = NfaScratch::new(self.states.len());
        self.epsilon_closure(self.entry, &mut scratch, true);

        for ch in input.chars() {
            if scratch.curr.is_empty() {
                return false;
            }
            self.step_char(ch, &mut scratch);
        }

        scratch.curr_has_match
    }

    pub(crate) fn find_matches_from(&self, input: &str, start: usize) -> Vec<usize> {
        if start > input.len() || !input.is_char_boundary(start) {
            return Vec::new();
        }
        let mut scratch = NfaScratch::new(self.states.len());
        let mut ends = Vec::new();
        self.collect_matches_from(input, start, &mut scratch, &mut ends);
        ends
    }

    pub(crate) fn find_overlapping_matches(&self, input: &str) -> Vec<MatchSpan> {
        let mut scratch = NfaScratch::new(self.states.len());
        let mut spans = Vec::new();
        let mut ends = Vec::new();

        for (start, _) in input.char_indices() {
            ends.clear();
            self.collect_matches_from(input, start, &mut scratch, &mut ends);
            for &end in &ends {
                spans.push(MatchSpan { start, end });
            }
        }

        // Also check the trailing boundary at `input.len()` for empty-matchable patterns.
        ends.clear();
        self.collect_matches_from(input, input.len(), &mut scratch, &mut ends);
        for &end in &ends {
            spans.push(MatchSpan {
                start: input.len(),
                end,
            });
        }

        spans
    }

    fn collect_matches_from(
        &self,
        input: &str,
        start: usize,
        scratch: &mut NfaScratch,
        out_ends: &mut Vec<usize>,
    ) {
        self.epsilon_closure(self.entry, scratch, true);
        if scratch.curr_has_match {
            out_ends.push(start);
        }

        for (rel_idx, ch) in input[start..].char_indices() {
            if scratch.curr.is_empty() {
                break;
            }
            self.step_char(ch, scratch);
            if scratch.curr_has_match {
                out_ends.push(start + rel_idx + ch.len_utf8());
            }
        }
    }

    fn step_char(&self, ch: char, scratch: &mut NfaScratch) {
        scratch.next.clear();
        scratch.next_has_match = false;
        scratch.stamp = scratch.stamp.wrapping_add(1);
        if scratch.stamp == 0 {
            scratch.visited.fill(0);
            scratch.stamp = 1;
        }

        let curr_len = scratch.curr.len();
        for idx in 0..curr_len {
            let state_id = scratch.curr[idx];
            if let NfaState::Step {
                matcher,
                case_insensitive,
                next,
            } = &self.states[state_id]
                && matcher.matches(ch, *case_insensitive)
            {
                self.add_state(*next, scratch, false);
            }
        }

        core::mem::swap(&mut scratch.curr, &mut scratch.next);
        scratch.curr_has_match = scratch.next_has_match;
    }

    fn epsilon_closure(&self, start_state: usize, scratch: &mut NfaScratch, to_curr: bool) {
        if to_curr {
            scratch.curr.clear();
            scratch.curr_has_match = false;
        } else {
            scratch.next.clear();
            scratch.next_has_match = false;
        }
        scratch.stamp = scratch.stamp.wrapping_add(1);
        if scratch.stamp == 0 {
            scratch.visited.fill(0);
            scratch.stamp = 1;
        }
        self.add_state(start_state, scratch, to_curr);
    }

    fn add_state(&self, start_state: usize, scratch: &mut NfaScratch, to_curr: bool) {
        scratch.stack.clear();
        scratch.stack.push(start_state);

        while let Some(state_id) = scratch.stack.pop() {
            if scratch.visited[state_id] == scratch.stamp {
                continue;
            }
            scratch.visited[state_id] = scratch.stamp;

            match &self.states[state_id] {
                NfaState::Match => {
                    if to_curr {
                        scratch.curr_has_match = true;
                    } else {
                        scratch.next_has_match = true;
                    }
                }
                NfaState::Split(left, right) => {
                    scratch.stack.push(*right);
                    scratch.stack.push(*left);
                }
                NfaState::Step { .. } => {
                    if to_curr {
                        scratch.curr.push(state_id);
                    } else {
                        scratch.next.push(state_id);
                    }
                }
            }
        }
    }
}

struct NfaScratch {
    curr: Vec<usize>,
    next: Vec<usize>,
    visited: Vec<u32>,
    stack: Vec<usize>,
    stamp: u32,
    curr_has_match: bool,
    next_has_match: bool,
}

impl NfaScratch {
    fn new(num_states: usize) -> Self {
        Self {
            curr: Vec::with_capacity(32),
            next: Vec::with_capacity(32),
            visited: vec![0; num_states],
            stack: Vec::with_capacity(32),
            stamp: 0,
            curr_has_match: false,
            next_has_match: false,
        }
    }
}

struct NfaBuilder {
    states: Vec<NfaState>,
}

impl NfaBuilder {
    fn push_state(&mut self, state: NfaState) -> Result<usize, PatternError> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err(PatternError::SyntaxError {
                position: 0,
                message: String::from("compiled NFA exceeds state budget"),
            });
        }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    fn compile_expr(
        &mut self,
        expr: &Expr,
        next: usize,
        case_insensitive: bool,
    ) -> Result<usize, PatternError> {
        match expr {
            Expr::Empty => Ok(next),
            Expr::Literal(ch) => self.push_state(NfaState::Step {
                matcher: CharMatcher::Literal(*ch),
                case_insensitive,
                next,
            }),
            Expr::Dot => self.push_state(NfaState::Step {
                matcher: CharMatcher::Dot,
                case_insensitive,
                next,
            }),
            Expr::Shorthand(shorthand) => self.push_state(NfaState::Step {
                matcher: CharMatcher::Shorthand(*shorthand),
                case_insensitive,
                next,
            }),
            Expr::Unicode { property, negated } => self.push_state(NfaState::Step {
                matcher: CharMatcher::Unicode {
                    property: *property,
                    negated: *negated,
                },
                case_insensitive,
                next,
            }),
            Expr::CharClass(class) => self.push_state(NfaState::Step {
                matcher: CharMatcher::CharClass(class.clone()),
                case_insensitive,
                next,
            }),
            Expr::Concat(items) => {
                let mut cur = next;
                for item in items.iter().rev() {
                    cur = self.compile_expr(item, cur, case_insensitive)?;
                }
                Ok(cur)
            }
            Expr::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let Some(last) = iter.next() else {
                    return Ok(next);
                };
                let mut cur = self.compile_expr(last, next, case_insensitive)?;
                for branch in iter {
                    let branch_entry = self.compile_expr(branch, next, case_insensitive)?;
                    cur = self.push_state(NfaState::Split(branch_entry, cur))?;
                }
                Ok(cur)
            }
            Expr::Group {
                case_insensitive: inner_ci,
                inner,
            } => self.compile_expr(inner, next, case_insensitive || *inner_ci),
            Expr::Repeat { atom, min, max } => {
                if atom.max_bytes() == 0 || *max == 0 {
                    return Ok(next);
                }

                let mut cur = next;
                let optional_count = max.saturating_sub(*min);
                for _ in 0..optional_count {
                    let step_entry = self.compile_expr(atom, cur, case_insensitive)?;
                    cur = self.push_state(NfaState::Split(step_entry, next))?;
                }
                for _ in 0..*min {
                    cur = self.compile_expr(atom, cur, case_insensitive)?;
                }
                Ok(cur)
            }
        }
    }
}

fn matches_literal(expected: char, actual: char, case_insensitive: bool) -> bool {
    if case_insensitive && expected.is_ascii_alphabetic() {
        expected.eq_ignore_ascii_case(&actual)
    } else {
        expected == actual
    }
}

pub(crate) fn matches_shorthand(shorthand: Shorthand, ch: char) -> bool {
    match shorthand {
        Shorthand::Digit => ch.is_ascii_digit(),
        Shorthand::NonDigit => !ch.is_ascii_digit(),
        Shorthand::Word => ch.is_ascii_alphanumeric() || ch == '_',
        Shorthand::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
        Shorthand::Space => matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0C' | '\x0B'),
        Shorthand::NonSpace => !matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0C' | '\x0B'),
    }
}

fn matches_unicode(property: UnicodeProperty, negated: bool, ch: char) -> bool {
    let matched = match property {
        UnicodeProperty::Cyrillic => is_cyrillic(ch),
        UnicodeProperty::Letter => matches!(
            get_general_category(ch),
            GeneralCategory::UppercaseLetter
                | GeneralCategory::LowercaseLetter
                | GeneralCategory::TitlecaseLetter
                | GeneralCategory::ModifierLetter
                | GeneralCategory::OtherLetter
        ),
        UnicodeProperty::Number => matches!(
            get_general_category(ch),
            GeneralCategory::DecimalNumber
                | GeneralCategory::LetterNumber
                | GeneralCategory::OtherNumber
        ),
    };
    if negated { !matched } else { matched }
}

fn is_cyrillic(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0400..=0x0484
            | 0x0487..=0x052F
            | 0x1C80..=0x1C8A
            | 0x1D2B
            | 0x1D78
            | 0x2DE0..=0x2DFF
            | 0xA640..=0xA69F
            | 0xFE2E..=0xFE2F
            | 0x1E030..=0x1E06D
            | 0x1E08F
    )
}

pub(crate) fn matches_char_class(class: &CharClass, ch: char, case_insensitive: bool) -> bool {
    let matched = class
        .items
        .iter()
        .any(|item| matches_class_item(item, ch, case_insensitive));
    if class.negated { !matched } else { matched }
}

fn matches_class_item(item: &ClassItem, ch: char, case_insensitive: bool) -> bool {
    match item {
        ClassItem::Char(expected) => matches_literal(*expected, ch, case_insensitive),
        ClassItem::Range(start, end) => {
            if ch >= *start && ch <= *end {
                return true;
            }
            if case_insensitive && ch.is_ascii_alphabetic() {
                let flipped = if ch.is_ascii_lowercase() {
                    ch.to_ascii_uppercase()
                } else {
                    ch.to_ascii_lowercase()
                };
                return flipped >= *start && flipped <= *end;
            }
            false
        }
        ClassItem::Shorthand(shorthand) => matches_shorthand(*shorthand, ch),
        ClassItem::Unicode { property, negated } => matches_unicode(*property, *negated, ch),
    }
}

fn has_active_steps(curr: &[u64]) -> bool {
    curr.iter().any(|&w| w != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfa_builder_satisfies_topological_invariant() {
        let patterns = [
            r"\d{4}[ -]?\d{4}",
            r"(?:a?|b?){50}",
            r"(?:ab|cd|ef){1,4}",
            r"(?i:token)_\p{Cyrillic}{2}",
            r"a{0}b",
        ];
        for raw in patterns {
            let pat = LinearPattern::parse(raw).unwrap();
            let nfa = CompiledNfa::compile(pat.expr()).unwrap();
            assert!(matches!(nfa.states[0], NfaState::Match));
            assert!(nfa.entry < nfa.states.len());
            for (id, state) in nfa.states.iter().enumerate() {
                match state {
                    NfaState::Match => assert_eq!(id, 0),
                    NfaState::Split(l, r) => {
                        assert!(*l < id && *r < id, "Split({l}, {r}) at id {id}");
                    }
                    NfaState::Step { next, .. } => {
                        assert!(*next < id, "Step(next={next}) at id {id}");
                    }
                }
            }
        }
    }
}

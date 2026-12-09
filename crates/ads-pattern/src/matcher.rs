//! Deterministic linear-time Thompson NFA matcher for linear `Pattern IR`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use unicode_general_category::{GeneralCategory, get_general_category};

use crate::error::PatternError;
use crate::ir::{CharClass, ClassItem, Expr, Shorthand, UnicodeProperty};

const MAX_NFA_STATES: usize = 262_144;

/// Byte range `[start, end)` of a match returned by [`crate::LinearPattern::find_overlapping_matches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MatchSpan {
    /// Inclusive UTF-8 start byte offset.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset.
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CharMatcher {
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
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match self {
            Self::Dot => ch != '\n',
            Self::Literal(expected) => matches_literal(*expected, ch, case_insensitive),
            Self::Shorthand(shorthand) => matches_shorthand(*shorthand, ch),
            Self::Unicode { property, negated } => matches_unicode(*property, *negated, ch),
            Self::CharClass(class) => matches_char_class(class, ch, case_insensitive),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NfaState {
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
    states: Vec<NfaState>,
    entry: usize,
}

impl CompiledNfa {
    pub(crate) fn compile(expr: &Expr) -> Result<Self, PatternError> {
        let mut builder = NfaBuilder {
            states: vec![NfaState::Match],
        };
        let entry = builder.compile_expr(expr, 0, false)?;
        Ok(Self {
            states: builder.states,
            entry,
        })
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

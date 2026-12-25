//! Calibrated log-likelihood-ratio (LLR) evidence scoring and per-rule tiered context scorer.

use std::collections::{BTreeMap, BTreeSet};

use ads_pack::{ResolvedDetector, ScoringConfig};
use aho_corasick::automaton::{Automaton, Candidate, Prefilter};
use aho_corasick::nfa::noncontiguous;
use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind, Span, packed};

use crate::contracts::ScanProfile;
use crate::text::{
    align_utf8_left, align_utf8_right, fold_lowercase_into, fold_lowercase_str,
    has_left_word_unicode_boundary, has_right_word_unicode_boundary,
};

const INLINE_KW_WORDS: usize = 2;
const SMALL_RULE_MAX_KEYWORDS: usize = 4;

/// Numerically stable logistic sigmoid `1.0 / (1.0 + (-x).exp())` in `0.0..=1.0`.
#[must_use]
pub fn sigmoid(x: f64) -> f64 {
    if x.is_nan() {
        return 0.0;
    }
    if x > 500.0 {
        1.0
    } else if x < -500.0 {
        0.0
    } else {
        1.0 / (1.0 + (-x).exp())
    }
}

/// Converts a confidence score in `0.0..=1.0` to basis points `0..=10_000`.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn confidence_to_bp(confidence: f64) -> u16 {
    if confidence.is_nan() {
        return 0;
    }
    let scaled = (confidence.clamp(0.0, 1.0) * 10_000.0).round();
    (scaled as u16).min(10_000)
}

/// Returns the active reporting probability threshold for `profile` without recompiling the plan.
#[must_use]
pub const fn active_threshold(scoring: &ScoringConfig, profile: ScanProfile) -> f64 {
    match profile {
        ScanProfile::Balanced => scoring.report_threshold,
        ScanProfile::HighRecall => match scoring.high_recall_threshold {
            Some(hr) => hr,
            None => scoring.report_threshold,
        },
    }
}

/// Splits a column/field name on `[_.\-\s/]+` and `camelCase` boundaries into unique lowercase tokens.
pub(crate) fn tokenize_field_name(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for segment in name.split(|c: char| matches!(c, '_' | '.' | '-' | '/') || c.is_whitespace()) {
        if segment.is_empty() {
            continue;
        }
        let mut chars = segment.char_indices().peekable();
        let mut start = 0usize;
        let mut prev_ch: Option<char> = None;

        while let Some((idx, ch)) = chars.next() {
            if let Some(prev) = prev_ch {
                let next_is_lower = chars.peek().is_some_and(|&(_, nc)| nc.is_lowercase());
                let split_here = ((prev.is_lowercase() || prev.is_numeric()) && ch.is_uppercase())
                    || (prev.is_uppercase() && ch.is_uppercase() && next_is_lower);
                if split_here && idx > start {
                    push_unique_token(&mut tokens, &segment[start..idx]);
                    start = idx;
                }
            }
            prev_ch = Some(ch);
        }

        if start < segment.len() {
            push_unique_token(&mut tokens, &segment[start..]);
        }
    }
    tokens
}

fn push_unique_token(tokens: &mut Vec<String>, raw: &str) {
    if raw.is_empty() {
        return;
    }
    let folded = fold_lowercase_str(raw);
    if !tokens.iter().any(|t| t == &folded) {
        tokens.push(folded);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NormalizedFieldName {
    folded: String,
    tokens: Vec<String>,
}

impl NormalizedFieldName {
    #[must_use]
    pub(crate) fn new(name: &str, with_tokens: bool) -> Self {
        Self {
            folded: fold_lowercase_str(name),
            tokens: if with_tokens {
                tokenize_field_name(name)
            } else {
                Vec::new()
            },
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CompiledFieldScoring {
    field_weights: BTreeMap<String, f64>,
    field_token_weights: BTreeMap<String, f64>,
}

impl CompiledFieldScoring {
    #[must_use]
    pub(crate) fn from_scoring(scoring: &ScoringConfig) -> Self {
        let mut field_weights = BTreeMap::new();
        for (key, &weight) in &scoring.field_weights {
            let entry = field_weights.entry(fold_lowercase_str(key)).or_insert(0.0);
            *entry += weight;
        }
        let mut field_token_weights = BTreeMap::new();
        for (key, &weight) in &scoring.field_token_weights {
            field_token_weights
                .entry(fold_lowercase_str(key))
                .or_insert(weight);
        }
        Self {
            field_weights,
            field_token_weights,
        }
    }

    #[must_use]
    pub(crate) fn has_token_weights(&self) -> bool {
        !self.field_token_weights.is_empty()
    }

    #[must_use]
    pub(crate) fn score(&self, field: Option<&NormalizedFieldName>) -> f64 {
        let Some(field) = field else {
            return 0.0;
        };
        if let Some(&exact) = self.field_weights.get(&field.folded) {
            return exact;
        }
        if self.field_token_weights.is_empty() {
            return 0.0;
        }
        let mut token_sum = 0.0;
        for tok in &field.tokens {
            if let Some(&weight) = self.field_token_weights.get(tok) {
                token_sum += weight;
            }
        }
        token_sum
    }
}

/// Computes the field/column LLR contribution:
/// - If normalized lowercase `field_name` matches a key in `scoring.field_weights`, uses ONLY
///   `field_weights` (without double-summing `field_token_weights`).
/// - Otherwise splits `field_name` on `[_.\-\s/]+` and `camelCase` into unique lowercase tokens
///   and sums matching entries in `scoring.field_token_weights` (at most once per unique token).
#[must_use]
pub fn compute_field_llr(scoring: &ScoringConfig, field_name: Option<&str>) -> f64 {
    let Some(name) = field_name else {
        return 0.0;
    };
    let folded_name = fold_lowercase_str(name);

    let mut exact_sum = 0.0;
    let mut matched_exact = false;
    for (key, &weight) in &scoring.field_weights {
        if fold_lowercase_str(key) == folded_name {
            exact_sum += weight;
            matched_exact = true;
        }
    }
    if matched_exact {
        return exact_sum;
    }

    if scoring.field_token_weights.is_empty() {
        return 0.0;
    }

    let tokens = tokenize_field_name(name);
    let mut token_sum = 0.0;
    for tok in &tokens {
        if let Some(&weight) = scoring
            .field_token_weights
            .iter()
            .find_map(|(k, w)| (fold_lowercase_str(k) == *tok).then_some(w))
        {
            token_sum += weight;
        }
    }
    token_sum
}

/// Computes the `full_cell_llr` bonus for `scan_record` when `[start, end)` covers the entire
/// whitespace-trimmed non-empty cell value.
#[must_use]
pub(crate) fn compute_full_cell_llr(
    scoring: &ScoringConfig,
    cell_value: &str,
    start: usize,
    end: usize,
) -> f64 {
    if scoring.full_cell_llr == 0.0 {
        return 0.0;
    }
    let trimmed = cell_value.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    let trim_start = cell_value.len() - cell_value.trim_start().len();
    let trim_end = trim_start + trimmed.len();
    if start == trim_start && end == trim_end {
        scoring.full_cell_llr
    } else {
        0.0
    }
}

/// Computes the summed LLR weight of context keywords appearing in the UTF-8-aligned
/// window `[start.saturating_sub(left_ctx), (end + right_ctx).min(text.len()))`.
///
/// Uses Unicode/Cyrillic case-folding, enforces left `WordUnicode` boundary for all keywords
/// and right `WordUnicode` boundary for short keywords (`<= 3` chars), counting each unique
/// folded keyword at most once per candidate.
#[must_use]
pub fn compute_context_llr(scoring: &ScoringConfig, text: &str, start: usize, end: usize) -> f64 {
    compute_context_llr_with_bounds(scoring, text, start, end, true, true)
}

#[must_use]
pub(crate) fn compute_context_llr_with_bounds(
    scoring: &ScoringConfig,
    text: &str,
    start: usize,
    end: usize,
    at_start: bool,
    at_end: bool,
) -> f64 {
    if scoring.context_weights.is_empty() || start > end || end > text.len() {
        return 0.0;
    }

    let ctx_slice = ContextScorer::context_slice(scoring, text, start, end, at_start, at_end);

    let mut folded_buf = Vec::with_capacity(ctx_slice.text.len());
    fold_lowercase_into(ctx_slice.text, &mut folded_buf);
    let Ok(folded_ctx) = std::str::from_utf8(&folded_buf) else {
        return 0.0;
    };

    let mut seen_folded: Vec<String> = Vec::new();
    let mut sum = 0.0;

    for (keyword, &weight) in &scoring.context_weights {
        if keyword.is_empty() {
            continue;
        }
        let folded_kw = fold_lowercase_str(keyword);
        if folded_kw.is_empty() || seen_folded.iter().any(|s| s == &folded_kw) {
            continue;
        }
        seen_folded.push(folded_kw.clone());

        let req_right = keyword.chars().count() <= 3;
        if contains_bounded_keyword(
            folded_ctx,
            &folded_kw,
            req_right,
            ctx_slice.left_edge_is_boundary,
            ctx_slice.right_edge_is_boundary,
        ) {
            sum += weight;
        }
    }

    sum
}

fn contains_bounded_keyword(
    folded_ctx: &str,
    folded_kw: &str,
    req_right: bool,
    left_edge_is_boundary: bool,
    right_edge_is_boundary: bool,
) -> bool {
    let kw_len = folded_kw.len();
    if folded_ctx.len() < kw_len {
        return false;
    }
    let mut search_from = 0usize;
    while let Some(rel) = folded_ctx[search_from..].find(folded_kw) {
        let m_start = search_from + rel;
        let m_end = m_start + kw_len;
        if has_left_word_unicode_boundary(folded_ctx, m_start, left_edge_is_boundary)
            && (!req_right
                || has_right_word_unicode_boundary(folded_ctx, m_end, right_edge_is_boundary))
        {
            return true;
        }
        let Some(next_ch) = folded_ctx[m_start..].chars().next() else {
            break;
        };
        search_from = m_start + next_ch.len_utf8();
    }
    false
}

/// Computes calibrated candidate confidence:
/// `sigmoid(prior + pattern_llr + field_llr + context_llr + external_llr)`.
#[must_use]
pub fn score_candidate(
    scoring: &ScoringConfig,
    text: &str,
    start: usize,
    end: usize,
    field_name: Option<&str>,
    external_llr: f64,
) -> f64 {
    let field_llr = compute_field_llr(scoring, field_name);
    let context_llr = compute_context_llr(scoring, text, start, end);
    let ext = if external_llr.is_finite() {
        external_llr
    } else {
        0.0
    };
    let logit = scoring.prior + scoring.pattern_llr + field_llr + context_llr + ext;
    sigmoid(logit)
}

#[derive(Debug)]
struct RawRuleKeyword {
    folded: Box<[u8]>,
    weight: f64,
    req_right: bool,
}

#[derive(Debug)]
struct SmallKeyword {
    finder: Prefilter,
    folded: Box<[u8]>,
    weight: f64,
    req_right: bool,
}

#[derive(Debug)]
struct PackedDispatch {
    self_and_prefixes: Box<[u16]>,
    strict_extensions: Box<[u16]>,
}

#[derive(Debug)]
struct PackedRuleMatcher {
    searcher: packed::Searcher,
    folded: Box<[Box<[u8]>]>,
    weights: Box<[f64]>,
    req_right: Box<[bool]>,
    dispatches: Box<[PackedDispatch]>,
}

#[derive(Debug)]
struct AutomatonRuleMatcher {
    ac: AhoCorasick,
    weights: Box<[f64]>,
    req_right: Box<[bool]>,
}

#[derive(Debug)]
enum RuleContextMatcher {
    Empty,
    Small(Box<[SmallKeyword]>),
    Packed(PackedRuleMatcher),
    Automaton(AutomatonRuleMatcher),
}

/// Per-rule compiled context keyword scorer shared by `DetectionPlan` workers.
///
/// Uses four memory-compact tiers per rule with zero cross-rule false transitions:
/// - `0` keywords: `O(1)` `0.0` immediate return;
/// - `1..=4` keywords: SIMD `Prefilter` (`memchr::memmem::Finder`) per keyword in canonical order;
/// - `5..=64` keywords (when eligible): SIMD `aho_corasick::packed::Searcher` (Teddy) with
///   prefix/extension dispatch and stack `[u64; 2]` deduplication;
/// - `> 64` keywords (or packed fallback): compact byte-class `ContiguousNFA` `AhoCorasick` with
///   `MatchKind::Standard` overlapping iteration and canonical `kw_id` IEEE-754 summation.
#[derive(Debug)]
pub(crate) struct ContextScorer {
    rules: Box<[RuleContextMatcher]>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ContextSlice<'a> {
    pub(crate) text: &'a str,
    pub(crate) left_edge_is_boundary: bool,
    pub(crate) right_edge_is_boundary: bool,
}

impl ContextScorer {
    pub(crate) fn build(detectors: &[ResolvedDetector]) -> Result<Self, String> {
        Self::from_scorings(detectors.iter().map(|resolved| &resolved.detector.scoring))
    }

    pub(crate) fn from_scorings<'a>(
        scorings: impl IntoIterator<Item = &'a ScoringConfig>,
    ) -> Result<Self, String> {
        let iter = scorings.into_iter();
        let (lower, _) = iter.size_hint();
        let mut rules = Vec::with_capacity(lower);
        for scoring in iter {
            rules.push(RuleContextMatcher::build(scoring)?);
        }
        Ok(Self {
            rules: rules.into_boxed_slice(),
        })
    }

    pub(crate) fn context_slice<'a>(
        scoring: &ScoringConfig,
        text: &'a str,
        start: usize,
        end: usize,
        at_start: bool,
        at_end: bool,
    ) -> ContextSlice<'a> {
        let ctx_start = align_utf8_left(text, start.saturating_sub(scoring.left_ctx));
        let ctx_end = align_utf8_right(text, end.saturating_add(scoring.right_ctx).min(text.len()));
        ContextSlice {
            text: &text[ctx_start..ctx_end],
            left_edge_is_boundary: has_left_word_unicode_boundary(text, ctx_start, at_start),
            right_edge_is_boundary: has_right_word_unicode_boundary(text, ctx_end, at_end),
        }
    }

    pub(crate) fn score_folded_window(
        &self,
        rule_idx: usize,
        folded_ctx: &str,
        left_edge_is_boundary: bool,
        right_edge_is_boundary: bool,
    ) -> f64 {
        let Some(matcher) = self.rules.get(rule_idx) else {
            return 0.0;
        };
        matcher.score(folded_ctx, left_edge_is_boundary, right_edge_is_boundary)
    }

    #[cfg(test)]
    fn estimated_heap_bytes(&self) -> usize {
        use std::mem::{size_of, size_of_val};

        let mut total = size_of_val(&*self.rules);
        for rule in &self.rules {
            match rule {
                RuleContextMatcher::Empty => {}
                RuleContextMatcher::Small(kws) => {
                    total += size_of_val(&**kws);
                    for kw in kws {
                        // Box<[u8]> + cloned Finder needle/struct inside Arc<Memmem>
                        total += kw.folded.len() * 2 + 64;
                    }
                }
                RuleContextMatcher::Packed(p) => {
                    total += p.searcher.memory_usage()
                        + size_of_val(&*p.folded)
                        + size_of_val(&*p.weights)
                        + size_of_val(&*p.req_right)
                        + size_of_val(&*p.dispatches);
                    for f in &p.folded {
                        total += f.len();
                    }
                    for d in &p.dispatches {
                        total += d.self_and_prefixes.len() * size_of::<u16>()
                            + d.strict_extensions.len() * size_of::<u16>();
                    }
                }
                RuleContextMatcher::Automaton(a) => {
                    total +=
                        a.ac.memory_usage() + size_of_val(&*a.weights) + size_of_val(&*a.req_right);
                }
            }
        }
        total
    }
}

impl RuleContextMatcher {
    fn build(scoring: &ScoringConfig) -> Result<Self, String> {
        if scoring.context_weights.is_empty() {
            return Ok(Self::Empty);
        }

        let mut seen_for_rule = BTreeSet::new();
        let mut raw_keywords = Vec::with_capacity(scoring.context_weights.len());
        for (keyword, &weight) in &scoring.context_weights {
            if keyword.is_empty() {
                continue;
            }
            let folded_kw = fold_lowercase_str(keyword);
            if folded_kw.is_empty() || !seen_for_rule.insert(folded_kw.clone()) {
                continue;
            }
            let req_right = keyword.chars().count() <= 3;
            raw_keywords.push(RawRuleKeyword {
                folded: folded_kw.into_bytes().into_boxed_slice(),
                weight,
                req_right,
            });
        }

        if raw_keywords.is_empty() {
            return Ok(Self::Empty);
        }

        if raw_keywords.len() <= SMALL_RULE_MAX_KEYWORDS
            && let Some(small) = Self::try_build_small(&raw_keywords)
        {
            return Ok(Self::Small(small));
        }

        if raw_keywords.len() <= INLINE_KW_WORDS * 64
            && let Some(packed_matcher) = Self::try_build_packed(&raw_keywords)
        {
            return Ok(Self::Packed(packed_matcher));
        }

        Self::build_automaton(raw_keywords).map(Self::Automaton)
    }

    fn try_build_small(raw_keywords: &[RawRuleKeyword]) -> Option<Box<[SmallKeyword]>> {
        let mut small = Vec::with_capacity(raw_keywords.len());
        for kw in raw_keywords {
            let nfa = noncontiguous::NFA::new([&*kw.folded]).ok()?;
            let finder = nfa.prefilter()?.clone();
            small.push(SmallKeyword {
                finder,
                folded: kw.folded.clone(),
                weight: kw.weight,
                req_right: kw.req_right,
            });
        }
        Some(small.into_boxed_slice())
    }

    fn try_build_packed(raw_keywords: &[RawRuleKeyword]) -> Option<PackedRuleMatcher> {
        let mut cfg = packed::Config::new();
        cfg.match_kind(packed::MatchKind::LeftmostLongest);
        let mut builder = cfg.builder();
        for kw in raw_keywords {
            builder.add(&*kw.folded);
        }
        let searcher = builder.build()?;

        let count = raw_keywords.len();
        let mut dispatches = Vec::with_capacity(count);
        for i in 0..count {
            let mut self_and_prefixes = Vec::new();
            let mut strict_extensions = Vec::new();
            for j in 0..count {
                let j_u16 = u16::try_from(j).ok()?;
                if raw_keywords[i].folded.starts_with(&raw_keywords[j].folded) {
                    self_and_prefixes.push(j_u16);
                } else if raw_keywords[j].folded.starts_with(&raw_keywords[i].folded) {
                    strict_extensions.push(j_u16);
                }
            }
            dispatches.push(PackedDispatch {
                self_and_prefixes: self_and_prefixes.into_boxed_slice(),
                strict_extensions: strict_extensions.into_boxed_slice(),
            });
        }

        let folded = raw_keywords
            .iter()
            .map(|k| k.folded.clone())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let weights = raw_keywords
            .iter()
            .map(|k| k.weight)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let req_right = raw_keywords
            .iter()
            .map(|k| k.req_right)
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Some(PackedRuleMatcher {
            searcher,
            folded,
            weights,
            req_right,
            dispatches: dispatches.into_boxed_slice(),
        })
    }

    fn build_automaton(raw_keywords: Vec<RawRuleKeyword>) -> Result<AutomatonRuleMatcher, String> {
        let patterns: Vec<&[u8]> = raw_keywords.iter().map(|k| &*k.folded).collect();
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .byte_classes(true)
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(&patterns)
            .or_else(|_| {
                AhoCorasick::builder()
                    .match_kind(MatchKind::Standard)
                    .byte_classes(true)
                    .build(&patterns)
            })
            .map_err(|e| format!("context AhoCorasick build error: {e}"))?;

        let mut weights = Vec::with_capacity(raw_keywords.len());
        let mut req_right = Vec::with_capacity(raw_keywords.len());
        for kw in raw_keywords {
            weights.push(kw.weight);
            req_right.push(kw.req_right);
        }

        Ok(AutomatonRuleMatcher {
            ac,
            weights: weights.into_boxed_slice(),
            req_right: req_right.into_boxed_slice(),
        })
    }

    #[inline]
    fn score(
        &self,
        folded_ctx: &str,
        left_edge_is_boundary: bool,
        right_edge_is_boundary: bool,
    ) -> f64 {
        if folded_ctx.is_empty() {
            return 0.0;
        }
        match self {
            Self::Empty => 0.0,
            Self::Small(keywords) => score_small_keywords(
                keywords,
                folded_ctx,
                left_edge_is_boundary,
                right_edge_is_boundary,
            ),
            Self::Packed(packed_matcher) => {
                packed_matcher.score(folded_ctx, left_edge_is_boundary, right_edge_is_boundary)
            }
            Self::Automaton(automaton_matcher) => {
                automaton_matcher.score(folded_ctx, left_edge_is_boundary, right_edge_is_boundary)
            }
        }
    }
}

fn score_small_keywords(
    keywords: &[SmallKeyword],
    folded_ctx: &str,
    left_edge_is_boundary: bool,
    right_edge_is_boundary: bool,
) -> f64 {
    let mut sum = 0.0;
    for kw in keywords {
        if contains_keyword_simd(
            &kw.finder,
            &kw.folded,
            kw.req_right,
            folded_ctx,
            left_edge_is_boundary,
            right_edge_is_boundary,
        ) {
            sum += kw.weight;
        }
    }
    sum
}

fn contains_keyword_simd(
    finder: &Prefilter,
    folded_kw: &[u8],
    req_right: bool,
    folded_ctx: &str,
    left_edge_is_boundary: bool,
    right_edge_is_boundary: bool,
) -> bool {
    let bytes = folded_ctx.as_bytes();
    let kw_len = folded_kw.len();
    if bytes.len() < kw_len {
        return false;
    }
    let mut cursor = 0usize;
    while cursor + kw_len <= bytes.len() {
        let m_start = match finder.find_in(bytes, Span::from(cursor..bytes.len())) {
            Candidate::None => return false,
            Candidate::Match(mat) => mat.start(),
            Candidate::PossibleStartOfMatch(pos) => {
                if !bytes[pos..].starts_with(folded_kw) {
                    cursor = pos + 1;
                    continue;
                }
                pos
            }
        };
        let m_end = m_start + kw_len;
        if has_left_word_unicode_boundary(folded_ctx, m_start, left_edge_is_boundary)
            && (!req_right
                || has_right_word_unicode_boundary(folded_ctx, m_end, right_edge_is_boundary))
        {
            return true;
        }
        cursor = m_start + 1;
    }
    false
}

impl PackedRuleMatcher {
    fn score(
        &self,
        folded_ctx: &str,
        left_edge_is_boundary: bool,
        right_edge_is_boundary: bool,
    ) -> f64 {
        let bytes = folded_ctx.as_bytes();
        let mut seen = [0u64; INLINE_KW_WORDS];
        let mut remaining = self.weights.len();
        let mut cursor = 0usize;

        while cursor < bytes.len() {
            let Some(mat) = self
                .searcher
                .find_in(bytes, Span::from(cursor..bytes.len()))
            else {
                break;
            };
            let mstart = mat.start();
            if has_left_word_unicode_boundary(folded_ctx, mstart, left_edge_is_boundary) {
                let pat_idx = mat.pattern().as_usize();
                let dispatch = &self.dispatches[pat_idx];
                for &kw_idx in &dispatch.self_and_prefixes {
                    let id = usize::from(kw_idx);
                    if try_mark_right_bounded(
                        id,
                        self.folded[id].len(),
                        self.req_right[id],
                        mstart,
                        folded_ctx,
                        right_edge_is_boundary,
                        &mut seen,
                    ) {
                        remaining -= 1;
                    }
                }
                for &ext_idx in &dispatch.strict_extensions {
                    let id = usize::from(ext_idx);
                    let ext_bytes = &self.folded[id];
                    if bytes[mstart..].starts_with(ext_bytes)
                        && try_mark_right_bounded(
                            id,
                            ext_bytes.len(),
                            self.req_right[id],
                            mstart,
                            folded_ctx,
                            right_edge_is_boundary,
                            &mut seen,
                        )
                    {
                        remaining -= 1;
                    }
                }
                if remaining == 0 {
                    break;
                }
            }
            cursor = mstart + 1;
        }

        sum_seen_weights(&seen, &self.weights)
    }
}

impl AutomatonRuleMatcher {
    fn score(
        &self,
        folded_ctx: &str,
        left_edge_is_boundary: bool,
        right_edge_is_boundary: bool,
    ) -> f64 {
        let kw_count = self.weights.len();
        let mut inline_seen = [0u64; INLINE_KW_WORDS];
        let mut heap_seen = if kw_count > INLINE_KW_WORDS * 64 {
            vec![0u64; kw_count.div_ceil(64)]
        } else {
            Vec::new()
        };
        let seen_words: &mut [u64] = if heap_seen.is_empty() {
            &mut inline_seen
        } else {
            &mut heap_seen
        };

        let mut remaining = kw_count;
        for mat in self.ac.find_overlapping_iter(folded_ctx.as_bytes()) {
            let kw_id = mat.pattern().as_usize();
            let word = kw_id / 64;
            let mask = 1u64 << (kw_id % 64);
            if (seen_words[word] & mask) != 0 {
                continue;
            }
            if !has_left_word_unicode_boundary(folded_ctx, mat.start(), left_edge_is_boundary) {
                continue;
            }
            if self.req_right[kw_id]
                && !has_right_word_unicode_boundary(folded_ctx, mat.end(), right_edge_is_boundary)
            {
                continue;
            }
            seen_words[word] |= mask;
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }

        sum_seen_weights(seen_words, &self.weights)
    }
}

#[inline]
fn try_mark_right_bounded(
    kw_id: usize,
    kw_len: usize,
    req_right: bool,
    m_start: usize,
    folded_ctx: &str,
    right_edge_is_boundary: bool,
    seen_words: &mut [u64],
) -> bool {
    let word = kw_id / 64;
    let mask = 1u64 << (kw_id % 64);
    if (seen_words[word] & mask) != 0 {
        return false;
    }
    if req_right
        && !has_right_word_unicode_boundary(folded_ctx, m_start + kw_len, right_edge_is_boundary)
    {
        return false;
    }
    seen_words[word] |= mask;
    true
}

/// Sums matched keyword weights in canonical `kw_id` (`BTreeMap`) order for bit-identical
/// IEEE-754 `f64` rounding vs [`compute_context_llr`] and the reference plan-wide scorer.
#[inline]
fn sum_seen_weights(seen_words: &[u64], weights: &[f64]) -> f64 {
    let mut sum = 0.0;
    for (word_idx, &bits) in seen_words.iter().enumerate() {
        let mut w = bits;
        while w != 0 {
            let bit = w.trailing_zeros() as usize;
            let kw_id = word_idx * 64 + bit;
            if let Some(&weight) = weights.get(kw_id) {
                sum += weight;
            }
            w &= w - 1;
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Exact copy of the pre-PERF-19 plan-wide `AhoCorasick` scorer used as a differential oracle
    /// to prove bit-for-bit (`f64::to_bits()`) equivalence across all tiers and inputs.
    struct LegacyPlanWideScorer {
        ac: Option<AhoCorasick>,
        pattern_to_hits: Vec<Vec<(usize, usize, bool)>>,
        rule_kw_weights: Vec<Vec<f64>>,
    }

    impl LegacyPlanWideScorer {
        fn build(scorings: &[ScoringConfig]) -> Self {
            let mut grouped: BTreeMap<String, Vec<(usize, usize, bool)>> = BTreeMap::new();
            let mut rule_kw_weights = Vec::with_capacity(scorings.len());

            for (rule_idx, scoring) in scorings.iter().enumerate() {
                let mut seen_for_rule: BTreeMap<String, usize> = BTreeMap::new();
                let mut weights_for_rule = Vec::new();
                for (keyword, &weight) in &scoring.context_weights {
                    if keyword.is_empty() {
                        continue;
                    }
                    let folded_kw = fold_lowercase_str(keyword);
                    if folded_kw.is_empty() || seen_for_rule.contains_key(&folded_kw) {
                        continue;
                    }
                    let kw_id = weights_for_rule.len();
                    weights_for_rule.push(weight);
                    seen_for_rule.insert(folded_kw.clone(), kw_id);
                    let req_right = keyword.chars().count() <= 3;
                    grouped
                        .entry(folded_kw)
                        .or_default()
                        .push((rule_idx, kw_id, req_right));
                }
                rule_kw_weights.push(weights_for_rule);
            }

            if grouped.is_empty() {
                return Self {
                    ac: None,
                    pattern_to_hits: Vec::new(),
                    rule_kw_weights,
                };
            }

            let patterns: Vec<String> = grouped.keys().cloned().collect();
            let pattern_to_hits: Vec<Vec<(usize, usize, bool)>> = grouped.into_values().collect();
            let ac = AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .build(&patterns)
                .expect("legacy plan-wide AC");

            Self {
                ac: Some(ac),
                pattern_to_hits,
                rule_kw_weights,
            }
        }

        fn score_folded_window(
            &self,
            rule_idx: usize,
            folded_ctx: &str,
            left_edge_is_boundary: bool,
            right_edge_is_boundary: bool,
        ) -> f64 {
            let Some(ac) = &self.ac else {
                return 0.0;
            };
            let Some(weights) = self.rule_kw_weights.get(rule_idx) else {
                return 0.0;
            };
            if weights.is_empty() {
                return 0.0;
            }
            let kw_count = weights.len();
            let mut inline_seen = [0u64; INLINE_KW_WORDS];
            let mut heap_seen = if kw_count > INLINE_KW_WORDS * 64 {
                vec![0u64; kw_count.div_ceil(64)]
            } else {
                Vec::new()
            };
            let seen_words: &mut [u64] = if heap_seen.is_empty() {
                &mut inline_seen
            } else {
                &mut heap_seen
            };

            for mat in ac.find_overlapping_iter(folded_ctx.as_bytes()) {
                for &(hit_rule, kw_id, req_right) in &self.pattern_to_hits[mat.pattern().as_usize()]
                {
                    if hit_rule != rule_idx {
                        continue;
                    }
                    let word = kw_id / 64;
                    let mask = 1u64 << (kw_id % 64);
                    if (seen_words[word] & mask) != 0 {
                        continue;
                    }
                    if !has_left_word_unicode_boundary(
                        folded_ctx,
                        mat.start(),
                        left_edge_is_boundary,
                    ) {
                        continue;
                    }
                    if req_right
                        && !has_right_word_unicode_boundary(
                            folded_ctx,
                            mat.end(),
                            right_edge_is_boundary,
                        )
                    {
                        continue;
                    }
                    seen_words[word] |= mask;
                }
            }

            sum_seen_weights(seen_words, weights)
        }
    }

    fn scoring_with_keywords(entries: &[(&str, f64)]) -> ScoringConfig {
        let mut context_weights = BTreeMap::new();
        for &(kw, w) in entries {
            context_weights.insert(kw.to_owned(), w);
        }
        ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 0.0,
            field_weights: BTreeMap::new(),
            context_weights,
            left_ctx: 256,
            right_ctx: 256,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        }
    }

    fn assert_all_rules_bit_exact(
        scorings: &[ScoringConfig],
        new_scorer: &ContextScorer,
        legacy_scorer: &LegacyPlanWideScorer,
        raw_window: &str,
        left_bound: bool,
        right_bound: bool,
    ) {
        let mut folded_buf = Vec::with_capacity(raw_window.len());
        fold_lowercase_into(raw_window, &mut folded_buf);
        let folded_ctx = std::str::from_utf8(&folded_buf).expect("valid UTF-8");

        for (rule_idx, scoring) in scorings.iter().enumerate() {
            let actual =
                new_scorer.score_folded_window(rule_idx, folded_ctx, left_bound, right_bound);
            let legacy =
                legacy_scorer.score_folded_window(rule_idx, folded_ctx, left_bound, right_bound);
            let scalar = compute_context_llr_with_bounds(
                scoring,
                raw_window,
                0,
                raw_window.len(),
                left_bound,
                right_bound,
            );
            assert_eq!(
                actual.to_bits(),
                legacy.to_bits(),
                "rule {rule_idx} diverged from legacy plan-wide scorer on {raw_window:?} \
                 (bounds={left_bound}/{right_bound}): actual={actual} ({:#x}) vs legacy={legacy} ({:#x})",
                actual.to_bits(),
                legacy.to_bits(),
            );
            assert_eq!(
                actual.to_bits(),
                scalar.to_bits(),
                "rule {rule_idx} diverged from compute_context_llr_with_bounds on {raw_window:?} \
                 (bounds={left_bound}/{right_bound}): actual={actual} ({:#x}) vs scalar={scalar} ({:#x})",
                actual.to_bits(),
                scalar.to_bits(),
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tiered_context_scorer_matches_legacy_bit_for_bit_across_all_tiers_and_edge_cases() {
        // Rule 0: Empty (0 keywords)
        let r0 = scoring_with_keywords(&[]);

        // Rule 1: Small (1 keyword with -0.0 weight to verify +0.0 + -0.0 == +0.0 IEEE-754 sign bit)
        let r1 = scoring_with_keywords(&[("inn", -0.0)]);

        // Rule 2: Small (self-overlapping punctuation keyword "a.a", duplicate folded "INN"/"inn",
        // and 3-char Unicode uppercase "İAB" expanding to 4 folded chars while preserving req_right)
        let r2 = scoring_with_keywords(&[("a.a", 1.25), ("INN", 0.3), ("inn", 9.9), ("İAB", -0.2)]);

        // Rule 3: Packed (overlapping prefix/extension chains + non-associative IEEE-754 weights + Cyrillic)
        let r3 = scoring_with_keywords(&[
            ("in", 0.3),
            ("inn", 0.2),
            ("inner", 0.1),
            ("bank-", 1e16),
            ("bank-id", -1e16),
            ("акт", 0.7),
            ("актив", -0.3),
            ("налогоплательщик", 1.0),
        ]);

        // Rule 4: Shared keywords with Rule 2 & Rule 3 but distinct weights and signs
        let r4 = scoring_with_keywords(&[
            ("inn", -2.4),
            ("inner", 3.1),
            ("акт", -0.9),
            ("снилс", 4.5),
            ("реквизиты", 2.2),
            ("pan", 1.8),
        ]);

        // Rule 5: > 64 keywords (Automaton tier with stack [u64; 2] seen bitmask, 80 keywords)
        let mut r5_entries = Vec::with_capacity(80);
        let r5_owned: Vec<(String, f64)> = (0..80u16)
            .map(|i| {
                let kw = if i % 5 == 0 {
                    format!("индекс_{i:03}")
                } else if i == 79 {
                    "inn".to_owned()
                } else {
                    format!("kw_large_{i:03}")
                };
                let w = if i % 3 == 0 {
                    -0.1 * (f64::from(i) + 1.0)
                } else {
                    0.15 * (f64::from(i) + 1.0)
                };
                (kw, w)
            })
            .collect();
        for (k, w) in &r5_owned {
            r5_entries.push((k.as_str(), *w));
        }
        let r5 = scoring_with_keywords(&r5_entries);

        // Rule 6: > 128 keywords (Automaton tier exercising heap_seen fallback, 145 keywords)
        let r6_owned: Vec<(String, f64)> = (0..145usize)
            .map(|i| {
                let kw = if i == 0 {
                    "alpha_000".to_owned()
                } else if i == 70 {
                    "актив".to_owned()
                } else if i == 144 {
                    "omega_144".to_owned()
                } else {
                    format!("kw_heap_{i:03}")
                };
                let w = if i % 2 == 0 { 0.3 } else { -0.1 };
                (kw, w)
            })
            .collect();
        let r6_entries: Vec<(&str, f64)> = r6_owned.iter().map(|(k, w)| (k.as_str(), *w)).collect();
        let r6 = scoring_with_keywords(&r6_entries);

        let scorings = vec![r0, r1, r2, r3, r4, r5, r6];
        let new_scorer = ContextScorer::from_scorings(&scorings).expect("build tiered scorer");
        let legacy_scorer = LegacyPlanWideScorer::build(&scorings);

        assert!(matches!(new_scorer.rules[0], RuleContextMatcher::Empty));
        assert!(matches!(new_scorer.rules[1], RuleContextMatcher::Small(_)));
        assert!(matches!(new_scorer.rules[2], RuleContextMatcher::Small(_)));
        assert!(matches!(
            new_scorer.rules[5],
            RuleContextMatcher::Automaton(_)
        ));
        assert!(matches!(
            new_scorer.rules[6],
            RuleContextMatcher::Automaton(_)
        ));
        assert_eq!(
            new_scorer
                .score_folded_window(999, "inn", true, true)
                .to_bits(),
            0.0_f64.to_bits()
        );

        let windows = [
            "",
            "inn",
            "INN in inner",
            "compan dinner finn",
            "xa.a.a ",
            "a.ax xa.a",
            "İAB İABx xİAB",
            "налогоплательщик bank-id in inn inner актив акт",
            "АКТИВ АКТ СНИЛС РЕКВИЗИТЫ PAN INN",
            "omega_144 kw_heap_130 индекс_075 kw_large_064 актив alpha_000 inn",
            "бpan innж 🔒инн",
        ];

        for window in windows {
            for left_bound in [false, true] {
                for right_bound in [false, true] {
                    assert_all_rules_bit_exact(
                        &scorings,
                        &new_scorer,
                        &legacy_scorer,
                        window,
                        left_bound,
                        right_bound,
                    );
                }
            }
        }
    }

    #[test]
    fn multi_pack_120_detector_context_scorer_remains_memory_compact() {
        let mut scorings = Vec::with_capacity(120);
        for det_idx in 0..120usize {
            let kw_count: u8 = match det_idx % 4 {
                0 => 0,
                1 => 3,
                2 => 8,
                _ => 12,
            };
            let mut entries = Vec::with_capacity(usize::from(kw_count));
            for slot in 0..kw_count {
                entries.push((
                    format!("ctx_{det_idx:03}_реквизит_{slot:02}"),
                    1.5 - f64::from(slot) * 0.25,
                ));
            }
            let refs: Vec<(&str, f64)> = entries.iter().map(|(k, w)| (k.as_str(), *w)).collect();
            scorings.push(scoring_with_keywords(&refs));
        }

        let scorer = ContextScorer::from_scorings(&scorings).expect("compile 120-rule scorer");
        let heap_bytes = scorer.estimated_heap_bytes();
        // Verify 120 detectors (~690 keywords) stay compact (a few hundred KiB, no multi-MiB DFA).
        assert!(
            heap_bytes < 512 * 1024,
            "expected compact ContextScorer (< 512 KiB), got {heap_bytes} B"
        );

        // Also verify that even if 20 detectors each have 80 keywords (Automaton ContiguousNFA tier),
        // total memory remains well below 1 MiB (no dense DFA explosion).
        for (det_idx, slot) in scorings.iter_mut().enumerate().take(20) {
            let entries: Vec<(String, f64)> = (0..80usize)
                .map(|k| (format!("heavy_{det_idx:02}_kw_{k:03}"), 0.5))
                .collect();
            let refs: Vec<(&str, f64)> = entries.iter().map(|(k, w)| (k.as_str(), *w)).collect();
            *slot = scoring_with_keywords(&refs);
        }
        let heavy_scorer = ContextScorer::from_scorings(&scorings).expect("compile heavy scorer");
        let heavy_bytes = heavy_scorer.estimated_heap_bytes();
        eprintln!(
            "[PERF-19 memory] 120-detector ContextScorer: mixed_tiers_bytes={heap_bytes}, heavy_80kw_x20_bytes={heavy_bytes}"
        );
        assert!(
            heavy_bytes < 1024 * 1024,
            "expected ContiguousNFA fallback to prevent multi-MiB DFA explosion (< 1 MiB), got {heavy_bytes} B"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn prop_context_scorer_bit_exact_with_legacy_plan_wide(
            rule_specs in prop::collection::vec(
                prop::collection::vec(
                    (
                        prop_oneof![
                            Just("in".to_owned()),
                            Just("inn".to_owned()),
                            Just("inner".to_owned()),
                            Just("INN".to_owned()),
                            Just("pan".to_owned()),
                            Just("a.a".to_owned()),
                            Just("bank-".to_owned()),
                            Just("bank-id".to_owned()),
                            Just("инн".to_owned()),
                            Just("ИНН".to_owned()),
                            Just("акт".to_owned()),
                            Just("актив".to_owned()),
                            Just("счет".to_owned()),
                            "[a-zа-яё.\\-]{1,8}",
                        ],
                        prop_oneof![
                            Just(-0.0_f64),
                            Just(0.1_f64),
                            Just(0.2_f64),
                            Just(0.3_f64),
                            Just(-0.3_f64),
                            Just(1.75_f64),
                            Just(-2.125_f64),
                            -10.0_f64..10.0_f64,
                        ],
                    ),
                    0..16,
                ),
                1..10,
            ),
            window_tokens in prop::collection::vec(
                prop_oneof![
                    Just("in".to_owned()),
                    Just("inn".to_owned()),
                    Just("inner".to_owned()),
                    Just("compan".to_owned()),
                    Just("xa.a.a".to_owned()),
                    Just("bank-id".to_owned()),
                    Just("ИНН".to_owned()),
                    Just("актив".to_owned()),
                    Just("АКТ".to_owned()),
                    Just(" ".to_owned()),
                    Just("-".to_owned()),
                    "[A-Za-zА-ЯЁа-яё0-9 ._\\-]{1,10}",
                ],
                0..20,
            ),
            left_bound in any::<bool>(),
            right_bound in any::<bool>(),
        ) {
            let mut scorings: Vec<ScoringConfig> = rule_specs
                .iter()
                .map(|entries| {
                    let refs: Vec<(&str, f64)> =
                        entries.iter().map(|(k, w)| (k.as_str(), *w)).collect();
                    scoring_with_keywords(&refs)
                })
                .collect();

            // Also include a >64 keyword rule in every property case to fuzz Automaton alongside Small/Packed.
            let mut big_entries: Vec<(String, f64)> = (0..70i32)
                .map(|i| (format!("extra_kw_{i:02}"), f64::from(i - 35) * 0.07))
                .collect();
            big_entries.push(("inn".to_owned(), 0.3));
            big_entries.push(("акт".to_owned(), -0.2));
            let big_refs: Vec<(&str, f64)> =
                big_entries.iter().map(|(k, w)| (k.as_str(), *w)).collect();
            scorings.push(scoring_with_keywords(&big_refs));

            let new_scorer = ContextScorer::from_scorings(&scorings).expect("new scorer");
            let legacy_scorer = LegacyPlanWideScorer::build(&scorings);
            let raw_window = window_tokens.concat();

            assert_all_rules_bit_exact(
                &scorings,
                &new_scorer,
                &legacy_scorer,
                &raw_window,
                left_bound,
                right_bound,
            );
        }
    }
}

//! Calibrated log-likelihood-ratio (LLR) evidence scoring and compiled `AhoCorasick` context scorer.

use std::collections::BTreeMap;

use ads_pack::{ResolvedDetector, ScoringConfig};
use aho_corasick::{AhoCorasick, MatchKind};

use crate::contracts::ScanProfile;
use crate::text::{
    align_utf8_left, align_utf8_right, fold_lowercase_into, fold_lowercase_str,
    has_left_word_unicode_boundary, has_right_word_unicode_boundary,
};

const INLINE_KW_WORDS: usize = 2;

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

#[derive(Debug, Clone, Copy)]
struct ContextHit {
    rule_idx: usize,
    kw_id: usize,
    req_right: bool,
}

/// Plan-wide compiled `AhoCorasick` context keyword scorer shared by `DetectionPlan` workers.
#[derive(Debug)]
pub(crate) struct ContextScorer {
    ac: Option<AhoCorasick>,
    pattern_to_hits: Vec<Vec<ContextHit>>,
    rule_kw_weights: Vec<Vec<f64>>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ContextSlice<'a> {
    pub(crate) text: &'a str,
    pub(crate) left_edge_is_boundary: bool,
    pub(crate) right_edge_is_boundary: bool,
}

impl ContextScorer {
    pub(crate) fn build(detectors: &[ResolvedDetector]) -> Result<Self, String> {
        let mut grouped: BTreeMap<String, Vec<ContextHit>> = BTreeMap::new();
        let mut rule_kw_weights = Vec::with_capacity(detectors.len());

        for (rule_idx, resolved) in detectors.iter().enumerate() {
            let mut seen_for_rule: BTreeMap<String, usize> = BTreeMap::new();
            let mut weights_for_rule = Vec::new();
            for (keyword, &weight) in &resolved.detector.scoring.context_weights {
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
                grouped.entry(folded_kw).or_default().push(ContextHit {
                    rule_idx,
                    kw_id,
                    req_right,
                });
            }
            rule_kw_weights.push(weights_for_rule);
        }

        if grouped.is_empty() {
            return Ok(Self {
                ac: None,
                pattern_to_hits: Vec::new(),
                rule_kw_weights,
            });
        }

        let patterns: Vec<String> = grouped.keys().cloned().collect();
        let pattern_to_hits: Vec<Vec<ContextHit>> = grouped.into_values().collect();
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(&patterns)
            .map_err(|e| format!("context AhoCorasick build error: {e}"))?;

        Ok(Self {
            ac: Some(ac),
            pattern_to_hits,
            rule_kw_weights,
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
            for hit in &self.pattern_to_hits[mat.pattern().as_usize()] {
                if hit.rule_idx != rule_idx {
                    continue;
                }
                let word = hit.kw_id / 64;
                let mask = 1u64 << (hit.kw_id % 64);
                if (seen_words[word] & mask) != 0 {
                    continue;
                }
                if !has_left_word_unicode_boundary(folded_ctx, mat.start(), left_edge_is_boundary) {
                    continue;
                }
                if hit.req_right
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

        // Sum in canonical `kw_id` (`BTreeMap`) order for bit-identical `f64` rounding vs `compute_context_llr`.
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
}

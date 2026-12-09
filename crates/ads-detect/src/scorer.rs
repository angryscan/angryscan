//! Calibrated log-likelihood-ratio (LLR) evidence scoring.

use ads_pack::ScoringConfig;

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

/// Computes the summed LLR weight for an exact ASCII case-insensitive field/column match.
#[must_use]
pub fn compute_field_llr(scoring: &ScoringConfig, field_name: Option<&str>) -> f64 {
    let Some(name) = field_name else {
        return 0.0;
    };
    scoring
        .field_weights
        .iter()
        .filter(|(key, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, weight)| *weight)
        .sum()
}

/// Computes the summed LLR weight of context keywords appearing in the UTF-8-aligned
/// window `[start.saturating_sub(left_ctx), (end + right_ctx).min(text.len()))`.
///
/// Each keyword in `scoring.context_weights` is matched ASCII case-insensitively and
/// counted at most once per candidate.
#[must_use]
pub fn compute_context_llr(scoring: &ScoringConfig, text: &str, start: usize, end: usize) -> f64 {
    if scoring.context_weights.is_empty() || start > end || end > text.len() {
        return 0.0;
    }

    let mut ctx_start = start.saturating_sub(scoring.left_ctx);
    while ctx_start > 0 && !text.is_char_boundary(ctx_start) {
        ctx_start -= 1;
    }

    let mut ctx_end = end.saturating_add(scoring.right_ctx).min(text.len());
    while ctx_end < text.len() && !text.is_char_boundary(ctx_end) {
        ctx_end += 1;
    }

    let window = &text.as_bytes()[ctx_start..ctx_end];
    let mut sum = 0.0;

    for (keyword, &weight) in &scoring.context_weights {
        if keyword.is_empty() {
            continue;
        }
        let needle = keyword.as_bytes();
        if window.len() >= needle.len()
            && window
                .windows(needle.len())
                .any(|slice| slice.eq_ignore_ascii_case(needle))
        {
            sum += weight;
        }
    }

    sum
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

//! Deterministic greedy overlapping-span conflict resolver.

use std::cmp::Ordering;

use ads_types::{DetectorId, FindingFlags, Severity};
use ads_validate::ValidatorStrength;

/// Scored and validated candidate span awaiting conflict resolution.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Candidate {
    /// Active detector identifier inside the compiled plan.
    pub detector_id: DetectorId,
    /// Finding severity.
    pub severity: Severity,
    /// Optional record field index.
    pub field_index: Option<u32>,
    /// Per-finding flags (e.g. `UNVERIFIED_PLUGIN_ERROR`).
    pub flags: FindingFlags,
    /// Maximum confirmed validator strength.
    pub strength: ValidatorStrength,
    /// Inclusive UTF-8 start byte offset.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset.
    pub end: usize,
    /// Calibrated confidence score in `0.0..=1.0`.
    pub confidence: f64,
    /// Confidence in basis points `0..=10_000`.
    pub confidence_bp: u16,
}

impl Candidate {
    /// Returns the byte length `end - start` of this candidate span.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }
}

/// Returns `true` if non-empty half-open byte ranges `[a_start, a_end)` and `[b_start, b_end)` overlap.
#[must_use]
pub const fn spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < a_end && b_start < b_end && a_start < b_end && b_start < a_end
}

fn cmp_priority<'a>(
    a: &Candidate,
    b: &Candidate,
    key_lookup: &impl Fn(DetectorId) -> &'a str,
) -> Ordering {
    b.strength
        .cmp(&a.strength)
        .then_with(|| b.confidence.total_cmp(&a.confidence))
        .then_with(|| b.byte_len().cmp(&a.byte_len()))
        .then_with(|| key_lookup(a.detector_id).cmp(key_lookup(b.detector_id)))
        .then_with(|| a.start.cmp(&b.start))
        .then_with(|| a.end.cmp(&b.end))
}

fn overlaps_accepted(accepted: &[(usize, usize)], start: usize, end: usize) -> Option<usize> {
    if start >= end {
        return Some(accepted.partition_point(|&(s, _)| s <= start));
    }
    let idx = accepted.partition_point(|&(s, _)| s <= start);
    if idx > 0 {
        let (prev_start, prev_end) = accepted[idx - 1];
        if spans_overlap(start, end, prev_start, prev_end) {
            return None;
        }
    }
    if idx < accepted.len() {
        let (next_start, next_end) = accepted[idx];
        if spans_overlap(start, end, next_start, next_end) {
            return None;
        }
    }
    Some(idx)
}

/// Resolves overlapping span conflicts greedily by:
/// `(ValidatorStrength DESC, confidence DESC, byte_len DESC, detector_key ASC, start ASC, end ASC)`.
///
/// Surviving candidates are returned stably ordered by `(field_index ASC, start ASC, end ASC, detector_id ASC)`.
pub fn resolve_conflicts<'a>(
    candidates: &mut [Candidate],
    accepted_spans: &mut Vec<(usize, usize)>,
    key_lookup: impl Fn(DetectorId) -> &'a str,
) -> Vec<Candidate> {
    if candidates.is_empty() {
        return Vec::new();
    }

    candidates.sort_by(|a, b| cmp_priority(a, b, &key_lookup));
    accepted_spans.clear();

    let mut winners = Vec::new();
    for &cand in candidates.iter() {
        if let Some(insert_idx) = overlaps_accepted(accepted_spans, cand.start, cand.end) {
            if cand.start < cand.end {
                accepted_spans.insert(insert_idx, (cand.start, cand.end));
            }
            winners.push(cand);
        }
    }

    winners.sort_by(|a, b| {
        a.field_index
            .cmp(&b.field_index)
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
    });

    winners
}

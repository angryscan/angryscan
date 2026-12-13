//! Deterministic greedy overlapping-span conflict resolver.

use std::cmp::Ordering;

use ads_types::{DetectorId, FindingFlags, Severity};
use ads_validate::ValidatorStrength;

use crate::contracts::{FlushedStreamComponents, StreamFinding};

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

/// Scored and validated `u64`-offset candidate span awaiting incremental conflict resolution.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StreamCandidate {
    /// Active detector identifier inside the compiled plan.
    pub detector_id: DetectorId,
    /// Finding severity.
    pub severity: Severity,
    /// Optional record field index.
    pub field_index: Option<u32>,
    /// Per-finding flags (e.g. `UNVERIFIED_PLUGIN_ERROR`).
    pub flags: FindingFlags,
    /// Maximum confirmed validator strength.
    pub validator_strength: ValidatorStrength,
    /// Inclusive UTF-8 start byte offset in the source stream.
    pub start: u64,
    /// Exclusive UTF-8 end byte offset in the source stream.
    pub end: u64,
    /// Calibrated confidence score in `0.0..=1.0`.
    pub confidence: f64,
    /// Confidence in basis points `0..=10_000`.
    pub confidence_bp: u16,
}

impl StreamCandidate {
    /// Returns the byte length `end - start` of this candidate span.
    #[must_use]
    pub const fn byte_len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

trait ResolvableCandidate: Copy {
    type Offset: Ord + Copy;

    fn detector_id(&self) -> DetectorId;
    fn field_index(&self) -> Option<u32>;
    fn validator_strength(&self) -> ValidatorStrength;
    fn start(&self) -> Self::Offset;
    fn end(&self) -> Self::Offset;
    fn confidence(&self) -> f64;
    fn byte_len(&self) -> Self::Offset;
}

impl ResolvableCandidate for Candidate {
    type Offset = usize;

    fn detector_id(&self) -> DetectorId {
        self.detector_id
    }

    fn field_index(&self) -> Option<u32> {
        self.field_index
    }

    fn validator_strength(&self) -> ValidatorStrength {
        self.strength
    }

    fn start(&self) -> usize {
        self.start
    }

    fn end(&self) -> usize {
        self.end
    }

    fn confidence(&self) -> f64 {
        self.confidence
    }

    fn byte_len(&self) -> usize {
        self.byte_len()
    }
}

impl ResolvableCandidate for StreamCandidate {
    type Offset = u64;

    fn detector_id(&self) -> DetectorId {
        self.detector_id
    }

    fn field_index(&self) -> Option<u32> {
        self.field_index
    }

    fn validator_strength(&self) -> ValidatorStrength {
        self.validator_strength
    }

    fn start(&self) -> u64 {
        self.start
    }

    fn end(&self) -> u64 {
        self.end
    }

    fn confidence(&self) -> f64 {
        self.confidence
    }

    fn byte_len(&self) -> u64 {
        self.byte_len()
    }
}

#[inline]
fn spans_overlap_ord<O: Ord + Copy>(a_start: O, a_end: O, b_start: O, b_end: O) -> bool {
    a_start < a_end && b_start < b_end && a_start < b_end && b_start < a_end
}

/// Returns `true` if non-empty half-open byte ranges `[a_start, a_end)` and `[b_start, b_end)` overlap.
#[must_use]
pub const fn spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < a_end && b_start < b_end && a_start < b_end && b_start < a_end
}

fn cmp_priority<'a, C: ResolvableCandidate>(
    a: &C,
    b: &C,
    key_lookup: &impl Fn(DetectorId) -> &'a str,
) -> Ordering {
    b.validator_strength()
        .cmp(&a.validator_strength())
        .then_with(|| b.confidence().total_cmp(&a.confidence()))
        .then_with(|| b.byte_len().cmp(&a.byte_len()))
        .then_with(|| key_lookup(a.detector_id()).cmp(key_lookup(b.detector_id())))
        .then_with(|| a.start().cmp(&b.start()))
        .then_with(|| a.end().cmp(&b.end()))
}

fn overlaps_accepted<O: Ord + Copy>(accepted: &[(O, O)], start: O, end: O) -> Option<usize> {
    if start >= end {
        return Some(accepted.partition_point(|&(s, _)| s <= start));
    }
    let idx = accepted.partition_point(|&(s, _)| s <= start);
    if idx > 0 {
        let (prev_start, prev_end) = accepted[idx - 1];
        if spans_overlap_ord(start, end, prev_start, prev_end) {
            return None;
        }
    }
    if idx < accepted.len() {
        let (next_start, next_end) = accepted[idx];
        if spans_overlap_ord(start, end, next_start, next_end) {
            return None;
        }
    }
    Some(idx)
}

fn cmp_output_order<C: ResolvableCandidate>(a: &C, b: &C) -> Ordering {
    a.field_index()
        .cmp(&b.field_index())
        .then_with(|| a.start().cmp(&b.start()))
        .then_with(|| a.end().cmp(&b.end()))
        .then_with(|| a.detector_id().cmp(&b.detector_id()))
}

/// Returns `(comp_end, comp_max_end)` for the maximal overlap-connected component starting at
/// `start` within a single `field_index` on a slice sorted by `cmp_output_order`.
///
/// Zero-length spans (`start == end`) never overlap anything and do not extend `comp_max_end`.
fn next_component_range<C: ResolvableCandidate>(
    candidates: &[C],
    start: usize,
) -> (usize, C::Offset) {
    let first = &candidates[start];
    let comp_field = first.field_index();
    let mut comp_max_end = first.end();
    let mut comp_end = start + 1;

    while comp_end < candidates.len() {
        let cand = &candidates[comp_end];
        if cand.field_index() != comp_field || cand.start() >= comp_max_end {
            break;
        }
        if cand.start() < cand.end() && cand.end() > comp_max_end {
            comp_max_end = cand.end();
        }
        comp_end += 1;
    }

    (comp_end, comp_max_end)
}

fn resolve_component<'a, C: ResolvableCandidate>(
    component: &mut [C],
    accepted_spans: &mut Vec<(C::Offset, C::Offset)>,
    key_lookup: &impl Fn(DetectorId) -> &'a str,
    winners: &mut Vec<C>,
) -> usize {
    if component.len() == 1 {
        winners.push(component[0]);
        return 0;
    }

    component.sort_by(|a, b| cmp_priority(a, b, key_lookup));
    accepted_spans.clear();

    let winners_start = winners.len();
    for &cand in component.iter() {
        let start = cand.start();
        let end = cand.end();
        if let Some(insert_idx) = overlaps_accepted(accepted_spans, start, end) {
            if start < end {
                accepted_spans.insert(insert_idx, (start, end));
            }
            winners.push(cand);
        }
    }
    let peak_accepted = accepted_spans.len();
    accepted_spans.clear();

    winners[winners_start..].sort_by(cmp_output_order);
    peak_accepted
}

struct FlushedGeneric<C> {
    winners: Vec<C>,
    drained_count: usize,
    peak_accepted_spans: usize,
}

/// Output and simultaneous working-buffer accounting for a streaming component flush.
#[derive(Debug)]
pub(crate) struct FlushedComponents {
    pub(crate) winners: Vec<Candidate>,
    pub(crate) drained_count: usize,
    pub(crate) peak_accepted_spans: usize,
}

impl FlushedComponents {
    /// Simultaneous working-buffer bytes held during resolution of the flushed prefix:
    /// drained candidates (`0..drained_count`), surviving `winners`, and peak `accepted_spans`.
    #[must_use]
    pub(crate) fn working_bytes(&self) -> usize {
        self.drained_count
            .saturating_add(self.winners.len())
            .saturating_mul(std::mem::size_of::<Candidate>())
            .saturating_add(
                self.peak_accepted_spans
                    .saturating_mul(std::mem::size_of::<(usize, usize)>()),
            )
    }
}

fn resolve_component_prefix<'a, C: ResolvableCandidate>(
    candidates: &mut [C],
    accepted_spans: &mut Vec<(C::Offset, C::Offset)>,
    flush_cutoff: Option<C::Offset>,
    key_lookup: &impl Fn(DetectorId) -> &'a str,
) -> FlushedGeneric<C> {
    accepted_spans.clear();
    if candidates.is_empty() {
        return FlushedGeneric {
            winners: Vec::new(),
            drained_count: 0,
            peak_accepted_spans: 0,
        };
    }

    candidates.sort_by(cmp_output_order);

    let mut flush_end = 0usize;
    let mut peak_accepted_spans = 0usize;
    let mut winners = Vec::new();
    let mut pos = 0usize;
    while pos < candidates.len() {
        let (comp_end, comp_max_end) = next_component_range(candidates, pos);
        if let Some(cutoff) = flush_cutoff
            && (comp_max_end > cutoff || candidates[pos].start() >= cutoff)
        {
            break;
        }
        let comp_peak = resolve_component(
            &mut candidates[pos..comp_end],
            accepted_spans,
            key_lookup,
            &mut winners,
        );
        peak_accepted_spans = peak_accepted_spans.max(comp_peak);
        flush_end = comp_end;
        pos = comp_end;
    }

    FlushedGeneric {
        winners,
        drained_count: flush_end,
        peak_accepted_spans,
    }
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
    resolve_component_prefix(candidates, accepted_spans, None, &key_lookup).winners
}

/// Resolves the maximal prefix of closed overlap-connected components with `comp_max_end <= cutoff`
/// (or all remaining components when `flush_cutoff` is `None`), drains them from `candidates`,
/// clears `accepted_spans`, and returns [`FlushedComponents`] ordered by
/// `(field_index ASC, start ASC, end ASC, detector_id ASC)`.
///
/// # Precondition
///
/// When `flush_cutoff` is `Some(cutoff)`, callers must ensure every candidate currently in
/// `candidates` has `start < cutoff` and all candidates added in subsequent batches have
/// `start >= cutoff`. This guarantees closed components form a contiguous prefix and prevents
/// a `(cutoff, cutoff)` zero-length span from flushing ahead of a lower-`detector_id` span at
/// the same offset in a later batch.
pub(crate) fn resolve_closed_components_before<'a>(
    candidates: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    flush_cutoff: Option<usize>,
    key_lookup: impl Fn(DetectorId) -> &'a str,
) -> FlushedComponents {
    let flushed = resolve_component_prefix(candidates, accepted_spans, flush_cutoff, &key_lookup);
    if flushed.drained_count > 0 {
        candidates.drain(..flushed.drained_count);
    }
    accepted_spans.clear();
    FlushedComponents {
        winners: flushed.winners,
        drained_count: flushed.drained_count,
        peak_accepted_spans: flushed.peak_accepted_spans,
    }
}

/// Resolves all closed overlap-connected components before `cutoff` (or all remaining components
/// when `cutoff` is `None`), removes them from `candidates`, and returns their resolved
/// [`StreamFinding`]s in deterministic `(field_index ASC, start ASC, end ASC, detector_id ASC)` order.
///
/// # Precondition
///
/// When `cutoff` is `Some(limit)`, callers must ensure that every candidate with `start < limit`
/// across the stream has already been inserted into `candidates` (any candidates added in later
/// batches must have `start >= limit`). Unlike [`resolve_closed_components_before`], `candidates`
/// may already contain out-of-order candidates with `start >= limit`; components with
/// `start >= limit` or `comp_max_end > limit` remain in `candidates`.
///
/// When using multiple `field_index` values, flushing stops at the first open component in
/// `(field_index ASC, start ASC, end ASC, detector_id ASC)` order so findings emitted across
/// monotonic `cutoff` calls preserve global output order; callers must not introduce an earlier
/// `field_index` after a later `field_index` has already flushed.
#[must_use]
pub fn resolve_closed_stream_components_before<'a, F>(
    candidates: &mut Vec<StreamCandidate>,
    cutoff: Option<u64>,
    key_lookup: F,
) -> FlushedStreamComponents
where
    F: Fn(DetectorId) -> Option<&'a str>,
{
    let mut accepted_spans = Vec::new();
    let lookup = |id: DetectorId| key_lookup(id).unwrap_or_default();
    let flushed = resolve_component_prefix(candidates, &mut accepted_spans, cutoff, &lookup);
    if flushed.drained_count > 0 {
        candidates.drain(..flushed.drained_count);
    }
    let findings = flushed
        .winners
        .into_iter()
        .map(|cand| StreamFinding {
            detector_id: cand.detector_id,
            detector_key: lookup(cand.detector_id).to_owned(),
            severity: cand.severity,
            field_index: cand.field_index,
            flags: cand.flags,
            validator_strength: cand.validator_strength,
            start: cand.start,
            end: cand.end,
            confidence: cand.confidence,
            confidence_bp: cand.confidence_bp,
        })
        .collect();
    FlushedStreamComponents { findings }
}

#[cfg(test)]
mod tests {
    use ads_types::{DetectorId, FindingFlags, Severity};
    use ads_validate::ValidatorStrength;

    use super::{
        Candidate, StreamCandidate, cmp_output_order, cmp_priority, overlaps_accepted,
        resolve_closed_components_before, resolve_closed_stream_components_before,
        resolve_conflicts,
    };

    fn cand(
        det: u16,
        field_index: Option<u32>,
        strength: ValidatorStrength,
        start: usize,
        end: usize,
        confidence: f64,
    ) -> Candidate {
        Candidate {
            detector_id: DetectorId(det),
            severity: Severity::High,
            field_index,
            flags: FindingFlags::EMPTY,
            strength,
            start,
            end,
            confidence,
            confidence_bp: 5000,
        }
    }

    fn naive_resolve_single_field<'a>(
        candidates: &mut [Candidate],
        key_lookup: impl Fn(DetectorId) -> &'a str,
    ) -> Vec<Candidate> {
        candidates.sort_by(|a, b| cmp_priority(a, b, &key_lookup));
        let mut accepted = Vec::new();
        let mut winners = Vec::new();
        for &c in candidates.iter() {
            if let Some(idx) = overlaps_accepted(&accepted, c.start, c.end) {
                if c.start < c.end {
                    accepted.insert(idx, (c.start, c.end));
                }
                winners.push(c);
            }
        }
        winners.sort_by(cmp_output_order);
        winners
    }

    #[test]
    fn component_resolve_conflicts_matches_naive_with_zero_length_and_nested_spans() {
        let keys = ["a", "b", "c", "d", "e"];
        let lookup = |id: DetectorId| keys[id.as_usize()];

        let input = vec![
            // Zero-length spans before, inside, at exact boundary, and after non-empty spans
            cand(2, None, ValidatorStrength::None, 0, 0, 0.4),
            cand(0, None, ValidatorStrength::None, 0, 0, 0.9),
            cand(1, None, ValidatorStrength::None, 0, 10, 0.7),
            cand(
                3,
                None,
                ValidatorStrength::StructuralOrDictionary,
                2,
                5,
                0.8,
            ),
            cand(4, None, ValidatorStrength::None, 5, 5, 0.3),
            cand(2, None, ValidatorStrength::ChecksumOrCrypto, 4, 12, 0.85),
            cand(0, None, ValidatorStrength::None, 10, 10, 0.5),
            cand(1, None, ValidatorStrength::None, 10, 15, 0.95),
            cand(3, None, ValidatorStrength::None, 12, 12, 0.6),
            cand(4, None, ValidatorStrength::None, 20, 20, 0.5),
            cand(0, None, ValidatorStrength::None, 20, 25, 0.7),
            cand(1, None, ValidatorStrength::ChecksumOrCrypto, 22, 24, 0.9),
        ];

        let mut fast_in = input.clone();
        let mut accepted = Vec::new();
        let fast_out = resolve_conflicts(&mut fast_in, &mut accepted, lookup);
        assert_eq!(accepted.len(), 0);

        let mut naive_in = input;
        let naive_out = naive_resolve_single_field(&mut naive_in, lookup);
        assert_eq!(fast_out, naive_out);
    }

    #[test]
    fn resolve_closed_components_before_matches_resolve_conflicts_across_cutoffs() {
        let keys = ["weak", "mid", "strong", "zero", "nested"];
        let lookup = |id: DetectorId| keys[id.as_usize()];

        // Simulated stripe windows with cutoffs at 10, 20, 30, then None:
        // Stripe 0 (start < 10):
        //   [0, 4) independent closed component
        //   [5, 12) crosses cutoff 10
        //   [8, 8) zero-length inside [5, 12)
        // Stripe 1 (10 <= start < 20):
        //   [11, 22) overlaps [5, 12) and crosses cutoff 20
        //   [14, 18) nested inside [11, 22)
        // Stripe 2 (20 <= start < 30):
        //   [21, 25) overlaps [11, 22) and has highest priority -> suppresses [11, 22), freeing [5, 12) and [14, 18)!
        //   [26, 26) zero-length at 26
        //   [26, 29) non-empty starting at 26
        // Stripe 3 (start >= 30):
        //   [30, 30) trailing zero-length at EOF
        let stripes: Vec<(Option<usize>, Vec<Candidate>)> = vec![
            (
                Some(10),
                vec![
                    cand(0, None, ValidatorStrength::None, 0, 4, 0.6),
                    cand(0, None, ValidatorStrength::None, 5, 12, 0.7),
                    cand(3, None, ValidatorStrength::None, 8, 8, 0.5),
                ],
            ),
            (
                Some(20),
                vec![
                    cand(
                        1,
                        None,
                        ValidatorStrength::StructuralOrDictionary,
                        11,
                        22,
                        0.8,
                    ),
                    cand(4, None, ValidatorStrength::None, 14, 18, 0.75),
                ],
            ),
            (
                Some(30),
                vec![
                    cand(2, None, ValidatorStrength::ChecksumOrCrypto, 21, 25, 0.95),
                    cand(3, None, ValidatorStrength::None, 26, 26, 0.4),
                    cand(0, None, ValidatorStrength::None, 26, 29, 0.8),
                ],
            ),
            (
                None,
                vec![cand(3, None, ValidatorStrength::None, 30, 30, 0.5)],
            ),
        ];

        let mut all_candidates: Vec<Candidate> = stripes
            .iter()
            .flat_map(|(_, batch)| batch.iter().copied())
            .collect();
        let mut expected_accepted = Vec::new();
        let expected = resolve_conflicts(&mut all_candidates, &mut expected_accepted, lookup);

        let mut streaming_buf = Vec::new();
        let mut streaming_accepted = Vec::new();
        let mut streamed_winners = Vec::new();

        for (step_idx, (cutoff, batch)) in stripes.into_iter().enumerate() {
            streaming_buf.extend(batch);
            let flushed = resolve_closed_components_before(
                &mut streaming_buf,
                &mut streaming_accepted,
                cutoff,
                lookup,
            );
            assert_eq!(streaming_accepted.len(), 0);
            match step_idx {
                0 => {
                    // [0, 4) flushes; [5, 12) + [8, 8) remain open
                    assert_eq!(flushed.winners.len(), 1);
                    assert_eq!(flushed.drained_count, 1);
                    assert_eq!(flushed.peak_accepted_spans, 0);
                    assert_eq!((flushed.winners[0].start, flushed.winners[0].end), (0, 4));
                    assert_eq!(streaming_buf.len(), 2);
                }
                1 => {
                    // [5, 12) + [8, 8) + [11, 22) + [14, 18) all form one open component > 20
                    assert_eq!(flushed.winners.len(), 0);
                    assert_eq!(flushed.drained_count, 0);
                    assert_eq!(flushed.peak_accepted_spans, 0);
                    assert_eq!(streaming_buf.len(), 4);
                }
                2 => {
                    // Component closes <= 30, plus [26, 26) and [26, 29) all flush!
                    assert_ne!(flushed.winners.len(), 0);
                    assert_eq!(flushed.drained_count, 7);
                    assert!(flushed.peak_accepted_spans >= 2);
                    assert_eq!(streaming_buf.len(), 0);
                }
                3 => {
                    // Trailing zero-length [30, 30) flushes on None
                    assert_eq!(flushed.winners.len(), 1);
                    assert_eq!(flushed.drained_count, 1);
                    assert_eq!(flushed.peak_accepted_spans, 0);
                    assert_eq!(streaming_buf.len(), 0);
                }
                _ => unreachable!(),
            }
            streamed_winners.extend(flushed.winners);
        }

        assert_eq!(streamed_winners, expected);
    }

    #[test]
    fn resolve_conflicts_isolates_components_by_field_index() {
        let keys = ["weak", "strong"];
        let lookup = |id: DetectorId| keys[id.as_usize()];

        let mut input = vec![
            // Field Some(1): weak [0, 10) vs strong [2, 8) -> strong wins
            cand(0, Some(1), ValidatorStrength::None, 0, 10, 0.7),
            cand(1, Some(1), ValidatorStrength::ChecksumOrCrypto, 2, 8, 0.9),
            // Field None: weak [0, 10) has no conflict within None even though Some(0)/Some(1) overlap [0, 10)
            cand(0, None, ValidatorStrength::None, 0, 10, 0.6),
            // Field Some(0): weak [0, 10) vs strong [5, 15) -> strong wins
            cand(0, Some(0), ValidatorStrength::None, 0, 10, 0.8),
            cand(1, Some(0), ValidatorStrength::ChecksumOrCrypto, 5, 15, 0.85),
        ];

        let mut accepted = Vec::new();
        let out = resolve_conflicts(&mut input, &mut accepted, lookup);
        assert_eq!(accepted.len(), 0);
        assert_eq!(out.len(), 3);
        assert_eq!(
            out.iter()
                .map(|c| (c.field_index, c.start, c.end, c.detector_id))
                .collect::<Vec<_>>(),
            vec![
                (None, 0, 10, DetectorId(0)),
                (Some(0), 5, 15, DetectorId(1)),
                (Some(1), 2, 8, DetectorId(1)),
            ]
        );
    }

    fn sc(
        det: u16,
        field_index: Option<u32>,
        strength: ValidatorStrength,
        start: u64,
        end: u64,
        confidence: f64,
    ) -> StreamCandidate {
        StreamCandidate {
            detector_id: DetectorId(det),
            severity: Severity::High,
            field_index,
            flags: FindingFlags::EMPTY,
            validator_strength: strength,
            start,
            end,
            confidence,
            confidence_bp: 5000,
        }
    }

    #[test]
    fn stream_open_component_crossing_cutoff_stays_and_resolves_with_next_batch_or_none() {
        let keys = ["weak", "mid", "strong"];
        let lookup = |id: DetectorId| keys.get(id.as_usize()).copied();

        let base = u64::from(u32::MAX) + 10_000;
        let cutoff1 = base + 10;
        let cutoff2 = base + 20;

        // Batch 0 (< cutoff1): [base+0, base+4) is closed; [base+5, base+12) crosses cutoff1.
        let mut buf = vec![
            sc(0, None, ValidatorStrength::None, base, base + 4, 0.6),
            sc(0, None, ValidatorStrength::None, base + 5, base + 12, 0.7),
        ];

        let flushed1 = resolve_closed_stream_components_before(&mut buf, Some(cutoff1), lookup);
        assert_eq!(flushed1.findings.len(), 1);
        assert_eq!(flushed1.findings[0].start, base);
        assert_eq!(flushed1.findings[0].end, base + 4);
        assert_eq!(flushed1.findings[0].detector_key, "weak");
        // [base+5, base+12) remains in buf because comp_max_end > cutoff1.
        assert_eq!(buf.len(), 1);
        assert_eq!(buf[0].start, base + 5);

        // Batch 1 (< cutoff2): [base+11, base+22) bridges across cutoff2 and overlaps [base+5, base+12).
        buf.push(sc(
            1,
            None,
            ValidatorStrength::StructuralOrDictionary,
            base + 11,
            base + 22,
            0.8,
        ));
        let flushed2 = resolve_closed_stream_components_before(&mut buf, Some(cutoff2), lookup);
        assert_eq!(flushed2.findings.len(), 0);
        assert_eq!(buf.len(), 2);

        // Batch 2: strong [base+21, base+25) suppresses [base+11, base+22), allowing [base+5, base+12) to win.
        buf.push(sc(
            2,
            None,
            ValidatorStrength::ChecksumOrCrypto,
            base + 21,
            base + 25,
            0.95,
        ));
        // Still crossing cutoff = base + 24 -> stays open.
        let flushed3 = resolve_closed_stream_components_before(&mut buf, Some(base + 24), lookup);
        assert_eq!(flushed3.findings.len(), 0);
        assert_eq!(buf.len(), 3);

        // Final flush (cutoff = None): drains all remaining components.
        let flushed_final = resolve_closed_stream_components_before(&mut buf, None, lookup);
        assert_eq!(buf.len(), 0);
        assert_eq!(flushed_final.findings.len(), 2);
        assert_eq!(
            (
                flushed_final.findings[0].detector_key.as_str(),
                flushed_final.findings[0].start,
                flushed_final.findings[0].end,
            ),
            ("weak", base + 5, base + 12)
        );
        assert_eq!(
            (
                flushed_final.findings[1].detector_key.as_str(),
                flushed_final.findings[1].start,
                flushed_final.findings[1].end,
            ),
            ("strong", base + 21, base + 25)
        );
    }

    #[test]
    fn stream_resolver_matches_usize_resolver_tie_breaks_and_out_of_order_buffer() {
        let keys = ["alpha", "beta"];
        let lookup_str = |id: DetectorId| keys[id.as_usize()];
        let lookup_opt = |id: DetectorId| keys.get(id.as_usize()).copied();

        let base = u64::from(u32::MAX) + 50_000;
        // Equal strength & confidence & length -> tie-break by detector_key ASC ("alpha" beats "beta"),
        // plus out-of-order candidate beyond cutoff that stays open until None.
        let mut usize_cands = vec![
            cand(1, Some(0), ValidatorStrength::None, 2, 8, 0.8),
            cand(0, Some(0), ValidatorStrength::None, 2, 8, 0.8),
            cand(1, Some(1), ValidatorStrength::None, 15, 20, 0.7),
        ];
        let mut accepted = Vec::new();
        let expected = resolve_conflicts(&mut usize_cands, &mut accepted, lookup_str);

        let mut stream_cands = vec![
            sc(
                1,
                Some(1),
                ValidatorStrength::None,
                base + 15,
                base + 20,
                0.7,
            ),
            sc(1, Some(0), ValidatorStrength::None, base + 2, base + 8, 0.8),
            sc(0, Some(0), ValidatorStrength::None, base + 2, base + 8, 0.8),
        ];
        let flushed1 =
            resolve_closed_stream_components_before(&mut stream_cands, Some(base + 10), lookup_opt);
        assert_eq!(flushed1.findings.len(), 1);
        assert_eq!(stream_cands.len(), 1);

        let flushed2 = resolve_closed_stream_components_before(&mut stream_cands, None, lookup_opt);
        assert_eq!(stream_cands.len(), 0);

        let mut combined = flushed1.findings;
        combined.extend(flushed2.findings);
        assert_eq!(combined.len(), expected.len());
        for (sf, c) in combined.iter().zip(expected.iter()) {
            assert_eq!(sf.detector_id, c.detector_id);
            assert_eq!(sf.detector_key, lookup_str(c.detector_id));
            assert_eq!(sf.field_index, c.field_index);
            assert_eq!(sf.start - base, c.start as u64);
            assert_eq!(sf.end - base, c.end as u64);
        }
    }

    #[test]
    fn stream_zero_length_at_cutoff_waits_for_watermark_past_cutoff() {
        let keys = ["det_zero", "det_one"];
        let lookup = |id: DetectorId| keys.get(id.as_usize()).copied();

        let base = u64::from(u32::MAX) + 10_000;
        let cutoff = base + 10;

        // Out-of-order later stripe pushed (det=1, cutoff, cutoff) while earlier stripe < cutoff finished,
        // and another batch with start >= cutoff has not yet arrived to push (det=0, cutoff, cutoff).
        let mut buf = vec![
            sc(0, None, ValidatorStrength::None, base + 2, base + 6, 0.7),
            sc(1, None, ValidatorStrength::None, cutoff, cutoff, 0.5),
        ];

        let flushed1 = resolve_closed_stream_components_before(&mut buf, Some(cutoff), lookup);
        assert_eq!(flushed1.findings.len(), 1);
        assert_eq!(flushed1.findings[0].start, base + 2);
        assert_eq!(flushed1.findings[0].end, base + 6);
        // (det=1, cutoff, cutoff) must remain in buf because start >= cutoff.
        assert_eq!(buf.len(), 1);
        assert_eq!(buf[0].detector_id, DetectorId(1));

        // Later batch adds (det=0, cutoff, cutoff).
        buf.push(sc(0, None, ValidatorStrength::None, cutoff, cutoff, 0.5));
        let flushed2 = resolve_closed_stream_components_before(&mut buf, Some(cutoff + 1), lookup);
        assert_eq!(buf.len(), 0);
        assert_eq!(flushed2.findings.len(), 2);
        assert_eq!(
            flushed2
                .findings
                .iter()
                .map(|f| (f.detector_id, f.start, f.end))
                .collect::<Vec<_>>(),
            vec![
                (DetectorId(0), cutoff, cutoff),
                (DetectorId(1), cutoff, cutoff),
            ]
        );
    }
}

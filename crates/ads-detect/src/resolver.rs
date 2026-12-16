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

/// Returns `true` when `detector_key` identifies a normative structured/prefixed composite
/// detector backed by a confirmed structural or checksum/crypto validator.
#[must_use]
pub fn is_enclosing_composite(detector_key: &str, strength: ValidatorStrength) -> bool {
    if strength < ValidatorStrength::StructuralOrDictionary {
        return false;
    }
    matches!(
        detector_key,
        "secret.dsn_uri"
            | "secret.slack_token"
            | "secret.github_pat"
            | "secret.gitlab_pat"
            | "secret.stripe_key"
            | "secret.openai_key"
            | "secret.npm_token"
            | "secret.pypi_token"
            | "secret.telegram_bot_token"
            | "secret.aws_access_key"
            | "secret.aws_secret_key"
            | "secret.gcp_api_key"
            | "secret.jwt"
            | "secret.pem_private_key"
            | "it.pem_certificate"
            | "finance.iban"
            | "crypto.bip39_seed"
            | "crypto.wallet.bch"
            | "crypto.wallet.btc_bech32"
            | "crypto.wallet.ltc_bech32"
            | "crypto.wallet.terra"
            | "crypto.wallet.tezos"
    )
}

#[inline]
fn dominates<C: ResolvableCandidate>(
    a: &C,
    b: &C,
    a_is_composite: bool,
    b_is_composite: bool,
) -> bool {
    a_is_composite
        && a.start() < a.end()
        && b.start() < b.end()
        && a.start() <= b.start()
        && a.end() >= b.end()
        && (a.byte_len() > b.byte_len()
            || (a.byte_len() == b.byte_len()
                && !b_is_composite
                && a.validator_strength() >= b.validator_strength()))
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

#[inline]
fn candidate_blocks<C: ResolvableCandidate>(
    u: usize,
    v: usize,
    component: &[C],
    is_comp: &[bool],
) -> bool {
    let a = &component[u];
    let b = &component[v];
    spans_overlap_ord(a.start(), a.end(), b.start(), b.end())
        && (dominates(a, b, is_comp[u], is_comp[v])
            || (u < v && !dominates(b, a, is_comp[v], is_comp[u])))
}

fn can_accept_candidate<C: ResolvableCandidate>(
    idx: usize,
    component: &[C],
    active: &[bool],
    is_comp: &[bool],
    composites: &[usize],
) -> bool {
    // Blocked by any active higher-priority candidate j < idx that overlaps `cand`
    // and is NOT dominated by `cand`.
    for (j, &is_active) in active.iter().enumerate().take(idx) {
        if is_active && candidate_blocks(j, idx, component, is_comp) {
            return false;
        }
    }
    // Blocked by any active composite j > idx that dominates `cand`.
    for &j in composites {
        if j > idx && active[j] && candidate_blocks(j, idx, component, is_comp) {
            return false;
        }
    }
    true
}

/// Finds the highest-priority (smallest `idx`) active candidate in any source SCC of the
/// blocking graph so cycle-breaking cannot eliminate downstream composites via nested spans.
fn find_source_scc_winner<C: ResolvableCandidate>(
    component: &[C],
    active: &[bool],
    is_comp: &[bool],
) -> Option<usize> {
    let n = component.len();
    let mut visited = vec![false; n];
    let mut finish_order = Vec::with_capacity(n);
    let mut stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if !active[start] || visited[start] {
            continue;
        }
        visited[start] = true;
        stack.push((start, 0));
        while let Some((u, next_v)) = stack.last_mut() {
            let u_idx = *u;
            let mut found = None;
            let mut v = *next_v;
            while v < n {
                if v != u_idx
                    && active[v]
                    && !visited[v]
                    && candidate_blocks(u_idx, v, component, is_comp)
                {
                    found = Some(v);
                    *next_v = v + 1;
                    break;
                }
                v += 1;
            }
            if let Some(next_node) = found {
                visited[next_node] = true;
                stack.push((next_node, 0));
            } else {
                stack.pop();
                finish_order.push(u_idx);
            }
        }
    }

    let mut scc_id = vec![usize::MAX; n];
    let mut num_sccs = 0usize;
    let mut rev_stack: Vec<usize> = Vec::new();

    for &root in finish_order.iter().rev() {
        if scc_id[root] != usize::MAX {
            continue;
        }
        let cid = num_sccs;
        num_sccs += 1;
        scc_id[root] = cid;
        rev_stack.push(root);
        while let Some(v) = rev_stack.pop() {
            for u in 0..n {
                if u != v
                    && active[u]
                    && scc_id[u] == usize::MAX
                    && candidate_blocks(u, v, component, is_comp)
                {
                    scc_id[u] = cid;
                    rev_stack.push(u);
                }
            }
        }
    }

    let mut scc_has_incoming = vec![false; num_sccs];
    for u in 0..n {
        if !active[u] {
            continue;
        }
        let su = scc_id[u];
        for v in 0..n {
            if u == v || !active[v] {
                continue;
            }
            let sv = scc_id[v];
            if su != sv && !scc_has_incoming[sv] && candidate_blocks(u, v, component, is_comp) {
                scc_has_incoming[sv] = true;
            }
        }
    }

    (0..n).find(|&idx| active[idx] && !scc_has_incoming[scc_id[idx]])
}

fn accept_candidate<C: ResolvableCandidate>(
    idx: usize,
    component: &[C],
    active: &mut [bool],
    winners: &mut Vec<C>,
) -> usize {
    let cand = component[idx];
    let start = cand.start();
    let end = cand.end();
    active[idx] = false;
    let mut deactivated = 1usize;
    winners.push(cand);
    for (k, slot) in active.iter_mut().enumerate() {
        if *slot && spans_overlap_ord(start, end, component[k].start(), component[k].end()) {
            *slot = false;
            deactivated += 1;
        }
    }
    deactivated
}

fn resolve_component_with_composites<'a, C: ResolvableCandidate>(
    component: &[C],
    first_composite_idx: usize,
    key_lookup: &impl Fn(DetectorId) -> &'a str,
    winners: &mut Vec<C>,
) -> usize {
    let n = component.len();
    let mut active = Vec::with_capacity(n);
    let mut is_comp = Vec::with_capacity(n);
    let mut composites = Vec::new();
    let mut remaining = 0usize;

    for (idx, &cand) in component.iter().enumerate() {
        if cand.start() >= cand.end() {
            winners.push(cand);
            active.push(false);
            is_comp.push(false);
        } else {
            let comp = match idx.cmp(&first_composite_idx) {
                Ordering::Less => false,
                Ordering::Equal => true,
                Ordering::Greater => is_enclosing_composite(
                    key_lookup(cand.detector_id()),
                    cand.validator_strength(),
                ),
            };
            if comp {
                composites.push(idx);
            }
            active.push(true);
            is_comp.push(comp);
            remaining += 1;
        }
    }

    let mut non_empty_winners = 0usize;
    while remaining > 0 {
        let mut accepted_any = false;
        for idx in 0..n {
            if !active[idx] {
                continue;
            }
            if can_accept_candidate(idx, component, &active, &is_comp, &composites) {
                remaining -= accept_candidate(idx, component, &mut active, winners);
                non_empty_winners += 1;
                accepted_any = true;
            }
        }
        if !accepted_any {
            if let Some(idx) = find_source_scc_winner(component, &active, &is_comp) {
                remaining -= accept_candidate(idx, component, &mut active, winners);
                non_empty_winners += 1;
            } else {
                break;
            }
        }
    }

    non_empty_winners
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
    let first_composite = component.iter().position(|c| {
        c.start() < c.end()
            && is_enclosing_composite(key_lookup(c.detector_id()), c.validator_strength())
    });

    let peak_accepted = if let Some(first_comp_idx) = first_composite {
        resolve_component_with_composites(component, first_comp_idx, key_lookup, winners)
    } else {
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
        let peak = accepted_spans.len();
        accepted_spans.clear();
        peak
    };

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

/// Resolves overlapping span conflicts by priority order:
/// `(ValidatorStrength DESC, confidence DESC, byte_len DESC, detector_key ASC, start ASC, end ASC)`,
/// giving acceptance-time dominance to enclosing composites via [`is_enclosing_composite`] when no
/// higher-priority non-dominated conflicting candidate defeats them.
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
        Candidate, StreamCandidate, cmp_output_order, cmp_priority, is_enclosing_composite,
        overlaps_accepted, resolve_closed_components_before,
        resolve_closed_stream_components_before, resolve_conflicts,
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

    #[test]
    fn enclosing_composite_dominates_nested_even_against_higher_validator_strength() {
        let keys = ["secret.slack_token", "ru.inn.12"];
        let lookup_str = |id: DetectorId| keys[id.as_usize()];
        let lookup_opt = |id: DetectorId| keys.get(id.as_usize()).copied();

        // secret.slack_token (StructuralOrDictionary, [0, 35)) encloses ru.inn.12 (ChecksumOrCrypto, [10, 22))
        let mut cands = vec![
            cand(1, None, ValidatorStrength::ChecksumOrCrypto, 10, 22, 0.99),
            cand(
                0,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                35,
                0.75,
            ),
        ];
        let mut accepted = Vec::new();
        let winners = resolve_conflicts(&mut cands, &mut accepted, lookup_str);
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].detector_id, DetectorId(0));

        // Same via resolve_closed_components_before across stripe cutoff inside composite
        let mut buf = vec![cand(
            0,
            None,
            ValidatorStrength::StructuralOrDictionary,
            0,
            35,
            0.75,
        )];
        let flushed1 =
            resolve_closed_components_before(&mut buf, &mut accepted, Some(10), lookup_str);
        assert_eq!(flushed1.winners.len(), 0);
        buf.push(cand(
            1,
            None,
            ValidatorStrength::ChecksumOrCrypto,
            10,
            22,
            0.99,
        ));
        let flushed2 = resolve_closed_components_before(&mut buf, &mut accepted, None, lookup_str);
        assert_eq!(flushed2.winners.len(), 1);
        assert_eq!(flushed2.winners[0].detector_id, DetectorId(0));

        // Same via resolve_closed_stream_components_before
        let base = u64::from(u32::MAX) + 1000;
        let mut stream_buf = vec![sc(
            0,
            None,
            ValidatorStrength::StructuralOrDictionary,
            base,
            base + 35,
            0.75,
        )];
        let sf1 =
            resolve_closed_stream_components_before(&mut stream_buf, Some(base + 10), lookup_opt);
        assert_eq!(sf1.findings.len(), 0);
        stream_buf.push(sc(
            1,
            None,
            ValidatorStrength::ChecksumOrCrypto,
            base + 10,
            base + 22,
            0.99,
        ));
        let sf2 = resolve_closed_stream_components_before(&mut stream_buf, None, lookup_opt);
        assert_eq!(sf2.findings.len(), 1);
        assert_eq!(sf2.findings[0].detector_key, "secret.slack_token");
    }

    #[test]
    fn enclosing_composite_equal_span_beats_generic_api_key_and_generic_yields_to_card_pan() {
        let keys = [
            "secret.aws_secret_key",
            "secret.gcp_api_key",
            "secret.generic_api_key",
            "card.pan",
        ];
        let lookup = |id: DetectorId| keys[id.as_usize()];
        let mut accepted = Vec::new();

        // 40 == 40: secret.aws_secret_key beats higher-confidence secret.generic_api_key at same strength
        let mut aws_vs_generic = vec![
            cand(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.99,
            ),
            cand(
                0,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.70,
            ),
        ];
        let w1 = resolve_conflicts(&mut aws_vs_generic, &mut accepted, lookup);
        assert_eq!(w1.len(), 1);
        assert_eq!(w1[0].detector_id, DetectorId(0));

        // 39 == 39: secret.gcp_api_key beats higher-confidence secret.generic_api_key at same strength
        let mut gcp_vs_generic = vec![
            cand(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                5,
                44,
                0.99,
            ),
            cand(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                5,
                44,
                0.70,
            ),
        ];
        let w2 = resolve_conflicts(&mut gcp_vs_generic, &mut accepted, lookup);
        assert_eq!(w2.len(), 1);
        assert_eq!(w2[0].detector_id, DetectorId(1));

        // secret.generic_api_key yields to card.pan (both equal span and enclosing span)
        let mut generic_vs_card_equal = vec![
            cand(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                16,
                0.99,
            ),
            cand(3, None, ValidatorStrength::ChecksumOrCrypto, 0, 16, 0.70),
        ];
        let w3 = resolve_conflicts(&mut generic_vs_card_equal, &mut accepted, lookup);
        assert_eq!(w3.len(), 1);
        assert_eq!(w3[0].detector_id, DetectorId(3));

        let mut generic_enclosing_card = vec![
            cand(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                32,
                0.99,
            ),
            cand(3, None, ValidatorStrength::ChecksumOrCrypto, 8, 24, 0.70),
        ];
        let w4 = resolve_conflicts(&mut generic_enclosing_card, &mut accepted, lookup);
        assert_eq!(w4.len(), 1);
        assert_eq!(w4[0].detector_id, DetectorId(3));
    }

    #[test]
    fn enclosing_composite_with_none_strength_does_not_dominate() {
        let keys = ["secret.slack_token", "ru.inn.12", "secret.generic_api_key"];
        let lookup = |id: DetectorId| keys[id.as_usize()];
        let mut accepted = Vec::new();

        // ValidatorStrength::None must NOT grant composite dominance
        let mut cands = vec![
            cand(0, None, ValidatorStrength::None, 0, 35, 0.95),
            cand(1, None, ValidatorStrength::ChecksumOrCrypto, 10, 22, 0.70),
        ];
        let winners = resolve_conflicts(&mut cands, &mut accepted, lookup);
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].detector_id, DetectorId(1));

        // Equal span with None strength: resolves strictly by cmp_priority (confidence)
        let mut eq = vec![
            cand(0, None, ValidatorStrength::None, 0, 35, 0.70),
            cand(2, None, ValidatorStrength::None, 0, 35, 0.95),
        ];
        let eq_winners = resolve_conflicts(&mut eq, &mut accepted, lookup);
        assert_eq!(eq_winners.len(), 1);
        assert_eq!(eq_winners[0].detector_id, DetectorId(2));
    }

    #[test]
    fn external_conflict_defeats_composite_and_preserves_nested_candidate() {
        let keys = ["card.pan", "secret.slack_token", "ru.inn.12"];
        let lookup_str = |id: DetectorId| keys[id.as_usize()];
        let lookup_opt = |id: DetectorId| keys.get(id.as_usize()).copied();

        // C (card.pan [0, 16)) overlaps left edge of A (secret.slack_token [10, 45))
        // without touching nested B (ru.inn.12 [25, 37)).
        // B has highest confidence, C beats A -> C wins, A is rejected, B survives!
        let input = vec![
            cand(2, None, ValidatorStrength::ChecksumOrCrypto, 25, 37, 0.99),
            cand(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                10,
                45,
                0.80,
            ),
            cand(0, None, ValidatorStrength::ChecksumOrCrypto, 0, 16, 0.90),
        ];

        let mut cands = input.clone();
        let mut accepted = Vec::new();
        let winners = resolve_conflicts(&mut cands, &mut accepted, lookup_str);
        assert_eq!(
            winners.iter().map(|w| w.detector_id).collect::<Vec<_>>(),
            vec![DetectorId(0), DetectorId(2)]
        );

        // Also when C has lower confidence than A, wait: if C is ChecksumOrCrypto > StructuralOrDictionary, C still beats A.
        // Verify resolve_closed_components_before across stripe boundaries (cutoffs at 15, 30, None)
        let mut buf = vec![input[2], input[1]];
        let f1 = resolve_closed_components_before(&mut buf, &mut accepted, Some(15), lookup_str);
        assert_eq!(f1.winners.len(), 0);
        buf.push(input[0]);
        let f2 = resolve_closed_components_before(&mut buf, &mut accepted, Some(30), lookup_str);
        assert_eq!(f2.winners.len(), 0);
        let f3 = resolve_closed_components_before(&mut buf, &mut accepted, None, lookup_str);
        assert_eq!(
            f3.winners.iter().map(|w| w.detector_id).collect::<Vec<_>>(),
            vec![DetectorId(0), DetectorId(2)]
        );

        // Verify resolve_closed_stream_components_before
        let base = u64::from(u32::MAX) + 500;
        let mut sbuf = vec![
            sc(
                0,
                None,
                ValidatorStrength::ChecksumOrCrypto,
                base,
                base + 16,
                0.90,
            ),
            sc(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                base + 10,
                base + 45,
                0.80,
            ),
        ];
        let sf1 = resolve_closed_stream_components_before(&mut sbuf, Some(base + 20), lookup_opt);
        assert_eq!(sf1.findings.len(), 0);
        sbuf.push(sc(
            2,
            None,
            ValidatorStrength::ChecksumOrCrypto,
            base + 25,
            base + 37,
            0.99,
        ));
        let sf2 = resolve_closed_stream_components_before(&mut sbuf, None, lookup_opt);
        assert_eq!(
            sf2.findings
                .iter()
                .map(|f| f.detector_key.as_str())
                .collect::<Vec<_>>(),
            vec!["card.pan", "ru.inn.12"]
        );
    }

    #[test]
    fn nested_composite_chain_and_partial_overlap_composites_resolve_correctly() {
        let keys = [
            "secret.pem_private_key",
            "secret.jwt",
            "ru.inn.12",
            "card.pan",
            "secret.slack_token",
        ];
        let lookup = |id: DetectorId| keys[id.as_usize()];
        let mut accepted = Vec::new();

        // Chain A1 [0, 100) -> A2 [20, 80) -> B [40, 52): A1 wins alone
        let mut chain = vec![
            cand(2, None, ValidatorStrength::ChecksumOrCrypto, 40, 52, 0.99),
            cand(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                20,
                80,
                0.95,
            ),
            cand(
                0,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                100,
                0.70,
            ),
        ];
        let w1 = resolve_conflicts(&mut chain, &mut accepted, lookup);
        assert_eq!(w1.len(), 1);
        assert_eq!(w1[0].detector_id, DetectorId(0));

        // External C [0, 15) crosses left edge of A1 [10, 100) without touching A2 [20, 80) -> [C, A2] win
        let mut chain_ext = vec![
            cand(2, None, ValidatorStrength::ChecksumOrCrypto, 40, 52, 0.99),
            cand(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                20,
                80,
                0.95,
            ),
            cand(
                0,
                None,
                ValidatorStrength::StructuralOrDictionary,
                10,
                100,
                0.70,
            ),
            cand(3, None, ValidatorStrength::ChecksumOrCrypto, 0, 15, 0.90),
        ];
        let w2 = resolve_conflicts(&mut chain_ext, &mut accepted, lookup);
        assert_eq!(
            w2.iter().map(|w| w.detector_id).collect::<Vec<_>>(),
            vec![DetectorId(3), DetectorId(1)]
        );

        // Two partially overlapping composites without mutual dominance resolve by cmp_priority
        let mut partial = vec![
            cand(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                30,
                0.80,
            ),
            cand(
                4,
                None,
                ValidatorStrength::StructuralOrDictionary,
                20,
                50,
                0.92,
            ),
        ];
        let w3 = resolve_conflicts(&mut partial, &mut accepted, lookup);
        assert_eq!(w3.len(), 1);
        assert_eq!(w3[0].detector_id, DetectorId(4));

        // Two equal-span composites without mutual dominance resolve by cmp_priority
        let mut eq_comp = vec![
            cand(
                1,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.80,
            ),
            cand(
                4,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.92,
            ),
        ];
        let w4 = resolve_conflicts(&mut eq_comp, &mut accepted, lookup);
        assert_eq!(w4.len(), 1);
        assert_eq!(w4[0].detector_id, DetectorId(4));
    }

    #[test]
    fn is_enclosing_composite_matches_exact_normative_key_set() {
        let normative_keys = [
            "secret.dsn_uri",
            "secret.slack_token",
            "secret.github_pat",
            "secret.gitlab_pat",
            "secret.stripe_key",
            "secret.openai_key",
            "secret.npm_token",
            "secret.pypi_token",
            "secret.telegram_bot_token",
            "secret.aws_access_key",
            "secret.aws_secret_key",
            "secret.gcp_api_key",
            "secret.jwt",
            "secret.pem_private_key",
            "it.pem_certificate",
            "finance.iban",
            "crypto.bip39_seed",
            "crypto.wallet.bch",
            "crypto.wallet.btc_bech32",
            "crypto.wallet.ltc_bech32",
            "crypto.wallet.terra",
            "crypto.wallet.tezos",
        ];
        for key in normative_keys {
            assert!(
                !is_enclosing_composite(key, ValidatorStrength::None),
                "{key} with None must be false"
            );
            assert!(
                is_enclosing_composite(key, ValidatorStrength::StructuralOrDictionary),
                "{key} with StructuralOrDictionary must be true"
            );
            assert!(
                is_enclosing_composite(key, ValidatorStrength::ChecksumOrCrypto),
                "{key} with ChecksumOrCrypto must be true"
            );
        }

        let excluded_keys = [
            "secret.generic_api_key",
            "crypto.wallet.btc",
            "crypto.wallet.eth",
            "crypto.wallet.ltc",
            "crypto.wallet.xmr",
            "crypto.wallet.tron",
            "card.pan",
            "ru.inn.12",
            "pii.email",
        ];
        for key in excluded_keys {
            for strength in [
                ValidatorStrength::None,
                ValidatorStrength::StructuralOrDictionary,
                ValidatorStrength::ChecksumOrCrypto,
            ] {
                assert!(
                    !is_enclosing_composite(key, strength),
                    "{key} with {strength:?} must be excluded"
                );
            }
        }
    }

    #[test]
    fn composite_three_cycle_terminates_deterministically_across_all_resolvers() {
        let keys = ["secret.slack_token", "ru.inn.12", "card.pan"];
        let lookup_str = |id: DetectorId| keys[id.as_usize()];
        let lookup_opt = |id: DetectorId| keys.get(id.as_usize()).copied();

        // Cycle: A (composite Structural [0, 40), 0.80) dominates B (Checksum [10, 22), 0.99);
        // B beats C (Checksum [15, 50), 0.95) by cmp_priority; C beats A by cmp_priority.
        let cands = vec![
            cand(
                0,
                Some(1),
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.80,
            ),
            cand(
                1,
                Some(1),
                ValidatorStrength::ChecksumOrCrypto,
                10,
                22,
                0.99,
            ),
            cand(
                2,
                Some(1),
                ValidatorStrength::ChecksumOrCrypto,
                15,
                50,
                0.95,
            ),
            cand(1, Some(0), ValidatorStrength::ChecksumOrCrypto, 5, 17, 0.90),
            cand(
                0,
                Some(0),
                ValidatorStrength::StructuralOrDictionary,
                0,
                30,
                0.70,
            ),
        ];
        let mut accepted = Vec::new();
        let w_all = resolve_conflicts(&mut cands.clone(), &mut accepted, lookup_str);
        assert_eq!(
            w_all
                .iter()
                .map(|w| (w.field_index, w.detector_id, w.start, w.end))
                .collect::<Vec<_>>(),
            vec![
                (Some(0), DetectorId(0), 0, 30),
                (Some(1), DetectorId(1), 10, 22),
            ]
        );

        let mut buf = cands;
        let f = resolve_closed_components_before(&mut buf, &mut accepted, None, lookup_str);
        assert_eq!(f.winners, w_all);

        let mut sbuf = vec![
            sc(
                0,
                Some(1),
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.80,
            ),
            sc(
                1,
                Some(1),
                ValidatorStrength::ChecksumOrCrypto,
                10,
                22,
                0.99,
            ),
            sc(
                2,
                Some(1),
                ValidatorStrength::ChecksumOrCrypto,
                15,
                50,
                0.95,
            ),
            sc(1, Some(0), ValidatorStrength::ChecksumOrCrypto, 5, 17, 0.90),
            sc(
                0,
                Some(0),
                ValidatorStrength::StructuralOrDictionary,
                0,
                30,
                0.70,
            ),
        ];
        let sf = resolve_closed_stream_components_before(&mut sbuf, None, lookup_opt);
        assert_eq!(
            sf.findings
                .iter()
                .map(|f| (f.field_index, f.detector_id, f.start, f.end))
                .collect::<Vec<_>>(),
            vec![
                (Some(0), DetectorId(0), 0, 30),
                (Some(1), DetectorId(1), 10, 22),
            ]
        );
    }

    #[test]
    fn cycle_fallback_breaks_source_scc_without_letting_downstream_nested_defeat_composite() {
        let keys = [
            "ru.inn.12",
            "card.pan",
            "secret.pem_private_key",
            "secret.slack_token",
        ];
        let lookup_str = |id: DetectorId| keys[id.as_usize()];
        let lookup_opt = |id: DetectorId| keys.get(id.as_usize()).copied();

        // Scenario 1: A [10, 40) <-> B [20, 32) <-> C [25, 50) form source SCC;
        // A also blocks A2 [0, 15), and A2 dominates E [0, 8) (highest cmp_priority globally).
        // Source SCC {A, B, C} must be broken at B, freeing A2 to suppress E -> [A2, B].
        let cands = vec![
            cand(0, None, ValidatorStrength::ChecksumOrCrypto, 0, 8, 0.995), // E
            cand(0, None, ValidatorStrength::ChecksumOrCrypto, 20, 32, 0.99), // B
            cand(1, None, ValidatorStrength::ChecksumOrCrypto, 25, 50, 0.95), // C
            cand(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                10,
                40,
                0.85,
            ), // A
            cand(
                3,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                15,
                0.80,
            ), // A2
        ];
        let mut accepted = Vec::new();
        let winners = resolve_conflicts(&mut cands.clone(), &mut accepted, lookup_str);
        assert_eq!(
            winners
                .iter()
                .map(|w| (w.detector_id, w.start, w.end))
                .collect::<Vec<_>>(),
            vec![(DetectorId(3), 0, 15), (DetectorId(0), 20, 32)]
        );

        let mut buf = cands;
        let flushed = resolve_closed_components_before(&mut buf, &mut accepted, None, lookup_str);
        assert_eq!(flushed.winners, winners);

        let mut sbuf = vec![
            sc(0, None, ValidatorStrength::ChecksumOrCrypto, 0, 8, 0.995),
            sc(0, None, ValidatorStrength::ChecksumOrCrypto, 20, 32, 0.99),
            sc(1, None, ValidatorStrength::ChecksumOrCrypto, 25, 50, 0.95),
            sc(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                10,
                40,
                0.85,
            ),
            sc(
                3,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                15,
                0.80,
            ),
        ];
        let sf = resolve_closed_stream_components_before(&mut sbuf, None, lookup_opt);
        assert_eq!(
            sf.findings
                .iter()
                .map(|f| (f.detector_id, f.start, f.end))
                .collect::<Vec<_>>(),
            vec![(DetectorId(3), 0, 15), (DetectorId(0), 20, 32)]
        );

        // Scenario 2: Nested composite chain A [0, 40) -> A2 [0, 10) -> E [2, 8)
        // combined with source SCC A -> B [10, 22) -> C [15, 50) -> A.
        let mut nested_chain_cycle = vec![
            cand(0, None, ValidatorStrength::ChecksumOrCrypto, 2, 8, 0.995), // E
            cand(0, None, ValidatorStrength::ChecksumOrCrypto, 10, 22, 0.99), // B
            cand(1, None, ValidatorStrength::ChecksumOrCrypto, 15, 50, 0.95), // C
            cand(
                2,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                40,
                0.85,
            ), // A
            cand(
                3,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                10,
                0.80,
            ), // A2
        ];
        let w2 = resolve_conflicts(&mut nested_chain_cycle, &mut accepted, lookup_str);
        assert_eq!(
            w2.iter()
                .map(|w| (w.detector_id, w.start, w.end))
                .collect::<Vec<_>>(),
            vec![(DetectorId(3), 0, 10), (DetectorId(0), 10, 22)]
        );
    }

    #[test]
    fn equal_span_composite_does_not_dominate_higher_validator_strength_non_composite() {
        let keys = ["secret.aws_secret_key", "card.pan"];
        let lookup = |id: DetectorId| keys[id.as_usize()];
        let mut accepted = Vec::new();

        // Equal span [0, 16): composite StructuralOrDictionary (higher confidence) vs non-composite ChecksumOrCrypto.
        // Because strength(a) < strength(b), composite must NOT dominate -> card.pan wins.
        let mut cands = vec![
            cand(
                0,
                None,
                ValidatorStrength::StructuralOrDictionary,
                0,
                16,
                0.99,
            ),
            cand(1, None, ValidatorStrength::ChecksumOrCrypto, 0, 16, 0.70),
        ];
        let winners = resolve_conflicts(&mut cands, &mut accepted, lookup);
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].detector_id, DetectorId(1));
    }
}

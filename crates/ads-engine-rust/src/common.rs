//! Shared compiled rule metadata, scratch budget accounting, and L0 emission validation.

use std::cell::Cell;
use std::marker::PhantomData;
use std::mem::size_of;

use ads_pattern::{BoundaryRule, LinearPattern, MatchSpan, PatternScratch};
use regex_automata::hybrid;

use crate::{ADS_SCRATCH_MIN_BYTES, CandidateSpan, EngineError, EngineTier, ScanWindowContext};

#[derive(Debug, Clone)]
pub(crate) struct CompiledRuleMeta {
    pub(crate) rule_index: usize,
    pub(crate) linear: LinearPattern,
    pub(crate) boundary: BoundaryRule,
    pub(crate) min_match_bytes: usize,
    pub(crate) max_match_bytes: usize,
}

impl CompiledRuleMeta {
    pub(crate) fn from_linear(
        rule_index: usize,
        linear: LinearPattern,
        boundary: BoundaryRule,
    ) -> Self {
        let min_match_bytes = linear.min_match_bytes();
        let max_match_bytes = linear.max_match_bytes();
        Self {
            rule_index,
            linear,
            boundary,
            min_match_bytes,
            max_match_bytes,
        }
    }
}

/// Checks whether `[val_start, val_end)` belongs to `ctx.core_range` ownership.
#[inline]
#[must_use]
pub(crate) fn contains_match_start(
    ctx: &ScanWindowContext<'_>,
    val_start: usize,
    val_end: usize,
) -> bool {
    if val_start >= ctx.core_range.start && val_start < ctx.core_range.end {
        return true;
    }
    val_start == val_end
        && val_start == ctx.text.len()
        && ctx.is_eof
        && ctx.core_range.end == ctx.text.len()
}

/// Mutable per-worker execution state strictly bounded by `budget_max_bytes`.
#[derive(Debug)]
pub struct EngineScratch {
    pub(crate) plan_id: u64,
    pub(crate) budget_max_bytes: usize,
    pub(crate) peak_bytes: usize,
    pub(crate) window_peak_bytes: usize,
    pub(crate) hybrid_gave_up_count: u64,
    pub(crate) tier: EngineTier,
    pub(crate) fwd_cache: Option<Box<hybrid::dfa::Cache>>,
    pub(crate) rev_cache: Option<Box<hybrid::dfa::Cache>>,
    pub(crate) fwd_cache_limit: usize,
    pub(crate) rev_cache_limit: usize,
    pub(crate) pattern_scratch: PatternScratch,
    pub(crate) folded_buf: Vec<u8>,
    pub(crate) borrowed_folded_bytes: usize,
    pub(crate) token_fold_buf: Vec<u8>,
    pub(crate) aw_regions: Vec<(usize, usize, usize)>,
    pub(crate) candidates: Vec<CandidateSpan>,
    pub(crate) _not_sync: PhantomData<Cell<()>>,
}

impl EngineScratch {
    pub(crate) fn init(
        plan_id: u64,
        budget_max_bytes: usize,
        tier: EngineTier,
        fwd_cache: Option<Box<hybrid::dfa::Cache>>,
        rev_cache: Option<Box<hybrid::dfa::Cache>>,
        fwd_cache_limit: usize,
        rev_cache_limit: usize,
    ) -> Result<Self, EngineError> {
        let mut scratch = Self {
            plan_id,
            budget_max_bytes,
            peak_bytes: 0,
            window_peak_bytes: 0,
            hybrid_gave_up_count: 0,
            tier,
            fwd_cache,
            rev_cache,
            fwd_cache_limit,
            rev_cache_limit,
            pattern_scratch: PatternScratch::with_max_bytes(budget_max_bytes),
            folded_buf: Vec::new(),
            borrowed_folded_bytes: 0,
            token_fold_buf: Vec::new(),
            aw_regions: Vec::new(),
            candidates: Vec::new(),
            _not_sync: PhantomData,
        };
        scratch.charge_bytes(0)?;
        Ok(scratch)
    }

    /// Returns the `plan_id` this scratch is bound to.
    #[must_use]
    pub const fn plan_id(&self) -> u64 {
        self.plan_id
    }

    /// Returns the validated budget limit in bytes.
    #[must_use]
    pub const fn budget_max_bytes(&self) -> usize {
        self.budget_max_bytes
    }

    /// Returns peak observed working-buffer usage in bytes across all scans.
    #[must_use]
    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    /// Returns peak observed working-buffer usage in bytes during the current/last `scan_window`.
    #[must_use]
    pub const fn window_peak_bytes(&self) -> usize {
        self.window_peak_bytes
    }

    /// Returns how many times `hybrid::dfa::DFA` fell back due to `MatchErrorKind::GaveUp`.
    #[must_use]
    pub const fn hybrid_gave_up_count(&self) -> u64 {
        self.hybrid_gave_up_count
    }

    /// Returns the active [`EngineTier`] for this scratch.
    #[must_use]
    pub const fn tier(&self) -> EngineTier {
        self.tier
    }

    /// Clears transient candidate buffers while retaining allocated capacity within budget.
    pub fn reset(&mut self) {
        self.candidates.clear();
        self.aw_regions.clear();
        self.folded_buf.clear();
        self.borrowed_folded_bytes = 0;
        self.token_fold_buf.clear();
        self.release_if_over_budget();
        self.window_peak_bytes = self.current_used_bytes();
    }

    pub(crate) fn release_if_over_budget(&mut self) {
        let cap_limit = if self.budget_max_bytes <= 16_384 {
            0
        } else {
            self.budget_max_bytes / 4
        };
        if self.token_fold_buf.capacity() > cap_limit
            || self.current_used_bytes() > self.budget_max_bytes
        {
            self.token_fold_buf = Vec::new();
        }
        if self.borrowed_folded_bytes == 0
            && (self.folded_buf.capacity() > cap_limit
                || self.current_used_bytes() > self.budget_max_bytes)
        {
            self.folded_buf = Vec::new();
        }
    }

    /// Returns the candidate spans produced by the last scan call.
    #[must_use]
    pub fn candidates(&self) -> &[CandidateSpan] {
        &self.candidates
    }

    /// Returns the current live working-buffer usage in bytes.
    #[must_use]
    pub fn current_used_bytes(&self) -> usize {
        let fwd_bytes = self
            .fwd_cache
            .as_ref()
            .map_or(0, |c| size_of::<hybrid::dfa::Cache>() + c.memory_usage());
        let rev_bytes = self
            .rev_cache
            .as_ref()
            .map_or(0, |c| size_of::<hybrid::dfa::Cache>() + c.memory_usage());
        let ps_bytes = self.pattern_scratch.total_bytes();
        let folded_bytes = self.folded_buf.capacity().max(self.borrowed_folded_bytes);
        let token_fold_bytes = self.token_fold_buf.capacity();
        let aw_bytes = self
            .aw_regions
            .len()
            .saturating_mul(size_of::<(usize, usize, usize)>());
        let cand_bytes = self
            .candidates
            .len()
            .saturating_mul(size_of::<CandidateSpan>());

        fwd_bytes
            .saturating_add(rev_bytes)
            .saturating_add(ps_bytes)
            .saturating_add(folded_bytes)
            .saturating_add(token_fold_bytes)
            .saturating_add(aw_bytes)
            .saturating_add(cand_bytes)
    }

    pub(crate) fn charge_bytes(&mut self, extra_bytes: usize) -> Result<(), EngineError> {
        let used = self.current_used_bytes().saturating_add(extra_bytes);
        if used > self.budget_max_bytes {
            return Err(EngineError::ScratchLimitExceeded {
                used_or_requested: used,
                limit: self.budget_max_bytes,
            });
        }
        if used > self.window_peak_bytes {
            self.window_peak_bytes = used;
        }
        if used > self.peak_bytes {
            self.peak_bytes = used;
        }
        Ok(())
    }

    pub(crate) fn prepare_pattern_scratch(
        &mut self,
        linear: &LinearPattern,
    ) -> Result<usize, EngineError> {
        let base_without_ps = self
            .current_used_bytes()
            .saturating_sub(self.pattern_scratch.total_bytes());
        let ps_limit = self.budget_max_bytes.saturating_sub(base_without_ps);
        self.pattern_scratch
            .prepare_for(linear, ps_limit)
            .map_err(|e| EngineError::ScratchLimitExceeded {
                used_or_requested: base_without_ps.saturating_add(e.required_bytes),
                limit: self.budget_max_bytes,
            })?;
        Ok(base_without_ps)
    }

    pub(crate) fn push_candidate(&mut self, span: CandidateSpan) -> Result<(), EngineError> {
        self.candidates.push(span);
        self.charge_bytes(0)
    }

    /// Emits a candidate span whose pattern match was already verified by an exact 1:1 DFA
    /// built via [`crate::hir::expr_to_hir`], checking only window ownership and boundaries.
    pub(crate) fn push_dfa_verified_detector_span(
        &mut self,
        rule: &CompiledRuleMeta,
        ctx: &ScanWindowContext<'_>,
        val_start: usize,
        val_end: usize,
    ) -> Result<bool, EngineError> {
        if !passes_span_and_boundary(rule, ctx, val_start, val_end) {
            return Ok(false);
        }

        debug_assert!(
            rule.linear.is_anchored_match(&ctx.text[val_start..val_end]),
            "DFA-verified span [{val_start}..{val_end}] failed LinearPattern::is_anchored_match for rule {}",
            rule.rule_index
        );

        self.push_candidate(CandidateSpan {
            rule_index: rule.rule_index,
            start: val_start,
            end: val_end,
        })?;
        Ok(true)
    }

    pub(crate) fn push_validated_detector_span(
        &mut self,
        rule: &CompiledRuleMeta,
        ctx: &ScanWindowContext<'_>,
        val_start: usize,
        val_end: usize,
    ) -> Result<bool, EngineError> {
        if !passes_span_and_boundary(rule, ctx, val_start, val_end) {
            return Ok(false);
        }

        let base_without_ps = self.prepare_pattern_scratch(&rule.linear)?;

        let matched = rule
            .linear
            .is_anchored_match_with_scratch(
                &ctx.text[val_start..val_end],
                &mut self.pattern_scratch,
            )
            .map_err(|e| EngineError::ScratchLimitExceeded {
                used_or_requested: base_without_ps.saturating_add(e.required_bytes),
                limit: self.budget_max_bytes,
            })?;

        if !matched {
            return Ok(false);
        }

        self.push_candidate(CandidateSpan {
            rule_index: rule.rule_index,
            start: val_start,
            end: val_end,
        })?;
        Ok(true)
    }

    /// Streams matches starting at `val_start` and pushes validated candidates with accurate billing.
    pub(crate) fn emit_matches_from_offset(
        &mut self,
        rule: &CompiledRuleMeta,
        ctx: &ScanWindowContext<'_>,
        val_start: usize,
    ) -> Result<(), EngineError> {
        let base_without_ps = self.prepare_pattern_scratch(&rule.linear)?;

        let base_without_candidates = self.current_used_bytes().saturating_sub(
            self.candidates
                .len()
                .saturating_mul(size_of::<CandidateSpan>()),
        );
        let budget = self.budget_max_bytes;
        let candidates = &mut self.candidates;
        let peak_bytes = &mut self.peak_bytes;
        let window_peak_bytes = &mut self.window_peak_bytes;
        let ps = &mut self.pattern_scratch;

        rule.linear
            .try_for_each_match_from_with_scratch(ctx.text, val_start, ps, |val_end| {
                if !passes_span_and_boundary(rule, ctx, val_start, val_end) {
                    return Ok(());
                }
                push_and_bill_candidate(
                    candidates,
                    peak_bytes,
                    window_peak_bytes,
                    base_without_candidates,
                    budget,
                    CandidateSpan {
                        rule_index: rule.rule_index,
                        start: val_start,
                        end: val_end,
                    },
                )
            })
            .map_err(|e| EngineError::ScratchLimitExceeded {
                used_or_requested: base_without_ps.saturating_add(e.required_bytes),
                limit: budget,
            })?
    }

    /// Streams overlapping matches inside `ctx.text[region_start..region_end]` matching `predicate`.
    pub(crate) fn emit_overlapping_in_region(
        &mut self,
        rule: &CompiledRuleMeta,
        ctx: &ScanWindowContext<'_>,
        region_start: usize,
        region_end: usize,
        mut predicate: impl FnMut(usize, usize) -> bool,
    ) -> Result<(), EngineError> {
        if region_start >= region_end || region_end > ctx.text.len() {
            return Ok(());
        }
        let base_without_ps = self.prepare_pattern_scratch(&rule.linear)?;

        let base_without_candidates = self.current_used_bytes().saturating_sub(
            self.candidates
                .len()
                .saturating_mul(size_of::<CandidateSpan>()),
        );
        let budget = self.budget_max_bytes;
        let candidates = &mut self.candidates;
        let peak_bytes = &mut self.peak_bytes;
        let window_peak_bytes = &mut self.window_peak_bytes;
        let ps = &mut self.pattern_scratch;

        let region_slice = &ctx.text[region_start..region_end];
        rule.linear
            .try_for_each_overlapping_match_with_scratch(region_slice, ps, |span: MatchSpan| {
                let val_start = region_start + span.start;
                let val_end = region_start + span.end;
                if !passes_span_and_boundary(rule, ctx, val_start, val_end) {
                    return Ok(());
                }
                if !predicate(val_start, val_end) {
                    return Ok(());
                }
                push_and_bill_candidate(
                    candidates,
                    peak_bytes,
                    window_peak_bytes,
                    base_without_candidates,
                    budget,
                    CandidateSpan {
                        rule_index: rule.rule_index,
                        start: val_start,
                        end: val_end,
                    },
                )
            })
            .map_err(|e| EngineError::ScratchLimitExceeded {
                used_or_requested: base_without_ps.saturating_add(e.required_bytes),
                limit: budget,
            })?
    }
}

fn passes_span_and_boundary(
    rule: &CompiledRuleMeta,
    ctx: &ScanWindowContext<'_>,
    val_start: usize,
    val_end: usize,
) -> bool {
    if val_start > val_end || val_end > ctx.text.len() {
        return false;
    }
    if !ctx.text.is_char_boundary(val_start) || !ctx.text.is_char_boundary(val_end) {
        return false;
    }
    if !contains_match_start(ctx, val_start, val_end) {
        return false;
    }
    rule.boundary
        .check_boundaries(ctx.text, val_start, val_end, ctx.is_bof, ctx.is_eof)
}

fn push_and_bill_candidate(
    candidates: &mut Vec<CandidateSpan>,
    peak_bytes: &mut usize,
    window_peak_bytes: &mut usize,
    base_without_candidates: usize,
    budget: usize,
    span: CandidateSpan,
) -> Result<(), EngineError> {
    candidates.push(span);
    let used = base_without_candidates
        .saturating_add(candidates.len().saturating_mul(size_of::<CandidateSpan>()));
    if used > budget {
        return Err(EngineError::ScratchLimitExceeded {
            used_or_requested: used,
            limit: budget,
        });
    }
    if used > *window_peak_bytes {
        *window_peak_bytes = used;
    }
    if used > *peak_bytes {
        *peak_bytes = used;
    }
    Ok(())
}

pub(crate) fn validate_budget(budget_max_bytes: usize) -> Result<usize, EngineError> {
    if budget_max_bytes == 0 {
        return Ok(crate::DEFAULT_SCRATCH_MAX_BYTES);
    }
    if budget_max_bytes < ADS_SCRATCH_MIN_BYTES {
        return Err(EngineError::ScratchLimitExceeded {
            used_or_requested: budget_max_bytes,
            limit: ADS_SCRATCH_MIN_BYTES,
        });
    }
    Ok(budget_max_bytes)
}

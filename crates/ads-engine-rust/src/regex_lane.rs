//! Contour B (`RegexLane`): RE2-style Multi-Pattern DFA with Tier 0 `dense::DFA`
//! promotion (`<= 256 KiB`), Tier 1 `hybrid::dfa::DFA` overlapping match recovery,
//! `GaveUp` fallback, and Tier 2 `CompactFallback` (`PatternScratch`) under `ScratchBudget`.

use std::mem::size_of;

use ads_pack::RecognizerSpec;
use ads_validate::DictionaryProvider;
use regex_automata::dfa::{
    Automaton as DenseAutomaton, OverlappingState as DenseOverlappingState, StartKind, dense,
};
use regex_automata::hybrid::dfa::{self as hybrid_dfa, OverlappingState as HybridOverlappingState};
use regex_automata::nfa::thompson::{NFA, WhichCaptures};
use regex_automata::{Anchored, Input, MatchErrorKind, MatchKind, PatternID};

use crate::case_fold::{align_utf8_left, align_utf8_right};
use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::hir::expr_to_hir;
use crate::{DenseDfaStatus, EngineError, EngineTier, ScanWindowContext};

/// Tier 0 immutable `dense::DFA` size limit in bytes (`256 KiB`).
pub const TIER0_DENSE_DFA_LIMIT_BYTES: usize = 256 * 1024;
const DETERMINIZE_LIMIT_BYTES: usize = 2 * 1024 * 1024;
const HYBRID_FWD_CAP_BYTES: usize = 1024 * 1024;
const HYBRID_REV_CAP_BYTES: usize = 256 * 1024;
const MIN_HYBRID_HEADROOM_BYTES: usize = 16_384;

#[derive(Debug)]
enum FwdEngine {
    Empty,
    Dense(dense::DFA<Vec<u32>>),
    Hybrid(hybrid_dfa::DFA),
}

#[derive(Debug)]
enum RevEngine {
    None,
    Dense(dense::DFA<Vec<u32>>),
    Hybrid(hybrid_dfa::DFA),
}

/// Compiled Contour B state (`Send + Sync`).
#[derive(Debug)]
pub(crate) struct RegexLane {
    rules: Vec<CompiledRuleMeta>,
    fwd: FwdEngine,
    rev: RevEngine,
    dense_dfa_status: DenseDfaStatus,
}

impl RegexLane {
    pub(crate) fn build(
        rules: &[(usize, &ads_pack::Detector, &dyn DictionaryProvider)],
    ) -> Result<Self, EngineError> {
        let mut compiled_rules = Vec::new();
        let mut hirs = Vec::new();
        let mut any_variable_len = false;

        for &(rule_index, det, _) in rules {
            if !matches!(det.recognizer, RecognizerSpec::Regex) {
                continue;
            }
            let Some(linear) = det.pattern.as_linear() else {
                continue;
            };
            if !linear.required_literal_prefixes().is_empty() {
                continue;
            }
            let meta =
                CompiledRuleMeta::from_linear(rule_index, linear.clone(), det.boundary.clone());
            if meta.min_match_bytes != meta.max_match_bytes {
                any_variable_len = true;
            }
            hirs.push(expr_to_hir(linear.expr()));
            compiled_rules.push(meta);
        }

        if compiled_rules.is_empty() {
            return Ok(Self {
                rules: compiled_rules,
                fwd: FwdEngine::Empty,
                rev: RevEngine::None,
                dense_dfa_status: DenseDfaStatus::Empty,
            });
        }

        let (fwd, fwd_status) = build_fwd_engine(&hirs, HYBRID_FWD_CAP_BYTES)?;
        let (rev, rev_status) = if any_variable_len {
            let (rev_engine, status) = build_rev_engine(&hirs, HYBRID_REV_CAP_BYTES)?;
            (rev_engine, Some(status))
        } else {
            (RevEngine::None, None)
        };
        let dense_dfa_status = combine_dense_dfa_status(fwd_status, rev_status);

        Ok(Self {
            rules: compiled_rules,
            fwd,
            rev,
            dense_dfa_status,
        })
    }

    pub(crate) fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub(crate) const fn dense_dfa_status(&self) -> &DenseDfaStatus {
        &self.dense_dfa_status
    }

    pub(crate) const fn has_dense_dfa(&self) -> bool {
        matches!(self.fwd, FwdEngine::Dense(_))
    }

    pub(crate) fn allocate_scratch_caches(
        &self,
        budget_max_bytes: usize,
    ) -> (
        EngineTier,
        Option<Box<hybrid_dfa::Cache>>,
        Option<Box<hybrid_dfa::Cache>>,
        usize,
        usize,
    ) {
        if self.rules.is_empty() || matches!(self.fwd, FwdEngine::Empty) {
            return (EngineTier::Empty, None, None, 0, 0);
        }

        let needs_fwd_cache = matches!(self.fwd, FwdEngine::Hybrid(_));
        let needs_rev_cache = matches!(self.rev, RevEngine::Hybrid(_));

        if budget_max_bytes < MIN_HYBRID_HEADROOM_BYTES {
            return (EngineTier::CompactFallback, None, None, 0, 0);
        }

        if !needs_fwd_cache && !needs_rev_cache {
            return (EngineTier::DenseDfa, None, None, 0, 0);
        }

        let fwd_limit = budget_max_bytes / 3;
        let rev_limit = budget_max_bytes / 6;

        let fwd_cache = match &self.fwd {
            FwdEngine::Hybrid(dfa) => Some(Box::new(dfa.create_cache())),
            _ => None,
        };
        let rev_cache = match &self.rev {
            RevEngine::Hybrid(dfa) => Some(Box::new(dfa.create_cache())),
            _ => None,
        };

        let fwd_bytes = fwd_cache.as_ref().map_or(0, |c| cache_total_bytes(c));
        let rev_bytes = rev_cache.as_ref().map_or(0, |c| cache_total_bytes(c));
        let min_dfa_caches = fwd_bytes.saturating_add(rev_bytes);

        let max_fwd_bytes = if needs_fwd_cache {
            fwd_bytes.saturating_add(HYBRID_FWD_CAP_BYTES)
        } else {
            0
        };
        let max_rev_bytes = if needs_rev_cache {
            rev_bytes.saturating_add(HYBRID_REV_CAP_BYTES)
        } else {
            0
        };
        let worst_total = max_fwd_bytes
            .saturating_add(max_rev_bytes)
            .saturating_add(MIN_HYBRID_HEADROOM_BYTES);

        if budget_max_bytes < min_dfa_caches.saturating_add(MIN_HYBRID_HEADROOM_BYTES)
            || budget_max_bytes < worst_total
            || (needs_fwd_cache && max_fwd_bytes > fwd_limit)
            || (needs_rev_cache && max_rev_bytes > rev_limit)
        {
            return (EngineTier::CompactFallback, None, None, 0, 0);
        }

        (
            EngineTier::HybridDfa,
            fwd_cache,
            rev_cache,
            fwd_limit,
            rev_limit,
        )
    }

    pub(crate) fn scan(
        &self,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        let _ = self.scan_with_gave_up_flag(scratch, ctx)?;
        Ok(())
    }

    fn scan_with_gave_up_flag(
        &self,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<bool, EngineError> {
        if self.rules.is_empty() {
            return Ok(false);
        }

        match &self.fwd {
            FwdEngine::Empty => Ok(false),
            FwdEngine::Dense(dense_fwd) => {
                let input = Input::new(ctx.text);
                let mut state = DenseOverlappingState::start();
                loop {
                    dense_fwd
                        .try_search_overlapping_fwd(&input, &mut state)
                        .map_err(|e| {
                            EngineError::CompileError(format!("dense fwd search error: {e}"))
                        })?;
                    let Some(hm) = state.get_match() else {
                        break;
                    };
                    self.resolve_match_starts(hm.pattern(), hm.offset(), scratch, ctx)?;
                }
                Ok(false)
            }
            FwdEngine::Hybrid(hybrid_fwd) => {
                if scratch.fwd_cache.is_none() {
                    self.scan_all_rules_with_pattern_scratch(0, scratch, ctx)?;
                    return Ok(false);
                }
                let input = Input::new(ctx.text);
                let mut state = HybridOverlappingState::start();
                let mut last_end = 0usize;
                let mut gave_up_offset: Option<usize> = None;

                loop {
                    let res = {
                        let cache = scratch
                            .fwd_cache
                            .as_deref_mut()
                            .expect("checked Some above");
                        hybrid_fwd.try_search_overlapping_fwd(cache, &input, &mut state)
                    };
                    if let Err(err) = res {
                        match err.kind() {
                            MatchErrorKind::GaveUp { offset } => {
                                scratch.hybrid_gave_up_count =
                                    scratch.hybrid_gave_up_count.saturating_add(1);
                                let budget_res = scratch.charge_bytes(0);
                                reset_fresh_cache(hybrid_fwd, scratch.fwd_cache.as_deref_mut());
                                if budget_res.is_err() {
                                    self.ensure_budget_after_cache_reset(scratch)?;
                                }
                                gave_up_offset = Some(*offset);
                                break;
                            }
                            other => {
                                return Err(EngineError::CompileError(format!(
                                    "hybrid fwd search error: {other:?}"
                                )));
                            }
                        }
                    }

                    let budget_res = scratch.charge_bytes(0);
                    let cache_over = scratch
                        .fwd_cache
                        .as_ref()
                        .is_some_and(|c| cache_total_bytes(c) > scratch.fwd_cache_limit);
                    if budget_res.is_err() || cache_over {
                        reset_fresh_cache(hybrid_fwd, scratch.fwd_cache.as_deref_mut());
                        if budget_res.is_err() {
                            self.ensure_budget_after_cache_reset(scratch)?;
                        }
                        gave_up_offset = Some(last_end);
                        break;
                    }

                    let Some(hm) = state.get_match() else {
                        break;
                    };
                    let end = hm.offset();
                    self.resolve_match_starts(hm.pattern(), end, scratch, ctx)?;
                    last_end = last_end.max(end);
                }

                if let Some(offset) = gave_up_offset {
                    self.scan_all_rules_with_pattern_scratch(offset, scratch, ctx)?;
                    return Ok(true);
                }
                Ok(false)
            }
        }
    }

    fn resolve_match_starts(
        &self,
        pid: PatternID,
        end: usize,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        let rule = &self.rules[pid.as_usize()];
        if end < ctx.core_range.start {
            return Ok(());
        }
        if rule.min_match_bytes > 0
            && end < ctx.core_range.start.saturating_add(rule.min_match_bytes)
        {
            return Ok(());
        }
        if end > ctx.text.len() || !ctx.text.is_char_boundary(end) {
            return Ok(());
        }

        if !rule.boundary.right.is_unrestricted() {
            if end == ctx.text.len() {
                if !ctx.is_eof {
                    return Ok(());
                }
            } else if ctx.text[end..]
                .chars()
                .next()
                .is_some_and(|ch| rule.boundary.right.matches_forbidden(ch))
            {
                return Ok(());
            }
        }

        if rule.min_match_bytes == rule.max_match_bytes {
            let len = rule.min_match_bytes;
            if end < len {
                return Ok(());
            }
            let _ = scratch.push_dfa_verified_detector_span(rule, ctx, end - len, end)?;
            return Ok(());
        }

        let raw_win_start = end
            .saturating_sub(rule.max_match_bytes)
            .max(ctx.core_range.start);
        let rev_win_start = align_utf8_right(ctx.text, raw_win_start);
        if rev_win_start > end {
            return Ok(());
        }
        self.resolve_variable_starts(pid, rule, rev_win_start, end, scratch, ctx)
    }

    fn resolve_variable_starts(
        &self,
        pid: PatternID,
        rule: &CompiledRuleMeta,
        rev_win_start: usize,
        end: usize,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        match &self.rev {
            RevEngine::None => Ok(()),
            RevEngine::Dense(rev_dense) => {
                let rev_input =
                    Input::new(&ctx.text[rev_win_start..end]).anchored(Anchored::Pattern(pid));
                let mut rev_state = DenseOverlappingState::start();
                loop {
                    rev_dense
                        .try_search_overlapping_rev(&rev_input, &mut rev_state)
                        .map_err(|e| {
                            EngineError::CompileError(format!("dense rev search error: {e}"))
                        })?;
                    let Some(rhm) = rev_state.get_match() else {
                        break;
                    };
                    let _ = scratch.push_dfa_verified_detector_span(
                        rule,
                        ctx,
                        rev_win_start + rhm.offset(),
                        end,
                    )?;
                }
                Ok(())
            }
            RevEngine::Hybrid(rev_hybrid) => {
                if scratch.rev_cache.is_none() {
                    return resolve_starts_with_pattern_scratch(
                        rule,
                        rev_win_start,
                        end,
                        scratch,
                        ctx,
                    );
                }
                let rev_input =
                    Input::new(&ctx.text[rev_win_start..end]).anchored(Anchored::Pattern(pid));
                let mut rev_state = HybridOverlappingState::start();
                let mut fell_back = false;

                loop {
                    let res = {
                        let cache = scratch
                            .rev_cache
                            .as_deref_mut()
                            .expect("checked Some above");
                        rev_hybrid.try_search_overlapping_rev(cache, &rev_input, &mut rev_state)
                    };
                    if let Err(err) = res {
                        match err.kind() {
                            MatchErrorKind::GaveUp { .. } => {
                                scratch.hybrid_gave_up_count =
                                    scratch.hybrid_gave_up_count.saturating_add(1);
                                let budget_res = scratch.charge_bytes(0);
                                reset_fresh_cache(rev_hybrid, scratch.rev_cache.as_deref_mut());
                                if budget_res.is_err() {
                                    scratch.charge_bytes(0)?;
                                }
                                fell_back = true;
                                break;
                            }
                            other => {
                                return Err(EngineError::CompileError(format!(
                                    "hybrid rev search error: {other:?}"
                                )));
                            }
                        }
                    }

                    let budget_res = scratch.charge_bytes(0);
                    let cache_over = scratch
                        .rev_cache
                        .as_ref()
                        .is_some_and(|c| cache_total_bytes(c) > scratch.rev_cache_limit);
                    if budget_res.is_err() || cache_over {
                        reset_fresh_cache(rev_hybrid, scratch.rev_cache.as_deref_mut());
                        if budget_res.is_err() {
                            scratch.charge_bytes(0)?;
                        }
                        fell_back = true;
                        break;
                    }

                    let Some(rhm) = rev_state.get_match() else {
                        break;
                    };
                    let _ = scratch.push_dfa_verified_detector_span(
                        rule,
                        ctx,
                        rev_win_start + rhm.offset(),
                        end,
                    )?;
                }

                if fell_back {
                    resolve_starts_with_pattern_scratch(rule, rev_win_start, end, scratch, ctx)?;
                }
                Ok(())
            }
        }
    }

    fn ensure_budget_after_cache_reset(
        &self,
        scratch: &mut EngineScratch,
    ) -> Result<(), EngineError> {
        if scratch.charge_bytes(0).is_ok() {
            return Ok(());
        }
        if let RevEngine::Hybrid(rev_hybrid) = &self.rev {
            reset_fresh_cache(rev_hybrid, scratch.rev_cache.as_deref_mut());
        }
        scratch.charge_bytes(0)
    }

    fn scan_all_rules_with_pattern_scratch(
        &self,
        gave_up_offset: usize,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        for rule in &self.rules {
            let raw_tail = gave_up_offset
                .saturating_sub(rule.max_match_bytes.saturating_add(1))
                .max(ctx.core_range.start);
            let scan_start = align_utf8_left(ctx.text, raw_tail);
            let scan_end = ctx.core_range.end.min(ctx.text.len());
            if scan_start > scan_end {
                continue;
            }

            let mut pos = scan_start;
            while pos <= scan_end {
                let is_trailing_empty = pos == scan_end
                    && rule.min_match_bytes == 0
                    && ctx.is_eof
                    && ctx.core_range.end == ctx.text.len();
                if pos < scan_end || is_trailing_empty {
                    let left_ok = if rule.boundary.left.is_unrestricted() {
                        true
                    } else if pos == 0 {
                        ctx.is_bof
                    } else {
                        ctx.text[..pos]
                            .chars()
                            .next_back()
                            .is_none_or(|ch| !rule.boundary.left.matches_forbidden(ch))
                    };

                    if left_ok {
                        scratch.emit_matches_from_offset(rule, ctx, pos)?;
                    }
                }

                if pos >= scan_end {
                    break;
                }
                let Some(ch) = ctx.text[pos..].chars().next() else {
                    break;
                };
                pos += ch.len_utf8();
            }
        }
        Ok(())
    }
}

fn cache_total_bytes(cache: &hybrid_dfa::Cache) -> usize {
    size_of::<hybrid_dfa::Cache>().saturating_add(cache.memory_usage())
}

fn reset_fresh_cache(dfa: &hybrid_dfa::DFA, slot: Option<&mut hybrid_dfa::Cache>) {
    if let Some(cache) = slot {
        *cache = dfa.create_cache();
    }
}

fn classify_dense_build_error(err: &dense::BuildError) -> DenseDfaStatus {
    classify_dense_build_error_message(&err.to_string())
}

fn classify_dense_build_error_message(msg: &str) -> DenseDfaStatus {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("dfa exceeded size limit") || lower.contains("dfa size limit") {
        DenseDfaStatus::ExceededSizeLimit {
            limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
        }
    } else if lower.contains("determiniz") {
        DenseDfaStatus::ExceededDeterminizeLimit {
            limit_bytes: DETERMINIZE_LIMIT_BYTES,
        }
    } else if lower.contains("size limit") {
        DenseDfaStatus::ExceededSizeLimit {
            limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
        }
    } else {
        DenseDfaStatus::BuildFailed(msg.to_owned())
    }
}

fn combine_dense_dfa_status(
    fwd_status: DenseDfaStatus,
    rev_status: Option<DenseDfaStatus>,
) -> DenseDfaStatus {
    match (fwd_status, rev_status) {
        (
            DenseDfaStatus::Built {
                used_bytes: fwd_bytes,
                limit_bytes,
            },
            None,
        ) => DenseDfaStatus::Built {
            used_bytes: fwd_bytes,
            limit_bytes,
        },
        (
            DenseDfaStatus::Built {
                used_bytes: fwd_bytes,
                limit_bytes,
            },
            Some(DenseDfaStatus::Built {
                used_bytes: rev_bytes,
                ..
            }),
        ) => DenseDfaStatus::Built {
            used_bytes: fwd_bytes.saturating_add(rev_bytes),
            limit_bytes,
        },
        (DenseDfaStatus::Built { .. }, Some(rev_non_built)) => rev_non_built,
        (fwd_non_built, _) => fwd_non_built,
    }
}

fn build_fwd_engine(
    hirs: &[regex_syntax::hir::Hir],
    hybrid_cap_bytes: usize,
) -> Result<(FwdEngine, DenseDfaStatus), EngineError> {
    let fwd_nfa = NFA::compiler()
        .configure(NFA::config().utf8(true).which_captures(WhichCaptures::None))
        .build_many_from_hir(hirs)
        .map_err(|e| EngineError::CompileError(format!("RegexLane fwd NFA error: {e}")))?;

    match dense::DFA::builder()
        .configure(
            dense::DFA::config()
                .match_kind(MatchKind::All)
                .start_kind(StartKind::Unanchored)
                .dfa_size_limit(Some(TIER0_DENSE_DFA_LIMIT_BYTES))
                .determinize_size_limit(Some(DETERMINIZE_LIMIT_BYTES)),
        )
        .build_from_nfa(&fwd_nfa)
    {
        Ok(dense) => {
            let status = DenseDfaStatus::Built {
                used_bytes: dense.memory_usage(),
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            };
            Ok((FwdEngine::Dense(dense), status))
        }
        Err(err) => {
            let status = classify_dense_build_error(&err);
            let hybrid = hybrid_dfa::DFA::builder()
                .configure(
                    hybrid_dfa::DFA::config()
                        .match_kind(MatchKind::All)
                        .cache_capacity(hybrid_cap_bytes)
                        .skip_cache_capacity_check(true)
                        .minimum_cache_clear_count(Some(3))
                        .minimum_bytes_per_state(Some(10)),
                )
                .build_from_nfa(fwd_nfa)
                .map_err(|e| {
                    EngineError::CompileError(format!("RegexLane fwd hybrid DFA error: {e}"))
                })?;
            Ok((FwdEngine::Hybrid(hybrid), status))
        }
    }
}

fn build_rev_engine(
    hirs: &[regex_syntax::hir::Hir],
    hybrid_cap_bytes: usize,
) -> Result<(RevEngine, DenseDfaStatus), EngineError> {
    let rev_nfa = NFA::compiler()
        .configure(
            NFA::config()
                .utf8(true)
                .reverse(true)
                .which_captures(WhichCaptures::None),
        )
        .build_many_from_hir(hirs)
        .map_err(|e| EngineError::CompileError(format!("RegexLane rev NFA error: {e}")))?;

    match dense::DFA::builder()
        .configure(
            dense::DFA::config()
                .match_kind(MatchKind::All)
                .start_kind(StartKind::Anchored)
                .starts_for_each_pattern(true)
                .dfa_size_limit(Some(TIER0_DENSE_DFA_LIMIT_BYTES))
                .determinize_size_limit(Some(DETERMINIZE_LIMIT_BYTES)),
        )
        .build_from_nfa(&rev_nfa)
    {
        Ok(dense) => {
            let status = DenseDfaStatus::Built {
                used_bytes: dense.memory_usage(),
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            };
            Ok((RevEngine::Dense(dense), status))
        }
        Err(err) => {
            let status = classify_dense_build_error(&err);
            let hybrid = hybrid_dfa::DFA::builder()
                .configure(
                    hybrid_dfa::DFA::config()
                        .match_kind(MatchKind::All)
                        .starts_for_each_pattern(true)
                        .cache_capacity(hybrid_cap_bytes)
                        .skip_cache_capacity_check(true)
                        .minimum_cache_clear_count(Some(3))
                        .minimum_bytes_per_state(Some(10)),
                )
                .build_from_nfa(rev_nfa)
                .map_err(|e| {
                    EngineError::CompileError(format!("RegexLane rev hybrid DFA error: {e}"))
                })?;
            Ok((RevEngine::Hybrid(hybrid), status))
        }
    }
}

fn resolve_starts_with_pattern_scratch(
    rule: &CompiledRuleMeta,
    rev_win_start: usize,
    end: usize,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
) -> Result<(), EngineError> {
    let max_start = end.saturating_sub(rule.min_match_bytes);
    let mut start = rev_win_start;
    while start <= max_start {
        if ctx.text.is_char_boundary(start) {
            let _ = scratch.push_validated_detector_span(rule, ctx, start, end)?;
        }
        if start >= max_start {
            break;
        }
        let Some(ch) = ctx.text[start..].chars().next() else {
            break;
        };
        start += ch.len_utf8();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_pattern::{BoundaryRule, LinearPattern};

    #[test]
    fn forced_hybrid_gave_up_falls_back_losslessly() {
        let pat = LinearPattern::parse(r"[01]{1,12}1[01]{1,12}").expect("valid");
        let hir = expr_to_hir(pat.expr());
        let fwd_nfa = NFA::compiler()
            .configure(NFA::config().utf8(true).which_captures(WhichCaptures::None))
            .build_many_from_hir(std::slice::from_ref(&hir))
            .expect("fwd nfa");
        let rev_nfa = NFA::compiler()
            .configure(
                NFA::config()
                    .utf8(true)
                    .reverse(true)
                    .which_captures(WhichCaptures::None),
            )
            .build_many_from_hir(std::slice::from_ref(&hir))
            .expect("rev nfa");

        let fwd = hybrid_dfa::DFA::builder()
            .configure(
                hybrid_dfa::DFA::config()
                    .match_kind(MatchKind::All)
                    .cache_capacity(1)
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(3))
                    .minimum_bytes_per_state(Some(10)),
            )
            .build_from_nfa(fwd_nfa)
            .expect("fwd hybrid");
        let rev = hybrid_dfa::DFA::builder()
            .configure(
                hybrid_dfa::DFA::config()
                    .match_kind(MatchKind::All)
                    .starts_for_each_pattern(true)
                    .cache_capacity(1)
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(3))
                    .minimum_bytes_per_state(Some(10)),
            )
            .build_from_nfa(rev_nfa)
            .expect("rev hybrid");

        let fwd_cache = Box::new(fwd.create_cache());
        let rev_cache = Box::new(rev.create_cache());
        let lane = RegexLane {
            rules: vec![CompiledRuleMeta::from_linear(
                0,
                pat.clone(),
                BoundaryRule::default(),
            )],
            fwd: FwdEngine::Hybrid(fwd),
            rev: RevEngine::Hybrid(rev),
            dense_dfa_status: DenseDfaStatus::ExceededSizeLimit {
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            },
        };

        let mut text = String::with_capacity(2048);
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2000 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            text.push(if (rng >> 63) == 1 { '1' } else { '0' });
        }

        let mut scratch = EngineScratch::init(
            1,
            4 * 1024 * 1024,
            EngineTier::HybridDfa,
            Some(fwd_cache),
            Some(rev_cache),
            1024 * 1024,
            256 * 1024,
        )
        .expect("scratch");

        let ctx = ScanWindowContext {
            text: &text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let gave_up = lane
            .scan_with_gave_up_flag(&mut scratch, &ctx)
            .expect("scan");
        assert!(
            gave_up,
            "expected hybrid DFA cache thrashing to trigger GaveUp"
        );

        let mut actual: Vec<(usize, usize)> = scratch
            .candidates
            .iter()
            .map(|c| (c.start, c.end))
            .collect();
        actual.sort_unstable();
        actual.dedup();

        let expected: Vec<(usize, usize)> = pat
            .find_overlapping_matches(&text)
            .into_iter()
            .map(|m| (m.start, m.end))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hybrid_cache_over_resets_before_resolution_and_does_not_poison_next_scan() {
        let pat = LinearPattern::parse(r"[01]{1,12}1[01]{1,12}").expect("valid");
        let hir = expr_to_hir(pat.expr());
        let fwd_nfa = NFA::compiler()
            .configure(NFA::config().utf8(true).which_captures(WhichCaptures::None))
            .build_many_from_hir(std::slice::from_ref(&hir))
            .expect("fwd nfa");
        let rev_nfa = NFA::compiler()
            .configure(
                NFA::config()
                    .utf8(true)
                    .reverse(true)
                    .which_captures(WhichCaptures::None),
            )
            .build_many_from_hir(std::slice::from_ref(&hir))
            .expect("rev nfa");

        let fwd = hybrid_dfa::DFA::builder()
            .configure(
                hybrid_dfa::DFA::config()
                    .match_kind(MatchKind::All)
                    .cache_capacity(512 * 1024)
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(3))
                    .minimum_bytes_per_state(Some(10)),
            )
            .build_from_nfa(fwd_nfa)
            .expect("fwd hybrid");
        let rev = hybrid_dfa::DFA::builder()
            .configure(
                hybrid_dfa::DFA::config()
                    .match_kind(MatchKind::All)
                    .starts_for_each_pattern(true)
                    .cache_capacity(256 * 1024)
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(3))
                    .minimum_bytes_per_state(Some(10)),
            )
            .build_from_nfa(rev_nfa)
            .expect("rev hybrid");

        let fwd_cache = Box::new(fwd.create_cache());
        let rev_cache = Box::new(rev.create_cache());
        let init_fwd = cache_total_bytes(&fwd_cache);
        let init_rev = cache_total_bytes(&rev_cache);
        // Set `fwd_cache_limit` slightly above initial cache so growth triggers `cache_over`
        // while remaining well inside `budget_max_bytes`.
        let budget = 256 * 1024;
        let mut scratch = EngineScratch::init(
            1,
            budget,
            EngineTier::HybridDfa,
            Some(fwd_cache),
            Some(rev_cache),
            init_fwd + 64,
            init_rev + 64,
        )
        .expect("scratch");
        let lane = RegexLane {
            rules: vec![CompiledRuleMeta::from_linear(
                0,
                pat.clone(),
                BoundaryRule::default(),
            )],
            fwd: FwdEngine::Hybrid(fwd),
            rev: RevEngine::Hybrid(rev),
            dense_dfa_status: DenseDfaStatus::ExceededSizeLimit {
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            },
        };

        let mut text = String::with_capacity(512);
        let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
        for _ in 0..400 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            text.push(if (rng >> 63) == 1 { '1' } else { '0' });
        }

        let ctx = ScanWindowContext {
            text: &text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let fell_back = lane
            .scan_with_gave_up_flag(&mut scratch, &ctx)
            .expect("scan 1");
        assert!(fell_back, "expected cache_over fallback");

        let mut actual: Vec<(usize, usize)> = scratch
            .candidates
            .iter()
            .map(|c| (c.start, c.end))
            .collect();
        actual.sort_unstable();
        actual.dedup();
        let expected: Vec<(usize, usize)> = pat
            .find_overlapping_matches(&text)
            .into_iter()
            .map(|m| (m.start, m.end))
            .collect();
        assert_eq!(actual, expected);

        // Next scan on empty text must not be poisoned by an oversized cache.
        scratch.reset();
        let empty_ctx = ScanWindowContext {
            text: "",
            core_range: 0..0,
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        scratch.charge_bytes(0).expect("not poisoned");
        lane.scan(&mut scratch, &empty_ctx).expect("empty scan");
    }

    #[test]
    fn hybrid_zero_match_and_joint_budget_track_cache_peak_and_fallback() {
        let pat = LinearPattern::parse(r"[01]{1,18}1[01]{1,18}X").expect("valid");
        let hir = expr_to_hir(pat.expr());
        let fwd_nfa = NFA::compiler()
            .configure(NFA::config().utf8(true).which_captures(WhichCaptures::None))
            .build_many_from_hir(std::slice::from_ref(&hir))
            .expect("fwd nfa");
        let fwd = hybrid_dfa::DFA::builder()
            .configure(
                hybrid_dfa::DFA::config()
                    .match_kind(MatchKind::All)
                    .cache_capacity(512 * 1024)
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(3))
                    .minimum_bytes_per_state(Some(10)),
            )
            .build_from_nfa(fwd_nfa)
            .expect("fwd hybrid");

        let fwd_cache = Box::new(fwd.create_cache());
        let init_fwd = cache_total_bytes(&fwd_cache);
        let budget = 256 * 1024;
        let mut scratch = EngineScratch::init(
            1,
            budget,
            EngineTier::HybridDfa,
            Some(fwd_cache),
            None,
            128 * 1024,
            0,
        )
        .expect("scratch");
        let lane = RegexLane {
            rules: vec![CompiledRuleMeta::from_linear(
                0,
                pat,
                BoundaryRule::default(),
            )],
            fwd: FwdEngine::Hybrid(fwd),
            rev: RevEngine::None,
            dense_dfa_status: DenseDfaStatus::ExceededSizeLimit {
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            },
        };

        let mut noise = String::with_capacity(200);
        let mut rng: u64 = 0x1111_2222_3333_4444;
        for _ in 0..200 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            noise.push(if (rng >> 63) == 1 { '1' } else { '0' });
        }

        let ctx = ScanWindowContext {
            text: &noise,
            core_range: 0..noise.len(),
            is_bof: true,
            is_eof: true,
            is_cell: false,
        };
        let fell_back = lane
            .scan_with_gave_up_flag(&mut scratch, &ctx)
            .expect("scan");
        assert!(!fell_back);
        let grown_fwd = cache_total_bytes(scratch.fwd_cache.as_ref().unwrap());
        assert!(grown_fwd > init_fwd, "expected fwd_cache to grow");
        assert!(
            scratch.peak_bytes() >= grown_fwd,
            "peak_bytes {} must be >= cache_total_bytes {grown_fwd}",
            scratch.peak_bytes()
        );

        // Pre-fill candidates so remaining budget < grown_fwd (< fwd_cache_limit):
        // must detect budget overrun, reset fwd_cache, and fall back to PatternScratch within budget.
        let fill_count = (budget - init_fwd - 16_384) / size_of::<crate::CandidateSpan>();
        scratch.candidates.resize(
            fill_count,
            crate::CandidateSpan {
                rule_index: 0,
                start: 0,
                end: 1,
            },
        );
        let fell_back_budget = lane
            .scan_with_gave_up_flag(&mut scratch, &ctx)
            .expect("joint budget fallback");
        assert!(
            fell_back_budget,
            "expected budget overrun to trigger fallback"
        );
        assert!(scratch.peak_bytes() <= budget);
    }

    #[test]
    fn classify_dense_build_error_matches_real_regex_automata_errors() {
        let pat = LinearPattern::parse(r"[01]{1,12}1[01]{1,12}").expect("valid");
        let hir = expr_to_hir(pat.expr());
        let nfa = NFA::compiler()
            .configure(NFA::config().utf8(true).which_captures(WhichCaptures::None))
            .build_many_from_hir(std::slice::from_ref(&hir))
            .expect("nfa");

        let size_err = dense::DFA::builder()
            .configure(
                dense::DFA::config()
                    .match_kind(MatchKind::All)
                    .start_kind(StartKind::Unanchored)
                    .dfa_size_limit(Some(64))
                    .determinize_size_limit(None),
            )
            .build_from_nfa(&nfa)
            .expect_err("tiny dfa_size_limit must fail");
        assert_eq!(
            classify_dense_build_error(&size_err),
            DenseDfaStatus::ExceededSizeLimit {
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            },
            "unexpected Display for dfa_size_limit error: {size_err}"
        );

        let det_err = dense::DFA::builder()
            .configure(
                dense::DFA::config()
                    .match_kind(MatchKind::All)
                    .start_kind(StartKind::Unanchored)
                    .dfa_size_limit(None)
                    .determinize_size_limit(Some(64)),
            )
            .build_from_nfa(&nfa)
            .expect_err("tiny determinize_size_limit must fail");
        assert_eq!(
            classify_dense_build_error(&det_err),
            DenseDfaStatus::ExceededDeterminizeLimit {
                limit_bytes: DETERMINIZE_LIMIT_BYTES,
            },
            "unexpected Display for determinize_size_limit error: {det_err}"
        );

        assert_eq!(
            classify_dense_build_error_message("unexpected dense dfa build error"),
            DenseDfaStatus::BuildFailed(String::from("unexpected dense dfa build error"))
        );
    }

    #[test]
    fn combine_dense_dfa_status_prioritizes_fwd_then_rev_then_sums_built() {
        let built_fwd = DenseDfaStatus::Built {
            used_bytes: 1024,
            limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
        };
        let built_rev = DenseDfaStatus::Built {
            used_bytes: 2048,
            limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
        };
        let size_err = DenseDfaStatus::ExceededSizeLimit {
            limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
        };
        let det_err = DenseDfaStatus::ExceededDeterminizeLimit {
            limit_bytes: DETERMINIZE_LIMIT_BYTES,
        };

        assert_eq!(combine_dense_dfa_status(built_fwd.clone(), None), built_fwd);
        assert_eq!(
            combine_dense_dfa_status(built_fwd.clone(), Some(built_rev.clone())),
            DenseDfaStatus::Built {
                used_bytes: 3072,
                limit_bytes: TIER0_DENSE_DFA_LIMIT_BYTES,
            }
        );
        assert_eq!(
            combine_dense_dfa_status(built_fwd, Some(size_err.clone())),
            size_err
        );
        assert_eq!(
            combine_dense_dfa_status(size_err.clone(), Some(built_rev)),
            size_err
        );
        assert_eq!(
            combine_dense_dfa_status(det_err.clone(), Some(size_err)),
            det_err
        );
    }
}

//! `DelimitedPair` matcher checking `left_pattern` + `left_boundary` and right `det.pattern`.

use ads_pattern::{BoundarySpec, LinearPattern};
use regex_automata::dfa::{
    Automaton as DenseAutomaton, OverlappingState as DenseOverlappingState, StartKind, dense,
};
use regex_automata::nfa::thompson::{NFA, WhichCaptures};
use regex_automata::{Anchored, Input, MatchKind};

use crate::case_fold::align_utf8_right;
use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::hir::expr_to_hir;
use crate::{EngineError, ScanWindowContext};

#[derive(Debug)]
pub(crate) struct DelimitedPairRule {
    pub(crate) rule: CompiledRuleMeta,
    pub(crate) left_linear: LinearPattern,
    pub(crate) left_max_bytes: usize,
    pub(crate) left_boundary: BoundarySpec,
    pub(crate) left_rev_dfa: Option<dense::DFA<Vec<u32>>>,
    pub(crate) max_gap_bytes: usize,
}

pub(crate) fn build_left_reverse_dfa(left_linear: &LinearPattern) -> Option<dense::DFA<Vec<u32>>> {
    let hir = expr_to_hir(left_linear.expr());
    let nfa = NFA::compiler()
        .configure(
            NFA::config()
                .utf8(true)
                .reverse(true)
                .which_captures(WhichCaptures::None),
        )
        .build_from_hir(&hir)
        .ok()?;
    dense::DFA::builder()
        .configure(
            dense::DFA::config()
                .match_kind(MatchKind::All)
                .start_kind(StartKind::Anchored)
                .dfa_size_limit(Some(64 * 1024))
                .determinize_size_limit(Some(512 * 1024)),
        )
        .build_from_nfa(&nfa)
        .ok()
}

pub(crate) fn handle_delimited_pair(
    dp: &DelimitedPairRule,
    delim_len: usize,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    delim_start: usize,
) -> Result<(), EngineError> {
    let delim_end = delim_start + delim_len;
    if delim_end > ctx.text.len()
        || !ctx.text.is_char_boundary(delim_start)
        || !ctx.text.is_char_boundary(delim_end)
    {
        return Ok(());
    }
    let bytes = ctx.text.as_bytes();

    let mut left_ok = false;
    let mut left_gap = 0usize;
    loop {
        let left_end = delim_start - left_gap;
        if check_delimited_left(dp, scratch, ctx, left_end)? {
            left_ok = true;
            break;
        }
        if left_gap >= dp.max_gap_bytes || left_end == 0 {
            break;
        }
        if !matches!(bytes[left_end - 1], b' ' | b'\t') {
            break;
        }
        left_gap += 1;
    }
    if !left_ok {
        return Ok(());
    }

    let mut right_gap = 0usize;
    loop {
        let val_start = delim_end + right_gap;
        if val_start > bytes.len() {
            break;
        }
        if ctx.text.is_char_boundary(val_start) {
            scratch.emit_matches_from_offset(&dp.rule, ctx, val_start)?;
        }
        if right_gap >= dp.max_gap_bytes || val_start >= bytes.len() {
            break;
        }
        if !matches!(bytes[val_start], b' ' | b'\t') {
            break;
        }
        right_gap += 1;
    }
    Ok(())
}

fn check_delimited_left(
    dp: &DelimitedPairRule,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    left_end: usize,
) -> Result<bool, EngineError> {
    if !ctx.text.is_char_boundary(left_end) {
        return Ok(false);
    }
    let raw_win_start = left_end.saturating_sub(dp.left_max_bytes);
    let win_start = align_utf8_right(ctx.text, raw_win_start);
    if win_start > left_end {
        return Ok(false);
    }

    if let Some(rev_dfa) = &dp.left_rev_dfa {
        let input = Input::new(&ctx.text[win_start..left_end]).anchored(Anchored::Yes);
        let mut state = DenseOverlappingState::start();
        loop {
            rev_dfa
                .try_search_overlapping_rev(&input, &mut state)
                .map_err(|e| EngineError::CompileError(format!("left rev DFA error: {e}")))?;
            let Some(hm) = state.get_match() else {
                break;
            };
            let left_start = win_start + hm.offset();
            if check_left_boundary(&dp.left_boundary, ctx.text, left_start, ctx.is_bof)
                && verify_left_linear(dp, scratch, &ctx.text[left_start..left_end])?
            {
                return Ok(true);
            }
        }
        return Ok(false);
    }

    let mut pos = left_end;
    loop {
        if pos >= win_start
            && ctx.text.is_char_boundary(pos)
            && check_left_boundary(&dp.left_boundary, ctx.text, pos, ctx.is_bof)
            && verify_left_linear(dp, scratch, &ctx.text[pos..left_end])?
        {
            return Ok(true);
        }
        if pos <= win_start {
            break;
        }
        pos -= 1;
        while pos > win_start && !ctx.text.is_char_boundary(pos) {
            pos -= 1;
        }
    }
    Ok(false)
}

fn verify_left_linear(
    dp: &DelimitedPairRule,
    scratch: &mut EngineScratch,
    slice: &str,
) -> Result<bool, EngineError> {
    let ps_limit = scratch.remaining_for_pattern_scratch();
    scratch
        .pattern_scratch
        .prepare_for(&dp.left_linear, ps_limit)
        .map_err(|e| EngineError::ScratchLimitExceeded {
            used_or_requested: e.required_bytes,
            limit: scratch.budget_max_bytes,
        })?;
    dp.left_linear
        .is_anchored_match_with_scratch(slice, &mut scratch.pattern_scratch)
        .map_err(|e| EngineError::ScratchLimitExceeded {
            used_or_requested: e.required_bytes,
            limit: scratch.budget_max_bytes,
        })
}

fn check_left_boundary(
    left_boundary: &BoundarySpec,
    text: &str,
    left_start: usize,
    is_bof: bool,
) -> bool {
    if left_boundary.is_unrestricted() {
        return true;
    }
    if left_start == 0 {
        return is_bof;
    }
    text[..left_start]
        .chars()
        .next_back()
        .is_none_or(|ch| !left_boundary.matches_forbidden(ch))
}

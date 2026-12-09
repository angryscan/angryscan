//! `AnchoredWindow` region batching and formal distinct-group predicate check.

use ads_pack::AnchorGroup;
use memchr::memmem;

use crate::case_fold::{
    align_utf8_left, align_utf8_right, contains_ascii_cyrillic_ci, fold_ascii_cyrillic_str,
};
use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::{EngineError, ScanWindowContext};

const AW_BATCH_FLUSH_THRESHOLD: usize = 16;

#[derive(Debug, Clone)]
pub(crate) struct CompiledAnchorGroup {
    pub(crate) literals: Vec<String>,
    pub(crate) case_insensitive: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct AnchoredWindowRule {
    pub(crate) rule: CompiledRuleMeta,
    pub(crate) anchor_groups: Vec<CompiledAnchorGroup>,
    pub(crate) min_distinct_groups: usize,
    pub(crate) max_left_bytes: usize,
    pub(crate) max_right_bytes: usize,
}

pub(crate) fn build_compiled_group(g: &AnchorGroup) -> CompiledAnchorGroup {
    let literals = if g.case_insensitive {
        g.literals
            .iter()
            .map(|l| fold_ascii_cyrillic_str(l))
            .collect()
    } else {
        g.literals.clone()
    };
    CompiledAnchorGroup {
        literals,
        case_insensitive: g.case_insensitive,
    }
}

pub(crate) fn record_anchored_window_region(
    aw_rules: &[AnchoredWindowRule],
    aw_idx: usize,
    lit_len: usize,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    a_start: usize,
) -> Result<(), EngineError> {
    let aw = &aw_rules[aw_idx];
    let a_end = (a_start + lit_len).min(ctx.text.len());
    let raw_start = a_end
        .saturating_sub(aw.max_right_bytes + 3 + aw.rule.max_match_bytes)
        .max(ctx.core_range.start);
    let raw_end = a_start
        .saturating_add(aw.max_left_bytes + 3 + aw.rule.max_match_bytes)
        .min(ctx.core_range.end.saturating_add(aw.rule.max_match_bytes))
        .min(ctx.text.len());
    if raw_start >= raw_end {
        return Ok(());
    }
    let region_start = align_utf8_left(ctx.text, raw_start);
    let region_end = align_utf8_right(ctx.text, raw_end);
    scratch.aw_regions.push((aw_idx, region_start, region_end));
    scratch.charge_bytes(0)?;

    if scratch.aw_regions.len() >= AW_BATCH_FLUSH_THRESHOLD {
        process_aw_regions(aw_rules, scratch, ctx)?;
    }
    Ok(())
}

pub(crate) fn process_aw_regions(
    aw_rules: &[AnchoredWindowRule],
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
) -> Result<(), EngineError> {
    if scratch.aw_regions.is_empty() {
        return Ok(());
    }
    scratch.aw_regions.sort_unstable();
    let mut regions = std::mem::take(&mut scratch.aw_regions);

    let mut i = 0usize;
    let mut res = Ok(());
    while i < regions.len() {
        let (aw_idx, cur_start, mut cur_end) = regions[i];
        i += 1;
        while i < regions.len() && regions[i].0 == aw_idx && regions[i].1 <= cur_end {
            cur_end = cur_end.max(regions[i].2);
            i += 1;
        }
        let aw = &aw_rules[aw_idx];
        if let Err(err) = scratch.emit_overlapping_in_region(
            &aw.rule,
            ctx,
            cur_start,
            cur_end,
            |val_start, val_end| check_anchored_window_predicate(aw, ctx.text, val_start, val_end),
        ) {
            res = Err(err);
            break;
        }
    }

    regions.clear();
    scratch.aw_regions = regions;
    res
}

fn check_anchored_window_predicate(
    aw: &AnchoredWindowRule,
    text: &str,
    val_start: usize,
    val_end: usize,
) -> bool {
    let win_start = align_utf8_left(text, val_start.saturating_sub(aw.max_left_bytes));
    let win_end = align_utf8_right(
        text,
        val_end.saturating_add(aw.max_right_bytes).min(text.len()),
    );
    let win = &text[win_start..win_end];
    let mut hits = 0usize;
    for group in &aw.anchor_groups {
        let matched = if group.case_insensitive {
            group
                .literals
                .iter()
                .any(|lit| contains_ascii_cyrillic_ci(win, lit))
        } else {
            group
                .literals
                .iter()
                .any(|lit| memmem::find(win.as_bytes(), lit.as_bytes()).is_some())
        };
        if matched {
            hits += 1;
            if hits >= aw.min_distinct_groups {
                return true;
            }
        }
    }
    false
}

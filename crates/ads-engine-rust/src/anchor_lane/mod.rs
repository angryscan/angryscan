//! Contour A (`AnchorLane`): SIMD Teddy / Aho-Corasick multi-anchor prefilter,
//! phrase `LiteralSet` DFA, `UserSignature`, `KeyValueAssign`, `DelimitedPair`,
//! `AnchoredWindow`, and `CellValueOnly`.

mod anchored_window;
mod delimited_pair;
mod key_value;
mod searcher;

use ads_pack::{AnchorGroup, RecognizerSpec};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern};
use ads_validate::DictionaryProvider;

use anchored_window::{
    AnchoredWindowRule, CompiledAnchorGroup, build_compiled_group, process_aw_regions,
    record_anchored_window_region,
};
use delimited_pair::{DelimitedPairRule, build_left_reverse_dfa, handle_delimited_pair};
use key_value::{KeyValueRule, handle_key_value};
use searcher::{AnchorSearcher, AnchorTrigger, FoldedAnchorSearcher, LiteralSetAutomaton};

use crate::case_fold::{
    align_utf8_left, fold_ascii_cyrillic_char, fold_ascii_cyrillic_str, fold_ascii_cyrillic_to_buf,
};
use crate::common::{CompiledRuleMeta, EngineScratch, contains_match_start};
use crate::{
    CandidateSpan, EngineError, ScanWindowContext, UserDictionaryInput, UserSigBoundary,
    UserSignatureInput,
};

const UTF8_ALIGN_SLACK_BYTES: usize = 6;
const MAX_FOLD_CHUNK_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
struct UserSigRule {
    rule_index: usize,
    literal_len: usize,
    boundary: BoundaryRule,
}

#[derive(Debug, Clone)]
struct UserDictRule {
    rule_index: usize,
    boundary: BoundaryRule,
}

struct AnchorBuildAcc {
    prefix_rules: Vec<CompiledRuleMeta>,
    literal_set_rules: Vec<CompiledRuleMeta>,
    exact_ls_entries: Vec<(usize, Vec<Vec<u8>>)>,
    ci_ls_entries: Vec<(usize, Vec<Vec<u8>>)>,
    kv_rules: Vec<KeyValueRule>,
    dp_rules: Vec<DelimitedPairRule>,
    aw_rules: Vec<AnchoredWindowRule>,
    cell_only_rules: Vec<CompiledRuleMeta>,
    exact_anchor_entries: Vec<(Vec<u8>, AnchorTrigger)>,
    folded_anchor_entries: Vec<(Vec<u8>, AnchorTrigger)>,
}

impl AnchorBuildAcc {
    fn new() -> Self {
        Self {
            prefix_rules: Vec::new(),
            literal_set_rules: Vec::new(),
            exact_ls_entries: Vec::new(),
            ci_ls_entries: Vec::new(),
            kv_rules: Vec::new(),
            dp_rules: Vec::new(),
            aw_rules: Vec::new(),
            cell_only_rules: Vec::new(),
            exact_anchor_entries: Vec::new(),
            folded_anchor_entries: Vec::new(),
        }
    }

    fn push_detector(
        &mut self,
        rule_index: usize,
        det: &ads_pack::Detector,
        dicts: &dyn DictionaryProvider,
    ) -> Result<(), EngineError> {
        let Some(linear) = det.pattern.as_linear().cloned() else {
            return Ok(());
        };
        let meta = CompiledRuleMeta::from_linear(rule_index, linear.clone(), det.boundary.clone());

        match &det.recognizer {
            RecognizerSpec::Regex => {
                let prefixes = linear.required_literal_prefixes();
                if !prefixes.is_empty() {
                    let rule_slot = self.prefix_rules.len();
                    self.prefix_rules.push(meta);
                    for p in prefixes {
                        push_prefix_anchor(
                            &p.text,
                            p.ascii_case_insensitive,
                            rule_slot,
                            &mut self.exact_anchor_entries,
                            &mut self.folded_anchor_entries,
                        );
                    }
                }
            }
            RecognizerSpec::PrefixAnchored {
                prefixes,
                case_insensitive,
            } => {
                let rule_slot = self.prefix_rules.len();
                self.prefix_rules.push(meta);
                for p in prefixes {
                    push_prefix_anchor(
                        p,
                        *case_insensitive,
                        rule_slot,
                        &mut self.exact_anchor_entries,
                        &mut self.folded_anchor_entries,
                    );
                }
            }
            RecognizerSpec::LiteralSet {
                dict_ref,
                case_insensitive,
                ..
            } => self.push_literal_set(meta, dicts, dict_ref, *case_insensitive),
            RecognizerSpec::KeyValueAssign {
                keys,
                operators,
                allow_quoted,
                max_gap_bytes,
                also_cell_only,
            } => {
                let kv_idx = self.kv_rules.len();
                self.kv_rules.push(KeyValueRule {
                    rule: meta,
                    operators: operators.clone(),
                    allow_quoted: *allow_quoted,
                    max_gap_bytes: usize::from(*max_gap_bytes),
                    also_cell_only: *also_cell_only,
                });
                for key in keys {
                    let folded = fold_ascii_cyrillic_str(key);
                    let key_len = folded.len();
                    self.folded_anchor_entries.push((
                        folded.into_bytes(),
                        AnchorTrigger::KeyValue { kv_idx, key_len },
                    ));
                }
            }
            RecognizerSpec::DelimitedPair {
                left_pattern,
                left_boundary,
                delimiters,
                max_gap_bytes,
            } => self.push_delimited_pair(
                &det.key,
                meta,
                left_pattern,
                left_boundary,
                delimiters,
                *max_gap_bytes,
            )?,
            RecognizerSpec::AnchoredWindow {
                anchor_groups,
                min_distinct_groups,
                max_left_bytes,
                max_right_bytes,
            } => self.push_anchored_window(
                meta,
                anchor_groups,
                *min_distinct_groups,
                *max_left_bytes,
                *max_right_bytes,
            ),
            RecognizerSpec::CellValueOnly => self.cell_only_rules.push(meta),
            RecognizerSpec::TokenSequence { .. } => {}
        }
        Ok(())
    }

    fn push_delimited_pair(
        &mut self,
        det_key: &str,
        meta: CompiledRuleMeta,
        left_pattern: &str,
        left_boundary: &BoundarySpec,
        delimiters: &[String],
        max_gap_bytes: u8,
    ) -> Result<(), EngineError> {
        let left_linear = LinearPattern::parse(left_pattern).map_err(|e| {
            EngineError::CompileError(format!("detector '{det_key}' invalid left_pattern: {e}"))
        })?;
        let left_max_bytes = left_linear.max_match_bytes();
        let left_rev_dfa = build_left_reverse_dfa(&left_linear);
        let dp_idx = self.dp_rules.len();
        self.dp_rules.push(DelimitedPairRule {
            rule: meta,
            left_linear,
            left_max_bytes,
            left_boundary: left_boundary.clone(),
            left_rev_dfa,
            max_gap_bytes: usize::from(max_gap_bytes),
        });
        for delim in delimiters {
            self.exact_anchor_entries.push((
                delim.as_bytes().to_vec(),
                AnchorTrigger::DelimitedPair {
                    dp_idx,
                    delim_len: delim.len(),
                },
            ));
        }
        Ok(())
    }

    fn push_anchored_window(
        &mut self,
        meta: CompiledRuleMeta,
        anchor_groups: &[AnchorGroup],
        min_distinct_groups: u8,
        max_left_bytes: u16,
        max_right_bytes: u16,
    ) {
        let aw_idx = self.aw_rules.len();
        let compiled_groups: Vec<CompiledAnchorGroup> =
            anchor_groups.iter().map(build_compiled_group).collect();
        for g in &compiled_groups {
            for lit in &g.literals {
                let lit_len = lit.len();
                let trig = AnchorTrigger::AnchoredWindow { aw_idx, lit_len };
                if g.case_insensitive {
                    self.folded_anchor_entries
                        .push((lit.as_bytes().to_vec(), trig));
                } else {
                    self.exact_anchor_entries
                        .push((lit.as_bytes().to_vec(), trig));
                }
            }
        }
        self.aw_rules.push(AnchoredWindowRule {
            rule: meta,
            anchor_groups: compiled_groups,
            min_distinct_groups: usize::from(min_distinct_groups),
            max_left_bytes: usize::from(max_left_bytes),
            max_right_bytes: usize::from(max_right_bytes),
        });
    }

    fn push_literal_set(
        &mut self,
        meta: CompiledRuleMeta,
        dicts: &dyn DictionaryProvider,
        dict_ref: &str,
        case_insensitive: bool,
    ) {
        let rule_slot = self.literal_set_rules.len();
        self.literal_set_rules.push(meta);
        let Some(table) = dicts.bin_table(dict_ref) else {
            return;
        };
        if case_insensitive {
            let folded_entries: Vec<Vec<u8>> = table
                .iter()
                .filter(|e| !e.is_empty())
                .map(|e| match std::str::from_utf8(e) {
                    Ok(s) => collapse_literal_set_ws(s, true),
                    Err(_) => e.to_ascii_lowercase(),
                })
                .collect();
            self.ci_ls_entries.push((rule_slot, folded_entries));
        } else {
            let raw_entries: Vec<Vec<u8>> = table
                .iter()
                .filter(|e| !e.is_empty())
                .map(|e| match std::str::from_utf8(e) {
                    Ok(s) => collapse_literal_set_ws(s, false),
                    Err(_) => e.to_vec(),
                })
                .collect();
            self.exact_ls_entries.push((rule_slot, raw_entries));
        }
    }

    fn push_user_signatures(
        &mut self,
        sig_base: usize,
        user_signatures: &[UserSignatureInput<'_>],
    ) -> Vec<UserSigRule> {
        let mut user_sigs = Vec::with_capacity(user_signatures.len());
        for (offset, sig) in user_signatures.iter().enumerate() {
            if sig.literal.is_empty() {
                continue;
            }
            let sig_idx = user_sigs.len();
            let boundary = match sig.boundary_mode {
                UserSigBoundary::Substring => BoundaryRule::default(),
                UserSigBoundary::WordPrefix => {
                    BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None)
                }
                UserSigBoundary::WholeWord => BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            };
            user_sigs.push(UserSigRule {
                rule_index: sig_base + offset,
                literal_len: sig.literal.len(),
                boundary,
            });
            if sig.case_insensitive {
                let folded = fold_ascii_cyrillic_str(sig.literal);
                self.folded_anchor_entries.push((
                    folded.into_bytes(),
                    AnchorTrigger::UserSignature { sig_idx },
                ));
            } else {
                self.exact_anchor_entries.push((
                    sig.literal.as_bytes().to_vec(),
                    AnchorTrigger::UserSignature { sig_idx },
                ));
            }
        }
        user_sigs
    }

    fn push_user_dictionaries(
        &mut self,
        dict_base: usize,
        user_dictionaries: &[UserDictionaryInput<'_>],
    ) -> Vec<UserDictRule> {
        let mut user_dicts = Vec::with_capacity(user_dictionaries.len());
        for (offset, dict) in user_dictionaries.iter().enumerate() {
            let dict_idx = user_dicts.len();
            let boundary = match dict.boundary_mode {
                UserSigBoundary::Substring => BoundaryRule::default(),
                UserSigBoundary::WordPrefix => {
                    BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None)
                }
                UserSigBoundary::WholeWord => BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            };
            user_dicts.push(UserDictRule {
                rule_index: dict_base + offset,
                boundary,
            });
            for entry in dict.entries {
                if entry.is_empty() {
                    continue;
                }
                let lit_len = entry.len();
                let trig = AnchorTrigger::UserDictionary { dict_idx, lit_len };
                if dict.case_insensitive {
                    let folded = fold_ascii_cyrillic_str(entry);
                    self.folded_anchor_entries.push((folded.into_bytes(), trig));
                } else {
                    self.exact_anchor_entries
                        .push((entry.as_bytes().to_vec(), trig));
                }
            }
        }
        user_dicts
    }
}

fn push_prefix_anchor(
    prefix: &str,
    case_insensitive: bool,
    rule_slot: usize,
    exact_entries: &mut Vec<(Vec<u8>, AnchorTrigger)>,
    folded_entries: &mut Vec<(Vec<u8>, AnchorTrigger)>,
) {
    if case_insensitive {
        let folded = fold_ascii_cyrillic_str(prefix);
        folded_entries.push((folded.into_bytes(), AnchorTrigger::PrefixRule { rule_slot }));
    } else {
        exact_entries.push((
            prefix.as_bytes().to_vec(),
            AnchorTrigger::PrefixRule { rule_slot },
        ));
    }
}

/// Compiled Contour A state (`Send + Sync`).
#[derive(Debug)]
pub(crate) struct AnchorLane {
    prefix_rules: Vec<CompiledRuleMeta>,
    literal_set_rules: Vec<CompiledRuleMeta>,
    exact_literal_set: Option<LiteralSetAutomaton>,
    ci_literal_set: Option<LiteralSetAutomaton>,
    user_sigs: Vec<UserSigRule>,
    user_dicts: Vec<UserDictRule>,
    kv_rules: Vec<KeyValueRule>,
    dp_rules: Vec<DelimitedPairRule>,
    aw_rules: Vec<AnchoredWindowRule>,
    cell_only_rules: Vec<CompiledRuleMeta>,
    exact_anchors: Option<AnchorSearcher>,
    folded_anchors: Option<FoldedAnchorSearcher>,
}

impl AnchorLane {
    pub(crate) fn build(
        rules: &[(usize, &ads_pack::Detector, &dyn DictionaryProvider)],
        user_signatures: &[UserSignatureInput<'_>],
        user_dictionaries: &[UserDictionaryInput<'_>],
    ) -> Result<Self, EngineError> {
        let mut acc = AnchorBuildAcc::new();
        for &(rule_index, det, dicts) in rules {
            acc.push_detector(rule_index, det, dicts)?;
        }
        let user_sigs = acc.push_user_signatures(rules.len(), user_signatures);
        let user_dicts =
            acc.push_user_dictionaries(rules.len() + user_signatures.len(), user_dictionaries);

        Ok(Self {
            prefix_rules: acc.prefix_rules,
            literal_set_rules: acc.literal_set_rules,
            exact_literal_set: LiteralSetAutomaton::build(&acc.exact_ls_entries)?,
            ci_literal_set: LiteralSetAutomaton::build(&acc.ci_ls_entries)?,
            user_sigs,
            user_dicts,
            kv_rules: acc.kv_rules,
            dp_rules: acc.dp_rules,
            aw_rules: acc.aw_rules,
            cell_only_rules: acc.cell_only_rules,
            exact_anchors: AnchorSearcher::build(acc.exact_anchor_entries)?,
            folded_anchors: FoldedAnchorSearcher::build(acc.folded_anchor_entries)?,
        })
    }

    pub(crate) fn rule_count(&self) -> usize {
        self.prefix_rules.len()
            + self.literal_set_rules.len()
            + self.user_sigs.len()
            + self.user_dicts.len()
            + self.kv_rules.len()
            + self.dp_rules.len()
            + self.aw_rules.len()
            + self.cell_only_rules.len()
    }

    pub(crate) fn scan(
        &self,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        scratch.aw_regions.clear();

        if let Some(searcher) = &self.exact_anchors {
            searcher.scan(ctx.text.as_bytes(), ctx.text.len(), |pos, trig| {
                self.dispatch_trigger(scratch, ctx, pos, trig)
            })?;
        }

        if let Some(searcher) = &self.folded_anchors {
            self.scan_folded_anchors(searcher, scratch, ctx)?;
        }

        process_aw_regions(&self.aw_rules, scratch, ctx)?;

        if let Some(ls) = &self.exact_literal_set {
            self.scan_literal_set(ls, false, scratch, ctx)?;
        }

        if let Some(ls) = &self.ci_literal_set {
            self.scan_literal_set(ls, true, scratch, ctx)?;
        }

        if ctx.is_cell {
            for rule in &self.cell_only_rules {
                check_cell_value_rule(rule, scratch, ctx)?;
            }
            for kv in &self.kv_rules {
                if kv.also_cell_only {
                    check_cell_value_rule(&kv.rule, scratch, ctx)?;
                }
            }
        }

        Ok(())
    }

    fn scan_folded_anchors(
        &self,
        searcher: &FoldedAnchorSearcher,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        searcher.scan_streaming(ctx.text, |pos, trig| {
            self.dispatch_trigger(scratch, ctx, pos, trig)
        })
    }

    fn scan_literal_set(
        &self,
        ls: &LiteralSetAutomaton,
        case_insensitive: bool,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        let len = ctx.text.len();
        if len == 0 {
            return Ok(());
        }
        if !case_insensitive && !has_collapsible_literal_set_ws(ctx.text) {
            return self.scan_literal_set_zero_copy(ls, scratch, ctx);
        }
        if case_insensitive
            && ls.max_phrase_len <= 2048
            && !has_length_changing_literal_set_ws(ctx.text)
        {
            return self.scan_ci_literal_set_1to1(ls, scratch, ctx);
        }
        let mut own_start = 0usize;
        while own_start < len {
            let (_, max_fold_cap) = compute_fold_chunk_bounds(scratch, ls.max_phrase_len)?;
            let (own_rel_limit, next_own_start, fold_end) = prepare_literal_set_chunk_buf(
                scratch,
                ctx.text,
                own_start,
                max_fold_cap,
                ls.max_phrase_len,
                case_insensitive,
            )?;

            let local_buf = std::mem::take(&mut scratch.folded_buf);
            scratch.borrowed_folded_bytes = local_buf.capacity();

            let chunk = &ctx.text[own_start..fold_end];
            let scan_res = self.scan_literal_set_chunk(
                ls,
                scratch,
                ctx,
                chunk,
                own_start,
                own_rel_limit,
                local_buf.as_slice(),
            );
            restore_folded_chunk_buf(scratch, local_buf);
            scan_res?;

            own_start = next_own_start;
        }
        Ok(())
    }

    fn scan_literal_set_zero_copy(
        &self,
        ls: &LiteralSetAutomaton,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        for mat in ls.ac.find_overlapping_iter(ctx.text.as_bytes()) {
            let abs_start = mat.start();
            let abs_end = mat.end();
            if abs_start < ctx.core_range.start
                || abs_start >= ctx.core_range.end
                || abs_start >= abs_end
            {
                continue;
            }
            for &rule_slot in &ls.pattern_to_rules[mat.pattern().as_usize()] {
                let rule = &self.literal_set_rules[rule_slot];
                let _ = scratch.push_validated_detector_span(rule, ctx, abs_start, abs_end)?;
            }
        }
        Ok(())
    }

    fn scan_ci_literal_set_1to1(
        &self,
        ls: &LiteralSetAutomaton,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        let text = ctx.text;
        let len = text.len();
        if len <= 64 {
            let mut buf = [0u8; 64];
            let n = fold_ci_literal_set_1to1_to_buf(text, &mut buf);
            return self.emit_ci_literal_set_1to1_slice(ls, scratch, ctx, &buf[..n], 0, 0);
        }
        if len <= 256 {
            let mut buf = [0u8; 256];
            let n = fold_ci_literal_set_1to1_to_buf(text, &mut buf);
            return self.emit_ci_literal_set_1to1_slice(ls, scratch, ctx, &buf[..n], 0, 0);
        }
        self.scan_ci_literal_set_1to1_chunked_4k(ls, scratch, ctx)
    }

    #[inline(never)]
    fn scan_ci_literal_set_1to1_chunked_4k(
        &self,
        ls: &LiteralSetAutomaton,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        const WINDOW: usize = 4096;
        let text = ctx.text;
        let len = text.len();
        let overlap = ls.max_phrase_len.saturating_sub(1);
        let mut buf = [0u8; WINDOW];
        let mut chunk_start = 0usize;
        let mut prev_end = 0usize;

        while chunk_start < len {
            let chunk_end = if len - chunk_start <= WINDOW {
                len
            } else {
                align_utf8_left(text, chunk_start + WINDOW)
            };
            let n = fold_ci_literal_set_1to1_to_buf(&text[chunk_start..chunk_end], &mut buf);
            self.emit_ci_literal_set_1to1_slice(
                ls,
                scratch,
                ctx,
                &buf[..n],
                chunk_start,
                prev_end,
            )?;
            if chunk_end >= len {
                break;
            }
            prev_end = chunk_end;
            chunk_start = align_utf8_left(text, chunk_end.saturating_sub(overlap));
        }
        Ok(())
    }

    fn emit_ci_literal_set_1to1_slice(
        &self,
        ls: &LiteralSetAutomaton,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
        folded_chunk: &[u8],
        chunk_start: usize,
        prev_end: usize,
    ) -> Result<(), EngineError> {
        for mat in ls.ac.find_overlapping_iter(folded_chunk) {
            let abs_end = chunk_start + mat.end();
            if abs_end <= prev_end {
                continue;
            }
            let abs_start = chunk_start + mat.start();
            if abs_start < ctx.core_range.start
                || abs_start >= ctx.core_range.end
                || abs_start >= abs_end
            {
                continue;
            }
            for &rule_slot in &ls.pattern_to_rules[mat.pattern().as_usize()] {
                let rule = &self.literal_set_rules[rule_slot];
                let _ = scratch.push_validated_detector_span(rule, ctx, abs_start, abs_end)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_literal_set_chunk(
        &self,
        ls: &LiteralSetAutomaton,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
        chunk: &str,
        own_start: usize,
        own_rel_limit: usize,
        folded_slice: &[u8],
    ) -> Result<(), EngineError> {
        let mut cursor_raw_end = 0usize;
        let mut cursor_folded_end = 0usize;

        for mat in ls.ac.find_overlapping_iter(folded_slice) {
            let rel_start = mat.start();
            let rel_end = mat.end();
            if rel_start >= own_rel_limit || rel_start >= rel_end {
                continue;
            }
            while cursor_folded_end < rel_end && cursor_raw_end < chunk.len() {
                let Some(ch) = chunk[cursor_raw_end..].chars().next() else {
                    break;
                };
                if is_literal_set_ws_char(ch) {
                    cursor_raw_end += ch.len_utf8();
                    while cursor_raw_end < chunk.len() {
                        let Some(next_ch) = chunk[cursor_raw_end..].chars().next() else {
                            break;
                        };
                        if !is_literal_set_ws_char(next_ch) {
                            break;
                        }
                        cursor_raw_end += next_ch.len_utf8();
                    }
                    cursor_folded_end += 1;
                } else {
                    cursor_raw_end += ch.len_utf8();
                    cursor_folded_end += ch.len_utf8();
                }
            }
            if cursor_folded_end != rel_end {
                continue;
            }
            let Some(rel_raw_start) =
                walk_back_literal_set_bytes(chunk, cursor_raw_end, rel_end - rel_start)
            else {
                continue;
            };
            let abs_start = own_start + rel_raw_start;
            let abs_end = own_start + cursor_raw_end;
            for &rule_slot in &ls.pattern_to_rules[mat.pattern().as_usize()] {
                let rule = &self.literal_set_rules[rule_slot];
                let _ = scratch.push_validated_detector_span(rule, ctx, abs_start, abs_end)?;
            }
        }
        Ok(())
    }

    fn dispatch_trigger(
        &self,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
        pos: usize,
        trig: AnchorTrigger,
    ) -> Result<(), EngineError> {
        match trig {
            AnchorTrigger::PrefixRule { rule_slot } => {
                let rule = &self.prefix_rules[rule_slot];
                if pos < ctx.core_range.start
                    || pos >= ctx.core_range.end
                    || !ctx.text.is_char_boundary(pos)
                {
                    return Ok(());
                }
                scratch.emit_matches_from_offset(rule, ctx, pos)
            }
            AnchorTrigger::UserSignature { sig_idx } => {
                self.handle_user_signature(sig_idx, scratch, ctx, pos)
            }
            AnchorTrigger::UserDictionary { dict_idx, lit_len } => {
                self.handle_user_dictionary(dict_idx, lit_len, scratch, ctx, pos)
            }
            AnchorTrigger::KeyValue { kv_idx, key_len } => {
                handle_key_value(&self.kv_rules[kv_idx], key_len, scratch, ctx, pos)
            }
            AnchorTrigger::DelimitedPair { dp_idx, delim_len } => {
                handle_delimited_pair(&self.dp_rules[dp_idx], delim_len, scratch, ctx, pos)
            }
            AnchorTrigger::AnchoredWindow { aw_idx, lit_len } => {
                record_anchored_window_region(&self.aw_rules, aw_idx, lit_len, scratch, ctx, pos)
            }
        }
    }

    fn handle_user_signature(
        &self,
        sig_idx: usize,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
        start: usize,
    ) -> Result<(), EngineError> {
        let sig = &self.user_sigs[sig_idx];
        let end = start + sig.literal_len;
        if end > ctx.text.len()
            || !ctx.text.is_char_boundary(start)
            || !ctx.text.is_char_boundary(end)
        {
            return Ok(());
        }
        if !contains_match_start(ctx, start, end) {
            return Ok(());
        }
        if !sig
            .boundary
            .check_boundaries(ctx.text, start, end, ctx.is_bof, ctx.is_eof)
        {
            return Ok(());
        }
        scratch.push_candidate(CandidateSpan {
            rule_index: sig.rule_index,
            start,
            end,
        })
    }

    fn handle_user_dictionary(
        &self,
        dict_idx: usize,
        lit_len: usize,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
        start: usize,
    ) -> Result<(), EngineError> {
        let dict = &self.user_dicts[dict_idx];
        let end = start + lit_len;
        if end > ctx.text.len()
            || !ctx.text.is_char_boundary(start)
            || !ctx.text.is_char_boundary(end)
        {
            return Ok(());
        }
        if !contains_match_start(ctx, start, end) {
            return Ok(());
        }
        if !dict
            .boundary
            .check_boundaries(ctx.text, start, end, ctx.is_bof, ctx.is_eof)
        {
            return Ok(());
        }
        scratch.push_candidate(CandidateSpan {
            rule_index: dict.rule_index,
            start,
            end,
        })
    }
}

fn check_cell_value_rule(
    rule: &CompiledRuleMeta,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
) -> Result<(), EngineError> {
    let text = ctx.text;
    if text.is_empty() {
        return Ok(());
    }
    let _ = scratch.push_validated_detector_span(rule, ctx, 0, text.len())?;

    let trim_start = text.len() - text.trim_start().len();
    let trim_end = text.trim_end().len();
    if trim_start < trim_end && (trim_start > 0 || trim_end < text.len()) {
        let _ = scratch.push_validated_detector_span(rule, ctx, trim_start, trim_end)?;
    }
    Ok(())
}

fn compute_fold_chunk_bounds(
    scratch: &EngineScratch,
    max_anchor_len: usize,
) -> Result<(usize, usize), EngineError> {
    let folded_tracked = scratch
        .folded_buf
        .capacity()
        .max(scratch.borrowed_folded_bytes);
    let used_without_fold = scratch.current_used_bytes().saturating_sub(folded_tracked);
    let remaining = scratch.budget_max_bytes.saturating_sub(used_without_fold);
    let overlap = max_anchor_len.saturating_sub(1);
    let min_needed = overlap
        .saturating_add(UTF8_ALIGN_SLACK_BYTES)
        .saturating_add(4);
    if remaining < min_needed {
        return Err(EngineError::ScratchLimitExceeded {
            used_or_requested: used_without_fold.saturating_add(min_needed),
            limit: scratch.budget_max_bytes,
        });
    }
    let max_cap = MAX_FOLD_CHUNK_BYTES.max(min_needed.saturating_mul(2));
    let max_fold_cap = (remaining / 2).clamp(min_needed, max_cap).min(remaining);
    let step = max_fold_cap
        .saturating_sub(overlap)
        .saturating_sub(UTF8_ALIGN_SLACK_BYTES)
        .max(1);
    Ok((step, max_fold_cap))
}

fn restore_folded_chunk_buf(scratch: &mut EngineScratch, mut buf: Vec<u8>) {
    buf.clear();
    scratch.borrowed_folded_bytes = 0;
    scratch.folded_buf = buf;
}

const fn is_literal_set_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '\n')
}

fn has_collapsible_literal_set_ws(text: &str) -> bool {
    let bytes = text.as_bytes();
    if memchr::memchr2(b'\t', b'\n', bytes).is_some()
        || memchr::memmem::find(bytes, b"  ").is_some()
    {
        return true;
    }
    has_unicode_literal_set_ws(bytes)
}

fn has_length_changing_literal_set_ws(text: &str) -> bool {
    let bytes = text.as_bytes();
    if memchr::memmem::find(bytes, b"  ").is_some() || has_unicode_literal_set_ws(bytes) {
        return true;
    }
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr2(b'\t', b'\n', &bytes[pos..]) {
        let idx = pos + rel;
        let prev_ws = idx > 0 && matches!(bytes[idx - 1], b' ' | b'\t' | b'\n');
        let next_ws = idx + 1 < bytes.len() && matches!(bytes[idx + 1], b' ' | b'\t' | b'\n');
        if prev_ws || next_ws {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn has_unicode_literal_set_ws(bytes: &[u8]) -> bool {
    let mut pos = 0usize;
    while let Some(offset) = memchr::memchr2(0xC2, 0xE2, &bytes[pos..]) {
        let idx = pos + offset;
        let tail = &bytes[idx..];
        if tail.starts_with("\u{00A0}".as_bytes()) || tail.starts_with("\u{202F}".as_bytes()) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn fold_ci_literal_set_1to1_to_buf(src: &str, dst: &mut [u8]) -> usize {
    let n = fold_ascii_cyrillic_to_buf(src, dst);
    let out = &mut dst[..n];
    let mut pos = 0usize;
    while let Some(rel) = memchr::memchr2(b'\t', b'\n', &out[pos..]) {
        let idx = pos + rel;
        out[idx] = b' ';
        pos = idx + 1;
    }
    n
}

fn prepare_literal_set_chunk_buf(
    scratch: &mut EngineScratch,
    text: &str,
    own_start: usize,
    max_fold_cap: usize,
    max_phrase_len: usize,
    case_insensitive: bool,
) -> Result<(usize, usize, usize), EngineError> {
    let len = text.len();
    let overlap_folded = max_phrase_len.saturating_sub(1);
    let own_folded_target = max_fold_cap
        .saturating_sub(overlap_folded)
        .saturating_sub(4)
        .max(1);
    let desired_cap = max_fold_cap.min(len - own_start + 4);
    if scratch.folded_buf.capacity() < desired_cap || scratch.folded_buf.capacity() > max_fold_cap {
        scratch.folded_buf = Vec::with_capacity(desired_cap.min(max_fold_cap));
    }
    scratch.folded_buf.clear();

    let mut raw_pos = own_start;
    let mut own_rel_limit = 0usize;
    let mut next_own_start = len;
    let mut own_done = false;
    let mut utf8_tmp = [0u8; 4];

    while raw_pos < len {
        let Some(ch) = text[raw_pos..].chars().next() else {
            break;
        };
        if is_literal_set_ws_char(ch) {
            let mut run_end = raw_pos + ch.len_utf8();
            while run_end < len {
                let Some(next_ch) = text[run_end..].chars().next() else {
                    break;
                };
                if !is_literal_set_ws_char(next_ch) {
                    break;
                }
                run_end += next_ch.len_utf8();
            }
            if scratch.folded_buf.len() + 1 > max_fold_cap {
                break;
            }
            scratch.folded_buf.push(b' ');
            raw_pos = run_end;
        } else {
            let needed = ch.len_utf8();
            if scratch.folded_buf.len() + needed > max_fold_cap {
                break;
            }
            let out_ch = if case_insensitive {
                fold_ascii_cyrillic_char(ch)
            } else {
                ch
            };
            let encoded = out_ch.encode_utf8(&mut utf8_tmp);
            scratch.folded_buf.extend_from_slice(encoded.as_bytes());
            raw_pos += needed;
        }

        if !own_done && scratch.folded_buf.len() >= own_folded_target {
            own_done = true;
            own_rel_limit = scratch.folded_buf.len();
            next_own_start = raw_pos;
        }
        if own_done && scratch.folded_buf.len() >= own_rel_limit.saturating_add(overlap_folded) {
            break;
        }
    }
    if !own_done {
        own_rel_limit = scratch.folded_buf.len();
        next_own_start = raw_pos;
    }

    scratch.charge_bytes(0)?;
    Ok((own_rel_limit, next_own_start, raw_pos))
}

fn collapse_literal_set_ws(s: &str, case_insensitive: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut in_ws = false;
    let mut utf8 = [0u8; 4];
    for ch in s.chars() {
        if is_literal_set_ws_char(ch) {
            if !in_ws {
                out.push(b' ');
                in_ws = true;
            }
        } else {
            in_ws = false;
            let mapped = if case_insensitive {
                fold_ascii_cyrillic_char(ch)
            } else {
                ch
            };
            out.extend_from_slice(mapped.encode_utf8(&mut utf8).as_bytes());
        }
    }
    out
}

fn walk_back_literal_set_bytes(chunk: &str, mut r: usize, mut rem: usize) -> Option<usize> {
    while rem > 0 {
        let ch = chunk[..r].chars().next_back()?;
        if is_literal_set_ws_char(ch) {
            r -= ch.len_utf8();
            while r > 0 {
                let Some(prev) = chunk[..r].chars().next_back() else {
                    break;
                };
                if !is_literal_set_ws_char(prev) {
                    break;
                }
                r -= prev.len_utf8();
            }
            rem -= 1;
        } else {
            let clen = ch.len_utf8();
            if rem < clen {
                return None;
            }
            r -= clen;
            rem -= clen;
        }
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
    use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
    use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer, Severity};
    use ads_validate::{BinTable, InMemoryDictionaryProvider};
    use semver::Version;

    use crate::{
        ADS_SCRATCH_MIN_BYTES, EngineProgram, EngineScratch, RuleInput, ScanWindowContext,
    };

    fn make_ls_detector(id: u16, key: &str, pattern: &str, case_insensitive: bool) -> Detector {
        Detector {
            id: DetectorId(id),
            key: key.to_owned(),
            version: Version::new(1, 0, 0),
            severity: Severity::High,
            category: String::from("test"),
            jurisdiction: String::from("global"),
            tags: Vec::new(),
            pattern: PatternSpec::parse(pattern, &[] as &[&str], None).expect("valid pattern"),
            capabilities_required: Vec::new(),
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            validators: Vec::new(),
            recognizer: RecognizerSpec::LiteralSet {
                dict_ref: String::from("phrases"),
                case_insensitive,
                word_stem_ru: false,
            },
            scoring: ScoringConfig {
                prior: 0.0,
                report_threshold: 0.5,
                pattern_llr: 1.0,
                field_weights: BTreeMap::new(),
                context_weights: BTreeMap::new(),
                left_ctx: 0,
                right_ctx: 0,
                full_cell_llr: 0.0,
                field_token_weights: BTreeMap::new(),
                peer_detector_weights: BTreeMap::new(),
                high_recall_threshold: None,
                external_llr_weight: 1.0,
            },
            mask_default: MaskConfig {
                strategy: MaskStrategy::Redact,
                keep_first: 0,
                keep_last: 0,
                mask_char: '*',
            },
            external: None,
        }
    }

    #[test]
    fn exact_literal_set_zero_copy_skips_folded_buf_on_clean_text() {
        let mut dicts = InMemoryDictionaryProvider::new();
        dicts.insert_bin_table(
            "phrases",
            BinTable::from_entries(["ФСБ России", "Alpha Beta"]),
        );
        let det = make_ls_detector(
            0,
            "sec.exact",
            "[\\p{Cyrillic}A-Za-z \t\u{00A0}\u{202F}\n]{3,64}",
            false,
        );
        let rules = [RuleInput {
            detector: &det,
            dictionaries: &dicts,
        }];
        let program = EngineProgram::compile(&rules, &[]).expect("compile");
        let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

        let clean_text = "Сотрудник ФСБ России и Alpha Beta на связи, а фсб россии мимо — «ok».";
        let spans = program
            .scan_window(
                &mut scratch,
                &ScanWindowContext {
                    text: clean_text,
                    core_range: 0..clean_text.len(),
                    is_bof: true,
                    is_eof: true,
                    is_cell: false,
                },
            )
            .expect("scan");
        let matched: Vec<&str> = spans.iter().map(|s| &clean_text[s.start..s.end]).collect();
        assert_eq!(matched, vec!["ФСБ России", "Alpha Beta"]);
        assert_eq!(
            scratch.folded_buf.capacity(),
            0,
            "zero-copy exact_literal_set fast path must not allocate or fill scratch.folded_buf"
        );
        assert_eq!(scratch.folded_buf.len(), 0);

        // Core-range slicing check: match starting before core_range.start or at/after core_range.end is skipped.
        let alpha_start = clean_text.find("Alpha Beta").unwrap();
        let sub_spans = program
            .scan_window(
                &mut scratch,
                &ScanWindowContext {
                    text: clean_text,
                    core_range: alpha_start..clean_text.len(),
                    is_bof: false,
                    is_eof: true,
                    is_cell: false,
                },
            )
            .expect("scan core_range");
        let sub_matched: Vec<&str> = sub_spans
            .iter()
            .map(|s| &clean_text[s.start..s.end])
            .collect();
        assert_eq!(sub_matched, vec!["Alpha Beta"]);
        assert_eq!(scratch.folded_buf.capacity(), 0);
    }

    #[test]
    fn streaming_folded_anchors_uses_zero_bytes_in_scratch_folded_buf() {
        let entries = vec!["ПРОЕКТ_АЛЬФА_".to_owned() + &"Я".repeat(2000)];
        let dicts = [crate::UserDictionaryInput {
            entries: &entries,
            boundary_mode: crate::UserSigBoundary::WholeWord,
            case_insensitive: true,
        }];
        let program = EngineProgram::compile_with_dictionaries(&[], &[], &dicts).expect("compile");
        let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");
        let text = format!("ввод проект_альфа_{} конец", "я".repeat(2000));
        let spans = program
            .scan_window(
                &mut scratch,
                &ScanWindowContext {
                    text: &text,
                    core_range: 0..text.len(),
                    is_bof: true,
                    is_eof: true,
                    is_cell: false,
                },
            )
            .expect("scan");
        assert_eq!(spans.len(), 1);
        assert_eq!(scratch.folded_buf.capacity(), 0);
        assert_eq!(scratch.folded_buf.len(), 0);
    }

    #[test]
    fn ci_literal_set_1to1_fast_path_handles_newlines_tabs_and_cyrillic_boundaries_in_zero_scratch()
    {
        let mut dicts = InMemoryDictionaryProvider::new();
        dicts.insert_bin_table(
            "phrases",
            BinTable::from_entries(["коммерческая тайна", "строго конфиденциально"]),
        );
        let det = make_ls_detector(
            0,
            "sec.ci",
            "[\\p{Cyrillic} \t\u{00A0}\u{202F}\n]{3,96}",
            true,
        );
        let rules = [RuleInput {
            detector: &det,
            dictionaries: &dicts,
        }];
        let program = EngineProgram::compile(&rules, &[]).expect("compile");
        let mut scratch = EngineScratch::new(&program, ADS_SCRATCH_MIN_BYTES).expect("scratch");

        // Isolated `\n` and `\t` preserve 1:1 byte lengths and must not allocate `scratch.folded_buf`,
        // even when a 2-byte Cyrillic phrase crosses the 4096 B chunk boundary.
        let mut text = String::from("x");
        text.push_str(&"Ж".repeat(2044)); // 4088 + 1 = 4089 B -> phrase crosses 4096 B
        text.push_str(" КоМмЕрЧеСкАя\nТаЙнА и СтРоГо\tКоНфИдЕнЦиАлЬнО.");
        let spans = program
            .scan_window(
                &mut scratch,
                &ScanWindowContext {
                    text: &text,
                    core_range: 0..text.len(),
                    is_bof: true,
                    is_eof: true,
                    is_cell: false,
                },
            )
            .expect("scan 1:1 ci literal_set");
        let matched: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
        assert_eq!(
            matched,
            vec!["КоМмЕрЧеСкАя\nТаЙнА", "СтРоГо\tКоНфИдЕнЦиАлЬнО"]
        );
        assert_eq!(scratch.folded_buf.capacity(), 0);
    }
}

//! Contour C (`TokenLane`): deterministic streaming lexical token-sequence matcher
//! without DFA state explosion (`O(1)` fixed ring buffer, zero heap allocations on common scans).

use std::collections::HashMap;
use std::sync::Arc;

use ads_pack::{RecognizerSpec, TokenAlphabet, TokenRule, TokenSequenceTemplate};
use ads_validate::{DictionaryProvider, FstSet};
use memchr::memchr;

use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::{EngineError, ScanWindowContext};

const MAX_TOKEN_WINDOW: usize = 24;
const MAX_WORD_SEP_CHARS: usize = 16;
const MAX_INITIAL_SEP_CHARS: usize = 2;
const MAX_INITIAL_SEP_UTF8_BYTES: usize = 6;
/// Compact stack case-folding buffer covering standard words and hyphenated names (`<= 128 B`).
/// Oversized tokens (`> 128 B`) fall back to `EngineScratch::token_fold_buf` (with `0 B` init)
/// or zero-allocation streaming folding when scratch headroom is tight.
const STACK_FOLD_BUF_BYTES: usize = 128;
const GROUP_RULE_CHUNK: usize = 4;

#[derive(Debug, Clone)]
enum CompiledTokenRule {
    Dict(Arc<FstSet>),
    SuffixAny(Vec<String>),
    AnyWord,
}

impl CompiledTokenRule {
    fn same_predicate(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dict(a), Self::Dict(b)) => Arc::ptr_eq(a, b),
            (Self::SuffixAny(a), Self::SuffixAny(b)) => a == b,
            (Self::AnyWord, Self::AnyWord) => true,
            _ => false,
        }
    }

    fn matches_folded(&self, folded: &[u8], has_hyphen: bool) -> bool {
        match self {
            Self::Dict(fst) => {
                if fst.contains(folded) {
                    return true;
                }
                has_hyphen && folded.split(|&b| b == b'-').all(|part| fst.contains(part))
            }
            Self::SuffixAny(suffixes) => {
                if suffixes_match_folded_seg(folded, suffixes) {
                    return true;
                }
                has_hyphen
                    && folded
                        .split(|&b| b == b'-')
                        .any(|part| suffixes_match_folded_seg(part, suffixes))
            }
            Self::AnyWord => true,
        }
    }

    fn matches_raw_streaming(
        &self,
        raw_tok: &str,
        allow_hyphenated: bool,
        stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
    ) -> bool {
        if matches!(self, Self::AnyWord) {
            return true;
        }
        if self.matches_single_segment_streaming(raw_tok, stack_buf) {
            return true;
        }
        if !allow_hyphenated || !raw_tok.contains('-') {
            return false;
        }
        match self {
            Self::Dict(_) => raw_tok
                .split('-')
                .all(|part| self.matches_single_segment_streaming(part, stack_buf)),
            Self::SuffixAny(_) => raw_tok
                .split('-')
                .any(|part| self.matches_single_segment_streaming(part, stack_buf)),
            Self::AnyWord => true,
        }
    }

    fn matches_single_segment_streaming(
        &self,
        raw_seg: &str,
        stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
    ) -> bool {
        match self {
            Self::Dict(fst) => fst.contains_iter(LowercaseUtf8Bytes::new(raw_seg)),
            Self::SuffixAny(suffixes) => suffixes_match_raw_streaming(raw_seg, suffixes, stack_buf),
            Self::AnyWord => true,
        }
    }
}

fn stop_matches_folded(stop: &FstSet, folded: &[u8], has_hyphen: bool) -> bool {
    if stop.contains(folded) {
        return true;
    }
    has_hyphen && folded.split(|&b| b == b'-').any(|part| stop.contains(part))
}

fn stop_matches_raw_streaming(stop: &FstSet, raw_tok: &str, allow_hyphenated: bool) -> bool {
    if stop.contains_iter(LowercaseUtf8Bytes::new(raw_tok)) {
        return true;
    }
    allow_hyphenated
        && raw_tok.contains('-')
        && raw_tok
            .split('-')
            .any(|part| stop.contains_iter(LowercaseUtf8Bytes::new(part)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GroupKey {
    alphabet: TokenAlphabet,
    allow_hyphenated: bool,
    can_read_initials: bool,
    allows_any_comma: bool,
}

#[derive(Debug, Clone, Copy)]
struct FirstTokenPrefilter {
    rule_mask: u64,
    allows_initial: bool,
}

#[derive(Debug, Clone)]
struct TokenSequenceRule {
    rule: CompiledRuleMeta,
    key: GroupKey,
    word_counts: Vec<usize>,
    min_word_len: usize,
    max_word_len: usize,
    token_rules: Vec<CompiledTokenRule>,
    rule_pred_indices: Vec<usize>,
    stop_dict: Option<Arc<FstSet>>,
    stop_pred_idx: Option<usize>,
    allow_all_caps: bool,
    max_hyphen_parts: u8,
    first_token_prefilter: Option<FirstTokenPrefilter>,
    sequences: Vec<TokenSequenceTemplate>,
}

impl TokenSequenceRule {
    const fn accepts_lexical_word(&self, tok: &RawToken) -> bool {
        (!tok.any_all_caps_part || self.allow_all_caps)
            && tok.num_parts <= self.max_hyphen_parts
            && tok.min_part_chars >= self.min_word_len
            && tok.max_part_chars <= self.max_word_len
    }
}

#[derive(Debug)]
struct TokenAlphabetGroup {
    key: GroupKey,
    max_word_len: usize,
    max_hyphen_parts: u8,
    any_allow_all_caps: bool,
    predicates: Vec<CompiledTokenRule>,
    rules: Vec<TokenSequenceRule>,
}

#[derive(Debug, Clone, Copy, Default)]
struct TokenSlot {
    start: usize,
    end: usize,
    is_initial: bool,
    has_comma_after_prev: bool,
    rule_mask: u64,
}

#[derive(Default)]
struct RuleScanState {
    ring: Option<[TokenSlot; MAX_TOKEN_WINDOW]>,
    ring_head: usize,
    chain_len: usize,
}

/// Compiled Contour C state (`Send + Sync`).
#[derive(Debug)]
pub(crate) struct TokenLane {
    groups: Vec<TokenAlphabetGroup>,
    total_rules: usize,
}

impl TokenLane {
    pub(crate) fn build(
        rules: &[(usize, &ads_pack::Detector, &dyn DictionaryProvider)],
    ) -> Result<Self, EngineError> {
        let mut fst_cache: HashMap<usize, Arc<FstSet>> = HashMap::new();
        let empty_fst = Arc::new(FstSet::default());
        let mut groups: Vec<TokenAlphabetGroup> = Vec::new();
        let mut total_rules = 0usize;

        for &(rule_index, det, dicts) in rules {
            let Some(mut rule) =
                compile_token_sequence_rule(rule_index, det, dicts, &mut fst_cache, &empty_fst)?
            else {
                continue;
            };
            total_rules += 1;
            let key = rule.key;
            let group_idx = if let Some(idx) = groups.iter().position(|g| g.key == key) {
                idx
            } else {
                groups.push(TokenAlphabetGroup {
                    key,
                    max_word_len: rule.max_word_len,
                    max_hyphen_parts: rule.max_hyphen_parts,
                    any_allow_all_caps: rule.allow_all_caps,
                    predicates: Vec::new(),
                    rules: Vec::new(),
                });
                groups.len() - 1
            };

            let group = &mut groups[group_idx];
            group.max_word_len = group.max_word_len.max(rule.max_word_len);
            group.max_hyphen_parts = group.max_hyphen_parts.max(rule.max_hyphen_parts);
            group.any_allow_all_caps |= rule.allow_all_caps;

            rule.rule_pred_indices = Vec::with_capacity(rule.token_rules.len());
            for tr in &rule.token_rules {
                let pred_idx = intern_group_predicate(&mut group.predicates, tr);
                rule.rule_pred_indices.push(pred_idx);
            }
            if let Some(stop) = &rule.stop_dict {
                let stop_rule = CompiledTokenRule::Dict(Arc::clone(stop));
                rule.stop_pred_idx =
                    Some(intern_group_predicate(&mut group.predicates, &stop_rule));
            }
            group.rules.push(rule);
        }

        Ok(Self {
            groups,
            total_rules,
        })
    }

    pub(crate) fn rule_count(&self) -> usize {
        self.total_rules
    }

    pub(crate) fn scan(
        &self,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        if ctx.text.is_empty() || self.groups.is_empty() {
            return Ok(());
        }

        let mut stack_buf = [0u8; STACK_FOLD_BUF_BYTES];
        for group in &self.groups {
            for chunk in group.rules.chunks(GROUP_RULE_CHUNK) {
                scan_group_chunk(group, chunk, scratch, ctx, &mut stack_buf)?;
            }
        }

        if scratch.token_fold_buf.capacity() > 0 && scratch.budget_max_bytes <= 16_384 {
            scratch.token_fold_buf = Vec::new();
        }
        Ok(())
    }
}

fn intern_group_predicate(
    predicates: &mut Vec<CompiledTokenRule>,
    candidate: &CompiledTokenRule,
) -> usize {
    if let Some(idx) = predicates.iter().position(|p| p.same_predicate(candidate)) {
        idx
    } else {
        predicates.push(candidate.clone());
        predicates.len() - 1
    }
}

fn resolve_shared_fst(
    dicts: &dyn DictionaryProvider,
    dict_ref: &str,
    fst_cache: &mut HashMap<usize, Arc<FstSet>>,
    empty_fst: &Arc<FstSet>,
) -> Arc<FstSet> {
    let Some(fst_ref) = dicts.fst_set(dict_ref) else {
        return Arc::clone(empty_fst);
    };
    let key = std::ptr::from_ref(fst_ref) as usize;
    Arc::clone(
        fst_cache
            .entry(key)
            .or_insert_with(|| Arc::new(fst_ref.clone())),
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_token_sequence_compile_args(
    key: &str,
    word_counts: &[u8],
    min_word_len: u8,
    max_word_len: u8,
    token_rules: &[TokenRule],
    max_hyphen_parts: u8,
    sequences: &[TokenSequenceTemplate],
) -> Result<(), EngineError> {
    if word_counts.is_empty() || word_counts.iter().any(|&c| !(1..=24).contains(&c)) {
        return Err(EngineError::CompileError(format!(
            "detector '{key}' token_sequence word_counts must be non-empty and in 1..=24"
        )));
    }
    if min_word_len < 1 || min_word_len > max_word_len {
        return Err(EngineError::CompileError(format!(
            "detector '{key}' token_sequence invalid word length bounds {min_word_len}..={max_word_len}"
        )));
    }
    if max_hyphen_parts < 1 {
        return Err(EngineError::CompileError(format!(
            "detector '{key}' token_sequence max_hyphen_parts must be >= 1"
        )));
    }
    if token_rules.is_empty() {
        return Err(EngineError::CompileError(format!(
            "detector '{key}' token_sequence requires non-empty token_rules"
        )));
    }
    for (seq_idx, seq) in sequences.iter().enumerate() {
        if seq.rules.is_empty() || seq.rules.len() > MAX_TOKEN_WINDOW {
            return Err(EngineError::CompileError(format!(
                "detector '{key}' token_sequence sequences[{seq_idx}].rules length must be in 1..={MAX_TOKEN_WINDOW}"
            )));
        }
        for &rule_idx in &seq.rules {
            if usize::from(rule_idx) >= token_rules.len() {
                return Err(EngineError::CompileError(format!(
                    "detector '{key}' token_sequence sequences[{seq_idx}] rule index {rule_idx} out of bounds"
                )));
            }
        }
        if let Some(comma_idx) = seq.comma_after_index
            && usize::from(comma_idx) + 1 >= seq.rules.len()
        {
            return Err(EngineError::CompileError(format!(
                "detector '{key}' token_sequence sequences[{seq_idx}] comma_after_index {comma_idx} out of bounds"
            )));
        }
    }
    Ok(())
}

fn compile_token_sequence_rule(
    rule_index: usize,
    det: &ads_pack::Detector,
    dicts: &dyn DictionaryProvider,
    fst_cache: &mut HashMap<usize, Arc<FstSet>>,
    empty_fst: &Arc<FstSet>,
) -> Result<Option<TokenSequenceRule>, EngineError> {
    let RecognizerSpec::TokenSequence {
        alphabet,
        word_counts,
        min_word_len,
        max_word_len,
        token_rules,
        stop_dict_ref,
        allow_all_caps,
        allow_initials,
        allow_hyphenated,
        max_hyphen_parts,
        sequences,
    } = &det.recognizer
    else {
        return Ok(None);
    };
    validate_token_sequence_compile_args(
        &det.key,
        word_counts,
        *min_word_len,
        *max_word_len,
        token_rules,
        *max_hyphen_parts,
        sequences,
    )?;

    let Some(linear) = det.pattern.as_linear().cloned() else {
        return Ok(None);
    };

    let mut compiled_rules = Vec::with_capacity(token_rules.len());
    for tr in token_rules {
        match tr {
            TokenRule::Dict { dict_ref } => {
                let fst = resolve_shared_fst(dicts, dict_ref, fst_cache, empty_fst);
                compiled_rules.push(CompiledTokenRule::Dict(fst));
            }
            TokenRule::SuffixAny { suffixes } => {
                let folded = suffixes.iter().map(|s| s.to_lowercase()).collect();
                compiled_rules.push(CompiledTokenRule::SuffixAny(folded));
            }
            TokenRule::AnyWord => compiled_rules.push(CompiledTokenRule::AnyWord),
        }
    }

    let stop_dict = stop_dict_ref
        .as_deref()
        .map(|r| resolve_shared_fst(dicts, r, fst_cache, empty_fst));

    let mut sorted_counts: Vec<usize> = word_counts.iter().map(|&c| usize::from(c)).collect();
    sorted_counts.sort_unstable();
    sorted_counts.dedup();

    let can_read_initials = *allow_initials || sequences.iter().any(|s| s.allow_initials_mask != 0);
    let allows_any_comma = sequences.iter().any(|s| s.comma_after_index.is_some());

    let first_token_prefilter = if compiled_rules.len() <= 64 {
        if sequences.is_empty() {
            Some(FirstTokenPrefilter {
                rule_mask: 1u64,
                allows_initial: can_read_initials,
            })
        } else {
            let rule_mask = sequences
                .iter()
                .fold(0u64, |acc, s| acc | (1u64 << usize::from(s.rules[0])));
            let allows_initial = sequences.iter().any(|s| (s.allow_initials_mask & 1) != 0);
            Some(FirstTokenPrefilter {
                rule_mask,
                allows_initial,
            })
        }
    } else {
        None
    };

    Ok(Some(TokenSequenceRule {
        rule: CompiledRuleMeta::from_linear(rule_index, linear, det.boundary.clone()),
        key: GroupKey {
            alphabet: *alphabet,
            allow_hyphenated: *allow_hyphenated,
            can_read_initials,
            allows_any_comma,
        },
        word_counts: sorted_counts,
        min_word_len: usize::from(*min_word_len),
        max_word_len: usize::from(*max_word_len),
        token_rules: compiled_rules,
        rule_pred_indices: Vec::new(),
        stop_dict,
        stop_pred_idx: None,
        allow_all_caps: *allow_all_caps,
        max_hyphen_parts: *max_hyphen_parts,
        first_token_prefilter,
        sequences: sequences.clone(),
    }))
}

struct FoldedTokenCache {
    evaluated_mask: u64,
    matched_mask: u64,
}

enum FoldedView<'a> {
    Slice { bytes: &'a [u8], has_hyphen: bool },
    Streaming { raw_tok: &'a str },
}

impl FoldedTokenCache {
    const fn new() -> Self {
        Self {
            evaluated_mask: 0,
            matched_mask: 0,
        }
    }

    fn eval_predicate(
        &mut self,
        pred_idx: usize,
        predicates: &[CompiledTokenRule],
        allow_hyphenated: bool,
        view: &FoldedView<'_>,
        stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
    ) -> bool {
        if pred_idx < 64 {
            let bit = 1u64 << pred_idx;
            if (self.evaluated_mask & bit) != 0 {
                return (self.matched_mask & bit) != 0;
            }
            let matched =
                eval_predicate_uncached(&predicates[pred_idx], allow_hyphenated, view, stack_buf);
            self.evaluated_mask |= bit;
            if matched {
                self.matched_mask |= bit;
            }
            matched
        } else {
            eval_predicate_uncached(&predicates[pred_idx], allow_hyphenated, view, stack_buf)
        }
    }

    fn eval_stop(
        &mut self,
        spec: &TokenSequenceRule,
        allow_hyphenated: bool,
        view: &FoldedView<'_>,
    ) -> bool {
        let Some(stop) = &spec.stop_dict else {
            return false;
        };
        if let Some(pred_idx) = spec.stop_pred_idx
            && pred_idx < 64
        {
            let bit = 1u64 << pred_idx;
            if (self.evaluated_mask & bit) != 0 {
                return (self.matched_mask & bit) != 0;
            }
            let matched = match view {
                FoldedView::Slice { bytes, has_hyphen } => {
                    stop_matches_folded(stop, bytes, *has_hyphen)
                }
                FoldedView::Streaming { raw_tok } => {
                    stop_matches_raw_streaming(stop, raw_tok, allow_hyphenated)
                }
            };
            self.evaluated_mask |= bit;
            if matched {
                self.matched_mask |= bit;
            }
            return matched;
        }
        match view {
            FoldedView::Slice { bytes, has_hyphen } => {
                stop_matches_folded(stop, bytes, *has_hyphen)
            }
            FoldedView::Streaming { raw_tok } => {
                stop_matches_raw_streaming(stop, raw_tok, allow_hyphenated)
            }
        }
    }
}

fn eval_predicate_uncached(
    pred: &CompiledTokenRule,
    allow_hyphenated: bool,
    view: &FoldedView<'_>,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> bool {
    match view {
        FoldedView::Slice { bytes, has_hyphen } => pred.matches_folded(bytes, *has_hyphen),
        FoldedView::Streaming { raw_tok } => {
            pred.matches_raw_streaming(raw_tok, allow_hyphenated, stack_buf)
        }
    }
}

fn scan_group_chunk(
    group: &TokenAlphabetGroup,
    chunk: &[TokenSequenceRule],
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> Result<(), EngineError> {
    let text = ctx.text;
    let mut states: [RuleScanState; GROUP_RULE_CHUNK] =
        std::array::from_fn(|_| RuleScanState::default());
    let mut pos = 0usize;

    while pos < text.len() {
        let any_active = states[..chunk.len()].iter().any(|s| s.chain_len > 0);
        if !any_active {
            let Some(next_cand) = find_next_candidate_start(text, pos, group) else {
                break;
            };
            pos = next_cand;
        }

        let Some(token) = read_general_token_at(text, pos, group) else {
            for st in &mut states[..chunk.len()] {
                st.chain_len = 0;
            }
            pos = skip_non_token_run(text, pos);
            continue;
        };

        process_token_across_chunk(group, chunk, &mut states, token, scratch, ctx, stack_buf)?;

        // Mandatory cursor advancement: NEVER bypassed by stop-word or first_token_mask resets.
        pos = token.end;
        if group.key.allows_any_comma && text[pos..].starts_with(',') {
            let after_comma = pos + 1;
            let (ws_end, ws_chars) = scan_ws_run_counted(text, after_comma);
            if ws_end > after_comma {
                if ws_chars > MAX_WORD_SEP_CHARS {
                    for st in &mut states[..chunk.len()] {
                        st.chain_len = 0;
                    }
                }
                pos = ws_end;
            }
        } else {
            let (ws_end, ws_chars) = scan_ws_run_counted(text, pos);
            if ws_end > pos {
                if ws_chars > MAX_WORD_SEP_CHARS {
                    for st in &mut states[..chunk.len()] {
                        st.chain_len = 0;
                    }
                }
                pos = ws_end;
            }
        }
    }

    Ok(())
}

fn process_token_across_chunk(
    group: &TokenAlphabetGroup,
    chunk: &[TokenSequenceRule],
    states: &mut [RuleScanState; GROUP_RULE_CHUNK],
    token: RawToken,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> Result<(), EngineError> {
    let text = ctx.text;
    if token.is_initial {
        for (spec, st) in chunk.iter().zip(states.iter_mut()) {
            process_initial_for_rule(spec, st, token, scratch, ctx, stack_buf)?;
        }
        return Ok(());
    }

    let mut active_rule_mask = 0u8;
    for (i, (spec, st)) in chunk.iter().zip(states.iter_mut()).enumerate() {
        if spec.accepts_lexical_word(&token) {
            active_rule_mask |= 1u8 << i;
        } else {
            st.chain_len = 0;
        }
    }
    if active_rule_mask == 0 {
        return Ok(());
    }

    let raw_tok = &text[token.start..token.end];
    let mut cache = FoldedTokenCache::new();

    if let Some(folded_len) = fold_token_fast_len(raw_tok, stack_buf) {
        let has_hyphen = group.key.allow_hyphenated && token.num_parts > 1;
        for (i, (spec, st)) in chunk.iter().zip(states.iter_mut()).enumerate() {
            if (active_rule_mask & (1u8 << i)) == 0 {
                continue;
            }
            let view = FoldedView::Slice {
                bytes: &stack_buf[..folded_len],
                has_hyphen,
            };
            let mut extra_buf = [0u8; STACK_FOLD_BUF_BYTES];
            process_word_for_rule(
                group,
                spec,
                st,
                token,
                &view,
                &mut cache,
                scratch,
                ctx,
                &mut extra_buf,
            )?;
        }
        return Ok(());
    }

    // Fallback for oversized tokens (`> 128 B`): fold once into `EngineScratch.token_fold_buf`
    // if budget permits, otherwise stream losslessly in `0 B` heap.
    if try_fold_into_scratch_buf(raw_tok, scratch)? {
        let mut heap_buf = std::mem::take(&mut scratch.token_fold_buf);
        let has_hyphen = group.key.allow_hyphenated && token.num_parts > 1;
        let res = (|| {
            for (i, (spec, st)) in chunk.iter().zip(states.iter_mut()).enumerate() {
                if (active_rule_mask & (1u8 << i)) == 0 {
                    continue;
                }
                let view = FoldedView::Slice {
                    bytes: heap_buf.as_slice(),
                    has_hyphen,
                };
                process_word_for_rule(
                    group, spec, st, token, &view, &mut cache, scratch, ctx, stack_buf,
                )?;
            }
            Ok(())
        })();
        heap_buf.clear();
        scratch.token_fold_buf = heap_buf;
        scratch.release_if_over_budget();
        return res;
    }

    let view = FoldedView::Streaming { raw_tok };
    for (i, (spec, st)) in chunk.iter().zip(states.iter_mut()).enumerate() {
        if (active_rule_mask & (1u8 << i)) == 0 {
            continue;
        }
        process_word_for_rule(
            group, spec, st, token, &view, &mut cache, scratch, ctx, stack_buf,
        )?;
    }
    Ok(())
}

fn try_fold_into_scratch_buf(
    raw_tok: &str,
    scratch: &mut EngineScratch,
) -> Result<bool, EngineError> {
    let folded_len: usize = raw_tok
        .chars()
        .flat_map(char::to_lowercase)
        .map(char::len_utf8)
        .sum();
    let used_without_tok = scratch
        .current_used_bytes()
        .saturating_sub(scratch.token_fold_buf.capacity());
    let avail = scratch.budget_max_bytes.saturating_sub(used_without_tok);
    // Leave headroom for candidate emission on tight budgets (`4096 B`).
    if folded_len > avail / 2 {
        return Ok(false);
    }
    scratch.token_fold_buf.clear();
    if scratch.token_fold_buf.capacity() < folded_len {
        scratch.token_fold_buf = Vec::new();
        scratch.token_fold_buf.reserve_exact(folded_len);
    }
    for ch in raw_tok.chars() {
        for lower in ch.to_lowercase() {
            let mut tmp = [0u8; 4];
            scratch
                .token_fold_buf
                .extend_from_slice(lower.encode_utf8(&mut tmp).as_bytes());
        }
    }
    scratch.charge_bytes(0)?;
    Ok(true)
}

fn process_initial_for_rule(
    spec: &TokenSequenceRule,
    st: &mut RuleScanState,
    token: RawToken,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> Result<(), EngineError> {
    let has_comma_after_prev = advance_separator_check(ctx.text, spec, st, token);
    if st.chain_len == 0
        && let Some(pf) = spec.first_token_prefilter
        && !pf.allows_initial
    {
        return Ok(());
    }

    let slot = TokenSlot {
        start: token.start,
        end: token.end,
        is_initial: true,
        has_comma_after_prev,
        rule_mask: u64::MAX,
    };
    push_slot_and_emit(spec, st, slot, scratch, ctx, stack_buf)
}

#[allow(clippy::too_many_arguments)]
fn process_word_for_rule(
    group: &TokenAlphabetGroup,
    spec: &TokenSequenceRule,
    st: &mut RuleScanState,
    token: RawToken,
    view: &FoldedView<'_>,
    cache: &mut FoldedTokenCache,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> Result<(), EngineError> {
    let allow_hyphenated = spec.key.allow_hyphenated;
    let has_comma_after_prev = advance_separator_check(ctx.text, spec, st, token);

    if st.chain_len == 0
        && let Some(pf) = spec.first_token_prefilter
    {
        let mut rule_mask = 0u64;
        let mut remaining = pf.rule_mask;
        while remaining != 0 {
            let idx = remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            let pred_idx = spec.rule_pred_indices[idx];
            if cache.eval_predicate(
                pred_idx,
                &group.predicates,
                allow_hyphenated,
                view,
                stack_buf,
            ) {
                rule_mask |= 1u64 << idx;
            }
        }
        if (rule_mask & pf.rule_mask) == 0 {
            return Ok(());
        }
        if cache.eval_stop(spec, allow_hyphenated, view) {
            return Ok(());
        }
        let slot = TokenSlot {
            start: token.start,
            end: token.end,
            is_initial: false,
            has_comma_after_prev: false,
            rule_mask,
        };
        return push_slot_and_emit(spec, st, slot, scratch, ctx, stack_buf);
    }

    // Fast stop-word reset before evaluating all `token_rules`.
    if cache.eval_stop(spec, allow_hyphenated, view) {
        st.chain_len = 0;
        return Ok(());
    }

    let mut rule_mask = 0u64;
    for (idx, &pred_idx) in spec.rule_pred_indices.iter().enumerate().take(64) {
        if cache.eval_predicate(
            pred_idx,
            &group.predicates,
            allow_hyphenated,
            view,
            stack_buf,
        ) {
            rule_mask |= 1u64 << idx;
        }
    }

    if spec.first_token_prefilter.is_some() && rule_mask == 0 {
        st.chain_len = 0;
        return Ok(());
    }

    let slot = TokenSlot {
        start: token.start,
        end: token.end,
        is_initial: false,
        has_comma_after_prev,
        rule_mask,
    };
    push_slot_and_emit(spec, st, slot, scratch, ctx, stack_buf)
}

fn advance_separator_check(
    text: &str,
    spec: &TokenSequenceRule,
    st: &mut RuleScanState,
    token: RawToken,
) -> bool {
    if st.chain_len == 0 {
        return false;
    }
    let ring = st
        .ring
        .as_ref()
        .expect("ring initialized when chain_len > 0");
    let prev_idx = (st.ring_head + MAX_TOKEN_WINDOW - 1) % MAX_TOKEN_WINDOW;
    let prev = ring[prev_idx];
    let gap = &text[prev.end..token.start];
    let has_comma = gap.starts_with(',');
    if !is_valid_separator(
        gap,
        prev.is_initial,
        token.is_initial,
        spec.key.allows_any_comma,
    ) {
        st.chain_len = 0;
        return false;
    }
    has_comma
}

fn push_slot_and_emit(
    spec: &TokenSequenceRule,
    st: &mut RuleScanState,
    slot: TokenSlot,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> Result<(), EngineError> {
    let ring = st
        .ring
        .get_or_insert_with(|| [TokenSlot::default(); MAX_TOKEN_WINDOW]);
    ring[st.ring_head] = slot;
    st.ring_head = (st.ring_head + 1) % MAX_TOKEN_WINDOW;
    st.chain_len = (st.chain_len + 1).min(MAX_TOKEN_WINDOW);

    if spec.sequences.is_empty() {
        for &wc in &spec.word_counts {
            if wc > st.chain_len {
                break;
            }
            if window_matches_rules(ring, st.ring_head, wc, spec, ctx.text, stack_buf) {
                let first_idx = (st.ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
                let span_start = ring[first_idx].start;
                let span_end = slot.end;
                let _ =
                    scratch.push_validated_detector_span(&spec.rule, ctx, span_start, span_end)?;
            }
        }
    } else {
        let mut emitted_wc_mask = 0u32;
        for seq in &spec.sequences {
            let wc = seq.rules.len();
            if wc > st.chain_len || (emitted_wc_mask & (1u32 << wc)) != 0 {
                continue;
            }
            if window_matches_template(ring, st.ring_head, seq, spec, ctx.text, stack_buf) {
                emitted_wc_mask |= 1u32 << wc;
                let first_idx = (st.ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
                let span_start = ring[first_idx].start;
                let span_end = slot.end;
                let _ =
                    scratch.push_validated_detector_span(&spec.rule, ctx, span_start, span_end)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct RawToken {
    start: usize,
    end: usize,
    is_initial: bool,
    any_all_caps_part: bool,
    num_parts: u8,
    min_part_chars: usize,
    max_part_chars: usize,
}

fn find_next_candidate_start(
    text: &str,
    mut pos: usize,
    group: &TokenAlphabetGroup,
) -> Option<usize> {
    let bytes = text.as_bytes();
    match group.key.alphabet {
        TokenAlphabet::CyrillicTitle => {
            while pos < bytes.len() {
                let rel = memchr(0xD0, &bytes[pos..])?;
                let cand = pos + rel;
                let &b1 = bytes.get(cand + 1)?;
                if (0x80..=0xAF).contains(&b1)
                    && has_token_start_boundary(text, cand, group.key.allow_hyphenated)
                {
                    return Some(cand);
                }
                pos = cand + 2;
            }
            None
        }
        TokenAlphabet::LatinTitle => {
            while pos < bytes.len() {
                let rel = bytes[pos..]
                    .iter()
                    .position(|&b| b.is_ascii_uppercase() || (0xC3..=0xC9).contains(&b))?;
                let cand = pos + rel;
                let b = bytes[cand];
                if b.is_ascii_uppercase() {
                    if has_token_start_boundary(text, cand, group.key.allow_hyphenated) {
                        return Some(cand);
                    }
                    pos = cand + 1;
                } else if text.is_char_boundary(cand) {
                    let ch = text[cand..].chars().next()?;
                    if is_alpha_upper(TokenAlphabet::LatinTitle, ch)
                        && has_token_start_boundary(text, cand, group.key.allow_hyphenated)
                    {
                        return Some(cand);
                    }
                    pos = cand + ch.len_utf8();
                } else {
                    pos = cand + 1;
                }
            }
            None
        }
        TokenAlphabet::AsciiLower => {
            let allow_caps = group.any_allow_all_caps;
            while pos < bytes.len() {
                let rel = bytes[pos..].iter().position(|&b| {
                    b.is_ascii_lowercase() || (allow_caps && b.is_ascii_uppercase())
                })?;
                let cand = pos + rel;
                if has_token_start_boundary(text, cand, group.key.allow_hyphenated) {
                    return Some(cand);
                }
                pos = cand + 1;
            }
            None
        }
    }
}

#[inline]
fn has_token_start_boundary(text: &str, cand: usize, allow_hyphenated: bool) -> bool {
    if cand == 0 {
        return true;
    }
    let b_prev = text.as_bytes()[cand - 1];
    if b_prev < 0x80 {
        return !(b_prev.is_ascii_alphanumeric()
            || b_prev == b'_'
            || (allow_hyphenated && b_prev == b'-'));
    }
    text[..cand]
        .chars()
        .next_back()
        .is_none_or(|ch| !(ch.is_alphanumeric() || ch == '_'))
}

fn read_word_segment_general(
    text: &str,
    pos: usize,
    alphabet: TokenAlphabet,
    max_word_len: usize,
    allow_all_caps: bool,
) -> Option<(usize, usize, bool)> {
    let rest = &text[pos..];
    let first = rest.chars().next()?;
    let mut cursor = pos;
    let mut char_count = 0usize;
    let mut is_all_caps_part = false;

    match alphabet {
        TokenAlphabet::AsciiLower => {
            let all_caps = allow_all_caps && first.is_ascii_uppercase();
            if !all_caps && !first.is_ascii_lowercase() {
                return None;
            }
            is_all_caps_part = all_caps;
            for ch in rest.chars() {
                let ok = if all_caps {
                    ch.is_ascii_uppercase()
                } else {
                    ch.is_ascii_lowercase()
                };
                if !ok {
                    break;
                }
                cursor += ch.len_utf8();
                char_count += 1;
                if char_count > max_word_len {
                    return None;
                }
            }
        }
        TokenAlphabet::LatinTitle | TokenAlphabet::CyrillicTitle => {
            if !is_alpha_upper(alphabet, first) {
                return None;
            }
            cursor += first.len_utf8();
            char_count = 1;

            let mut rest_chars = text[cursor..].chars();
            if let Some(second) = rest_chars.next() {
                if allow_all_caps && is_alpha_upper(alphabet, second) {
                    is_all_caps_part = true;
                    cursor += second.len_utf8();
                    char_count += 1;
                    if char_count > max_word_len {
                        return None;
                    }
                    for ch in rest_chars {
                        if !is_alpha_upper(alphabet, ch) {
                            break;
                        }
                        cursor += ch.len_utf8();
                        char_count += 1;
                        if char_count > max_word_len {
                            return None;
                        }
                    }
                } else if is_alpha_lower(alphabet, second) {
                    cursor += second.len_utf8();
                    char_count += 1;
                    if char_count > max_word_len {
                        return None;
                    }
                    for ch in rest_chars {
                        if !is_alpha_lower(alphabet, ch) {
                            break;
                        }
                        cursor += ch.len_utf8();
                        char_count += 1;
                        if char_count > max_word_len {
                            return None;
                        }
                    }
                }
            }
        }
    }

    if char_count == 0 || char_count > max_word_len {
        return None;
    }

    Some((cursor, char_count, is_all_caps_part))
}

fn read_general_token_at(text: &str, pos: usize, group: &TokenAlphabetGroup) -> Option<RawToken> {
    if group.key.allow_hyphenated && pos > 0 && text.as_bytes()[pos - 1] == b'-' {
        return None;
    }

    let rest = &text[pos..];
    let first = rest.chars().next()?;

    if group.key.can_read_initials && is_alpha_upper(group.key.alphabet, first) {
        let after_first = pos + first.len_utf8();
        if text[after_first..].starts_with('.') {
            let init_end = after_first + 1;
            if group.key.allow_hyphenated && text[init_end..].starts_with('-') {
                return None;
            }
            return Some(RawToken {
                start: pos,
                end: init_end,
                is_initial: true,
                any_all_caps_part: false,
                num_parts: 1,
                min_part_chars: 1,
                max_part_chars: 1,
            });
        }
    }

    let (mut cursor, first_chars, mut any_all_caps) = read_word_segment_general(
        text,
        pos,
        group.key.alphabet,
        group.max_word_len,
        group.any_allow_all_caps,
    )?;
    let mut min_part_chars = first_chars;
    let mut max_part_chars = first_chars;
    let mut parts = 1u8;

    if group.key.allow_hyphenated {
        while text[cursor..].starts_with('-') {
            if parts >= group.max_hyphen_parts {
                return None;
            }
            let next_pos = cursor + 1;
            let (next_cursor, seg_chars, seg_caps) = read_word_segment_general(
                text,
                next_pos,
                group.key.alphabet,
                group.max_word_len,
                group.any_allow_all_caps,
            )?;
            cursor = next_cursor;
            min_part_chars = min_part_chars.min(seg_chars);
            max_part_chars = max_part_chars.max(seg_chars);
            any_all_caps |= seg_caps;
            parts += 1;
        }
    }

    if let Some(&next_b) = text.as_bytes().get(cursor) {
        if next_b < 0x80 {
            if next_b.is_ascii_alphanumeric()
                || next_b == b'_'
                || (group.key.allow_hyphenated && next_b == b'-')
            {
                return None;
            }
        } else if let Some(next_ch) = text[cursor..].chars().next()
            && next_ch.is_alphanumeric()
        {
            return None;
        }
    }

    Some(RawToken {
        start: pos,
        end: cursor,
        is_initial: false,
        any_all_caps_part: any_all_caps,
        num_parts: parts,
        min_part_chars,
        max_part_chars,
    })
}

fn slot_matches_rule_idx(
    slot: &TokenSlot,
    rule_idx: usize,
    spec: &TokenSequenceRule,
    text: &str,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> bool {
    if rule_idx < 64 {
        (slot.rule_mask & (1u64 << rule_idx)) != 0
    } else {
        let raw_tok = &text[slot.start..slot.end];
        if let Some(folded_len) = fold_token_fast_len(raw_tok, stack_buf) {
            let folded = &stack_buf[..folded_len];
            let has_hyphen = spec.key.allow_hyphenated && memchr(b'-', folded).is_some();
            spec.token_rules[rule_idx].matches_folded(folded, has_hyphen)
        } else {
            spec.token_rules[rule_idx].matches_raw_streaming(
                raw_tok,
                spec.key.allow_hyphenated,
                stack_buf,
            )
        }
    }
}

fn window_matches_rules(
    ring: &[TokenSlot; MAX_TOKEN_WINDOW],
    ring_head: usize,
    wc: usize,
    spec: &TokenSequenceRule,
    text: &str,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> bool {
    let num_rules = spec.token_rules.len();
    let start_slot = (ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
    for word_idx in 0..wc {
        let slot = ring[(start_slot + word_idx) % MAX_TOKEN_WINDOW];
        if slot.is_initial {
            continue;
        }
        let rule_idx = word_idx % num_rules;
        if !slot_matches_rule_idx(&slot, rule_idx, spec, text, stack_buf) {
            return false;
        }
    }
    true
}

fn window_matches_template(
    ring: &[TokenSlot; MAX_TOKEN_WINDOW],
    ring_head: usize,
    seq: &TokenSequenceTemplate,
    spec: &TokenSequenceRule,
    text: &str,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> bool {
    let wc = seq.rules.len();
    let start_slot = (ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
    for (word_idx, &rule_idx_u16) in seq.rules.iter().enumerate() {
        let slot = ring[(start_slot + word_idx) % MAX_TOKEN_WINDOW];
        if word_idx > 0
            && slot.has_comma_after_prev
            && seq
                .comma_after_index
                .is_none_or(|idx| usize::from(idx) != word_idx - 1)
        {
            return false;
        }
        if slot.is_initial {
            if word_idx >= 32 || (seq.allow_initials_mask & (1u32 << word_idx)) == 0 {
                return false;
            }
            continue;
        }
        if !slot_matches_rule_idx(&slot, usize::from(rule_idx_u16), spec, text, stack_buf) {
            return false;
        }
    }
    true
}

struct LowercaseUtf8Bytes<'a> {
    chars: core::str::Chars<'a>,
    lower: Option<core::char::ToLowercase>,
    buf: [u8; 4],
    buf_pos: usize,
    buf_len: usize,
}

impl<'a> LowercaseUtf8Bytes<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            chars: s.chars(),
            lower: None,
            buf: [0u8; 4],
            buf_pos: 0,
            buf_len: 0,
        }
    }
}

impl Iterator for LowercaseUtf8Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.buf_pos < self.buf_len {
                let b = self.buf[self.buf_pos];
                self.buf_pos += 1;
                return Some(b);
            }
            if let Some(ref mut lower) = self.lower {
                if let Some(lc) = lower.next() {
                    let encoded = lc.encode_utf8(&mut self.buf);
                    self.buf_len = encoded.len();
                    self.buf_pos = 0;
                    continue;
                }
                self.lower = None;
            }
            let ch = self.chars.next()?;
            self.lower = Some(ch.to_lowercase());
        }
    }
}

/// Folds `src` using full Unicode `char::to_lowercase` semantics into `buf`,
/// fast-pathing ASCII (`0x00..=0x7F`) and Cyrillic (`U+0400..=U+045F`) at byte speed.
fn fold_token_fast_len(src: &str, buf: &mut [u8]) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = 0usize;

    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            if out >= buf.len() {
                return None;
            }
            buf[out] = b0.to_ascii_lowercase();
            i += 1;
            out += 1;
        } else if b0 == 0xD0 && i + 1 < bytes.len() && (0x80..=0xBF).contains(&bytes[i + 1]) {
            if out + 2 > buf.len() {
                return None;
            }
            let b1 = bytes[i + 1];
            let (f0, f1) = match b1 {
                0x80..=0x8F => (0xD1, b1 + 0x10),
                0x90..=0x9F => (0xD0, b1 + 0x20),
                0xA0..=0xAF => (0xD1, b1 - 0x20),
                _ => (0xD0, b1),
            };
            buf[out] = f0;
            buf[out + 1] = f1;
            i += 2;
            out += 2;
        } else if b0 == 0xD1 && i + 1 < bytes.len() && (0x80..=0x9F).contains(&bytes[i + 1]) {
            if out + 2 > buf.len() {
                return None;
            }
            buf[out] = b0;
            buf[out + 1] = bytes[i + 1];
            i += 2;
            out += 2;
        } else {
            let ch = src[i..].chars().next()?;
            for lower in ch.to_lowercase() {
                let needed = lower.len_utf8();
                if out + needed > buf.len() {
                    return None;
                }
                lower.encode_utf8(&mut buf[out..]);
                out += needed;
            }
            i += ch.len_utf8();
        }
    }
    Some(out)
}

#[inline]
fn suffixes_match_folded_seg(folded: &[u8], suffixes: &[String]) -> bool {
    suffixes.iter().any(|s| folded.ends_with(s.as_bytes()))
}

fn suffixes_match_raw_streaming(
    raw_seg: &str,
    suffixes: &[String],
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> bool {
    if let Some(len) = fold_token_fast_len(raw_seg, stack_buf) {
        return suffixes_match_folded_seg(&stack_buf[..len], suffixes);
    }
    let max_sfx_len = suffixes.iter().map(String::len).max().unwrap_or(0);
    if max_sfx_len == 0 {
        return !suffixes.is_empty();
    }
    let mut tail_start = raw_seg.len();
    let mut tail_folded_bytes = 0usize;
    for (idx, ch) in raw_seg.char_indices().rev() {
        tail_start = idx;
        tail_folded_bytes += ch.to_lowercase().map(char::len_utf8).sum::<usize>();
        if tail_folded_bytes >= max_sfx_len {
            break;
        }
    }
    if tail_folded_bytes <= stack_buf.len() {
        let len = fold_token_fast_len(&raw_seg[tail_start..], stack_buf)
            .expect("tail_folded_bytes fits in stack_buf");
        return suffixes_match_folded_seg(&stack_buf[..len], suffixes);
    }
    let whole = raw_seg.to_lowercase();
    suffixes.iter().any(|s| whole.ends_with(s.as_str()))
}

const fn is_horiz_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}')
}

const fn is_word_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '\r' | '\n')
}

fn is_valid_separator(
    gap: &str,
    prev_is_initial: bool,
    curr_is_initial: bool,
    allow_comma: bool,
) -> bool {
    if gap == " " {
        return true;
    }
    if allow_comma && let Some(after_comma) = gap.strip_prefix(',') {
        if prev_is_initial || after_comma.is_empty() {
            return false;
        }
        if curr_is_initial {
            return after_comma.len() <= MAX_INITIAL_SEP_UTF8_BYTES
                && after_comma.chars().count() <= MAX_INITIAL_SEP_CHARS
                && after_comma.chars().all(is_horiz_ws_char);
        }
        return after_comma.chars().count() <= MAX_WORD_SEP_CHARS
            && after_comma.chars().all(is_word_ws_char);
    }

    if prev_is_initial {
        return gap.len() <= MAX_INITIAL_SEP_UTF8_BYTES
            && gap.chars().count() <= MAX_INITIAL_SEP_CHARS
            && gap.chars().all(is_horiz_ws_char);
    }
    if curr_is_initial {
        return !gap.is_empty()
            && gap.len() <= MAX_INITIAL_SEP_UTF8_BYTES
            && gap.chars().count() <= MAX_INITIAL_SEP_CHARS
            && gap.chars().all(is_horiz_ws_char);
    }
    !gap.is_empty() && gap.chars().count() <= MAX_WORD_SEP_CHARS && gap.chars().all(is_word_ws_char)
}

fn scan_ws_run_counted(text: &str, mut pos: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    while pos < bytes.len() {
        let b = bytes[pos];
        if b < 0x80 {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                pos += 1;
                count += 1;
            } else {
                break;
            }
        } else {
            let Some(ch) = text[pos..].chars().next() else {
                break;
            };
            if is_word_ws_char(ch) {
                pos += ch.len_utf8();
                count += 1;
            } else {
                break;
            }
        }
    }
    (pos, count)
}

fn skip_non_token_run(text: &str, pos: usize) -> usize {
    let rest = &text[pos..];
    let Some(first) = rest.chars().next() else {
        return text.len();
    };
    if first.is_alphanumeric() || first == '_' {
        let mut cursor = pos + first.len_utf8();
        let bytes = text.as_bytes();
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if b < 0x80 {
                if b.is_ascii_alphanumeric() || b == b'_' {
                    cursor += 1;
                } else {
                    break;
                }
            } else {
                let Some(ch) = text[cursor..].chars().next() else {
                    break;
                };
                if ch.is_alphanumeric() {
                    cursor += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
        cursor
    } else {
        let mut cursor = pos + first.len_utf8();
        if is_word_ws_char(first) {
            cursor = scan_ws_run_counted(text, cursor).0;
        }
        cursor
    }
}

fn is_alpha_upper(alphabet: TokenAlphabet, ch: char) -> bool {
    match alphabet {
        TokenAlphabet::AsciiLower => ch.is_ascii_uppercase(),
        TokenAlphabet::LatinTitle => {
            ch.is_ascii_uppercase()
                || ((0x00C0..=0x024F).contains(&(ch as u32)) && ch.is_uppercase())
        }
        TokenAlphabet::CyrillicTitle => matches!(ch as u32, 0x0400..=0x042F),
    }
}

fn is_alpha_lower(alphabet: TokenAlphabet, ch: char) -> bool {
    match alphabet {
        TokenAlphabet::AsciiLower => ch.is_ascii_lowercase(),
        TokenAlphabet::LatinTitle => {
            ch.is_ascii_lowercase()
                || ((0x00C0..=0x024F).contains(&(ch as u32)) && ch.is_lowercase())
        }
        TokenAlphabet::CyrillicTitle => matches!(ch as u32, 0x0430..=0x045F),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_fold_matches_unicode_to_lowercase_across_ascii_and_cyrillic() {
        let mut buf = [0u8; 16];
        for cp in 0u32..=0x052F {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let s = ch.to_string();
            let expected: String = ch.to_lowercase().collect();
            let len = fold_token_fast_len(&s, &mut buf).expect("fits in 16B");
            assert_eq!(
                &buf[..len],
                expected.as_bytes(),
                "mismatch at U+{cp:04X} ({ch:?})"
            );
        }
    }
}

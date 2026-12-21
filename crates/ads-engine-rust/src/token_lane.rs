//! Contour C (`TokenLane`): deterministic streaming lexical token-sequence matcher
//! without DFA state explosion (`O(1)` fixed ring buffer, zero heap allocations per scan).

use ads_pack::{RecognizerSpec, TokenAlphabet, TokenRule, TokenSequenceTemplate};
use ads_validate::{DictionaryProvider, FstSet};

use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::{EngineError, ScanWindowContext};

const MAX_TOKEN_WINDOW: usize = 24;
const MAX_WORD_SEP_CHARS: usize = 16;
const MAX_INITIAL_SEP_CHARS: usize = 2;
const MAX_INITIAL_SEP_UTF8_BYTES: usize = 6;
/// `max_word_len` is `u8` (`<= 255` scalar chars), so UTF-8 byte length of a single part is `<= 1020`,
/// and up to 3 hyphenated parts fit comfortably in 2048 bytes (longer tokens stream or tail-fold).
const STACK_FOLD_BUF_BYTES: usize = 2048;

#[derive(Debug, Clone)]
enum CompiledTokenRule {
    Dict(FstSet),
    SuffixAny(Vec<String>),
    AnyWord,
}

impl CompiledTokenRule {
    fn matches_single_segment(
        &self,
        raw_seg: &str,
        stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
    ) -> bool {
        match self {
            Self::Dict(fst) => fst.contains_iter(LowercaseUtf8Bytes::new(raw_seg)),
            Self::SuffixAny(suffixes) => suffixes_match_raw(raw_seg, suffixes, stack_buf),
            Self::AnyWord => true,
        }
    }

    fn matches_raw_token(
        &self,
        raw_tok: &str,
        allow_hyphenated: bool,
        stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
    ) -> bool {
        if matches!(self, Self::AnyWord) {
            return true;
        }
        if self.matches_single_segment(raw_tok, stack_buf) {
            return true;
        }
        if !allow_hyphenated || !raw_tok.contains('-') {
            return false;
        }
        match self {
            Self::Dict(_) => raw_tok
                .split('-')
                .all(|part| self.matches_single_segment(part, stack_buf)),
            Self::SuffixAny(_) => raw_tok
                .split('-')
                .any(|part| self.matches_single_segment(part, stack_buf)),
            Self::AnyWord => true,
        }
    }
}

#[derive(Debug, Clone)]
struct TokenSequenceRule {
    rule: CompiledRuleMeta,
    alphabet: TokenAlphabet,
    word_counts: Vec<usize>,
    min_word_len: usize,
    max_word_len: usize,
    token_rules: Vec<CompiledTokenRule>,
    stop_dict: Option<FstSet>,
    allow_all_caps: bool,
    can_read_initials: bool,
    allow_hyphenated: bool,
    max_hyphen_parts: u8,
    sequences: Vec<TokenSequenceTemplate>,
}

impl TokenSequenceRule {
    fn allows_any_comma(&self) -> bool {
        self.sequences.iter().any(|s| s.comma_after_index.is_some())
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TokenSlot {
    start: usize,
    end: usize,
    is_initial: bool,
    is_stop: bool,
    has_comma_after_prev: bool,
    rule_mask: u64,
}

/// Compiled Contour C state (`Send + Sync`).
#[derive(Debug)]
pub(crate) struct TokenLane {
    rules: Vec<TokenSequenceRule>,
}

impl TokenLane {
    pub(crate) fn build(
        rules: &[(usize, &ads_pack::Detector, &dyn DictionaryProvider)],
    ) -> Result<Self, EngineError> {
        let mut compiled = Vec::new();
        for &(rule_index, det, dicts) in rules {
            if let Some(rule) = compile_token_sequence_rule(rule_index, det, dicts)? {
                compiled.push(rule);
            }
        }
        Ok(Self { rules: compiled })
    }

    pub(crate) fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub(crate) fn scan(
        &self,
        scratch: &mut EngineScratch,
        ctx: &ScanWindowContext<'_>,
    ) -> Result<(), EngineError> {
        for rule in &self.rules {
            scan_token_sequence_rule(rule, scratch, ctx)?;
        }
        Ok(())
    }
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
                let fst = dicts.fst_set(dict_ref).cloned().unwrap_or_default();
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
        .map(|r| dicts.fst_set(r).cloned().unwrap_or_default());

    let mut sorted_counts: Vec<usize> = word_counts.iter().map(|&c| usize::from(c)).collect();
    sorted_counts.sort_unstable();
    sorted_counts.dedup();

    let can_read_initials = *allow_initials || sequences.iter().any(|s| s.allow_initials_mask != 0);

    Ok(Some(TokenSequenceRule {
        rule: CompiledRuleMeta::from_linear(rule_index, linear, det.boundary.clone()),
        alphabet: *alphabet,
        word_counts: sorted_counts,
        min_word_len: usize::from(*min_word_len),
        max_word_len: usize::from(*max_word_len),
        token_rules: compiled_rules,
        stop_dict,
        allow_all_caps: *allow_all_caps,
        can_read_initials,
        allow_hyphenated: *allow_hyphenated,
        max_hyphen_parts: *max_hyphen_parts,
        sequences: sequences.clone(),
    }))
}

fn scan_token_sequence_rule(
    spec: &TokenSequenceRule,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
) -> Result<(), EngineError> {
    let text = ctx.text;
    if text.is_empty() {
        return Ok(());
    }

    let allows_any_comma = spec.allows_any_comma();
    let mut ring = [TokenSlot::default(); MAX_TOKEN_WINDOW];
    let mut ring_head = 0usize;
    let mut chain_len = 0usize;
    let mut stack_buf = [0u8; STACK_FOLD_BUF_BYTES];
    let mut pos = 0usize;

    while pos < text.len() {
        let Some(token) = read_token_at(text, pos, spec) else {
            chain_len = 0;
            pos = skip_non_token_run(text, pos);
            continue;
        };

        let mut has_comma_after_prev = false;
        if chain_len > 0 {
            let prev_idx = (ring_head + MAX_TOKEN_WINDOW - 1) % MAX_TOKEN_WINDOW;
            let prev = ring[prev_idx];
            let gap = &text[prev.end..token.start];
            has_comma_after_prev = gap.starts_with(',');
            if !is_valid_separator(gap, prev.is_initial, token.is_initial, allows_any_comma) {
                chain_len = 0;
                has_comma_after_prev = false;
            }
        }

        let mut slot = evaluate_token_slot(text, token, spec, &mut stack_buf);
        slot.has_comma_after_prev = has_comma_after_prev;
        ring[ring_head] = slot;
        ring_head = (ring_head + 1) % MAX_TOKEN_WINDOW;
        chain_len = (chain_len + 1).min(MAX_TOKEN_WINDOW);

        if spec.sequences.is_empty() {
            for &wc in &spec.word_counts {
                if wc > chain_len {
                    break;
                }
                if window_matches_rules(&ring, ring_head, wc, spec, text, &mut stack_buf) {
                    let first_idx = (ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
                    let span_start = ring[first_idx].start;
                    let span_end = slot.end;
                    let _ = scratch
                        .push_validated_detector_span(&spec.rule, ctx, span_start, span_end)?;
                }
            }
        } else {
            let mut emitted_wc_mask = 0u32;
            for seq in &spec.sequences {
                let wc = seq.rules.len();
                if wc > chain_len || (emitted_wc_mask & (1u32 << wc)) != 0 {
                    continue;
                }
                if window_matches_template(&ring, ring_head, seq, spec, text, &mut stack_buf) {
                    emitted_wc_mask |= 1u32 << wc;
                    let first_idx = (ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
                    let span_start = ring[first_idx].start;
                    let span_end = slot.end;
                    let _ = scratch
                        .push_validated_detector_span(&spec.rule, ctx, span_start, span_end)?;
                }
            }
        }

        pos = token.end;
        if allows_any_comma && text[pos..].starts_with(',') {
            let after_comma = pos + 1;
            let ws_end = scan_ws_run(text, after_comma);
            if ws_end > after_comma {
                if text[after_comma..ws_end].chars().count() > MAX_WORD_SEP_CHARS {
                    chain_len = 0;
                }
                pos = ws_end;
            }
        } else {
            let ws_end = scan_ws_run(text, pos);
            if ws_end > pos {
                if text[pos..ws_end].chars().count() > MAX_WORD_SEP_CHARS {
                    chain_len = 0;
                }
                pos = ws_end;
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
}

fn read_word_segment(
    text: &str,
    pos: usize,
    alphabet: TokenAlphabet,
    min_word_len: usize,
    max_word_len: usize,
    allow_all_caps: bool,
) -> Option<usize> {
    let rest = &text[pos..];
    let first = rest.chars().next()?;
    let mut cursor = pos;
    let mut char_count = 0usize;

    match alphabet {
        TokenAlphabet::AsciiLower => {
            let all_caps = allow_all_caps && first.is_ascii_uppercase();
            if !all_caps && !first.is_ascii_lowercase() {
                return None;
            }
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
                    cursor += second.len_utf8();
                    char_count += 1;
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

    if char_count < min_word_len || char_count > max_word_len {
        return None;
    }

    Some(cursor)
}

fn read_token_at(text: &str, pos: usize, spec: &TokenSequenceRule) -> Option<RawToken> {
    if spec.allow_hyphenated && pos > 0 && text[..pos].ends_with('-') {
        return None;
    }

    let rest = &text[pos..];
    let first = rest.chars().next()?;

    if spec.can_read_initials && is_alpha_upper(spec.alphabet, first) {
        let after_first = pos + first.len_utf8();
        if text[after_first..].starts_with('.') {
            let init_end = after_first + 1;
            if spec.allow_hyphenated && text[init_end..].starts_with('-') {
                return None;
            }
            return Some(RawToken {
                start: pos,
                end: init_end,
                is_initial: true,
            });
        }
    }

    let mut cursor = read_word_segment(
        text,
        pos,
        spec.alphabet,
        spec.min_word_len,
        spec.max_word_len,
        spec.allow_all_caps,
    )?;

    if spec.allow_hyphenated {
        let mut parts = 1u8;
        while text[cursor..].starts_with('-') {
            if parts >= spec.max_hyphen_parts {
                return None;
            }
            let next_pos = cursor + 1;
            cursor = read_word_segment(
                text,
                next_pos,
                spec.alphabet,
                spec.min_word_len,
                spec.max_word_len,
                spec.allow_all_caps,
            )?;
            parts += 1;
        }
    }

    if let Some(next_ch) = text[cursor..].chars().next()
        && (next_ch.is_alphanumeric()
            || next_ch == '_'
            || (spec.allow_hyphenated && next_ch == '-'))
    {
        return None;
    }

    Some(RawToken {
        start: pos,
        end: cursor,
        is_initial: false,
    })
}

fn evaluate_token_slot(
    text: &str,
    tok: RawToken,
    spec: &TokenSequenceRule,
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> TokenSlot {
    if tok.is_initial {
        return TokenSlot {
            start: tok.start,
            end: tok.end,
            is_initial: true,
            is_stop: false,
            has_comma_after_prev: false,
            rule_mask: u64::MAX,
        };
    }

    let raw_tok = &text[tok.start..tok.end];

    let is_stop = spec.stop_dict.as_ref().is_some_and(|stop| {
        if stop.contains_iter(LowercaseUtf8Bytes::new(raw_tok)) {
            return true;
        }
        spec.allow_hyphenated
            && raw_tok.contains('-')
            && raw_tok
                .split('-')
                .any(|part| stop.contains_iter(LowercaseUtf8Bytes::new(part)))
    });

    let mut rule_mask = 0u64;
    for (idx, tr) in spec.token_rules.iter().enumerate().take(64) {
        if tr.matches_raw_token(raw_tok, spec.allow_hyphenated, stack_buf) {
            rule_mask |= 1u64 << idx;
        }
    }

    TokenSlot {
        start: tok.start,
        end: tok.end,
        is_initial: false,
        is_stop,
        has_comma_after_prev: false,
        rule_mask,
    }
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
        spec.token_rules[rule_idx].matches_raw_token(
            &text[slot.start..slot.end],
            spec.allow_hyphenated,
            stack_buf,
        )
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
        if slot.is_stop {
            return false;
        }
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
        if slot.is_stop {
            return false;
        }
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

fn fold_token_to_slice<'a>(src: &str, buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut len = 0usize;
    for ch in src.chars() {
        for lower in ch.to_lowercase() {
            let needed = lower.len_utf8();
            if len + needed > buf.len() {
                return None;
            }
            lower.encode_utf8(&mut buf[len..]);
            len += needed;
        }
    }
    Some(&buf[..len])
}

fn suffixes_match_raw(
    raw_seg: &str,
    suffixes: &[String],
    stack_buf: &mut [u8; STACK_FOLD_BUF_BYTES],
) -> bool {
    if let Some(folded) = fold_token_to_slice(raw_seg, stack_buf) {
        return suffixes.iter().any(|s| folded.ends_with(s.as_bytes()));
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
        let tail_folded = fold_token_to_slice(&raw_seg[tail_start..], stack_buf)
            .expect("tail_folded_bytes fits in stack_buf");
        return suffixes.iter().any(|s| tail_folded.ends_with(s.as_bytes()));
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

fn scan_ws_run(text: &str, mut pos: usize) -> usize {
    while pos < text.len() {
        let Some(ch) = text[pos..].chars().next() else {
            break;
        };
        if !is_word_ws_char(ch) {
            break;
        }
        pos += ch.len_utf8();
    }
    pos
}

fn skip_non_token_run(text: &str, pos: usize) -> usize {
    let rest = &text[pos..];
    let Some(first) = rest.chars().next() else {
        return text.len();
    };
    if first.is_alphanumeric() || first == '_' {
        let mut cursor = pos + first.len_utf8();
        for ch in text[cursor..].chars() {
            if !(ch.is_alphanumeric() || ch == '_') {
                break;
            }
            cursor += ch.len_utf8();
        }
        cursor
    } else {
        let mut cursor = pos + first.len_utf8();
        if is_word_ws_char(first) {
            cursor = scan_ws_run(text, cursor);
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

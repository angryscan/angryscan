//! Contour C (`TokenLane`): deterministic streaming lexical token-sequence matcher
//! without DFA state explosion (`O(1)` fixed ring buffer, zero heap allocations per scan).

use ads_pack::{RecognizerSpec, TokenAlphabet, TokenRule};
use ads_validate::{DictionaryProvider, FstSet};

use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::{EngineError, ScanWindowContext};

const MAX_TOKEN_WINDOW: usize = 24;
const MAX_WORD_SEP_BYTES: usize = 16;
const MAX_INITIAL_SEP_BYTES: usize = 2;
/// `max_word_len` is `u8` (`<= 255` scalar chars), so UTF-8 byte length is at most `255 * 4 = 1020`.
const STACK_FOLD_BUF_BYTES: usize = 1024;

#[derive(Debug, Clone)]
enum CompiledTokenRule {
    Dict(FstSet),
    SuffixAny(Vec<String>),
    AnyWord,
}

impl CompiledTokenRule {
    fn matches_folded(&self, folded_bytes: &[u8]) -> bool {
        match self {
            Self::Dict(fst) => fst.contains(folded_bytes),
            Self::SuffixAny(suffixes) => suffixes
                .iter()
                .any(|s| folded_bytes.ends_with(s.as_bytes())),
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
    allow_initials: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct TokenSlot {
    start: usize,
    end: usize,
    is_initial: bool,
    is_stop: bool,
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
            let RecognizerSpec::TokenSequence {
                alphabet,
                word_counts,
                min_word_len,
                max_word_len,
                token_rules,
                stop_dict_ref,
                allow_all_caps,
                allow_initials,
            } = &det.recognizer
            else {
                continue;
            };
            if word_counts.is_empty() || word_counts.iter().any(|&c| !(1..=24).contains(&c)) {
                return Err(EngineError::CompileError(format!(
                    "detector '{}' token_sequence word_counts must be non-empty and in 1..=24",
                    det.key
                )));
            }
            if *min_word_len < 1 || *min_word_len > *max_word_len {
                return Err(EngineError::CompileError(format!(
                    "detector '{}' token_sequence invalid word length bounds {min_word_len}..={max_word_len}",
                    det.key
                )));
            }
            if token_rules.is_empty() {
                return Err(EngineError::CompileError(format!(
                    "detector '{}' token_sequence requires non-empty token_rules",
                    det.key
                )));
            }

            let Some(linear) = det.pattern.as_linear().cloned() else {
                continue;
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

            let mut sorted_counts: Vec<usize> =
                word_counts.iter().map(|&c| usize::from(c)).collect();
            sorted_counts.sort_unstable();
            sorted_counts.dedup();

            compiled.push(TokenSequenceRule {
                rule: CompiledRuleMeta::from_linear(rule_index, linear, det.boundary.clone()),
                alphabet: *alphabet,
                word_counts: sorted_counts,
                min_word_len: usize::from(*min_word_len),
                max_word_len: usize::from(*max_word_len),
                token_rules: compiled_rules,
                stop_dict,
                allow_all_caps: *allow_all_caps,
                allow_initials: *allow_initials,
            });
        }
        Ok(Self { rules: compiled })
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

fn scan_token_sequence_rule(
    spec: &TokenSequenceRule,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
) -> Result<(), EngineError> {
    let text = ctx.text;
    if text.is_empty() {
        return Ok(());
    }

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

        if chain_len > 0 {
            let prev_idx = (ring_head + MAX_TOKEN_WINDOW - 1) % MAX_TOKEN_WINDOW;
            let prev = ring[prev_idx];
            if !is_valid_separator(
                &text[prev.end..token.start],
                prev.is_initial,
                token.is_initial,
            ) {
                chain_len = 0;
            }
        }

        let slot = evaluate_token_slot(text, token, spec, &mut stack_buf);
        ring[ring_head] = slot;
        ring_head = (ring_head + 1) % MAX_TOKEN_WINDOW;
        chain_len = (chain_len + 1).min(MAX_TOKEN_WINDOW);

        for &wc in &spec.word_counts {
            if wc > chain_len {
                break;
            }
            if window_matches_rules(&ring, ring_head, wc, spec, text, &mut stack_buf) {
                let first_idx = (ring_head + MAX_TOKEN_WINDOW - wc) % MAX_TOKEN_WINDOW;
                let span_start = ring[first_idx].start;
                let span_end = slot.end;
                let _ =
                    scratch.push_validated_detector_span(&spec.rule, ctx, span_start, span_end)?;
            }
        }

        pos = token.end;
        let ws_end = scan_ws_run(text.as_bytes(), pos);
        if ws_end > pos {
            if ws_end - pos > MAX_WORD_SEP_BYTES {
                chain_len = 0;
            }
            pos = ws_end;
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

fn read_token_at(text: &str, pos: usize, spec: &TokenSequenceRule) -> Option<RawToken> {
    let rest = &text[pos..];
    let first = rest.chars().next()?;

    if spec.allow_initials && is_alpha_upper(spec.alphabet, first) {
        let after_first = pos + first.len_utf8();
        if text[after_first..].starts_with('.') {
            return Some(RawToken {
                start: pos,
                end: after_first + 1,
                is_initial: true,
            });
        }
    }

    let mut cursor = pos;
    let mut char_count = 0usize;

    match spec.alphabet {
        TokenAlphabet::AsciiLower => {
            let all_caps = spec.allow_all_caps && first.is_ascii_uppercase();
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
                if char_count > spec.max_word_len {
                    return None;
                }
            }
        }
        TokenAlphabet::LatinTitle | TokenAlphabet::CyrillicTitle => {
            if !is_alpha_upper(spec.alphabet, first) {
                return None;
            }
            cursor += first.len_utf8();
            char_count = 1;

            let mut rest_chars = text[cursor..].chars();
            if let Some(second) = rest_chars.next() {
                if spec.allow_all_caps && is_alpha_upper(spec.alphabet, second) {
                    cursor += second.len_utf8();
                    char_count += 1;
                    for ch in rest_chars {
                        if !is_alpha_upper(spec.alphabet, ch) {
                            break;
                        }
                        cursor += ch.len_utf8();
                        char_count += 1;
                        if char_count > spec.max_word_len {
                            return None;
                        }
                    }
                } else if is_alpha_lower(spec.alphabet, second) {
                    cursor += second.len_utf8();
                    char_count += 1;
                    for ch in rest_chars {
                        if !is_alpha_lower(spec.alphabet, ch) {
                            break;
                        }
                        cursor += ch.len_utf8();
                        char_count += 1;
                        if char_count > spec.max_word_len {
                            return None;
                        }
                    }
                }
            }
        }
    }

    if char_count < spec.min_word_len || char_count > spec.max_word_len {
        return None;
    }

    if let Some(next_ch) = text[cursor..].chars().next()
        && (next_ch.is_alphanumeric() || next_ch == '_')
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
            rule_mask: u64::MAX,
        };
    }

    let folded = fold_token_to_slice(&text[tok.start..tok.end], stack_buf);

    let is_stop = spec
        .stop_dict
        .as_ref()
        .is_some_and(|stop| stop.contains(folded));

    let mut rule_mask = 0u64;
    for (idx, tr) in spec.token_rules.iter().enumerate().take(64) {
        if tr.matches_folded(folded) {
            rule_mask |= 1u64 << idx;
        }
    }

    TokenSlot {
        start: tok.start,
        end: tok.end,
        is_initial: false,
        is_stop,
        rule_mask,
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
        if rule_idx < 64 {
            if (slot.rule_mask & (1u64 << rule_idx)) == 0 {
                return false;
            }
        } else {
            let folded = fold_token_to_slice(&text[slot.start..slot.end], stack_buf);
            if !spec.token_rules[rule_idx].matches_folded(folded) {
                return false;
            }
        }
    }
    true
}

fn fold_token_to_slice<'a>(src: &str, buf: &'a mut [u8]) -> &'a [u8] {
    let mut len = 0usize;
    for ch in src.chars() {
        for lower in ch.to_lowercase() {
            let needed = lower.len_utf8();
            if len + needed > buf.len() {
                return &buf[..len];
            }
            lower.encode_utf8(&mut buf[len..]);
            len += needed;
        }
    }
    &buf[..len]
}

fn is_valid_separator(gap: &str, prev_is_initial: bool, curr_is_initial: bool) -> bool {
    let bytes = gap.as_bytes();
    if prev_is_initial {
        return bytes.len() <= MAX_INITIAL_SEP_BYTES
            && bytes.iter().all(|&b| matches!(b, b' ' | b'\t'));
    }
    if curr_is_initial {
        return !bytes.is_empty()
            && bytes.len() <= MAX_INITIAL_SEP_BYTES
            && bytes.iter().all(|&b| matches!(b, b' ' | b'\t'));
    }
    !bytes.is_empty()
        && bytes.len() <= MAX_WORD_SEP_BYTES
        && bytes
            .iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn scan_ws_run(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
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
        if matches!(first, ' ' | '\t' | '\r' | '\n') {
            cursor = scan_ws_run(text.as_bytes(), cursor);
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

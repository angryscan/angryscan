//! Reference `TokenSequence` lexical recognizer.

use ads_pack::{Detector, RecognizerSpec, TokenAlphabet, TokenRule, TokenSequenceTemplate};
use ads_pattern::LinearPattern;
use ads_validate::{DictionaryProvider, FstSet};

use super::recognizers::{RefWindow, push_if_valid_span};

const MAX_WORD_SEP_CHARS: usize = 16;
const MAX_INITIAL_SEP_CHARS: usize = 2;
const MAX_INITIAL_SEP_UTF8_BYTES: usize = 6;

#[derive(Clone, Copy)]
struct RefToken {
    start: usize,
    end: usize,
    is_initial: bool,
    is_stop: bool,
}

pub(super) fn collect_token_sequence_spans(
    det: &Detector,
    linear: &LinearPattern,
    dicts: &dyn DictionaryProvider,
    win: &RefWindow<'_>,
    out: &mut Vec<(usize, usize)>,
) {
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
        return;
    };

    let stop_dict = stop_dict_ref
        .as_deref()
        .map(|r| dicts.fst_set(r).cloned().unwrap_or_default());
    let rule_dicts: Vec<Option<FstSet>> = token_rules
        .iter()
        .map(|tr| match tr {
            TokenRule::Dict { dict_ref } => {
                Some(dicts.fst_set(dict_ref).cloned().unwrap_or_default())
            }
            _ => None,
        })
        .collect();
    let folded_suffixes: Vec<Vec<String>> = token_rules
        .iter()
        .map(|tr| match tr {
            TokenRule::SuffixAny { suffixes } => {
                suffixes.iter().map(|s| s.to_lowercase()).collect()
            }
            _ => Vec::new(),
        })
        .collect();

    let can_read_initials = *allow_initials || sequences.iter().any(|s| s.allow_initials_mask != 0);
    let tokens = collect_ref_tokens(
        win.text,
        *alphabet,
        usize::from(*min_word_len),
        usize::from(*max_word_len),
        *allow_all_caps,
        can_read_initials,
        *allow_hyphenated,
        *max_hyphen_parts,
        stop_dict.as_ref(),
    );

    if sequences.is_empty() {
        let mut counts: Vec<usize> = word_counts.iter().map(|&c| usize::from(c)).collect();
        counts.sort_unstable();
        counts.dedup();

        for i in 0..tokens.len() {
            for &wc in &counts {
                if i + wc > tokens.len() {
                    break;
                }
                let slice = &tokens[i..i + wc];
                if token_window_matches(
                    win.text,
                    slice,
                    token_rules,
                    &rule_dicts,
                    &folded_suffixes,
                    *allow_hyphenated,
                ) {
                    push_if_valid_span(out, linear, det, win, slice[0].start, slice[wc - 1].end);
                }
            }
        }
    } else {
        for i in 0..tokens.len() {
            for seq in sequences {
                let wc = seq.rules.len();
                if i + wc > tokens.len() {
                    continue;
                }
                let slice = &tokens[i..i + wc];
                if token_template_matches(
                    win.text,
                    slice,
                    seq,
                    token_rules,
                    &rule_dicts,
                    &folded_suffixes,
                    *allow_hyphenated,
                ) {
                    push_if_valid_span(out, linear, det, win, slice[0].start, slice[wc - 1].end);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_ref_tokens(
    text: &str,
    alphabet: TokenAlphabet,
    min_word_len: usize,
    max_word_len: usize,
    allow_all_caps: bool,
    can_read_initials: bool,
    allow_hyphenated: bool,
    max_hyphen_parts: u8,
    stop_dict: Option<&FstSet>,
) -> Vec<RefToken> {
    let mut tokens = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let Some((start, end, is_initial)) = read_ref_token(
            text,
            pos,
            alphabet,
            min_word_len,
            max_word_len,
            allow_all_caps,
            can_read_initials,
            allow_hyphenated,
            max_hyphen_parts,
        ) else {
            pos = skip_non_token(text, pos);
            continue;
        };
        let is_stop = !is_initial
            && stop_dict.is_some_and(|sd| {
                let raw_tok = &text[start..end];
                if sd.contains(raw_tok.to_lowercase().as_bytes()) {
                    return true;
                }
                allow_hyphenated
                    && raw_tok.contains('-')
                    && raw_tok
                        .split('-')
                        .any(|part| sd.contains(part.to_lowercase().as_bytes()))
            });
        tokens.push(RefToken {
            start,
            end,
            is_initial,
            is_stop,
        });
        pos = skip_ws(text, end);
    }
    tokens
}

fn ref_token_matches_rule(
    raw_tok: &str,
    rule: &TokenRule,
    rule_dict: Option<&FstSet>,
    folded_suffixes: &[String],
    allow_hyphenated: bool,
) -> bool {
    if matches!(rule, TokenRule::AnyWord) {
        return true;
    }
    let whole_matches = |tok: &str| -> bool {
        let folded = tok.to_lowercase();
        match rule {
            TokenRule::Dict { .. } => rule_dict.is_some_and(|fst| fst.contains(folded.as_bytes())),
            TokenRule::SuffixAny { .. } => {
                folded_suffixes.iter().any(|s| folded.ends_with(s.as_str()))
            }
            TokenRule::AnyWord => true,
        }
    };
    if whole_matches(raw_tok) {
        return true;
    }
    if !allow_hyphenated || !raw_tok.contains('-') {
        return false;
    }
    match rule {
        TokenRule::Dict { .. } => raw_tok.split('-').all(whole_matches),
        TokenRule::SuffixAny { .. } => raw_tok.split('-').any(whole_matches),
        TokenRule::AnyWord => true,
    }
}

fn token_window_matches(
    text: &str,
    slice: &[RefToken],
    token_rules: &[TokenRule],
    rule_dicts: &[Option<FstSet>],
    folded_suffixes: &[Vec<String>],
    allow_hyphenated: bool,
) -> bool {
    if slice[0].is_stop {
        return false;
    }
    for j in 1..slice.len() {
        if slice[j].is_stop
            || !is_valid_token_sep(
                &text[slice[j - 1].end..slice[j].start],
                slice[j - 1].is_initial,
                slice[j].is_initial,
                false,
            )
        {
            return false;
        }
    }
    for (word_idx, tok) in slice.iter().enumerate() {
        if tok.is_initial {
            continue;
        }
        let rule_idx = word_idx % token_rules.len();
        if !ref_token_matches_rule(
            &text[tok.start..tok.end],
            &token_rules[rule_idx],
            rule_dicts[rule_idx].as_ref(),
            &folded_suffixes[rule_idx],
            allow_hyphenated,
        ) {
            return false;
        }
    }
    true
}

fn token_template_matches(
    text: &str,
    slice: &[RefToken],
    seq: &TokenSequenceTemplate,
    token_rules: &[TokenRule],
    rule_dicts: &[Option<FstSet>],
    folded_suffixes: &[Vec<String>],
    allow_hyphenated: bool,
) -> bool {
    if slice[0].is_stop {
        return false;
    }
    for j in 1..slice.len() {
        let allow_comma = seq
            .comma_after_index
            .is_some_and(|idx| usize::from(idx) == j - 1);
        if slice[j].is_stop
            || !is_valid_token_sep(
                &text[slice[j - 1].end..slice[j].start],
                slice[j - 1].is_initial,
                slice[j].is_initial,
                allow_comma,
            )
        {
            return false;
        }
    }
    for (word_idx, tok) in slice.iter().enumerate() {
        if tok.is_initial {
            if word_idx >= 32 || (seq.allow_initials_mask & (1u32 << word_idx)) == 0 {
                return false;
            }
            continue;
        }
        let rule_idx = usize::from(seq.rules[word_idx]);
        if !ref_token_matches_rule(
            &text[tok.start..tok.end],
            &token_rules[rule_idx],
            rule_dicts[rule_idx].as_ref(),
            &folded_suffixes[rule_idx],
            allow_hyphenated,
        ) {
            return false;
        }
    }
    true
}

fn read_ref_word_segment(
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

#[allow(clippy::too_many_arguments)]
fn read_ref_token(
    text: &str,
    pos: usize,
    alphabet: TokenAlphabet,
    min_word_len: usize,
    max_word_len: usize,
    allow_all_caps: bool,
    allow_initials: bool,
    allow_hyphenated: bool,
    max_hyphen_parts: u8,
) -> Option<(usize, usize, bool)> {
    if allow_hyphenated && pos > 0 && text[..pos].ends_with('-') {
        return None;
    }

    let rest = &text[pos..];
    let first = rest.chars().next()?;

    if allow_initials && is_alpha_upper(alphabet, first) {
        let after_first = pos + first.len_utf8();
        if text[after_first..].starts_with('.') {
            let init_end = after_first + 1;
            if allow_hyphenated && text[init_end..].starts_with('-') {
                return None;
            }
            return Some((pos, init_end, true));
        }
    }

    let mut cursor = read_ref_word_segment(
        text,
        pos,
        alphabet,
        min_word_len,
        max_word_len,
        allow_all_caps,
    )?;

    if allow_hyphenated {
        let mut parts = 1u8;
        while text[cursor..].starts_with('-') {
            if parts >= max_hyphen_parts {
                return None;
            }
            let next_pos = cursor + 1;
            cursor = read_ref_word_segment(
                text,
                next_pos,
                alphabet,
                min_word_len,
                max_word_len,
                allow_all_caps,
            )?;
            parts += 1;
        }
    }

    if let Some(next_ch) = text[cursor..].chars().next()
        && (next_ch.is_alphanumeric()
            || next_ch == '_'
            || (allow_hyphenated && next_ch == '-'))
    {
        return None;
    }
    Some((pos, cursor, false))
}

const fn is_horiz_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}')
}

const fn is_word_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '\r' | '\n')
}

fn is_valid_token_sep(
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
    !gap.is_empty()
        && gap.chars().count() <= MAX_WORD_SEP_CHARS
        && gap.chars().all(is_word_ws_char)
}

fn skip_ws(text: &str, mut pos: usize) -> usize {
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

fn skip_non_token(text: &str, pos: usize) -> usize {
    let Some(first) = text[pos..].chars().next() else {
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
            cursor = skip_ws(text, cursor);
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

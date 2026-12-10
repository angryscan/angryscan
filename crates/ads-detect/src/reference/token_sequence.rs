//! Reference `TokenSequence` lexical recognizer.

use ads_pack::{Detector, RecognizerSpec, TokenAlphabet, TokenRule};
use ads_pattern::LinearPattern;
use ads_validate::{DictionaryProvider, FstSet};

use super::recognizers::{RefWindow, push_if_valid_span};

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

    let mut tokens: Vec<RefToken> = Vec::new();
    let mut pos = 0usize;
    while pos < win.text.len() {
        let Some((start, end, is_initial)) = read_ref_token(
            win.text,
            pos,
            *alphabet,
            usize::from(*min_word_len),
            usize::from(*max_word_len),
            *allow_all_caps,
            *allow_initials,
        ) else {
            pos = skip_non_token(win.text, pos);
            continue;
        };
        let is_stop = !is_initial
            && stop_dict
                .as_ref()
                .is_some_and(|sd| sd.contains(win.text[start..end].to_lowercase().as_bytes()));
        tokens.push(RefToken {
            start,
            end,
            is_initial,
            is_stop,
        });
        pos = skip_ws(win.text.as_bytes(), end);
    }

    let mut counts: Vec<usize> = word_counts.iter().map(|&c| usize::from(c)).collect();
    counts.sort_unstable();
    counts.dedup();

    for i in 0..tokens.len() {
        for &wc in &counts {
            if i + wc > tokens.len() {
                break;
            }
            let slice = &tokens[i..i + wc];
            if token_window_matches(win.text, slice, token_rules, &rule_dicts, &folded_suffixes) {
                push_if_valid_span(out, linear, det, win, slice[0].start, slice[wc - 1].end);
            }
        }
    }
}

fn token_window_matches(
    text: &str,
    slice: &[RefToken],
    token_rules: &[TokenRule],
    rule_dicts: &[Option<FstSet>],
    folded_suffixes: &[Vec<String>],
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
        let folded = text[tok.start..tok.end].to_lowercase();
        let matched = match &token_rules[rule_idx] {
            TokenRule::Dict { .. } => rule_dicts[rule_idx]
                .as_ref()
                .is_some_and(|fst| fst.contains(folded.as_bytes())),
            TokenRule::SuffixAny { .. } => folded_suffixes[rule_idx]
                .iter()
                .any(|s| folded.ends_with(s.as_str())),
            TokenRule::AnyWord => true,
        };
        if !matched {
            return false;
        }
    }
    true
}

fn read_ref_token(
    text: &str,
    pos: usize,
    alphabet: TokenAlphabet,
    min_word_len: usize,
    max_word_len: usize,
    allow_all_caps: bool,
    allow_initials: bool,
) -> Option<(usize, usize, bool)> {
    let rest = &text[pos..];
    let first = rest.chars().next()?;

    if allow_initials && is_alpha_upper(alphabet, first) {
        let after_first = pos + first.len_utf8();
        if text[after_first..].starts_with('.') {
            return Some((pos, after_first + 1, true));
        }
    }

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
    if let Some(next_ch) = text[cursor..].chars().next()
        && (next_ch.is_alphanumeric() || next_ch == '_')
    {
        return None;
    }
    Some((pos, cursor, false))
}

fn is_valid_token_sep(gap: &str, prev_is_initial: bool, curr_is_initial: bool) -> bool {
    let bytes = gap.as_bytes();
    if prev_is_initial {
        return bytes.len() <= 2 && bytes.iter().all(|&b| matches!(b, b' ' | b'\t'));
    }
    if curr_is_initial {
        return !bytes.is_empty()
            && bytes.len() <= 2
            && bytes.iter().all(|&b| matches!(b, b' ' | b'\t'));
    }
    !bytes.is_empty()
        && bytes.len() <= 16
        && bytes
            .iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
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
        if matches!(first, ' ' | '\t' | '\r' | '\n') {
            cursor = skip_ws(text.as_bytes(), cursor);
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

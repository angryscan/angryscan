//! Reference implementations for non-token `RecognizerSpec` variants.

use ads_pack::{AnchorGroup, Detector, RecognizerSpec};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern};
use ads_types::CoreOverlapWindow;
use ads_validate::DictionaryProvider;

use crate::scorer::NormalizedFieldName;
use crate::text::{
    align_utf8_left, align_utf8_right, contains_ascii_cyrillic_ci, fold_ascii_cyrillic_char,
    has_left_word_unicode_boundary, starts_with_ascii_cyrillic_ci,
};

use super::token_sequence::collect_token_sequence_spans;

pub(super) struct RefWindow<'a> {
    pub(super) text: &'a str,
    pub(super) offset: usize,
    pub(super) core_window: Option<(&'a CoreOverlapWindow, usize)>,
    pub(super) is_bof: bool,
    pub(super) is_eof: bool,
    pub(super) is_cell: bool,
    pub(super) field_index: Option<u32>,
    pub(super) field: Option<&'a NormalizedFieldName>,
}

pub(super) fn passes_ownership_and_boundary(
    win: &RefWindow<'_>,
    boundary: &BoundaryRule,
    span_start: usize,
    span_end: usize,
) -> bool {
    if span_start > span_end
        || span_end > win.text.len()
        || !win.text.is_char_boundary(span_start)
        || !win.text.is_char_boundary(span_end)
    {
        return false;
    }
    if let Some((cw, total_len)) = win.core_window {
        let abs_start = win.offset + span_start;
        let is_trailing_empty =
            span_start == span_end && abs_start == total_len && cw.core_end == total_len;
        if !cw.contains_match_start(abs_start) && !is_trailing_empty {
            return false;
        }
    }
    boundary.check_boundaries(win.text, span_start, span_end, win.is_bof, win.is_eof)
}

pub(super) fn push_if_valid_span(
    out: &mut Vec<(usize, usize)>,
    linear: &LinearPattern,
    det: &Detector,
    win: &RefWindow<'_>,
    start: usize,
    end: usize,
) {
    if passes_ownership_and_boundary(win, &det.boundary, start, end)
        && linear.is_anchored_match(&win.text[start..end])
    {
        out.push((start, end));
    }
}

pub(super) fn match_recognizer_spans(
    det: &Detector,
    linear: &LinearPattern,
    dicts: &dyn DictionaryProvider,
    win: &RefWindow<'_>,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    match &det.recognizer {
        RecognizerSpec::Regex => {
            for span in linear.find_overlapping_matches(win.text) {
                if passes_ownership_and_boundary(win, &det.boundary, span.start, span.end) {
                    out.push((span.start, span.end));
                }
            }
        }
        RecognizerSpec::PrefixAnchored {
            prefixes,
            case_insensitive,
        } => {
            for (pos, _) in win.text.char_indices() {
                let slice = &win.text[pos..];
                let hit = prefixes.iter().any(|p| {
                    if *case_insensitive {
                        starts_with_ascii_cyrillic_ci(slice, p)
                    } else {
                        slice.starts_with(p)
                    }
                });
                if !hit {
                    continue;
                }
                for end in linear.find_matches_from(win.text, pos) {
                    if passes_ownership_and_boundary(win, &det.boundary, pos, end) {
                        out.push((pos, end));
                    }
                }
            }
        }
        RecognizerSpec::LiteralSet {
            dict_ref,
            case_insensitive,
            ..
        } => collect_literal_set_spans(
            det,
            linear,
            dicts,
            win,
            dict_ref,
            *case_insensitive,
            &mut out,
        ),
        RecognizerSpec::TokenSequence { .. } => {
            collect_token_sequence_spans(det, linear, dicts, win, &mut out);
        }
        RecognizerSpec::KeyValueAssign { .. } => {
            collect_key_value_spans(det, linear, win, &mut out);
        }
        RecognizerSpec::DelimitedPair { .. } => {
            collect_delimited_pair_spans(det, linear, win, &mut out);
        }
        RecognizerSpec::CellValueOnly => {
            if win.is_cell {
                collect_cell_value_spans(det, linear, win, &mut out);
            }
        }
        RecognizerSpec::AnchoredWindow {
            anchor_groups,
            min_distinct_groups,
            max_left_bytes,
            max_right_bytes,
        } => {
            for span in linear.find_overlapping_matches(win.text) {
                if passes_ownership_and_boundary(win, &det.boundary, span.start, span.end)
                    && check_anchored_window(
                        win.text,
                        span.start,
                        span.end,
                        anchor_groups,
                        usize::from(*min_distinct_groups),
                        usize::from(*max_left_bytes),
                        usize::from(*max_right_bytes),
                    )
                {
                    out.push((span.start, span.end));
                }
            }
        }
    }

    out.sort_unstable();
    out.dedup();
    out
}

const fn is_literal_set_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '\n')
}

fn match_literal_entry_at(
    text: &str,
    pos: usize,
    entry: &str,
    case_insensitive: bool,
) -> Option<usize> {
    let mut t_pos = pos;
    let mut e_pos = 0usize;
    while e_pos < entry.len() {
        let ec = entry[e_pos..].chars().next()?;
        if is_literal_set_ws_char(ec) {
            e_pos += ec.len_utf8();
            while e_pos < entry.len() {
                let next_ec = entry[e_pos..].chars().next()?;
                if !is_literal_set_ws_char(next_ec) {
                    break;
                }
                e_pos += next_ec.len_utf8();
            }
            let tc = text[t_pos..].chars().next()?;
            if !is_literal_set_ws_char(tc) {
                return None;
            }
            t_pos += tc.len_utf8();
            while t_pos < text.len() {
                let next_tc = text[t_pos..].chars().next()?;
                if !is_literal_set_ws_char(next_tc) {
                    break;
                }
                t_pos += next_tc.len_utf8();
            }
        } else {
            let tc = text[t_pos..].chars().next()?;
            let eq = if case_insensitive {
                fold_ascii_cyrillic_char(tc) == fold_ascii_cyrillic_char(ec)
            } else {
                tc == ec
            };
            if !eq {
                return None;
            }
            e_pos += ec.len_utf8();
            t_pos += tc.len_utf8();
        }
    }
    Some(t_pos)
}

fn collect_literal_set_spans(
    det: &Detector,
    linear: &LinearPattern,
    dicts: &dyn DictionaryProvider,
    win: &RefWindow<'_>,
    dict_ref: &str,
    case_insensitive: bool,
    out: &mut Vec<(usize, usize)>,
) {
    let Some(table) = dicts.bin_table(dict_ref) else {
        return;
    };
    for entry in table {
        if entry.is_empty() {
            continue;
        }
        if let Ok(entry_str) = std::str::from_utf8(entry) {
            let starts_with_ws = entry_str.chars().next().is_some_and(is_literal_set_ws_char);
            for (pos, _) in win.text.char_indices() {
                if starts_with_ws
                    && pos > 0
                    && win.text[..pos]
                        .chars()
                        .next_back()
                        .is_some_and(is_literal_set_ws_char)
                {
                    continue;
                }
                if let Some(end) =
                    match_literal_entry_at(win.text, pos, entry_str, case_insensitive)
                {
                    push_if_valid_span(out, linear, det, win, pos, end);
                }
            }
        } else if case_insensitive {
            let lowered: Vec<u8> = entry.iter().map(u8::to_ascii_lowercase).collect();
            let hay = win.text.as_bytes();
            if hay.len() >= lowered.len() {
                for pos in 0..=(hay.len() - lowered.len()) {
                    if hay[pos..pos + lowered.len()]
                        .iter()
                        .zip(&lowered)
                        .all(|(a, b)| a.to_ascii_lowercase() == *b)
                    {
                        push_if_valid_span(out, linear, det, win, pos, pos + lowered.len());
                    }
                }
            }
        } else {
            let hay = win.text.as_bytes();
            if hay.len() >= entry.len() {
                for pos in 0..=(hay.len() - entry.len()) {
                    if hay[pos..].starts_with(entry) {
                        push_if_valid_span(out, linear, det, win, pos, pos + entry.len());
                    }
                }
            }
        }
    }
}

fn collect_cell_value_spans(
    det: &Detector,
    linear: &LinearPattern,
    win: &RefWindow<'_>,
    out: &mut Vec<(usize, usize)>,
) {
    if win.text.is_empty() {
        return;
    }
    push_if_valid_span(out, linear, det, win, 0, win.text.len());
    let trim_start = win.text.len() - win.text.trim_start().len();
    let trim_end = win.text.trim_end().len();
    if trim_start < trim_end && (trim_start > 0 || trim_end < win.text.len()) {
        push_if_valid_span(out, linear, det, win, trim_start, trim_end);
    }
}

fn collect_key_value_spans(
    det: &Detector,
    linear: &LinearPattern,
    win: &RefWindow<'_>,
    out: &mut Vec<(usize, usize)>,
) {
    let RecognizerSpec::KeyValueAssign {
        keys,
        operators,
        allow_quoted,
        max_gap_bytes,
        also_cell_only,
    } = &det.recognizer
    else {
        return;
    };
    let max_gap = usize::from(*max_gap_bytes);
    let bytes = win.text.as_bytes();

    for (key_start, _) in win.text.char_indices() {
        for key in keys {
            if key.is_empty() || !starts_with_ascii_cyrillic_ci(&win.text[key_start..], key) {
                continue;
            }
            let key_end = key_start + key.len();
            if !win.text.is_char_boundary(key_end) {
                continue;
            }
            let after_key = if *allow_quoted
                && key_start > 0
                && matches!(bytes[key_start - 1], b'"' | b'\'')
                && bytes.get(key_end) == Some(&bytes[key_start - 1])
            {
                if !has_left_word_unicode_boundary(win.text, key_start - 1, win.is_bof) {
                    continue;
                }
                key_end + 1
            } else {
                if !has_left_word_unicode_boundary(win.text, key_start, win.is_bof) {
                    continue;
                }
                key_end
            };

            let op_pos = skip_horiz_ws(win.text, after_key, max_gap);
            for op in operators {
                if !bytes[op_pos..].starts_with(op.as_bytes()) {
                    continue;
                }
                let rhs_start = skip_horiz_ws(win.text, op_pos + op.len(), max_gap);
                if rhs_start >= bytes.len() {
                    continue;
                }
                if *allow_quoted && matches!(bytes[rhs_start], b'"' | b'\'') {
                    let quote = bytes[rhs_start];
                    let val_start = rhs_start + 1;
                    if val_start <= bytes.len() && win.text.is_char_boundary(val_start) {
                        let search_end = val_start
                            .saturating_add(linear.max_match_bytes())
                            .saturating_add(1)
                            .min(bytes.len());
                        if let Some(rel_q) = bytes[val_start..search_end]
                            .iter()
                            .position(|&b| b == quote)
                        {
                            push_if_valid_span(out, linear, det, win, val_start, val_start + rel_q);
                        }
                    }
                } else if win.text.is_char_boundary(rhs_start) {
                    for val_end in linear.find_matches_from(win.text, rhs_start) {
                        if passes_ownership_and_boundary(win, &det.boundary, rhs_start, val_end) {
                            out.push((rhs_start, val_end));
                        }
                    }
                }
            }
        }
    }

    if *also_cell_only && win.is_cell {
        collect_cell_value_spans(det, linear, win, out);
    }
}

fn skip_horiz_ws(text: &str, mut pos: usize, max_gap_chars: usize) -> usize {
    let mut chars_skipped = 0usize;
    while chars_skipped < max_gap_chars && pos < text.len() {
        let Some(ch) = text[pos..].chars().next() else {
            break;
        };
        if !matches!(ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}') {
            break;
        }
        pos += ch.len_utf8();
        chars_skipped += 1;
    }
    pos
}

fn collect_delimited_pair_spans(
    det: &Detector,
    linear: &LinearPattern,
    win: &RefWindow<'_>,
    out: &mut Vec<(usize, usize)>,
) {
    let RecognizerSpec::DelimitedPair {
        left_pattern,
        left_boundary,
        delimiters,
        max_gap_bytes,
    } = &det.recognizer
    else {
        return;
    };
    let Ok(left_linear) = LinearPattern::parse(left_pattern) else {
        return;
    };
    let left_max_bytes = left_linear.max_match_bytes();
    let max_gap = usize::from(*max_gap_bytes);
    let bytes = win.text.as_bytes();

    for (delim_start, _) in win.text.char_indices() {
        for delim in delimiters {
            if delim.is_empty() || !win.text[delim_start..].starts_with(delim) {
                continue;
            }
            let delim_end = delim_start + delim.len();
            if !delimited_left_matches(
                win,
                &left_linear,
                left_max_bytes,
                left_boundary,
                delim_start,
                max_gap,
            ) {
                continue;
            }

            let mut right_gap_chars = 0usize;
            let mut val_start = delim_end;
            loop {
                if val_start > bytes.len() {
                    break;
                }
                if win.text.is_char_boundary(val_start) {
                    for val_end in linear.find_matches_from(win.text, val_start) {
                        if passes_ownership_and_boundary(win, &det.boundary, val_start, val_end) {
                            out.push((val_start, val_end));
                        }
                    }
                }
                if right_gap_chars >= max_gap || val_start >= bytes.len() {
                    break;
                }
                let Some(next_ch) = win.text[val_start..].chars().next() else {
                    break;
                };
                if !matches!(next_ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}') {
                    break;
                }
                val_start += next_ch.len_utf8();
                right_gap_chars += 1;
            }
        }
    }
}

fn delimited_left_matches(
    win: &RefWindow<'_>,
    left_linear: &LinearPattern,
    left_max_bytes: usize,
    left_boundary: &BoundarySpec,
    delim_start: usize,
    max_gap: usize,
) -> bool {
    let mut left_gap_chars = 0usize;
    let mut left_end = delim_start;
    loop {
        if win.text.is_char_boundary(left_end) {
            let win_start = align_utf8_right(win.text, left_end.saturating_sub(left_max_bytes));
            let mut pos = win_start;
            while pos <= left_end {
                if win.text.is_char_boundary(pos)
                    && check_single_left_boundary(left_boundary, win.text, pos, win.is_bof)
                    && left_linear.is_anchored_match(&win.text[pos..left_end])
                {
                    return true;
                }
                if pos >= left_end {
                    break;
                }
                let Some(ch) = win.text[pos..].chars().next() else {
                    break;
                };
                pos += ch.len_utf8();
            }
        }
        if left_gap_chars >= max_gap || left_end == 0 {
            return false;
        }
        let Some(prev_ch) = win.text[..left_end].chars().next_back() else {
            return false;
        };
        if !matches!(prev_ch, ' ' | '\t' | '\u{00A0}' | '\u{202F}') {
            return false;
        }
        left_end -= prev_ch.len_utf8();
        left_gap_chars += 1;
    }
}

fn check_single_left_boundary(
    left_boundary: &BoundarySpec,
    text: &str,
    pos: usize,
    is_bof: bool,
) -> bool {
    if left_boundary.is_unrestricted() {
        return true;
    }
    if pos == 0 {
        return is_bof;
    }
    text[..pos]
        .chars()
        .next_back()
        .is_none_or(|ch| !left_boundary.matches_forbidden(ch))
}

fn check_anchored_window(
    text: &str,
    val_start: usize,
    val_end: usize,
    anchor_groups: &[AnchorGroup],
    min_distinct_groups: usize,
    max_left_bytes: usize,
    max_right_bytes: usize,
) -> bool {
    let win_start = align_utf8_left(text, val_start.saturating_sub(max_left_bytes));
    let win_end = align_utf8_right(
        text,
        val_end.saturating_add(max_right_bytes).min(text.len()),
    );
    let win = &text[win_start..win_end];
    let mut hits = 0usize;
    for group in anchor_groups {
        let matched = group.literals.iter().any(|lit| {
            if group.case_insensitive {
                contains_ascii_cyrillic_ci(win, lit)
            } else {
                win.contains(lit)
            }
        });
        if matched {
            hits += 1;
            if hits >= min_distinct_groups {
                return true;
            }
        }
    }
    false
}

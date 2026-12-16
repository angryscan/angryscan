//! `KeyValueAssign` matcher with paired quotes and `WordUnicode` left boundary.

use memchr::memchr;

use crate::case_fold::has_left_word_unicode_boundary;
use crate::common::{CompiledRuleMeta, EngineScratch};
use crate::{EngineError, ScanWindowContext};

#[derive(Debug, Clone)]
pub(crate) struct KeyValueRule {
    pub(crate) rule: CompiledRuleMeta,
    pub(crate) operators: Vec<String>,
    pub(crate) allow_quoted: bool,
    pub(crate) max_gap_bytes: usize,
    pub(crate) also_cell_only: bool,
}

pub(crate) fn handle_key_value(
    kv: &KeyValueRule,
    key_len: usize,
    scratch: &mut EngineScratch,
    ctx: &ScanWindowContext<'_>,
    key_start: usize,
) -> Result<(), EngineError> {
    let key_end = key_start + key_len;
    if key_end > ctx.text.len()
        || !ctx.text.is_char_boundary(key_start)
        || !ctx.text.is_char_boundary(key_end)
    {
        return Ok(());
    }
    let bytes = ctx.text.as_bytes();

    let after_key = if kv.allow_quoted
        && key_start > 0
        && matches!(bytes[key_start - 1], b'"' | b'\'')
        && bytes.get(key_end) == Some(&bytes[key_start - 1])
    {
        if !has_left_word_unicode_boundary(ctx.text, key_start - 1, ctx.is_bof) {
            return Ok(());
        }
        key_end + 1
    } else {
        if !has_left_word_unicode_boundary(ctx.text, key_start, ctx.is_bof) {
            return Ok(());
        }
        key_end
    };

    let op_pos = skip_horiz_ws(ctx.text, after_key, kv.max_gap_bytes);
    let rest_after_gap1 = &bytes[op_pos..];

    for op in &kv.operators {
        if !rest_after_gap1.starts_with(op.as_bytes()) {
            continue;
        }
        let rhs_start = skip_horiz_ws(ctx.text, op_pos + op.len(), kv.max_gap_bytes);
        if rhs_start >= bytes.len() {
            continue;
        }

        if kv.allow_quoted && matches!(bytes[rhs_start], b'"' | b'\'') {
            let quote = bytes[rhs_start];
            let val_start = rhs_start + 1;
            if val_start <= bytes.len() && ctx.text.is_char_boundary(val_start) {
                let search_end = val_start
                    .saturating_add(kv.rule.max_match_bytes)
                    .saturating_add(1)
                    .min(bytes.len());
                if let Some(rel_q) = memchr(quote, &bytes[val_start..search_end]) {
                    let val_end = val_start + rel_q;
                    let _ =
                        scratch.push_validated_detector_span(&kv.rule, ctx, val_start, val_end)?;
                }
            }
        } else if ctx.text.is_char_boundary(rhs_start) {
            scratch.emit_matches_from_offset(&kv.rule, ctx, rhs_start)?;
        }
    }
    Ok(())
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

//! PDF content stream tokenizer and text extraction interpreter (`BT`/`ET`, `Tf`,
//! `Tj`, `TJ` kerning, `'`, `"`, `Td`/`TD`/`T*`/`Tm`, `q`/`Q`, and `Do` Form `XObjects`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::EscalateReason;
use crate::pdf::cmap::FontDecoder;
use crate::pdf::parser::{
    PdfDocument, PdfFail, PdfObj, is_pdf_delim, is_pdf_ws, parse_hex_string,
    parse_literal_string, parse_name, skip_ws_and_comments,
};

const TJ_SPACE_THRESHOLD: f64 = -120.0;
pub(crate) const MAX_XOBJECT_DEPTH: usize = 16;
const MAX_CONTENT_ARRAY_DEPTH: usize = 64;
const MAX_XOBJECT_INVOCATIONS_PER_PAGE: usize = 4096;

/// Validated Form `XObject` stream metadata and optional own `/Resources`.
#[derive(Debug, Clone)]
pub(crate) struct FormXObject {
    pub(crate) dict: BTreeMap<Vec<u8>, PdfObj>,
    pub(crate) data_offset: u64,
    pub(crate) resources: Option<PageResources>,
}

/// Validated fonts and Form `XObjects` available within a page or Form `XObject` scope.
#[derive(Debug, Clone, Default)]
pub(crate) struct PageResources {
    pub(crate) fonts: HashMap<Vec<u8>, Arc<FontDecoder>>,
    pub(crate) forms: HashMap<Vec<u8>, Arc<FormXObject>>,
}

#[derive(Debug, Clone)]
enum ContentToken {
    Name(Vec<u8>),
    String(Vec<u8>),
    Number(f64),
    Array(Vec<ContentToken>),
    Dict,
    Operator(Vec<u8>),
}

#[derive(Debug, Clone)]
struct GraphicsState {
    font: Option<Arc<FontDecoder>>,
    leading: f64,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            font: None,
            leading: 0.0,
        }
    }
}

/// Extracts UTF-8 text from a decompressed PDF content stream and recursively resolves
/// `/Subtype /Form` `XObjects` referenced by `Do`.
struct ContentExecState {
    gs_stack: Vec<GraphicsState>,
    gs: GraphicsState,
    line_x: f64,
    line_y: f64,
    cur_x: f64,
    cur_y: f64,
    last_emitted_pos: Option<(f64, f64)>,
}

impl Default for ContentExecState {
    fn default() -> Self {
        Self {
            gs_stack: Vec::new(),
            gs: GraphicsState::default(),
            line_x: 0.0,
            line_y: 0.0,
            cur_x: 0.0,
            cur_y: 0.0,
            last_emitted_pos: None,
        }
    }
}

pub(crate) fn extract_content_stream_text(
    stream_bytes: &[u8],
    resources: &PageResources,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    depth: usize,
    out: &mut String,
) -> Result<(), PdfFail> {
    let mut invocations_remaining = MAX_XOBJECT_INVOCATIONS_PER_PAGE;
    extract_content_stream_text_inner(
        stream_bytes,
        resources,
        doc,
        quota,
        ctx,
        depth,
        &mut invocations_remaining,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_content_stream_text_inner(
    stream_bytes: &[u8],
    resources: &PageResources,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    depth: usize,
    invocations_remaining: &mut usize,
    out: &mut String,
) -> Result<(), PdfFail> {
    ctx.check_cancelled()?;
    if depth > MAX_XOBJECT_DEPTH {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("Form XObject depth exceeded"),
        )));
    }

    let tokens = tokenize_content_stream(stream_bytes)?;
    let mut operands: Vec<ContentToken> = Vec::new();
    let mut state = ContentExecState::default();

    for (idx, token) in tokens.into_iter().enumerate() {
        if idx % 1024 == 0 {
            ctx.check_cancelled()?;
        }
        match token {
            ContentToken::Operator(op) => {
                execute_operator(
                    &op,
                    &operands,
                    &mut state,
                    resources,
                    doc,
                    quota,
                    ctx,
                    depth,
                    invocations_remaining,
                    out,
                )?;
                operands.clear();
            }
            other => operands.push(other),
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_operator(
    op: &[u8],
    operands: &[ContentToken],
    state: &mut ContentExecState,
    resources: &PageResources,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    depth: usize,
    invocations_remaining: &mut usize,
    out: &mut String,
) -> Result<(), PdfFail> {
    match op {
        b"q" => state.gs_stack.push(state.gs.clone()),
        b"Q" => {
            if let Some(prev) = state.gs_stack.pop() {
                state.gs = prev;
            }
        }
        b"BT" => {
            state.line_x = 0.0;
            state.line_y = 0.0;
            state.cur_x = 0.0;
            state.cur_y = 0.0;
        }
        b"Tf" => {
            if operands.len() >= 2
                && let ContentToken::Name(font_key) = &operands[operands.len() - 2]
            {
                state.gs.font = resources.fonts.get(font_key).map(Arc::clone);
            }
        }
        b"TL" => {
            if let Some(ContentToken::Number(leading)) = operands.last() {
                state.gs.leading = *leading;
            }
        }
        b"Td" => {
            if operands.len() >= 2
                && let (ContentToken::Number(tx), ContentToken::Number(ty)) =
                    (&operands[operands.len() - 2], &operands[operands.len() - 1])
            {
                state.line_x += *tx;
                state.line_y += *ty;
                state.cur_x = state.line_x;
                state.cur_y = state.line_y;
            }
        }
        b"TD" => {
            if operands.len() >= 2
                && let (ContentToken::Number(tx), ContentToken::Number(ty)) =
                    (&operands[operands.len() - 2], &operands[operands.len() - 1])
            {
                state.gs.leading = -*ty;
                state.line_x += *tx;
                state.line_y += *ty;
                state.cur_x = state.line_x;
                state.cur_y = state.line_y;
            }
        }
        b"T*" => {
            state.line_y -= state.gs.leading;
            state.cur_x = state.line_x;
            state.cur_y = state.line_y;
            push_newline_if_needed(out);
        }
        b"Tm" => {
            if operands.len() >= 6
                && let (ContentToken::Number(e), ContentToken::Number(f)) =
                    (&operands[operands.len() - 2], &operands[operands.len() - 1])
            {
                state.line_x = *e;
                state.line_y = *f;
                state.cur_x = *e;
                state.cur_y = *f;
            }
        }
        b"Tj" => {
            if let Some(ContentToken::String(raw)) = operands.last() {
                apply_position_separator(out, state.last_emitted_pos, state.cur_x, state.cur_y);
                if decode_with_font(state.gs.font.as_deref(), raw, out) {
                    state.last_emitted_pos = Some((state.cur_x, state.cur_y));
                }
            }
        }
        b"'" | b"\"" => {
            state.line_y -= state.gs.leading;
            state.cur_x = state.line_x;
            state.cur_y = state.line_y;
            push_newline_if_needed(out);
            if let Some(ContentToken::String(raw)) = operands.last()
                && decode_with_font(state.gs.font.as_deref(), raw, out)
            {
                state.last_emitted_pos = Some((state.cur_x, state.cur_y));
            }
        }
        b"TJ" => execute_tj_array(operands, state, out),
        b"Do" => execute_do_xobject(
            operands,
            state,
            resources,
            doc,
            quota,
            ctx,
            depth,
            invocations_remaining,
            out,
        )?,
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_do_xobject(
    operands: &[ContentToken],
    state: &mut ContentExecState,
    resources: &PageResources,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    depth: usize,
    invocations_remaining: &mut usize,
    out: &mut String,
) -> Result<(), PdfFail> {
    if let Some(ContentToken::Name(xobj_key)) = operands.last()
        && let Some(form) = resources.forms.get(xobj_key).cloned()
    {
        if depth >= MAX_XOBJECT_DEPTH {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("Form XObject depth exceeded"),
            )));
        }
        if *invocations_remaining == 0 {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("Form XObject invocation limit exceeded"),
            )));
        }
        *invocations_remaining -= 1;

        push_newline_if_needed(out);
        let form_bytes = doc.decode_stream_bytes(&form.dict, form.data_offset, quota, ctx)?;
        let form_res = form.resources.as_ref().unwrap_or(resources);
        extract_content_stream_text_inner(
            &form_bytes,
            form_res,
            doc,
            quota,
            ctx,
            depth + 1,
            invocations_remaining,
            out,
        )?;
        state.last_emitted_pos = None;
    }
    Ok(())
}

fn execute_tj_array(operands: &[ContentToken], state: &mut ContentExecState, out: &mut String) {
    let Some(ContentToken::Array(items)) = operands.last() else {
        return;
    };
    apply_position_separator(out, state.last_emitted_pos, state.cur_x, state.cur_y);
    let mut emitted_any = false;
    for item in items {
        match item {
            ContentToken::String(raw) => {
                if decode_with_font(state.gs.font.as_deref(), raw, out) {
                    emitted_any = true;
                }
            }
            ContentToken::Number(adj) if *adj <= TJ_SPACE_THRESHOLD => {
                push_space_if_needed(out);
            }
            _ => {}
        }
    }
    if emitted_any {
        state.last_emitted_pos = Some((state.cur_x, state.cur_y));
    }
}

fn decode_with_font(font: Option<&FontDecoder>, raw: &[u8], out: &mut String) -> bool {
    let Some(decoder) = font else {
        return false;
    };
    let before = out.len();
    decoder.decode_bytes(raw, out);
    out.len() > before
}

fn apply_position_separator(
    out: &mut String,
    last_emitted_pos: Option<(f64, f64)>,
    cur_x: f64,
    cur_y: f64,
) {
    let Some((prev_x, prev_y)) = last_emitted_pos else {
        return;
    };
    if (cur_y - prev_y).abs() > 0.5 {
        push_newline_if_needed(out);
    } else if cur_x - prev_x > 1.0 {
        push_space_if_needed(out);
    }
}

fn push_space_if_needed(out: &mut String) {
    if !out.is_empty() && !out.ends_with(char::is_whitespace) {
        out.push(' ');
    }
}

fn push_newline_if_needed(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

fn tokenize_content_stream(data: &[u8]) -> Result<Vec<ContentToken>, PdfFail> {
    let mut stack: Vec<Vec<ContentToken>> = vec![Vec::new()];
    let mut pos = 0usize;
    while pos < data.len() {
        skip_ws_and_comments(data, &mut pos);
        if pos >= data.len() {
            break;
        }
        match data[pos] {
            b'[' => {
                if stack.len() > MAX_CONTENT_ARRAY_DEPTH {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                        String::from("content array nesting depth exceeded"),
                    )));
                }
                pos += 1;
                stack.push(Vec::new());
            }
            b']' => {
                pos += 1;
                if stack.len() > 1
                    && let Some(arr) = stack.pop()
                    && let Some(parent) = stack.last_mut()
                {
                    parent.push(ContentToken::Array(arr));
                }
            }
            b'>' | b'{' | b'}' => {
                pos += 1;
            }
            b'/' => {
                if let Ok(name) = parse_name(data, &mut pos) {
                    if let Some(top) = stack.last_mut() {
                        top.push(ContentToken::Name(name));
                    }
                } else {
                    pos += 1;
                }
            }
            b'(' => {
                if let Ok(s) = parse_literal_string(data, &mut pos) {
                    if let Some(top) = stack.last_mut() {
                        top.push(ContentToken::String(s));
                    }
                } else {
                    break;
                }
            }
            b'<' => {
                if data.get(pos + 1) == Some(&b'<') {
                    skip_inline_dict(data, &mut pos);
                    if let Some(top) = stack.last_mut() {
                        top.push(ContentToken::Dict);
                    }
                } else if let Ok(s) = parse_hex_string(data, &mut pos) {
                    if let Some(top) = stack.last_mut() {
                        top.push(ContentToken::String(s));
                    }
                } else {
                    break;
                }
            }
            _ => {
                let start = pos;
                while pos < data.len() && !is_pdf_ws(data[pos]) && !is_pdf_delim(data[pos]) {
                    pos += 1;
                }
                let word = &data[start..pos];
                if word.is_empty() {
                    pos += 1;
                    continue;
                }
                if word == b"BI" {
                    skip_inline_image(data, &mut pos);
                    continue;
                }
                if let Ok(s) = std::str::from_utf8(word)
                    && let Ok(num) = s.parse::<f64>()
                {
                    if let Some(top) = stack.last_mut() {
                        top.push(ContentToken::Number(num));
                    }
                    continue;
                }
                if let Some(top) = stack.last_mut() {
                    top.push(ContentToken::Operator(word.to_vec()));
                }
            }
        }
    }
    while stack.len() > 1 {
        if let Some(arr) = stack.pop()
            && let Some(parent) = stack.last_mut()
        {
            parent.push(ContentToken::Array(arr));
        }
    }
    Ok(stack.pop().unwrap_or_default())
}

fn skip_inline_dict(data: &[u8], pos: &mut usize) {
    let mut depth = 0usize;
    while *pos < data.len() {
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return;
        }
        if data[*pos..].starts_with(b"<<") {
            depth += 1;
            *pos += 2;
        } else if data[*pos..].starts_with(b">>") {
            *pos += 2;
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return;
            }
        } else if data[*pos] == b'(' {
            if parse_literal_string(data, pos).is_err() {
                *pos = data.len();
                return;
            }
        } else if data[*pos] == b'<' {
            if parse_hex_string(data, pos).is_err() {
                *pos = data.len();
                return;
            }
        } else {
            *pos += 1;
        }
    }
}

fn skip_inline_image(data: &[u8], pos: &mut usize) {
    // Advance until "ID" operator followed by a single whitespace byte.
    while *pos < data.len() {
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return;
        }
        if data[*pos] == b'(' {
            if parse_literal_string(data, pos).is_err() {
                *pos = data.len();
                return;
            }
        } else if data[*pos] == b'<' {
            if data.get(*pos + 1) == Some(&b'<') {
                *pos += 2;
            } else if parse_hex_string(data, pos).is_err() {
                *pos = data.len();
                return;
            }
        } else if is_pdf_delim(data[*pos]) {
            *pos += 1;
        } else {
            let start = *pos;
            while *pos < data.len() && !is_pdf_ws(data[*pos]) && !is_pdf_delim(data[*pos]) {
                *pos += 1;
            }
            if &data[start..*pos] == b"ID" {
                if *pos < data.len() && is_pdf_ws(data[*pos]) {
                    *pos += 1;
                }
                break;
            }
        }
    }

    // Scan for "EI" bounded by PDF whitespace/EOF.
    while *pos + 2 <= data.len() {
        if &data[*pos..*pos + 2] == b"EI" {
            let before_ok = *pos == 0 || is_pdf_ws(data[*pos - 1]);
            let after_ok = data.get(*pos + 2).is_none_or(|b| is_pdf_ws(*b));
            if before_ok && after_ok {
                *pos += 2;
                return;
            }
        }
        *pos += 1;
    }
    *pos = data.len();
}

//! PDF content stream tokenizer and text extraction interpreter (`BT`/`ET`, `Tf`,
//! `Tj`, `TJ` kerning, `'`, `"`, `Td`/`TD`/`T*`/`Tm`, `q`/`Q`, and `Do` Form `XObjects`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::EscalateReason;
use crate::pdf::cmap::FontDecoder;
use crate::pdf::parser::{
    PdfDocument, PdfFail, PdfObj, is_pdf_delim, is_pdf_ws, parse_hex_string, parse_literal_string,
    parse_name, skip_ws_and_comments,
};

const TJ_SPACE_THRESHOLD: f64 = -120.0;
pub(crate) const MAX_XOBJECT_DEPTH: usize = 16;
const MAX_CONTENT_ARRAY_DEPTH: usize = 64;
const MAX_OPERANDS: usize = 4096;
const MAX_GS_DEPTH: usize = 64;
const MAX_ARRAY_ELEMENTS: usize = 65_536;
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
enum ContentOperand {
    Name(Vec<u8>),
    String(Vec<u8>),
    Number(f64),
    Array(Vec<ContentOperand>),
    Dict,
}

enum StreamToken<'a> {
    Operand(ContentOperand),
    Operator(&'a [u8]),
    ArrayStart,
    ArrayEnd,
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

/// Persistent page-level content stream interpreter preserving graphics state, operand stack,
/// open array stack, and `Do` invocation budget across `/Contents [s1 s2 ...]` stream segments.
pub(crate) struct ContentInterpreter {
    state: ContentExecState,
    operands: Vec<ContentOperand>,
    array_stack: Vec<Vec<ContentOperand>>,
    array_elem_count: usize,
    depth: usize,
    invocations_remaining: usize,
}

impl ContentInterpreter {
    pub(crate) fn new() -> Self {
        Self::with_depth_and_invocations(0, MAX_XOBJECT_INVOCATIONS_PER_PAGE)
    }

    fn with_depth_and_invocations(depth: usize, invocations_remaining: usize) -> Self {
        Self {
            state: ContentExecState::default(),
            operands: Vec::new(),
            array_stack: Vec::new(),
            array_elem_count: 0,
            depth,
            invocations_remaining,
        }
    }

    pub(crate) fn feed_stream(
        &mut self,
        stream_bytes: &[u8],
        resources: &PageResources,
        doc: &mut PdfDocument<'_, '_>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
        out: &mut String,
    ) -> Result<(), PdfFail> {
        ctx.check_cancelled()?;
        if self.depth > MAX_XOBJECT_DEPTH {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("Form XObject depth exceeded"),
            )));
        }

        let mut pos = 0usize;
        let mut token_count = 0usize;
        while let Some(token) = next_content_token(stream_bytes, &mut pos, ctx)? {
            if token_count % 1024 == 0 {
                ctx.check_cancelled()?;
            }
            token_count += 1;

            match token {
                StreamToken::ArrayStart => {
                    if self.array_stack.len() >= MAX_CONTENT_ARRAY_DEPTH {
                        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                            String::from("content array nesting depth exceeded"),
                        )));
                    }
                    if !self.array_stack.is_empty() {
                        self.array_elem_count += 1;
                        if self.array_elem_count > MAX_ARRAY_ELEMENTS {
                            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                                String::from("content array element limit exceeded"),
                            )));
                        }
                    }
                    self.array_stack.push(Vec::new());
                }
                StreamToken::ArrayEnd => {
                    if let Some(arr) = self.array_stack.pop() {
                        if let Some(parent) = self.array_stack.last_mut() {
                            parent.push(ContentOperand::Array(arr));
                        } else {
                            if self.operands.len() >= MAX_OPERANDS {
                                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                                    String::from("content stream operand stack limit exceeded"),
                                )));
                            }
                            self.operands.push(ContentOperand::Array(arr));
                        }
                    }
                }
                StreamToken::Operand(operand) => {
                    if let Some(arr) = self.array_stack.last_mut() {
                        self.array_elem_count += 1;
                        if self.array_elem_count > MAX_ARRAY_ELEMENTS {
                            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                                String::from("content array element limit exceeded"),
                            )));
                        }
                        arr.push(operand);
                    } else {
                        if self.operands.len() >= MAX_OPERANDS {
                            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                                String::from("content stream operand stack limit exceeded"),
                            )));
                        }
                        self.operands.push(operand);
                    }
                }
                StreamToken::Operator(op) => {
                    if self.array_stack.is_empty() {
                        execute_operator(
                            op,
                            &self.operands,
                            &mut self.state,
                            resources,
                            doc,
                            quota,
                            ctx,
                            self.depth,
                            &mut self.invocations_remaining,
                            out,
                        )?;
                        self.operands.clear();
                        self.array_elem_count = 0;
                    }
                }
            }
        }

        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_operator(
    op: &[u8],
    operands: &[ContentOperand],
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
        b"q" => {
            if state.gs_stack.len() >= MAX_GS_DEPTH {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("graphics state stack depth exceeded"),
                )));
            }
            state.gs_stack.push(state.gs.clone());
        }
        b"Q" => {
            if let Some(prev) = state.gs_stack.pop() {
                state.gs = prev;
            }
        }
        b"Tf" => {
            if operands.len() >= 2
                && let ContentOperand::Name(font_key) = &operands[operands.len() - 2]
            {
                state.gs.font = resources.fonts.get(font_key).map(Arc::clone);
            }
        }
        b"TL" => {
            if let Some(ContentOperand::Number(leading)) = operands.last() {
                state.gs.leading = *leading;
            }
        }
        b"BT" | b"Td" | b"TD" | b"T*" | b"Tm" => execute_text_positioning(op, operands, state, out),
        b"Tj" | b"'" | b"\"" => execute_show_string(op, operands, state, out),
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

fn execute_text_positioning(
    op: &[u8],
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    out: &mut String,
) {
    match op {
        b"BT" => {
            state.line_x = 0.0;
            state.line_y = 0.0;
            state.cur_x = 0.0;
            state.cur_y = 0.0;
        }
        b"Td" => {
            if operands.len() >= 2
                && let (ContentOperand::Number(tx), ContentOperand::Number(ty)) =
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
                && let (ContentOperand::Number(tx), ContentOperand::Number(ty)) =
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
                && let (ContentOperand::Number(e), ContentOperand::Number(f)) =
                    (&operands[operands.len() - 2], &operands[operands.len() - 1])
            {
                state.line_x = *e;
                state.line_y = *f;
                state.cur_x = *e;
                state.cur_y = *f;
            }
        }
        _ => {}
    }
}

fn execute_show_string(
    op: &[u8],
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    out: &mut String,
) {
    if op != b"Tj" {
        state.line_y -= state.gs.leading;
        state.cur_x = state.line_x;
        state.cur_y = state.line_y;
        push_newline_if_needed(out);
        if let Some(ContentOperand::String(raw)) = operands.last()
            && decode_with_font(state.gs.font.as_deref(), raw, out)
        {
            state.last_emitted_pos = Some((state.cur_x, state.cur_y));
        }
    } else if let Some(ContentOperand::String(raw)) = operands.last() {
        apply_position_separator(out, state.last_emitted_pos, state.cur_x, state.cur_y);
        if decode_with_font(state.gs.font.as_deref(), raw, out) {
            state.last_emitted_pos = Some((state.cur_x, state.cur_y));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_do_xobject(
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    resources: &PageResources,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    depth: usize,
    invocations_remaining: &mut usize,
    out: &mut String,
) -> Result<(), PdfFail> {
    if let Some(ContentOperand::Name(xobj_key)) = operands.last()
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
        let mut nested =
            ContentInterpreter::with_depth_and_invocations(depth + 1, *invocations_remaining);
        nested.feed_stream(&form_bytes, form_res, doc, quota, ctx, out)?;
        *invocations_remaining = nested.invocations_remaining;
        state.last_emitted_pos = None;
    }
    Ok(())
}

fn execute_tj_array(operands: &[ContentOperand], state: &mut ContentExecState, out: &mut String) {
    let Some(ContentOperand::Array(items)) = operands.last() else {
        return;
    };
    apply_position_separator(out, state.last_emitted_pos, state.cur_x, state.cur_y);
    let mut emitted_any = false;
    for item in items {
        match item {
            ContentOperand::String(raw) => {
                if decode_with_font(state.gs.font.as_deref(), raw, out) {
                    emitted_any = true;
                }
            }
            ContentOperand::Number(adj) if *adj <= TJ_SPACE_THRESHOLD => {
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

fn next_content_token<'a>(
    data: &'a [u8],
    pos: &mut usize,
    ctx: &ExtractContext<'_>,
) -> Result<Option<StreamToken<'a>>, PdfFail> {
    let mut steps = 0usize;
    loop {
        if steps % 1024 == 0 {
            ctx.check_cancelled()?;
        }
        steps += 1;
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return Ok(None);
        }
        match data[*pos] {
            b'[' => {
                *pos += 1;
                return Ok(Some(StreamToken::ArrayStart));
            }
            b']' => {
                *pos += 1;
                return Ok(Some(StreamToken::ArrayEnd));
            }
            b'>' | b'{' | b'}' => {
                *pos += 1;
            }
            b'/' => {
                if let Ok(name) = parse_name(data, pos) {
                    return Ok(Some(StreamToken::Operand(ContentOperand::Name(name))));
                }
                *pos += 1;
            }
            b'(' => {
                if let Ok(s) = parse_literal_string(data, pos) {
                    return Ok(Some(StreamToken::Operand(ContentOperand::String(s))));
                }
                return Ok(None);
            }
            b'<' => {
                if data.get(*pos + 1) == Some(&b'<') {
                    skip_inline_dict(data, pos, ctx)?;
                    return Ok(Some(StreamToken::Operand(ContentOperand::Dict)));
                } else if let Ok(s) = parse_hex_string(data, pos) {
                    return Ok(Some(StreamToken::Operand(ContentOperand::String(s))));
                }
                return Ok(None);
            }
            _ => {
                let start = *pos;
                while *pos < data.len() && !is_pdf_ws(data[*pos]) && !is_pdf_delim(data[*pos]) {
                    *pos += 1;
                }
                let word = &data[start..*pos];
                if word.is_empty() {
                    *pos += 1;
                    continue;
                }
                if word == b"BI" {
                    skip_inline_image(data, pos, ctx)?;
                    continue;
                }
                if let Ok(s) = std::str::from_utf8(word)
                    && let Ok(num) = s.parse::<f64>()
                {
                    return Ok(Some(StreamToken::Operand(ContentOperand::Number(num))));
                }
                return Ok(Some(StreamToken::Operator(word)));
            }
        }
    }
}

fn skip_inline_dict(data: &[u8], pos: &mut usize, ctx: &ExtractContext<'_>) -> Result<(), PdfFail> {
    let mut depth = 0usize;
    let mut steps = 0usize;
    while *pos < data.len() {
        if steps % 1024 == 0 {
            ctx.check_cancelled()?;
        }
        steps += 1;
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return Ok(());
        }
        if data[*pos..].starts_with(b"<<") {
            depth += 1;
            *pos += 2;
        } else if data[*pos..].starts_with(b">>") {
            *pos += 2;
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok(());
            }
        } else if data[*pos] == b'(' {
            if parse_literal_string(data, pos).is_err() {
                *pos = data.len();
                return Ok(());
            }
        } else if data[*pos] == b'<' {
            if parse_hex_string(data, pos).is_err() {
                *pos = data.len();
                return Ok(());
            }
        } else {
            *pos += 1;
        }
    }
    Ok(())
}

fn skip_inline_image(
    data: &[u8],
    pos: &mut usize,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    // Advance until "ID" operator followed by a single whitespace byte.
    let mut steps = 0usize;
    while *pos < data.len() {
        if steps % 1024 == 0 {
            ctx.check_cancelled()?;
        }
        steps += 1;
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return Ok(());
        }
        if data[*pos] == b'(' {
            if parse_literal_string(data, pos).is_err() {
                *pos = data.len();
                return Ok(());
            }
        } else if data[*pos] == b'<' {
            if data.get(*pos + 1) == Some(&b'<') {
                *pos += 2;
            } else if parse_hex_string(data, pos).is_err() {
                *pos = data.len();
                return Ok(());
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
        if steps % 4096 == 0 {
            ctx.check_cancelled()?;
        }
        steps += 1;
        if &data[*pos..*pos + 2] == b"EI" {
            let before_ok = *pos == 0 || is_pdf_ws(data[*pos - 1]);
            let after_ok = data.get(*pos + 2).is_none_or(|b| is_pdf_ws(*b));
            if before_ok && after_ok {
                *pos += 2;
                return Ok(());
            }
        }
        *pos += 1;
    }
    *pos = data.len();
    Ok(())
}

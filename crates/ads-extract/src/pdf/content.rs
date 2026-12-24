//! PDF content stream tokenizer and text extraction interpreter (`BT`/`ET`, `Tf`,
//! `Tj`, `TJ` kerning, `'`, `"`, `Td`/`TD`/`T*`/`Tm`, `q`/`Q`, and `Do` Form `XObjects`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::EscalateReason;
use crate::pdf::cmap::{FontDecoder, FontMeasure};
use crate::pdf::parser::{
    PdfDocument, PdfFail, PdfObj, is_pdf_delim, is_pdf_ws, parse_hex_string, parse_literal_string,
    parse_name, skip_ws_and_comments,
};

const DEFAULT_FALLBACK_SPACE_WIDTH: f64 = 278.0;
const TM_SKEW_EPSILON: f64 = 1e-3;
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

/// Validated fonts, Form `XObjects`, and Image `XObject` names available within a page
/// or Form `XObject` scope.
#[derive(Debug, Clone, Default)]
pub(crate) struct PageResources {
    pub(crate) fonts: HashMap<Vec<u8>, Arc<FontDecoder>>,
    pub(crate) forms: HashMap<Vec<u8>, Arc<FormXObject>>,
    pub(crate) image_xobjects: HashSet<Vec<u8>>,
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
    InlineImage,
}

#[derive(Debug, Clone, Copy)]
struct Matrix2D {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    f: f64,
}

impl Matrix2D {
    const IDENTITY: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };

    /// ISO 32000-1 2D affine matrix multiplication: `self × rhs`.
    fn mul(self, rhs: Self) -> Self {
        Self {
            a: self.a * rhs.a + self.b * rhs.c,
            b: self.a * rhs.b + self.b * rhs.d,
            c: self.c * rhs.a + self.d * rhs.c,
            d: self.c * rhs.b + self.d * rhs.d,
            e: self.e * rhs.a + self.f * rhs.c + rhs.e,
            f: self.e * rhs.b + self.f * rhs.d + rhs.f,
        }
    }

    fn is_skewed_or_rotated(self) -> bool {
        !self.a.is_finite()
            || !self.b.is_finite()
            || !self.c.is_finite()
            || !self.d.is_finite()
            || self.b.abs() > TM_SKEW_EPSILON * self.a.hypot(self.b)
            || self.c.abs() > TM_SKEW_EPSILON * self.c.hypot(self.d)
    }
}

#[derive(Debug, Clone)]
struct GraphicsState {
    ctm: Matrix2D,
    font: Option<Arc<FontDecoder>>,
    font_size: f64,
    horiz_scale: f64,
    char_space: f64,
    word_space: f64,
    leading: f64,
}

impl Default for GraphicsState {
    fn default() -> Self {
        Self {
            ctm: Matrix2D::IDENTITY,
            font: None,
            font_size: 0.0,
            horiz_scale: 100.0,
            char_space: 0.0,
            word_space: 0.0,
            leading: 0.0,
        }
    }
}

/// Extracts UTF-8 text from a decompressed PDF content stream and recursively resolves
/// `/Subtype /Form` `XObjects` referenced by `Do`.
struct ContentExecState {
    gs_stack: Vec<GraphicsState>,
    gs: GraphicsState,
    tm: Matrix2D,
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
            tm: Matrix2D::IDENTITY,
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
    scratch: String,
    depth: usize,
    invocations_remaining: usize,
    pub(crate) saw_drawn_image: bool,
    pub(crate) saw_non_ws_text: bool,
}

impl ContentInterpreter {
    pub(crate) fn new() -> Self {
        Self::with_depth_invocations_and_ctm(
            0,
            MAX_XOBJECT_INVOCATIONS_PER_PAGE,
            Matrix2D::IDENTITY,
        )
    }

    fn with_depth_invocations_and_ctm(
        depth: usize,
        invocations_remaining: usize,
        initial_ctm: Matrix2D,
    ) -> Self {
        let mut state = ContentExecState::default();
        state.gs.ctm = initial_ctm;
        Self {
            state,
            operands: Vec::new(),
            array_stack: Vec::new(),
            array_elem_count: 0,
            scratch: String::new(),
            depth,
            invocations_remaining,
            saw_drawn_image: false,
            saw_non_ws_text: false,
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
        self.feed_stream_inner(stream_bytes, resources, doc, quota, ctx, Some(out), false)
    }

    pub(crate) fn preflight_stream(
        &mut self,
        stream_bytes: &[u8],
        resources: &PageResources,
        doc: &mut PdfDocument<'_, '_>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
        check_non_ws_text: bool,
    ) -> Result<(), PdfFail> {
        self.feed_stream_inner(
            stream_bytes,
            resources,
            doc,
            quota,
            ctx,
            None,
            check_non_ws_text,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn feed_stream_inner(
        &mut self,
        stream_bytes: &[u8],
        resources: &PageResources,
        doc: &mut PdfDocument<'_, '_>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
        mut out: Option<&mut String>,
        check_non_ws_text: bool,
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
                StreamToken::InlineImage => {
                    self.saw_drawn_image = true;
                    if self.array_stack.is_empty() {
                        self.operands.clear();
                        self.array_elem_count = 0;
                    }
                }
                StreamToken::Operator(op) => {
                    if self.array_stack.is_empty() {
                        execute_operator(
                            op,
                            &self.operands,
                            &mut self.state,
                            &mut self.scratch,
                            resources,
                            doc,
                            quota,
                            ctx,
                            self.depth,
                            &mut self.invocations_remaining,
                            &mut self.saw_drawn_image,
                            &mut self.saw_non_ws_text,
                            check_non_ws_text,
                            out.as_deref_mut(),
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn execute_operator(
    op: &[u8],
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    scratch: &mut String,
    resources: &PageResources,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    depth: usize,
    invocations_remaining: &mut usize,
    saw_drawn_image: &mut bool,
    saw_non_ws_text: &mut bool,
    check_non_ws_text: bool,
    out: Option<&mut String>,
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
        b"cm" => {
            if operands.len() >= 6
                && let (
                    ContentOperand::Number(a),
                    ContentOperand::Number(b),
                    ContentOperand::Number(c),
                    ContentOperand::Number(d),
                    ContentOperand::Number(e),
                    ContentOperand::Number(f),
                ) = (
                    &operands[operands.len() - 6],
                    &operands[operands.len() - 5],
                    &operands[operands.len() - 4],
                    &operands[operands.len() - 3],
                    &operands[operands.len() - 2],
                    &operands[operands.len() - 1],
                )
            {
                let m = Matrix2D {
                    a: *a,
                    b: *b,
                    c: *c,
                    d: *d,
                    e: *e,
                    f: *f,
                };
                state.gs.ctm = m.mul(state.gs.ctm);
            }
        }
        b"Tf" => {
            if operands.len() >= 2
                && let ContentOperand::Name(font_key) = &operands[operands.len() - 2]
            {
                state.gs.font = resources.fonts.get(font_key).map(Arc::clone);
                if let ContentOperand::Number(size) = &operands[operands.len() - 1] {
                    state.gs.font_size = *size;
                }
            }
        }
        b"Tz" => {
            if let Some(ContentOperand::Number(scale)) = operands.last() {
                state.gs.horiz_scale = *scale;
            }
        }
        b"Tc" => {
            if let Some(ContentOperand::Number(cs)) = operands.last() {
                state.gs.char_space = *cs;
            }
        }
        b"Tw" => {
            if let Some(ContentOperand::Number(ws)) = operands.last() {
                state.gs.word_space = *ws;
            }
        }
        b"TL" => {
            if let Some(ContentOperand::Number(leading)) = operands.last() {
                state.gs.leading = *leading;
            }
        }
        b"BT" | b"Td" | b"TD" | b"T*" | b"Tm" => {
            execute_text_positioning(op, operands, state, out)?;
        }
        b"Tj" | b"'" | b"\"" => {
            check_effective_text_matrix(state)?;
            execute_show_string(
                op,
                operands,
                state,
                scratch,
                out,
                saw_non_ws_text,
                check_non_ws_text,
            );
        }
        b"TJ" => {
            check_effective_text_matrix(state)?;
            execute_tj_array(
                operands,
                state,
                scratch,
                out,
                saw_non_ws_text,
                check_non_ws_text,
            );
        }
        b"Do" => execute_do_xobject(
            operands,
            state,
            resources,
            doc,
            quota,
            ctx,
            depth,
            invocations_remaining,
            saw_drawn_image,
            saw_non_ws_text,
            check_non_ws_text,
            out,
        )?,
        _ => {}
    }
    Ok(())
}

fn check_effective_text_matrix(state: &ContentExecState) -> Result<(), PdfFail> {
    let eff = state.tm.mul(state.gs.ctm);
    if eff.is_skewed_or_rotated() {
        return Err(PdfFail::Escalate(EscalateReason::ComplexLayout(
            String::from("rotated or skewed text matrix (Tm * CTM)"),
        )));
    }
    Ok(())
}

fn execute_text_positioning(
    op: &[u8],
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    out: Option<&mut String>,
) -> Result<(), PdfFail> {
    match op {
        b"BT" => {
            state.tm = Matrix2D::IDENTITY;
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
                state.line_x += *tx * state.tm.a;
                state.line_y += *ty * state.tm.d;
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
                state.line_x += *tx * state.tm.a;
                state.line_y += *ty * state.tm.d;
                state.cur_x = state.line_x;
                state.cur_y = state.line_y;
            }
        }
        b"T*" => {
            state.line_y -= state.gs.leading * state.tm.d;
            state.cur_x = state.line_x;
            state.cur_y = state.line_y;
            if let Some(out) = out {
                push_newline_if_needed(out);
            }
        }
        b"Tm" => {
            if operands.len() >= 6
                && let (
                    ContentOperand::Number(a),
                    ContentOperand::Number(b),
                    ContentOperand::Number(c),
                    ContentOperand::Number(d),
                    ContentOperand::Number(e),
                    ContentOperand::Number(f),
                ) = (
                    &operands[operands.len() - 6],
                    &operands[operands.len() - 5],
                    &operands[operands.len() - 4],
                    &operands[operands.len() - 3],
                    &operands[operands.len() - 2],
                    &operands[operands.len() - 1],
                )
            {
                let m = Matrix2D {
                    a: *a,
                    b: *b,
                    c: *c,
                    d: *d,
                    e: *e,
                    f: *f,
                };
                if m.is_skewed_or_rotated() {
                    return Err(PdfFail::Escalate(EscalateReason::ComplexLayout(
                        String::from("rotated or skewed text matrix (Tm)"),
                    )));
                }
                state.tm = m;
                state.line_x = *e;
                state.line_y = *f;
                state.cur_x = *e;
                state.cur_y = *f;
            }
        }
        _ => {}
    }
    Ok(())
}

fn execute_show_string(
    op: &[u8],
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    scratch: &mut String,
    mut out: Option<&mut String>,
    saw_non_ws_text: &mut bool,
    check_non_ws_text: bool,
) {
    if op == b"\""
        && operands.len() >= 3
        && let (ContentOperand::Number(aw), ContentOperand::Number(ac)) =
            (&operands[operands.len() - 3], &operands[operands.len() - 2])
    {
        state.gs.word_space = *aw;
        state.gs.char_space = *ac;
    }

    if op != b"Tj" {
        state.line_y -= state.gs.leading * state.tm.d;
        state.cur_x = state.line_x;
        state.cur_y = state.line_y;
        if let Some(out_ref) = out.as_deref_mut() {
            push_newline_if_needed(out_ref);
        }
        if out.is_none() && (!check_non_ws_text || *saw_non_ws_text) {
            return;
        }
        if let Some(ContentOperand::String(raw)) = operands.last() {
            scratch.clear();
            if let Some(measure) = decode_with_font(state.gs.font.as_deref(), raw, scratch) {
                let emitted = !scratch.is_empty();
                if emitted {
                    if !*saw_non_ws_text && scratch.chars().any(|c| !c.is_whitespace()) {
                        *saw_non_ws_text = true;
                    }
                    if let Some(out_ref) = out.as_deref_mut() {
                        out_ref.push_str(scratch);
                    }
                }
                state.cur_x += compute_advance_user(&state.gs, state.tm.a, measure);
                if emitted {
                    state.last_emitted_pos = Some((state.cur_x, state.cur_y));
                }
            }
        }
    } else if let Some(ContentOperand::String(raw)) = operands.last() {
        if out.is_none() && (!check_non_ws_text || *saw_non_ws_text) {
            return;
        }
        scratch.clear();
        if let Some(measure) = decode_with_font(state.gs.font.as_deref(), raw, scratch) {
            let emitted = !scratch.is_empty();
            if emitted {
                if !*saw_non_ws_text && scratch.chars().any(|c| !c.is_whitespace()) {
                    *saw_non_ws_text = true;
                }
                if let Some(out_ref) = out {
                    apply_position_separator(out_ref, state, scratch);
                    out_ref.push_str(scratch);
                }
            }
            state.cur_x += compute_advance_user(&state.gs, state.tm.a, measure);
            if emitted {
                state.last_emitted_pos = Some((state.cur_x, state.cur_y));
            }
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
    saw_drawn_image: &mut bool,
    saw_non_ws_text: &mut bool,
    check_non_ws_text: bool,
    mut out: Option<&mut String>,
) -> Result<(), PdfFail> {
    if let Some(ContentOperand::Name(xobj_key)) = operands.last() {
        if resources.image_xobjects.contains(xobj_key) {
            *saw_drawn_image = true;
        } else if let Some(form) = resources.forms.get(xobj_key).cloned() {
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

            if let Some(out_ref) = out.as_deref_mut() {
                push_newline_if_needed(out_ref);
            }
            let form_bytes = doc.decode_stream_bytes(&form.dict, form.data_offset, quota, ctx)?;
            let form_matrix = parse_form_matrix(&form.dict, doc, quota, ctx)?;
            let nested_ctm = form_matrix.mul(state.gs.ctm);
            let form_res = form.resources.as_ref().unwrap_or(resources);
            let mut nested = ContentInterpreter::with_depth_invocations_and_ctm(
                depth + 1,
                *invocations_remaining,
                nested_ctm,
            );
            nested.feed_stream_inner(
                &form_bytes,
                form_res,
                doc,
                quota,
                ctx,
                out,
                check_non_ws_text && !*saw_non_ws_text,
            )?;
            *invocations_remaining = nested.invocations_remaining;
            *saw_drawn_image |= nested.saw_drawn_image;
            *saw_non_ws_text |= nested.saw_non_ws_text;
            state.last_emitted_pos = None;
        }
    }
    Ok(())
}

fn parse_form_matrix(
    dict: &BTreeMap<Vec<u8>, PdfObj>,
    doc: &mut PdfDocument<'_, '_>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Matrix2D, PdfFail> {
    let Some(raw_obj) = dict.get(b"Matrix".as_slice()) else {
        return Ok(Matrix2D::IDENTITY);
    };
    let resolved = doc.resolve(raw_obj, quota, ctx)?;
    let Some(arr) = resolved.as_array() else {
        return Ok(Matrix2D::IDENTITY);
    };
    if arr.len() < 6 {
        return Ok(Matrix2D::IDENTITY);
    }
    let mut vals = [0.0f64; 6];
    for (dst, elem) in vals.iter_mut().zip(arr.iter().take(6)) {
        let elem_resolved = doc.resolve(elem, quota, ctx)?;
        let Some(num) = elem_resolved.as_number() else {
            return Ok(Matrix2D::IDENTITY);
        };
        *dst = num;
    }
    Ok(Matrix2D {
        a: vals[0],
        b: vals[1],
        c: vals[2],
        d: vals[3],
        e: vals[4],
        f: vals[5],
    })
}

fn execute_tj_array(
    operands: &[ContentOperand],
    state: &mut ContentExecState,
    scratch: &mut String,
    mut out: Option<&mut String>,
    saw_non_ws_text: &mut bool,
    check_non_ws_text: bool,
) {
    if out.is_none() && (!check_non_ws_text || *saw_non_ws_text) {
        return;
    }
    let Some(ContentOperand::Array(items)) = operands.last() else {
        return;
    };
    let th = state.gs.horiz_scale / 100.0;
    for item in items {
        match item {
            ContentOperand::String(raw) => {
                if out.is_none() && (!check_non_ws_text || *saw_non_ws_text) {
                    break;
                }
                scratch.clear();
                if let Some(measure) = decode_with_font(state.gs.font.as_deref(), raw, scratch) {
                    let emitted = !scratch.is_empty();
                    if emitted {
                        if !*saw_non_ws_text && scratch.chars().any(|c| !c.is_whitespace()) {
                            *saw_non_ws_text = true;
                        }
                        if let Some(out_ref) = out.as_deref_mut() {
                            apply_position_separator(out_ref, state, scratch);
                            out_ref.push_str(scratch);
                        }
                    }
                    state.cur_x += compute_advance_user(&state.gs, state.tm.a, measure);
                    if emitted {
                        state.last_emitted_pos = Some((state.cur_x, state.cur_y));
                    }
                }
            }
            ContentOperand::Number(adj) => {
                state.cur_x += -(*adj / 1000.0) * state.gs.font_size * th * state.tm.a;
            }
            _ => {}
        }
    }
}

fn decode_with_font(
    font: Option<&FontDecoder>,
    raw: &[u8],
    out: &mut String,
) -> Option<FontMeasure> {
    let decoder = font?;
    Some(decoder.decode_and_measure(raw, out))
}

fn compute_advance_user(gs: &GraphicsState, tm_a: f64, measure: FontMeasure) -> f64 {
    let th = gs.horiz_scale / 100.0;
    #[allow(clippy::cast_precision_loss)]
    let dx_text = ((measure.width_1000 / 1000.0) * gs.font_size
        + (measure.char_count as f64) * gs.char_space
        + (measure.space_count as f64) * gs.word_space)
        * th;
    dx_text * tm_a
}

fn apply_position_separator(out: &mut String, state: &ContentExecState, incoming: &str) {
    let Some((prev_x, prev_y)) = state.last_emitted_pos else {
        return;
    };
    let eff_y_size = (state.gs.font_size * state.tm.d).abs();
    let y_threshold = if eff_y_size > 1e-6 {
        (eff_y_size * 0.3).min(0.5)
    } else {
        0.5
    };
    if (state.cur_y - prev_y).abs() > y_threshold {
        push_newline_if_needed(out);
        return;
    }

    let eff_scale = (state.gs.font_size * (state.gs.horiz_scale / 100.0) * state.tm.a).abs();
    let space_w_1000 = state
        .gs
        .font
        .as_deref()
        .map_or(DEFAULT_FALLBACK_SPACE_WIDTH, FontDecoder::space_width);
    let space_user = if eff_scale > 1e-6 {
        (space_w_1000 / 1000.0) * eff_scale
    } else {
        1.0
    };
    let space_threshold = (space_user * 0.45).max(1e-3);
    let dx = state.cur_x - prev_x;
    if (dx > space_threshold || dx < -space_user) && !incoming.starts_with(char::is_whitespace) {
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
                    return Ok(Some(StreamToken::InlineImage));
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

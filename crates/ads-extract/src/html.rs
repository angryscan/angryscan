//! Zero-DOM streaming `HTML` extractor (`html5gum`) extracting tables, forms, and visible text.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::rc::Rc;

use ads_sink::StructuralUnit;
use ads_types::LocatorSegment;
use html5gum::{DefaultEmitter, HtmlString, IoReader, Spanned, Token, Tokenizer};

use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, fast_scan_byte_cap};
use crate::structured::{
    MAX_INLINE_SCALAR_BYTES, MAX_RECORD_BATCH_BYTES, MAX_RECORD_BATCH_FIELDS, ProgressTracker,
    TranscodingStreamRead, TranscodingStreamShared, decode_probe_text, ext_matches,
    flush_record_batch, is_non_structured_text_and_code_ext, mime_matches, probe_has_more,
    push_record_field, read_initial_head_and_encoding,
};
use crate::text::{DetectedSample, TextEncoding, detect_text_encoding};

const HTML_EXTENSIONS: &[&str] = &["html", "htm", "xhtml"];
const HTML_MIMES: &[&str] = &["text/html", "application/xhtml+xml"];
const XML_ONLY_EXTENSIONS: &[&str] = &["xml", "xsd", "wsdl", "svg"];
const NON_HTML_MIMES: &[&str] = &[
    "image/svg+xml",
    "application/wsdl+xml",
    "text/plain",
    "text/markdown",
];

const HTML_TEXT_CHUNK_BYTES: usize = 64 * 1024;
const MAX_HTML_TABLE_DEPTH: usize = 32;
const MAX_HTML_TABLE_HEADERS: usize = 1024;
const MAX_HTML_HEADER_BYTES: usize = 128 * 1024;
const PROGRESS_ROW_INTERVAL: u64 = 256;

/// Pure-Rust zero-DOM streaming `HTML` extractor (`builtin.html`).
#[derive(Debug, Default, Clone, Copy)]
pub struct HtmlExtractor;

impl HtmlExtractor {
    /// Creates a new [`HtmlExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for HtmlExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.html", "html", ExtractorTier::BuiltinStandard)
            .with_priority(25)
            .with_fast_scan(true)
            .with_structured_records(true)
            .with_extensions(HTML_EXTENSIONS.iter().copied())
            .with_mime_types(HTML_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-")
            || info.head.starts_with(b"PK\x03\x04")
            || info.head.starts_with(b"PK\x05\x06")
            || info.head.starts_with(b"PK\x07\x08")
        {
            return ProbeMatch::None;
        }

        let ext = info.effective_extension();
        if is_non_structured_text_and_code_ext(ext)
            || ext_matches(ext, XML_ONLY_EXTENSIONS)
            || mime_matches(info.mime_hint, NON_HTML_MIMES)
        {
            return ProbeMatch::None;
        }

        let ext_is_html = ext_matches(ext, HTML_EXTENSIONS);
        let mime_is_html = mime_matches(info.mime_hint, HTML_MIMES);

        let has_more = probe_has_more(info.head.len(), info.total_len);
        let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(info.head, has_more)
        else {
            return ProbeMatch::None;
        };

        let body = &info.head[bom_len..];
        let decoded_cow = decode_probe_text(body, encoding, has_more);

        if let Some(text) = decoded_cow.as_deref()
            && has_html_magic(text)
        {
            return ProbeMatch::Magic;
        }

        if ext_is_html || mime_is_html {
            return ProbeMatch::ExtensionOnly;
        }

        ProbeMatch::None
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        ctx.check_cancelled()?;

        let byte_cap = fast_scan_byte_cap(ctx.read_plan)?;
        let allow_truncated = byte_cap.is_some();

        let (initial_head, encoding, bom_len) = read_initial_head_and_encoding(input, ctx)?;
        emitter.mark_committed()?;

        if initial_head.is_empty() {
            return Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(encoding.name().to_string()),
                detected_format: None,
            });
        }

        let shared = TranscodingStreamShared::new(bom_len);
        let utf8_reader = TranscodingStreamRead::new(
            input,
            ctx,
            encoding,
            initial_head,
            bom_len,
            byte_cap,
            Rc::clone(&shared),
        );

        let mut html_emitter = DefaultEmitter::<usize>::new_with_span();
        html_emitter.naively_switch_states(true);
        let tokenizer = Tokenizer::new_with_emitter(IoReader::new(utf8_reader), html_emitter);

        let raw_utf8_offset =
            (encoding == TextEncoding::Utf8).then_some(u64::try_from(bom_len).unwrap_or(0));
        let mut extractor_state = HtmlExtractState::new(emitter, raw_utf8_offset);
        let mut progress = ProgressTracker::new();

        for token_res in tokenizer {
            ctx.check_cancelled()?;
            if let Some(err) = shared.borrow_mut().error.take() {
                return Err(err);
            }

            let bytes_read = shared.borrow().bytes_read;
            progress.maybe_emit(bytes_read, None, extractor_state.emitter)?;

            match token_res {
                Ok(token) => {
                    extractor_state.handle_token(token)?;
                }
                Err(io_err) => {
                    if let Some(saved) = shared.borrow_mut().error.take() {
                        return Err(saved);
                    }
                    if ctx.is_cancelled() {
                        return Err(ExtractError::Cancelled);
                    }
                    if allow_truncated && shared.borrow().hit_byte_cap {
                        break;
                    }
                    return Err(ExtractError::from(io_err));
                }
            }
        }

        if let Some(err) = shared.borrow_mut().error.take() {
            return Err(err);
        }
        extractor_state.finish()?;
        let final_bytes = shared.borrow().bytes_read;
        let estimated = allow_truncated && shared.borrow().hit_byte_cap;
        progress.flush(
            final_bytes,
            (extractor_state.total_table_rows > 0).then_some((
                StructuralUnit::Rows,
                extractor_state.total_table_rows,
                None,
            )),
            extractor_state.emitter,
        )?;

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(encoding.name().to_string()),
            detected_format: None,
        })
    }
}

fn has_html_magic(text: &str) -> bool {
    let mut rest = text.trim_start();
    while let Some(after_comment) = rest.strip_prefix("<!--") {
        let Some(end_idx) = after_comment.find("-->") else {
            return false;
        };
        rest = after_comment[end_idx + 3..].trim_start();
    }
    if let Some(after_pi) = rest.strip_prefix("<?xml")
        && let Some(pi_end) = after_pi.find("?>")
    {
        rest = after_pi[pi_end + 2..].trim_start();
    }
    starts_with_ci_html_tag(rest, "<!doctype html")
        || starts_with_ci_html_tag(rest, "<html")
        || starts_with_ci_html_tag(rest, "<head")
        || starts_with_ci_html_tag(rest, "<body")
        || starts_with_ci_html_tag(rest, "<table")
}

fn starts_with_ci_html_tag(haystack: &str, prefix_lower: &str) -> bool {
    let plen = prefix_lower.len();
    if haystack.len() < plen {
        return false;
    }
    if !haystack.as_bytes()[..plen].eq_ignore_ascii_case(prefix_lower.as_bytes()) {
        return false;
    }
    match haystack.as_bytes().get(plen) {
        None => true,
        Some(&b) => b.is_ascii_whitespace() || matches!(b, b'>' | b'/'),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipRegion {
    Script,
    Style,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CellKind {
    Header,
    Data,
}

struct HtmlTableState {
    table_id: u32,
    headers: Vec<String>,
    header_bytes: usize,
    pending_first_td_row: Option<(Vec<String>, u64, u64)>,
    in_thead: bool,
    in_row: bool,
    row_start: u64,
    row_cells: Vec<(CellKind, String)>,
    row_cell_bytes: usize,
    row_col_offset: usize,
    row_streamed_partial: bool,
    active_cell: Option<CellKind>,
    cell_text: String,
    data_row_idx: u32,
}

impl HtmlTableState {
    fn new(table_id: u32) -> Self {
        Self {
            table_id,
            headers: Vec::new(),
            header_bytes: 0,
            pending_first_td_row: None,
            in_thead: false,
            in_row: false,
            row_start: 0,
            row_cells: Vec::new(),
            row_cell_bytes: 0,
            row_col_offset: 0,
            row_streamed_partial: false,
            active_cell: None,
            cell_text: String::new(),
            data_row_idx: 0,
        }
    }

    fn set_headers(&mut self, cells: impl IntoIterator<Item = String>) {
        self.headers.clear();
        self.header_bytes = 0;
        for h in cells {
            if self.headers.len() >= MAX_HTML_TABLE_HEADERS
                || self.header_bytes.saturating_add(h.len()) > MAX_HTML_HEADER_BYTES
            {
                break;
            }
            self.header_bytes = self.header_bytes.saturating_add(h.len());
            self.headers.push(h);
        }
    }
}

struct HtmlExtractState<'a, 'b> {
    emitter: &'a mut AttemptEmitter<'b>,
    raw_utf8_offset: Option<u64>,
    skip_region: Option<SkipRegion>,
    in_textarea: bool,
    textarea_name: String,
    textarea_start: u64,
    textarea_end: u64,
    textarea_buf: String,
    in_form: bool,
    form_fields: Vec<OwnedRecordField>,
    form_batch_bytes: usize,
    total_buffered_bytes: usize,
    next_table_id: u32,
    tables: Vec<HtmlTableState>,
    total_table_rows: u64,
    visible_text: String,
    visible_start: Option<u64>,
    visible_end: u64,
}

impl<'a, 'b> HtmlExtractState<'a, 'b> {
    fn new(emitter: &'a mut AttemptEmitter<'b>, raw_utf8_offset: Option<u64>) -> Self {
        Self {
            emitter,
            raw_utf8_offset,
            skip_region: None,
            in_textarea: false,
            textarea_name: String::new(),
            textarea_start: 0,
            textarea_end: 0,
            textarea_buf: String::new(),
            in_form: false,
            form_fields: Vec::new(),
            form_batch_bytes: 0,
            total_buffered_bytes: 0,
            next_table_id: 0,
            tables: Vec::new(),
            total_table_rows: 0,
            visible_text: String::new(),
            visible_start: None,
            visible_end: 0,
        }
    }

    fn span_range(&self, start: usize, end: usize) -> Option<(u64, u64)> {
        let base = self.raw_utf8_offset?;
        let s = base.saturating_add(u64::try_from(start).unwrap_or(0));
        let e = base.saturating_add(u64::try_from(end).unwrap_or(0)).max(s);
        Some((s, e))
    }

    fn file_range_locators(&self, start: u64, end: u64) -> Vec<LocatorSegment> {
        if self.raw_utf8_offset.is_some() {
            vec![LocatorSegment::FileByteRange { start, end }]
        } else {
            Vec::new()
        }
    }

    fn handle_token(&mut self, token: Token<usize>) -> Result<(), ExtractError> {
        match token {
            Token::StartTag(tag) => self.handle_start_tag(&tag),
            Token::EndTag(tag) => self.handle_end_tag(&tag),
            Token::String(s) => self.handle_text_token(&s),
            Token::Comment(_)
            | Token::Doctype(_)
            | Token::ProcessingInstruction(_)
            | Token::Error(_) => Ok(()),
        }
    }

    fn handle_start_tag(&mut self, tag: &html5gum::StartTag<usize>) -> Result<(), ExtractError> {
        if self.skip_region.is_some() {
            return Ok(());
        }
        let (start, end) = self
            .span_range(tag.span.start, tag.span.end)
            .unwrap_or((0, 0));
        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();

        match name.as_str() {
            "script" => self.skip_region = Some(SkipRegion::Script),
            "style" => self.skip_region = Some(SkipRegion::Style),
            "form" => {
                if self.in_form {
                    self.flush_form()?;
                }
                self.in_form = true;
            }
            "input" => self.handle_input_tag(&tag.attributes, start, end)?,
            "textarea" => {
                self.in_textarea = true;
                self.textarea_name = attr_name_or_id(&tag.attributes, "textarea");
                self.textarea_start = start;
                self.textarea_end = end;
                self.textarea_buf.clear();
            }
            "table" => {
                self.flush_visible_text()?;
                if self.tables.len() < MAX_HTML_TABLE_DEPTH {
                    let id = self.next_table_id;
                    self.next_table_id = self.next_table_id.saturating_add(1);
                    self.tables.push(HtmlTableState::new(id));
                }
            }
            "thead" => {
                if let Some(table) = self.tables.last_mut() {
                    table.in_thead = true;
                }
            }
            "tbody" | "tfoot" => {
                if let Some(table) = self.tables.last_mut() {
                    table.in_thead = false;
                }
            }
            "tr" => self.begin_table_row(start)?,
            "th" => self.begin_table_cell(CellKind::Header, start)?,
            "td" => self.begin_table_cell(CellKind::Data, start)?,
            _ => self.maybe_insert_separator(&name),
        }
        Ok(())
    }

    fn handle_end_tag(&mut self, tag: &html5gum::EndTag<usize>) -> Result<(), ExtractError> {
        let (_, end) = self
            .span_range(tag.span.start, tag.span.end)
            .unwrap_or((0, 0));
        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();

        if let Some(region) = self.skip_region {
            let matches_region = matches!(
                (region, name.as_str()),
                (SkipRegion::Script, "script") | (SkipRegion::Style, "style")
            );
            if matches_region {
                self.skip_region = None;
            }
            return Ok(());
        }

        match name.as_str() {
            "textarea" => self.flush_textarea(end)?,
            "form" => {
                self.flush_form()?;
                self.in_form = false;
            }
            "th" | "td" => self.finish_table_cell()?,
            "tr" => self.finish_table_row(end)?,
            "thead" => {
                if let Some(table) = self.tables.last_mut() {
                    table.in_thead = false;
                }
            }
            "table" => self.finish_table(end)?,
            _ => self.maybe_insert_separator(&name),
        }
        Ok(())
    }

    fn handle_text_token(&mut self, s: &Spanned<HtmlString, usize>) -> Result<(), ExtractError> {
        if self.skip_region.is_some() {
            return Ok(());
        }
        let (start, end) = self.span_range(s.span.start, s.span.end).unwrap_or((0, 0));
        let text = String::from_utf8_lossy(&s.value);
        if text.is_empty() {
            return Ok(());
        }

        if self.in_textarea {
            self.textarea_end = end;
            if self.textarea_buf.len() < MAX_INLINE_SCALAR_BYTES {
                let rem = MAX_INLINE_SCALAR_BYTES - self.textarea_buf.len();
                push_truncated_str(&mut self.textarea_buf, &text, rem);
            }
            return Ok(());
        }

        if let Some(table) = self.tables.last_mut()
            && table.active_cell.is_some()
        {
            if table.cell_text.len() < MAX_INLINE_SCALAR_BYTES {
                let rem = MAX_INLINE_SCALAR_BYTES - table.cell_text.len();
                push_truncated_str(&mut table.cell_text, &text, rem);
            }
            return Ok(());
        }

        self.append_visible_text(&text, start, end)
    }

    fn begin_table_row(&mut self, start: u64) -> Result<(), ExtractError> {
        if self.tables.last().is_some_and(|t| t.in_row) {
            self.finish_table_row(start)?;
        }
        if let Some(table) = self.tables.last_mut() {
            table.in_row = true;
            table.row_start = start;
            table.row_cells.clear();
            table.row_cell_bytes = 0;
            table.row_col_offset = 0;
            table.row_streamed_partial = false;
        }
        Ok(())
    }

    fn begin_table_cell(&mut self, kind: CellKind, start: u64) -> Result<(), ExtractError> {
        if self.tables.last().is_some_and(|t| t.active_cell.is_some()) {
            self.finish_table_cell()?;
        }
        if let Some(table) = self.tables.last_mut() {
            if !table.in_row {
                table.in_row = true;
                table.row_start = start;
                table.row_cells.clear();
                table.row_cell_bytes = 0;
                table.row_col_offset = 0;
                table.row_streamed_partial = false;
            }
            table.active_cell = Some(kind);
            table.cell_text.clear();
        }
        Ok(())
    }

    fn handle_input_tag(
        &mut self,
        attrs: &BTreeMap<HtmlString, Spanned<HtmlString, usize>>,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        let Some(value) = get_attr_ci(attrs, b"value") else {
            return Ok(());
        };
        if value.is_empty() {
            return Ok(());
        }
        let field_name = attr_name_or_id(attrs, "input");
        self.push_form_field(field_name, value, start, end)
    }

    fn push_form_field(
        &mut self,
        name: String,
        value: String,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        let loc = if self.raw_utf8_offset.is_some() {
            vec![LocatorSegment::FileByteRange { start, end }]
        } else {
            vec![LocatorSegment::JsonPath {
                path: format!("$.form.{name}"),
            }]
        };
        if self.in_form {
            push_record_field(
                &mut self.form_fields,
                &mut self.form_batch_bytes,
                &mut self.total_buffered_bytes,
                name,
                value,
                loc,
                self.emitter,
            )
        } else {
            self.emitter.emit(ExtractEvent::RecordBatch {
                fields: vec![OwnedRecordField::new(name, value, loc)],
            })
        }
    }

    fn flush_textarea(&mut self, end: u64) -> Result<(), ExtractError> {
        if self.in_textarea {
            self.in_textarea = false;
            let val = std::mem::take(&mut self.textarea_buf);
            let fname = std::mem::take(&mut self.textarea_name);
            if !val.trim().is_empty() {
                self.push_form_field(fname, val, self.textarea_start, end)?;
            }
        }
        Ok(())
    }

    fn flush_form(&mut self) -> Result<(), ExtractError> {
        flush_record_batch(
            &mut self.form_fields,
            &mut self.form_batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )
    }

    fn finish_table_cell(&mut self) -> Result<(), ExtractError> {
        let Some(table) = self.tables.last_mut() else {
            return Ok(());
        };
        let Some(kind) = table.active_cell.take() else {
            return Ok(());
        };
        let text = normalize_ws(&table.cell_text);
        table.cell_text.clear();

        let approx = text.len().saturating_add(64);
        table.row_cell_bytes = table.row_cell_bytes.saturating_add(approx);
        table.row_cells.push((kind, text));

        if table.row_cells.len() >= MAX_RECORD_BATCH_FIELDS
            || table.row_cell_bytes >= MAX_RECORD_BATCH_BYTES
        {
            self.flush_oversized_row_cells()?;
        }
        Ok(())
    }

    fn flush_oversized_row_cells(&mut self) -> Result<(), ExtractError> {
        let raw_utf8 = self.raw_utf8_offset.is_some();
        let Some(table) = self.tables.last_mut() else {
            return Ok(());
        };
        let cells = std::mem::take(&mut table.row_cells);
        table.row_cell_bytes = 0;
        let all_th = cells.iter().all(|(k, _)| *k == CellKind::Header);
        if (all_th || table.in_thead) && !table.row_streamed_partial && table.headers.is_empty() {
            table.set_headers(cells.into_iter().map(|(_, t)| t));
            table.row_streamed_partial = true;
            return Ok(());
        }

        if let Some((pending_headers, p_start, p_end)) = table.pending_first_td_row.take() {
            let joined = pending_headers
                .iter()
                .filter(|s| !s.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join("\t");
            if !joined.is_empty() {
                let loc = if raw_utf8 {
                    vec![LocatorSegment::FileByteRange {
                        start: p_start,
                        end: p_end,
                    }]
                } else {
                    Vec::new()
                };
                self.emitter.emit(ExtractEvent::TextChunk {
                    text: Cow::Owned(joined),
                    locator_segments: loc,
                    base_offset: None,
                    encoding: Some(String::from("UTF-8")),
                    offset_map: None,
                })?;
            }
            table.set_headers(pending_headers);
        }

        let start_col = table.row_col_offset;
        table.row_col_offset = table.row_col_offset.saturating_add(cells.len());
        table.row_streamed_partial = true;

        let fields = build_table_row_fields(
            table.table_id,
            table.data_row_idx,
            start_col,
            &table.headers,
            cells.into_iter().map(|(_, t)| t),
        );
        if !fields.is_empty() {
            self.emitter.emit(ExtractEvent::RecordBatch { fields })?;
        }
        Ok(())
    }

    fn finish_table_row(&mut self, row_end: u64) -> Result<(), ExtractError> {
        self.finish_table_cell()?;
        let Some(table) = self.tables.last_mut() else {
            return Ok(());
        };
        if !table.in_row {
            return Ok(());
        }
        table.in_row = false;

        if table.row_streamed_partial {
            let cells = std::mem::take(&mut table.row_cells);
            table.row_cell_bytes = 0;
            let start_col = table.row_col_offset;
            let fields = build_table_row_fields(
                table.table_id,
                table.data_row_idx,
                start_col,
                &table.headers,
                cells.into_iter().map(|(_, t)| t),
            );
            if !fields.is_empty() {
                self.emitter.emit(ExtractEvent::RecordBatch { fields })?;
            }
            table.data_row_idx = table.data_row_idx.saturating_add(1);
            self.total_table_rows = self.total_table_rows.saturating_add(1);
            return Ok(());
        }

        if table.row_cells.is_empty() {
            return Ok(());
        }

        let row_start = table.row_start;
        let cells = std::mem::take(&mut table.row_cells);
        table.row_cell_bytes = 0;
        let all_th = cells.iter().all(|(kind, _)| *kind == CellKind::Header);
        let any_th = cells.iter().any(|(kind, _)| *kind == CellKind::Header);

        if all_th || table.in_thead {
            self.promote_pending_and_set_headers(cells)?;
            return Ok(());
        }

        if any_th {
            return self.emit_vertical_kv_row(cells);
        }

        let td_values: Vec<String> = cells.into_iter().map(|(_, text)| text).collect();
        self.emit_td_data_row(td_values, row_start, row_end)
    }

    fn promote_pending_and_set_headers(
        &mut self,
        cells: Vec<(CellKind, String)>,
    ) -> Result<(), ExtractError> {
        let Some(table) = self.tables.last_mut() else {
            return Ok(());
        };
        if let Some((pending_cells, _, _)) = table.pending_first_td_row.take() {
            let fields = build_table_row_fields(
                table.table_id,
                table.data_row_idx,
                0,
                &table.headers,
                pending_cells,
            );
            if !fields.is_empty() {
                self.emitter.emit(ExtractEvent::RecordBatch { fields })?;
                table.data_row_idx = table.data_row_idx.saturating_add(1);
                self.total_table_rows = self.total_table_rows.saturating_add(1);
            }
        }
        table.set_headers(cells.into_iter().map(|(_, text)| text));
        Ok(())
    }

    fn emit_vertical_kv_row(&mut self, cells: Vec<(CellKind, String)>) -> Result<(), ExtractError> {
        let Some(table) = self.tables.last_mut() else {
            return Ok(());
        };
        let mut fields = Vec::new();
        let mut current_key: Option<String> = None;
        for (col_idx, (kind, text)) in cells.into_iter().enumerate() {
            if kind == CellKind::Header {
                current_key = (!text.is_empty()).then_some(text);
            } else if !text.is_empty() {
                let fname = current_key
                    .take()
                    .unwrap_or_else(|| format!("col_{col_idx}"));
                fields.push(OwnedRecordField::new(
                    fname,
                    text,
                    vec![LocatorSegment::SpreadsheetCell {
                        sheet: format!("table_{}", table.table_id),
                        row: table.data_row_idx,
                        col: u32::try_from(col_idx).unwrap_or(u32::MAX),
                    }],
                ));
            }
        }
        if !fields.is_empty() {
            self.emitter.emit(ExtractEvent::RecordBatch { fields })?;
            table.data_row_idx = table.data_row_idx.saturating_add(1);
            self.total_table_rows = self.total_table_rows.saturating_add(1);
        }
        Ok(())
    }

    fn emit_td_data_row(
        &mut self,
        td_values: Vec<String>,
        row_start: u64,
        row_end: u64,
    ) -> Result<(), ExtractError> {
        let mut pending_text_chunk: Option<(String, Vec<LocatorSegment>)> = None;
        let fields_to_emit;
        let emit_progress;
        let total_rows;

        {
            let Some(table) = self.tables.last_mut() else {
                return Ok(());
            };
            if table.headers.is_empty()
                && table.pending_first_td_row.is_none()
                && table.data_row_idx == 0
            {
                table.pending_first_td_row = Some((td_values, row_start, row_end));
                return Ok(());
            }

            if let Some((pending_headers, p_start, p_end)) = table.pending_first_td_row.take() {
                let joined = pending_headers
                    .iter()
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\t");
                if !joined.is_empty() {
                    let loc = if self.raw_utf8_offset.is_some() {
                        vec![LocatorSegment::FileByteRange {
                            start: p_start,
                            end: p_end,
                        }]
                    } else {
                        Vec::new()
                    };
                    pending_text_chunk = Some((joined, loc));
                }
                table.set_headers(pending_headers);
            }

            fields_to_emit = build_table_row_fields(
                table.table_id,
                table.data_row_idx,
                0,
                &table.headers,
                td_values,
            );
            if !fields_to_emit.is_empty() {
                table.data_row_idx = table.data_row_idx.saturating_add(1);
                self.total_table_rows = self.total_table_rows.saturating_add(1);
            }
            total_rows = self.total_table_rows;
            emit_progress = !fields_to_emit.is_empty() && total_rows % PROGRESS_ROW_INTERVAL == 0;
        }

        if let Some((joined, loc)) = pending_text_chunk {
            self.emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Owned(joined),
                locator_segments: loc,
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
        }
        if !fields_to_emit.is_empty() {
            self.emitter.emit(ExtractEvent::RecordBatch {
                fields: fields_to_emit,
            })?;
            if emit_progress {
                self.emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: 0,
                    structural: Some((StructuralUnit::Rows, total_rows, None)),
                })?;
            }
        }
        Ok(())
    }

    fn finish_table(&mut self, table_end: u64) -> Result<(), ExtractError> {
        if self.tables.last().is_some_and(|t| t.in_row) {
            self.finish_table_row(table_end)?;
        }
        let Some(mut table) = self.tables.pop() else {
            return Ok(());
        };
        if let Some((pending_cells, _, _)) = table.pending_first_td_row.take() {
            let fields = build_table_row_fields(
                table.table_id,
                table.data_row_idx,
                0,
                &table.headers,
                pending_cells,
            );
            if !fields.is_empty() {
                self.emitter.emit(ExtractEvent::RecordBatch { fields })?;
                self.total_table_rows = self.total_table_rows.saturating_add(1);
            }
        }
        Ok(())
    }

    fn maybe_insert_separator(&mut self, tag_lower: &str) {
        if let Some(table) = self.tables.last_mut()
            && table.active_cell.is_some()
        {
            if is_block_separator_tag(tag_lower)
                && !table.cell_text.is_empty()
                && !table.cell_text.ends_with(char::is_whitespace)
            {
                table.cell_text.push(' ');
            }
            return;
        }
        if is_block_separator_tag(tag_lower)
            && !self.visible_text.is_empty()
            && !self.visible_text.ends_with('\n')
        {
            self.visible_text.push('\n');
        }
    }

    fn append_visible_text(
        &mut self,
        text: &str,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        if self.visible_start.is_none() {
            self.visible_start = Some(start);
        }
        self.visible_end = end;
        self.visible_text.push_str(text);
        if self.visible_text.len() >= HTML_TEXT_CHUNK_BYTES {
            self.flush_visible_text()?;
        }
        Ok(())
    }

    fn flush_visible_text(&mut self) -> Result<(), ExtractError> {
        if self.visible_text.trim().is_empty() {
            self.visible_text.clear();
            self.visible_start = None;
            return Ok(());
        }
        let text = std::mem::take(&mut self.visible_text);
        let start = self.visible_start.take().unwrap_or(0);
        let end = self.visible_end.max(start);
        let loc = self.file_range_locators(start, end);
        self.emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Owned(text),
            locator_segments: loc,
            base_offset: None,
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
    }

    fn finish(&mut self) -> Result<(), ExtractError> {
        while !self.tables.is_empty() {
            let end = self.visible_end;
            self.finish_table(end)?;
        }
        let textarea_end = self.textarea_end.max(self.textarea_start);
        self.flush_textarea(textarea_end)?;
        self.flush_form()?;
        self.flush_visible_text()?;
        Ok(())
    }
}

fn build_table_row_fields(
    table_id: u32,
    row_idx: u32,
    start_col: usize,
    headers: &[String],
    cells: impl IntoIterator<Item = String>,
) -> Vec<OwnedRecordField> {
    let mut fields = Vec::new();
    for (offset, val) in cells.into_iter().enumerate() {
        if val.is_empty() {
            continue;
        }
        let col_idx = start_col.saturating_add(offset);
        let name = headers
            .get(col_idx)
            .filter(|h| !h.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("col_{col_idx}"));
        fields.push(OwnedRecordField::new(
            name,
            val,
            vec![LocatorSegment::SpreadsheetCell {
                sheet: format!("table_{table_id}"),
                row: row_idx,
                col: u32::try_from(col_idx).unwrap_or(u32::MAX),
            }],
        ));
    }
    fields
}

pub(crate) fn get_attr_ci(
    attrs: &BTreeMap<HtmlString, Spanned<HtmlString, usize>>,
    target_lower: &[u8],
) -> Option<String> {
    for (k, v) in attrs {
        if k.as_slice().eq_ignore_ascii_case(target_lower) {
            return Some(String::from_utf8_lossy(v.as_slice()).into_owned());
        }
    }
    None
}

pub(crate) fn attr_name_or_id(
    attrs: &BTreeMap<HtmlString, Spanned<HtmlString, usize>>,
    fallback: &str,
) -> String {
    if let Some(name) = get_attr_ci(attrs, b"name")
        && !name.trim().is_empty()
    {
        return name.trim().to_owned();
    }
    if let Some(id) = get_attr_ci(attrs, b"id")
        && !id.trim().is_empty()
    {
        return id.trim().to_owned();
    }
    fallback.to_owned()
}

pub(crate) fn is_block_separator_tag(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "p" | "div"
            | "br"
            | "hr"
            | "li"
            | "ul"
            | "ol"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "blockquote"
            | "pre"
            | "dt"
            | "dd"
            | "figcaption"
    )
}

pub(crate) fn normalize_ws(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn push_truncated_str(dst: &mut String, src: &str, max_bytes: usize) {
    if src.len() <= max_bytes {
        dst.push_str(src);
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !src.is_char_boundary(end) {
        end -= 1;
    }
    dst.push_str(&src[..end]);
}

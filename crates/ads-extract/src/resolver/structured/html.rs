//! Read-only format-aware resolvers for `HTML`.

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus,
};
use html5gum::{DefaultEmitter, IoReader, Token, Tokenizer};
use zeroize::Zeroizing;

use crate::html::{attr_name_or_id, get_attr_ci, is_block_separator_tag, normalize_ws};
use crate::source::RandomAccessSource;

use super::super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window, resolve_flat_range_from_source,
    resolve_text_from_cell_or_node, search_and_verify_in_text, skip_leading_utf8_continuations,
    trim_trailing_incomplete_utf8, verify_leaf_text_with_optional_range, verify_utf8_span_window,
};
use super::{
    BestCandidate, SourceUtf8Transcoder, last_member_from_json_path, read_head_and_detect,
};

const MAX_HTML_TABLE_DEPTH: usize = 32;
const MAX_HTML_HEADERS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlSkipRegion {
    Script,
    Style,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlCellKind {
    Header,
    Data,
}

struct HtmlTableVisit {
    table_id: u32,
    headers: Vec<String>,
    pending_first_td_row: Option<Vec<String>>,
    in_thead: bool,
    in_row: bool,
    row_cells: Vec<(HtmlCellKind, String)>,
    active_cell: Option<HtmlCellKind>,
    cell_text: String,
    data_row_idx: u32,
}

impl HtmlTableVisit {
    fn new(table_id: u32) -> Self {
        Self {
            table_id,
            headers: Vec::new(),
            pending_first_td_row: None,
            in_thead: false,
            in_row: false,
            row_cells: Vec::new(),
            active_cell: None,
            cell_text: String::new(),
            data_row_idx: 0,
        }
    }

    fn set_headers(&mut self, hdrs: impl IntoIterator<Item = String>) {
        self.headers.clear();
        for h in hdrs {
            if self.headers.len() >= MAX_HTML_HEADERS {
                break;
            }
            self.headers.push(h);
        }
    }
}

struct HtmlResolveState {
    skip_region: Option<HtmlSkipRegion>,
    in_textarea: bool,
    textarea_name: String,
    textarea_buf: String,
    next_table_id: u32,
    tables: Vec<HtmlTableVisit>,
    matched_cell: Option<(String, Option<String>)>,
}

impl HtmlResolveState {
    const fn new() -> Self {
        Self {
            skip_region: None,
            in_textarea: false,
            textarea_name: String::new(),
            textarea_buf: String::new(),
            next_table_id: 0,
            tables: Vec::new(),
            matched_cell: None,
        }
    }

    fn flush_textarea(
        &mut self,
        target_form_path: Option<&str>,
        best: &mut BestCandidate,
        req: &ResolveLocatorRequest<'_>,
        rule: CatalogRule<'_>,
        master_key: &LedgerMasterKey,
    ) -> Result<bool, Box<ResolveOutcome>> {
        if !self.in_textarea {
            return Ok(false);
        }
        self.in_textarea = false;
        let val = std::mem::take(&mut self.textarea_buf);
        if let Some(target_path) = target_form_path
            && !val.trim().is_empty()
            && format!("$.form.{}", self.textarea_name) == target_path
        {
            return best.update_from_text(&val, true, req, rule, master_key);
        }
        Ok(false)
    }

    fn close_table(&mut self, target_sheet_cell: Option<(&str, u32, u32)>) -> bool {
        let Some(mut t) = self.tables.pop() else {
            return false;
        };
        if t.in_row {
            finish_html_row(&mut t, target_sheet_cell, &mut self.matched_cell);
        }
        if self.matched_cell.is_none()
            && let Some(pending) = t.pending_first_td_row.take()
        {
            check_html_row_cells(
                t.table_id,
                t.data_row_idx,
                &t.headers,
                &pending,
                target_sheet_cell,
                &mut self.matched_cell,
            );
        }
        self.matched_cell.is_some()
    }

    fn finish(
        &mut self,
        target_sheet_cell: Option<(&str, u32, u32)>,
        target_form_path: Option<&str>,
        best: &mut BestCandidate,
        req: &ResolveLocatorRequest<'_>,
        rule: CatalogRule<'_>,
        master_key: &LedgerMasterKey,
    ) -> Result<(), Box<ResolveOutcome>> {
        while !self.tables.is_empty() {
            if self.close_table(target_sheet_cell) {
                return Ok(());
            }
        }
        let _ = self.flush_textarea(target_form_path, best, req, rule, master_key)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn on_start_tag(
        &mut self,
        tag: &html5gum::StartTag<usize>,
        target_sheet_cell: Option<(&str, u32, u32)>,
        target_form_path: Option<&str>,
        best: &mut BestCandidate,
        req: &ResolveLocatorRequest<'_>,
        rule: CatalogRule<'_>,
        master_key: &LedgerMasterKey,
    ) -> Result<bool, Box<ResolveOutcome>> {
        if self.skip_region.is_some() {
            return Ok(false);
        }
        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
        match name.as_str() {
            "script" => self.skip_region = Some(HtmlSkipRegion::Script),
            "style" => self.skip_region = Some(HtmlSkipRegion::Style),
            "input" => {
                if let Some(target_path) = target_form_path
                    && let Some(val) = get_attr_ci(&tag.attributes, b"value")
                    && !val.is_empty()
                {
                    let fname = attr_name_or_id(&tag.attributes, "input");
                    if format!("$.form.{fname}") == target_path
                        && best.update_from_text(&val, true, req, rule, master_key)?
                    {
                        return Ok(true);
                    }
                }
            }
            "textarea" => {
                self.in_textarea = true;
                self.textarea_name = attr_name_or_id(&tag.attributes, "textarea");
                self.textarea_buf.clear();
            }
            "table" => {
                if self.tables.len() < MAX_HTML_TABLE_DEPTH {
                    let id = self.next_table_id;
                    self.next_table_id = self.next_table_id.saturating_add(1);
                    self.tables.push(HtmlTableVisit::new(id));
                }
            }
            "thead" => {
                if let Some(t) = self.tables.last_mut() {
                    t.in_thead = true;
                }
            }
            "tbody" | "tfoot" => {
                if let Some(t) = self.tables.last_mut() {
                    t.in_thead = false;
                }
            }
            "tr" => {
                if let Some(t) = self.tables.last_mut() {
                    if t.in_row {
                        finish_html_row(t, target_sheet_cell, &mut self.matched_cell);
                        if self.matched_cell.is_some() {
                            return Ok(true);
                        }
                    }
                    t.in_row = true;
                    t.row_cells.clear();
                }
            }
            "th" => begin_html_cell(&mut self.tables, HtmlCellKind::Header),
            "td" => begin_html_cell(&mut self.tables, HtmlCellKind::Data),
            _ => {
                if let Some(t) = self.tables.last_mut()
                    && t.active_cell.is_some()
                    && is_block_separator_tag(&name)
                    && !t.cell_text.is_empty()
                    && !t.cell_text.ends_with(char::is_whitespace)
                {
                    t.cell_text.push(' ');
                }
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn on_end_tag(
        &mut self,
        tag: &html5gum::EndTag<usize>,
        target_sheet_cell: Option<(&str, u32, u32)>,
        target_form_path: Option<&str>,
        best: &mut BestCandidate,
        req: &ResolveLocatorRequest<'_>,
        rule: CatalogRule<'_>,
        master_key: &LedgerMasterKey,
    ) -> Result<bool, Box<ResolveOutcome>> {
        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
        if let Some(region) = self.skip_region {
            if matches!(
                (region, name.as_str()),
                (HtmlSkipRegion::Script, "script") | (HtmlSkipRegion::Style, "style")
            ) {
                self.skip_region = None;
            }
            return Ok(false);
        }
        match name.as_str() {
            "textarea" => {
                return self.flush_textarea(target_form_path, best, req, rule, master_key);
            }
            "th" | "td" => finish_html_cell(&mut self.tables),
            "tr" => {
                if let Some(t) = self.tables.last_mut() {
                    finish_html_row(t, target_sheet_cell, &mut self.matched_cell);
                    if self.matched_cell.is_some() {
                        return Ok(true);
                    }
                }
            }
            "thead" => {
                if let Some(t) = self.tables.last_mut() {
                    t.in_thead = false;
                }
            }
            "table" => {
                if self.close_table(target_sheet_cell) {
                    return Ok(true);
                }
            }
            _ => {
                if let Some(t) = self.tables.last_mut()
                    && t.active_cell.is_some()
                    && is_block_separator_tag(&name)
                    && !t.cell_text.is_empty()
                    && !t.cell_text.ends_with(char::is_whitespace)
                {
                    t.cell_text.push(' ');
                }
            }
        }
        Ok(false)
    }
}

/// Resolves `HTML` table `[SpreadsheetCell { sheet, row, col }]` (**0-based**) or
/// non-UTF-8 form `[JsonPath { path }]`.
pub(crate) fn resolve_html_structured_from_source(
    source: &dyn RandomAccessSource,
    target_sheet_cell: Option<(&str, u32, u32)>,
    target_form_path: Option<&str>,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let (encoding, bom_len) = match read_head_and_detect(source, req.encoding.as_deref()) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let utf8_reader = SourceUtf8Transcoder::new(source, encoding, bom_len);
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    let tokenizer = Tokenizer::new_with_emitter(IoReader::new(utf8_reader), emitter);

    let mut st = HtmlResolveState::new();
    let mut best = BestCandidate::empty();
    let mut hit_early = false;

    for token_res in tokenizer {
        let token = match token_res {
            Ok(t) => t,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };
        match token {
            Token::StartTag(tag) => match st.on_start_tag(
                &tag,
                target_sheet_cell,
                target_form_path,
                &mut best,
                req,
                rule,
                master_key,
            ) {
                Ok(true) => {
                    hit_early = true;
                    break;
                }
                Ok(false) => {}
                Err(err) => return *err,
            },
            Token::EndTag(tag) => match st.on_end_tag(
                &tag,
                target_sheet_cell,
                target_form_path,
                &mut best,
                req,
                rule,
                master_key,
            ) {
                Ok(true) => {
                    hit_early = true;
                    break;
                }
                Ok(false) => {}
                Err(err) => return *err,
            },
            Token::String(s) => {
                if st.skip_region.is_some() {
                    continue;
                }
                let text = String::from_utf8_lossy(&s.value);
                if st.in_textarea {
                    if st.textarea_buf.len() < 64 * 1024 {
                        st.textarea_buf.push_str(&text);
                    }
                } else if let Some(t) = st.tables.last_mut()
                    && t.active_cell.is_some()
                    && t.cell_text.len() < 64 * 1024
                {
                    t.cell_text.push_str(&text);
                }
            }
            Token::Comment(_)
            | Token::Doctype(_)
            | Token::ProcessingInstruction(_)
            | Token::Error(_) => {}
        }
    }

    if !hit_early
        && let Err(err) = st.finish(
            target_sheet_cell,
            target_form_path,
            &mut best,
            req,
            rule,
            master_key,
        )
    {
        return *err;
    }

    build_html_structured_outcome(
        st.matched_cell,
        best,
        target_sheet_cell,
        target_form_path,
        archive_path,
        req,
        rule,
        master_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_html_structured_outcome(
    matched_cell: Option<(String, Option<String>)>,
    best: BestCandidate,
    target_sheet_cell: Option<(&str, u32, u32)>,
    target_form_path: Option<&str>,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    if let Some((cell_text, col_name)) = matched_cell {
        let (sheet, row, col) = target_sheet_cell.unwrap_or(("", 0, 0));
        let meta = ResolvedContextMeta {
            format: Some(String::from("html")),
            sheet_name: Some(sheet.to_owned()),
            row: Some(row),
            col: Some(col),
            column_name: col_name,
            archive_path,
            ..ResolvedContextMeta::default()
        };
        let (_, utf8_span) = ads_reveal::strip_trailing_utf8_span(&req.locator.segments);
        return verify_leaf_text_with_optional_range(
            &cell_text, utf8_span, true, req, rule, master_key, meta,
        );
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("html")),
        sheet_name: target_sheet_cell.map(|(s, _, _)| s.to_owned()),
        row: target_sheet_cell.map(|(_, r, _)| r),
        col: target_sheet_cell.map(|(_, _, c)| c),
        column_name: target_form_path.and_then(last_member_from_json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
}

fn begin_html_cell(tables: &mut [HtmlTableVisit], kind: HtmlCellKind) {
    finish_html_cell(tables);
    if let Some(t) = tables.last_mut() {
        if !t.in_row {
            t.in_row = true;
            t.row_cells.clear();
        }
        t.active_cell = Some(kind);
        t.cell_text.clear();
    }
}

fn finish_html_cell(tables: &mut [HtmlTableVisit]) {
    if let Some(t) = tables.last_mut()
        && let Some(kind) = t.active_cell.take()
    {
        let text = normalize_ws(&t.cell_text);
        t.cell_text.clear();
        t.row_cells.push((kind, text));
    }
}

fn finish_html_row(
    table: &mut HtmlTableVisit,
    target: Option<(&str, u32, u32)>,
    matched: &mut Option<(String, Option<String>)>,
) {
    if let Some(kind) = table.active_cell.take() {
        let text = normalize_ws(&table.cell_text);
        table.cell_text.clear();
        table.row_cells.push((kind, text));
    }
    if !table.in_row {
        return;
    }
    table.in_row = false;
    if table.row_cells.is_empty() {
        return;
    }
    let cells = std::mem::take(&mut table.row_cells);
    let all_th = cells.iter().all(|(k, _)| *k == HtmlCellKind::Header);
    let any_th = cells.iter().any(|(k, _)| *k == HtmlCellKind::Header);

    if all_th || table.in_thead {
        if let Some(pending) = table.pending_first_td_row.take() {
            check_html_row_cells(
                table.table_id,
                table.data_row_idx,
                &table.headers,
                &pending,
                target,
                matched,
            );
            table.data_row_idx = table.data_row_idx.saturating_add(1);
        }
        table.set_headers(cells.into_iter().map(|(_, s)| s));
        return;
    }

    if any_th {
        let mut current_key: Option<String> = None;
        let mut emitted = false;
        for (col_idx, (kind, text)) in cells.into_iter().enumerate() {
            if kind == HtmlCellKind::Header {
                current_key = (!text.is_empty()).then_some(text);
            } else if !text.is_empty() {
                emitted = true;
                let col_u32 = u32::try_from(col_idx).unwrap_or(u32::MAX);
                if let Some((t_sheet, t_row, t_col)) = target
                    && t_row == table.data_row_idx
                    && t_col == col_u32
                    && format!("table_{}", table.table_id) == t_sheet
                {
                    let cname = current_key
                        .take()
                        .unwrap_or_else(|| format!("col_{col_idx}"));
                    *matched = Some((text, Some(cname)));
                    return;
                }
                let _ = current_key.take();
            }
        }
        if emitted {
            table.data_row_idx = table.data_row_idx.saturating_add(1);
        }
        return;
    }

    let td_vals: Vec<String> = cells.into_iter().map(|(_, s)| s).collect();
    if table.headers.is_empty() && table.pending_first_td_row.is_none() && table.data_row_idx == 0 {
        table.pending_first_td_row = Some(td_vals);
        return;
    }
    if let Some(pending) = table.pending_first_td_row.take() {
        table.set_headers(pending);
    }
    let has_non_empty = td_vals.iter().any(|v| !v.is_empty());
    check_html_row_cells(
        table.table_id,
        table.data_row_idx,
        &table.headers,
        &td_vals,
        target,
        matched,
    );
    if has_non_empty {
        table.data_row_idx = table.data_row_idx.saturating_add(1);
    }
}

fn check_html_row_cells(
    table_id: u32,
    row_idx: u32,
    headers: &[String],
    cells: &[String],
    target: Option<(&str, u32, u32)>,
    matched: &mut Option<(String, Option<String>)>,
) {
    let Some((t_sheet, t_row, t_col)) = target else {
        return;
    };
    if t_row != row_idx || format!("table_{table_id}") != t_sheet {
        return;
    }
    if let Some(val) = cells.get(t_col as usize) {
        let cname = headers
            .get(t_col as usize)
            .filter(|h| !h.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("col_{t_col}"));
        *matched = Some((val.clone(), Some(cname)));
    }
}

/// Resolves `HTML` `[FileByteRange { start, end }]` (supports exact byte spans and `<input>`/`<textarea>` tag ranges).
pub(crate) fn resolve_html_file_range_from_source(
    source: &dyn RandomAccessSource,
    raw_start: u64,
    raw_end: u64,
    archive_path: Option<&str>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let meta = ResolvedContextMeta {
        format: Some(String::from("html")),
        archive_path: archive_path.map(str::to_owned),
        ..ResolvedContextMeta::default()
    };
    let direct = resolve_flat_range_from_source(
        source,
        raw_start,
        raw_end,
        req,
        rule,
        master_key,
        meta.clone(),
    );
    // Preserve `Verified`, `UnverifiedPluginError`, `BoundaryBroken`, `ValueChanged`, and all
    // error outcomes directly so raw HTML spans never bypass step-3 boundary checks or lose
    // surrounding context.
    if ads_reveal::is_external_analyzer_locator(req.finding_flags, req.locator)
        || !matches!(
            direct,
            ResolveOutcome::Resolved(ref span) if span.status == SpanVerifyStatus::NotAMatch
        )
    {
        return direct;
    }

    // Fallback only for `NotAMatch` tag/entity ranges (e.g. `<input value="...">`, inline tags,
    // HTML entities) or unnarrowed visible-text chunks from `HtmlExtractor`.
    let total_len = source.len();
    if raw_start > raw_end || raw_end > total_len || (raw_end - raw_start) > 256 * 1024 {
        return direct;
    }
    let Ok(len) = usize::try_from(raw_end - raw_start) else {
        return direct;
    };
    let mut slice = Zeroizing::new(vec![0u8; len]);
    if len > 0 && source.read_exact_at(raw_start, &mut slice).is_err() {
        return direct;
    }
    let Ok((extracted, is_form_control)) = extract_html_chunk_text(&slice) else {
        return direct;
    };
    if extracted.is_empty() {
        return direct;
    }
    if !is_form_control {
        return resolve_padded_html_chunk(
            source,
            (raw_start, raw_end, total_len),
            &extracted,
            req,
            rule,
            master_key,
            meta,
        );
    }
    resolve_text_from_cell_or_node(&extracted, true, req, rule, master_key, meta)
}

fn resolve_padded_html_chunk(
    source: &dyn RandomAccessSource,
    (raw_start, raw_end, total_len): (u64, u64, u64),
    extracted: &str,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    meta: ResolvedContextMeta,
) -> ResolveOutcome {
    let mut padded = Zeroizing::new(String::with_capacity(extracted.len() + 8));
    if raw_start > 0
        && let Some(prev_ch) = read_adjacent_char_left(source, raw_start)
        && prev_ch != '>'
        && prev_ch != '<'
    {
        padded.push(prev_ch);
    }
    let inner_offset = padded.len();
    padded.push_str(extracted);
    if raw_end < total_len
        && let Some(next_ch) = read_adjacent_char_right(source, raw_end, total_len)
        && next_ch != '<'
        && next_ch != '>'
    {
        padded.push(next_ch);
    }
    let outcome = resolve_text_from_cell_or_node(&padded, false, req, rule, master_key, meta);
    if inner_offset == 0 && padded.len() == inner_offset + extracted.len() {
        return outcome;
    }

    if let ResolveOutcome::Resolved(ref span) = outcome {
        // Re-run on unpadded `extracted` to keep `context_window` trimmed to the HTML chunk
        // when the match wasn't broken at the padded edge.
        if span.status == SpanVerifyStatus::Verified {
            return resolve_text_from_cell_or_node(
                extracted,
                false,
                req,
                rule,
                master_key,
                span.metadata.clone(),
            );
        }
        if span.status == SpanVerifyStatus::NotAMatch
            && let Ok((unpadded_span, unpadded_matched, _)) = search_and_verify_in_text(
                extracted,
                false,
                rule,
                req.custom_validator,
                master_key,
                req.expected_value_hmac,
            )
            && (unpadded_span.start < unpadded_span.end || !unpadded_matched.is_empty())
        {
            let padded_span =
                (inner_offset + unpadded_span.start)..(inner_offset + unpadded_span.end);
            let status = match verify_utf8_span_window(
                &padded,
                padded_span.clone(),
                inner_offset > 0 || raw_start == 0,
                padded.len() > inner_offset + extracted.len() || raw_end >= total_len,
                rule,
                false,
                req.custom_validator,
                master_key,
                req.expected_value_hmac,
            ) {
                Ok(st) => st,
                Err(err) => return *err,
            };
            let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
            let (context_window, match_range_in_window) =
                build_context_window(&padded, padded_span.clone(), radius);
            let leaf_window_byte_offset = u64::try_from(
                padded_span
                    .start
                    .saturating_sub(match_range_in_window.start),
            )
            .unwrap_or(0);
            return ResolveOutcome::Resolved(ResolvedLocatorSpan {
                matched_value: unpadded_matched,
                status,
                context_window,
                match_range_in_window,
                leaf_window_byte_offset,
                leaf_coordinates_non_utf8: false,
                metadata: span.metadata.clone(),
            });
        }
    }
    outcome
}

fn extract_html_chunk_text(slice: &[u8]) -> Result<(Zeroizing<String>, bool), ()> {
    let mut extracted = Zeroizing::new(String::new());
    let mut is_form_control = false;
    let mut skip_region: Option<HtmlSkipRegion> = None;
    let mut em = DefaultEmitter::<usize>::new_with_span();
    em.naively_switch_states(true);
    let tokenizer = Tokenizer::new_with_emitter(IoReader::new(slice), em);
    for tok_res in tokenizer {
        match tok_res {
            Ok(Token::StartTag(tag)) => {
                if skip_region.is_some() {
                    continue;
                }
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                match name.as_str() {
                    "script" => skip_region = Some(HtmlSkipRegion::Script),
                    "style" => skip_region = Some(HtmlSkipRegion::Style),
                    "input" => {
                        if let Some(val) = get_attr_ci(&tag.attributes, b"value")
                            && !val.is_empty()
                        {
                            if !extracted.is_empty() {
                                extracted.push('\n');
                            }
                            extracted.push_str(&val);
                            is_form_control = true;
                        }
                    }
                    "textarea" => {
                        is_form_control = true;
                    }
                    _ if is_block_separator_tag(&name)
                        && !extracted.is_empty()
                        && !extracted.ends_with(char::is_whitespace) =>
                    {
                        extracted.push(' ');
                    }
                    _ => {}
                }
            }
            Ok(Token::EndTag(tag)) => {
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if let Some(region) = skip_region {
                    if matches!(
                        (region, name.as_str()),
                        (HtmlSkipRegion::Script, "script") | (HtmlSkipRegion::Style, "style")
                    ) {
                        skip_region = None;
                    }
                    continue;
                }
                if is_block_separator_tag(&name)
                    && !extracted.is_empty()
                    && !extracted.ends_with(char::is_whitespace)
                {
                    extracted.push(' ');
                }
            }
            Ok(Token::String(s)) => {
                if skip_region.is_none() {
                    extracted.push_str(&String::from_utf8_lossy(&s.value));
                }
            }
            Ok(_) => {}
            Err(_) => return Err(()),
        }
    }
    Ok((extracted, is_form_control))
}

fn read_adjacent_char_left(source: &dyn RandomAccessSource, raw_start: u64) -> Option<char> {
    let read_start = raw_start.saturating_sub(4);
    let len = usize::try_from(raw_start - read_start).ok()?;
    let mut buf = [0u8; 4];
    source.read_exact_at(read_start, &mut buf[..len]).ok()?;
    std::str::from_utf8(skip_leading_utf8_continuations(&buf[..len]))
        .ok()
        .and_then(|s| s.chars().next_back())
}

fn read_adjacent_char_right(
    source: &dyn RandomAccessSource,
    raw_end: u64,
    total_len: u64,
) -> Option<char> {
    let len = usize::try_from(total_len.saturating_sub(raw_end).min(4)).ok()?;
    if len == 0 {
        return None;
    }
    let mut buf = [0u8; 4];
    source.read_exact_at(raw_end, &mut buf[..len]).ok()?;
    std::str::from_utf8(trim_trailing_incomplete_utf8(&buf[..len]))
        .ok()
        .and_then(|s| s.chars().next())
}

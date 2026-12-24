//! Read-only format-aware resolvers for `XLSX`, `ODS`, `DOCX`, `PPTX`, `ODT`, `ODP`, and `PDF`.

use std::collections::{HashMap, HashSet};
use std::io::BufReader;
use std::sync::Arc;

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus, has_trailing_utf8_span, is_external_analyzer_locator,
};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use zeroize::Zeroizing;

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::ExtractError;
use crate::odf::{
    OdsAuxTextParser, extract_odf_text_part_to_sink, extract_ods_aux_text_to_sink,
    parse_odf_space_count, parse_ods_cell_fallback_value, parse_ods_table_name, parse_repeat_attr,
};
use crate::office::{
    CanonicalTextSink, MAX_XML_DEPTH, find_zip_entry, is_supported_zip_entry, map_xml_error,
    resolve_xml_text_event,
};
use crate::ooxml::{
    OoxmlPartDialect, XlsxAuxPartKind, XlsxCellType, extract_ooxml_text_part_to_sink,
    extract_xlsx_aux_part_to_sink, parse_cell_attrs, parse_row_attr,
};
use crate::pdf::{PdfFail, extract_pdf_page_text};
use crate::source::{ExtractInput, RandomAccessSource};
use crate::structured::looks_like_header_row;
use crate::zip::ZipArchive;

use super::LocatorResolverDelegate;
use super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window,
    verify_leaf_text_with_optional_range, verify_utf8_span_window,
};

const MAX_NON_EMPTY_COL_REPEAT: u64 = 64;
const MAX_NON_EMPTY_ROW_REPEAT: u64 = 64;

struct BoundedRangeSink {
    keep_start: u64,
    keep_end: u64,
    actual_start: Option<u64>,
    next_expected: u64,
    total_len: u64,
    buf: Zeroizing<String>,
}

impl BoundedRangeSink {
    fn new(target_start: u64, target_end: u64, pad: u64) -> Self {
        Self {
            keep_start: target_start.saturating_sub(pad),
            keep_end: target_end.saturating_add(pad),
            actual_start: None,
            next_expected: 0,
            total_len: 0,
            buf: Zeroizing::new(String::new()),
        }
    }
}

impl CanonicalTextSink for BoundedRangeSink {
    fn on_text_chunk(
        &mut self,
        _part_path: &str,
        text: String,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        self.total_len = self.total_len.max(end);
        if end <= self.keep_start || start >= self.keep_end || text.is_empty() {
            return Ok(());
        }

        let mut local_s = if start < self.keep_start && self.actual_start.is_none() {
            usize::try_from(self.keep_start - start).unwrap_or(text.len())
        } else if self.actual_start.is_some() && start < self.next_expected {
            usize::try_from(self.next_expected - start).unwrap_or(0)
        } else {
            0
        }
        .min(text.len());
        while local_s > 0 && !text.is_char_boundary(local_s) {
            local_s -= 1;
        }

        let mut local_e = if end > self.keep_end {
            usize::try_from(self.keep_end - start).unwrap_or(text.len())
        } else {
            text.len()
        }
        .min(text.len())
        .max(local_s);
        while local_e < text.len() && !text.is_char_boundary(local_e) {
            local_e += 1;
        }

        if local_s < local_e {
            if self.actual_start.is_none() {
                self.actual_start = Some(start + u64::try_from(local_s).unwrap_or(0));
            }
            self.buf.push_str(&text[local_s..local_e]);
            self.next_expected = start + u64::try_from(local_e).unwrap_or(0);
        }
        Ok(())
    }
}

fn preflight_canonical_range(
    raw_start: u64,
    raw_end: u64,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    meta: &ResolvedContextMeta,
) -> Option<ResolveOutcome> {
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    if raw_start > raw_end || (raw_end - raw_start) > rule.effective_max_match_bytes(is_ext) as u64
    {
        return Some(ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: meta.clone(),
        }));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn verify_canonical_range(
    sink: &BoundedRangeSink,
    target_start: u64,
    target_end: u64,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    meta: ResolvedContextMeta,
) -> ResolveOutcome {
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let max_match = rule.effective_max_match_bytes(is_ext) as u64;
    if target_start > target_end
        || target_end > sink.total_len
        || (target_end - target_start) > max_match
    {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        });
    }

    let Some(base) = sink.actual_start else {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        });
    };

    if target_start < base || target_end > base + sink.buf.len() as u64 {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        });
    }

    let rel_s = usize::try_from(target_start - base).unwrap_or(0);
    let rel_e = usize::try_from(target_end - base).unwrap_or(0);
    if !sink.buf.is_char_boundary(rel_s) || !sink.buf.is_char_boundary(rel_e) {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        });
    }

    let is_at_start = base == 0;
    let is_at_end = base + sink.buf.len() as u64 >= sink.total_len;
    let status = match verify_utf8_span_window(
        &sink.buf,
        rel_s..rel_e,
        is_at_start,
        is_at_end,
        rule,
        is_ext,
        req.custom_validator,
        master_key,
        req.expected_value_hmac,
    ) {
        Ok(s) => s,
        Err(err) => return *err,
    };

    let matched_value = Zeroizing::new(String::from(&sink.buf[rel_s..rel_e]));
    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let (context_window, match_range_in_window) =
        build_context_window(&sink.buf, rel_s..rel_e, radius);
    let leaf_window_byte_offset =
        target_start.saturating_sub(u64::try_from(match_range_in_window.start).unwrap_or(0));

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8: false,
        metadata: meta,
    })
}

/// Resolves `DOCX` / `PPTX` `[ArchiveEntry { path }, FileByteRange { start, end }]`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_ooxml_text_part(
    archive: &ZipArchive,
    part_path: &str,
    dialect: OoxmlPartDialect,
    raw_start: u64,
    raw_end: u64,
    archive_path: Option<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let format = match dialect {
        OoxmlPartDialect::Docx => "docx",
        OoxmlPartDialect::Pptx => "pptx",
    };
    let meta = ResolvedContextMeta {
        format: Some(String::from(format)),
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    let Some(entry) = find_zip_entry(archive, part_path) else {
        return ResolveOutcome::IoError(format!("OOXML part not found: {part_path}"));
    };
    if !is_supported_zip_entry(entry) {
        return ResolveOutcome::IoError(format!(
            "unsupported or encrypted OOXML part: {part_path}"
        ));
    }
    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let mut sink = BoundedRangeSink::new(raw_start, raw_end, pad);

    if let Err(e) =
        extract_ooxml_text_part_to_sink(archive, entry, quota, ctx, None, dialect, &mut sink)
    {
        return ResolveOutcome::IoError(e.to_string());
    }

    verify_canonical_range(&sink, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `RTF` logical UTF-8 `[FileByteRange { start, end }]` at `depth >= 0` using
/// the shared streaming RTF decoder (`crate::rtf::decode_rtf_stream`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_rtf_range_from_source(
    source: &dyn RandomAccessSource,
    raw_start: u64,
    raw_end: u64,
    archive_path: Option<String>,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let meta = ResolvedContextMeta {
        format: Some(String::from("rtf")),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let quota = match ContainerQuotaState::from_context(ctx) {
        Ok(q) => q,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let mut sink = BoundedRangeSink::new(raw_start, raw_end, pad);

    if let Err(e) = crate::rtf::decode_rtf_stream(
        super::structured::SourceReader::new(source),
        ctx,
        &quota,
        &mut sink,
    ) {
        return ResolveOutcome::IoError(e.to_string());
    }

    verify_canonical_range(&sink, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `XLSX` auxiliary XML parts (`comments`, `revisions`, `pivotCache`, etc.).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_xlsx_aux_part(
    archive: &ZipArchive,
    part_path: &str,
    kind: XlsxAuxPartKind,
    raw_start: u64,
    raw_end: u64,
    archive_path: Option<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let meta = ResolvedContextMeta {
        format: Some(String::from("xlsx")),
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    let Some(entry) = find_zip_entry(archive, part_path) else {
        return ResolveOutcome::IoError(format!("XLSX aux part not found: {part_path}"));
    };
    if !is_supported_zip_entry(entry) {
        return ResolveOutcome::IoError(format!(
            "unsupported or encrypted XLSX aux part: {part_path}"
        ));
    }
    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let mut sink = BoundedRangeSink::new(raw_start, raw_end, pad);

    if let Err(e) = extract_xlsx_aux_part_to_sink(archive, entry, kind, quota, ctx, &mut sink) {
        return ResolveOutcome::IoError(e.to_string());
    }

    verify_canonical_range(&sink, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `XLSX` `[ArchiveEntry { path }, SpreadsheetCell { sheet, row, col }]` (**1-based**),
/// with optional trailing `Utf8Span`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_xlsx_cell(
    archive: &ZipArchive,
    part_path: &str,
    sheet_name: &str,
    target_row: u32,
    target_col: u32,
    utf8_span: Option<(u64, u64)>,
    archive_path: Option<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let Some(entry) = find_zip_entry(archive, part_path) else {
        return ResolveOutcome::IoError(format!("XLSX worksheet not found: {part_path}"));
    };
    if !is_supported_zip_entry(entry) {
        return ResolveOutcome::IoError(format!(
            "unsupported or encrypted XLSX worksheet: {part_path}"
        ));
    }

    let (first_row_cells, target_cell_raw) =
        match scan_xlsx_sheet_for_cell(archive, entry, target_row, target_col, quota, ctx) {
            Ok(res) => res,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };

    let mut needed_sst = HashSet::new();
    for (_, (ctype, raw)) in &first_row_cells {
        if *ctype == XlsxCellType::SharedString
            && let Ok(idx) = raw.trim().parse::<usize>()
        {
            needed_sst.insert(idx);
        }
    }
    if let Some((XlsxCellType::SharedString, ref raw)) = target_cell_raw
        && let Ok(idx) = raw.trim().parse::<usize>()
    {
        needed_sst.insert(idx);
    }

    let sst_map = if needed_sst.is_empty() {
        HashMap::new()
    } else {
        match load_selected_shared_strings(archive, &needed_sst, quota, ctx) {
            Ok(m) => m,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        }
    };

    let mut first_row_cols: Vec<(u32, &str)> = Vec::with_capacity(first_row_cells.len());
    for (col, (ctype, raw)) in &first_row_cells {
        match resolve_raw_cell_borrowed(*ctype, raw, &sst_map) {
            Ok(val) if !val.is_empty() => first_row_cols.push((*col, val)),
            Ok(_) => {}
            Err(e) => return ResolveOutcome::IoError(e),
        }
    }
    let first_row_strs: Vec<&str> = first_row_cols.iter().map(|(_, v)| *v).collect();
    let column_name = if looks_like_header_row(&first_row_strs) {
        let header = first_row_cols
            .iter()
            .find(|(col, _)| *col == target_col)
            .map(|(_, val)| (*val).to_owned())
            .filter(|val| !val.is_empty());
        Some(header.unwrap_or_else(|| format!("col_{target_col}")))
    } else {
        None
    };
    let cell_text = match target_cell_raw {
        Some((ctype, ref raw)) => match resolve_raw_cell_borrowed(ctype, raw, &sst_map) {
            Ok(s) => s.to_owned(),
            Err(e) => return ResolveOutcome::IoError(e),
        },
        None => String::new(),
    };

    let meta = ResolvedContextMeta {
        format: Some(String::from("xlsx")),
        sheet_name: Some(sheet_name.to_owned()),
        row: Some(target_row),
        col: Some(target_col),
        column_name,
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    verify_leaf_text_with_optional_range(&cell_text, utf8_span, true, req, rule, master_key, meta)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XlsxPhase {
    None,
    Value,
    InlineOuter,
    InlineText,
}

fn resolve_raw_cell_borrowed<'a>(
    ctype: XlsxCellType,
    raw: &'a str,
    sst_map: &'a HashMap<usize, String>,
) -> Result<&'a str, String> {
    match ctype {
        XlsxCellType::SharedString => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok("");
            }
            let idx = trimmed
                .parse::<usize>()
                .map_err(|_| format!("invalid shared string index '{trimmed}'"))?;
            Ok(sst_map.get(&idx).map_or("", String::as_str))
        }
        XlsxCellType::InlineStr | XlsxCellType::StringOrNumber => Ok(raw),
    }
}

type RawCellVal = (XlsxCellType, String);
type XlsxCellScanResult = (Vec<(u32, RawCellVal)>, Option<RawCellVal>);

fn open_zip_xml_reader<'a>(
    archive: &'a ZipArchive,
    entry: &'a crate::zip::ZipEntryMeta,
    quota: &'a ContainerQuotaState,
    ctx: &'a ExtractContext<'a>,
) -> Result<Reader<BufReader<impl std::io::Read + 'a>>, ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, quota_reader));
    xml.config_mut().check_end_names = true;
    Ok(xml)
}

struct XlsxCellScanState {
    target_row: u32,
    target_col: u32,
    in_row: bool,
    cur_row: u32,
    cur_col: u32,
    row_cells: Vec<(u32, RawCellVal)>,
    first_row_checked: bool,
    first_row_cells: Vec<(u32, RawCellVal)>,
    target_val: Option<RawCellVal>,
    in_cell: bool,
    cell_row: u32,
    cell_col: u32,
    cell_type: XlsxCellType,
    phase: XlsxPhase,
    phonetic_depth: usize,
    cell_buf: String,
}

impl XlsxCellScanState {
    const fn new(target_row: u32, target_col: u32) -> Self {
        Self {
            target_row,
            target_col,
            in_row: false,
            cur_row: 0,
            cur_col: 0,
            row_cells: Vec::new(),
            first_row_checked: false,
            first_row_cells: Vec::new(),
            target_val: None,
            in_cell: false,
            cell_row: 0,
            cell_col: 0,
            cell_type: XlsxCellType::StringOrNumber,
            phase: XlsxPhase::None,
            phonetic_depth: 0,
            cell_buf: String::new(),
        }
    }

    fn handle_start(
        &mut self,
        s: &quick_xml::events::BytesStart<'_>,
        dec: quick_xml::Decoder,
    ) -> Result<(), ExtractError> {
        match s.local_name().as_ref() {
            b"row" => {
                self.in_row = true;
                self.row_cells.clear();
                self.cur_col = 0;
                self.cur_row =
                    parse_row_attr(s, dec)?.unwrap_or_else(|| self.cur_row.saturating_add(1));
            }
            b"c" if self.in_row => {
                self.in_cell = true;
                self.phase = XlsxPhase::None;
                self.phonetic_depth = 0;
                self.cell_buf.clear();
                let (pc, pr, ct) = parse_cell_attrs(s, dec)?;
                self.cell_col = pc.unwrap_or_else(|| self.cur_col.saturating_add(1));
                self.cur_col = self.cell_col;
                self.cell_row = pr.unwrap_or(self.cur_row);
                self.cell_type = ct;
            }
            b"v" if self.in_cell => self.phase = XlsxPhase::Value,
            b"is" if self.in_cell && self.cell_type == XlsxCellType::InlineStr => {
                self.phase = XlsxPhase::InlineOuter;
            }
            b"rPh" if matches!(self.phase, XlsxPhase::InlineOuter | XlsxPhase::InlineText) => {
                self.phonetic_depth += 1;
            }
            b"t" if self.phase == XlsxPhase::InlineOuter && self.phonetic_depth == 0 => {
                self.phase = XlsxPhase::InlineText;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_end(&mut self, e: &quick_xml::events::BytesEnd<'_>) -> bool {
        match e.local_name().as_ref() {
            b"v" if self.phase == XlsxPhase::Value => self.phase = XlsxPhase::None,
            b"t" if self.phase == XlsxPhase::InlineText && self.phonetic_depth == 0 => {
                self.phase = XlsxPhase::InlineOuter;
            }
            b"rPh" if matches!(self.phase, XlsxPhase::InlineOuter | XlsxPhase::InlineText) => {
                self.phonetic_depth = self.phonetic_depth.saturating_sub(1);
            }
            b"is" if matches!(self.phase, XlsxPhase::InlineOuter | XlsxPhase::InlineText) => {
                self.phase = XlsxPhase::None;
            }
            b"c" if self.in_cell => {
                self.in_cell = false;
                self.phase = XlsxPhase::None;
                let row_num = self.cell_row.max(self.cur_row);
                let raw = std::mem::take(&mut self.cell_buf);
                if !raw.is_empty() {
                    if row_num == self.target_row && self.cell_col == self.target_col {
                        self.target_val = Some((self.cell_type, raw.clone()));
                        if self.first_row_checked {
                            return true;
                        }
                    }
                    if !self.first_row_checked {
                        self.row_cells.push((self.cell_col, (self.cell_type, raw)));
                    }
                }
            }
            b"row" if self.in_row => {
                self.in_row = false;
                // Single-pass bounded scan collects the first row with non-empty raw tokens
                // before SST lookup (avoiding loading the full sharedStrings.xml). If row 1
                // contains only SST indices resolving to `""`, `first_row_strs` stays empty and
                // resolves safely with `column_name = None`.
                if !self.first_row_checked && !self.row_cells.is_empty() {
                    self.first_row_checked = true;
                    self.first_row_cells = std::mem::take(&mut self.row_cells);
                    if self.target_val.is_some() {
                        return true;
                    }
                }
                self.row_cells.clear();
            }
            _ => {}
        }
        false
    }
}

fn scan_xlsx_sheet_for_cell(
    archive: &ZipArchive,
    entry: &crate::zip::ZipEntryMeta,
    target_row: u32,
    target_col: u32,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<XlsxCellScanResult, ExtractError> {
    let mut xml = open_zip_xml_reader(archive, entry, quota, ctx)?;
    let mut buf = Vec::with_capacity(4096);
    let mut xml_depth = 0usize;
    let mut st = XlsxCellScanState::new(target_row, target_col);

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(ref s)) => {
                xml_depth += 1;
                if xml_depth > MAX_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "XLSX worksheet XML depth exceeded",
                    )));
                }
                st.handle_start(s, xml.decoder())?;
            }
            Ok(Event::Empty(ref e)) => {
                let dec = xml.decoder();
                match e.local_name().as_ref() {
                    b"row" => {
                        st.cur_row =
                            parse_row_attr(e, dec)?.unwrap_or_else(|| st.cur_row.saturating_add(1));
                    }
                    b"c" if st.in_row => {
                        let (pc, _, _) = parse_cell_attrs(e, dec)?;
                        st.cur_col = pc.unwrap_or_else(|| st.cur_col.saturating_add(1));
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref e)) => {
                xml_depth = xml_depth.saturating_sub(1);
                if st.handle_end(e) {
                    break;
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                let capture = matches!(
                    (st.phase, st.cell_type),
                    (XlsxPhase::Value, ctype) if ctype != XlsxCellType::InlineStr
                ) || (st.phase == XlsxPhase::InlineText && st.phonetic_depth == 0);
                if capture && let Some(piece) = resolve_xml_text_event(&ev, xml.decoder())? {
                    st.cell_buf.push_str(&piece);
                }
            }
            Ok(_) => {}
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                return Err(map_xml_error(err));
            }
        }
    }

    Ok((st.first_row_cells, st.target_val))
}

fn load_selected_shared_strings(
    archive: &ZipArchive,
    indices: &HashSet<usize>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<HashMap<usize, String>, ExtractError> {
    let mut out = HashMap::new();
    let Some(max_idx) = indices.iter().copied().max() else {
        return Ok(out);
    };
    let Some(entry) = find_zip_entry(archive, "xl/sharedStrings.xml") else {
        return Ok(out);
    };
    if !is_supported_zip_entry(entry) {
        return Err(ExtractError::Corrupt(String::from(
            "unsupported or encrypted xl/sharedStrings.xml",
        )));
    }
    let mut xml = open_zip_xml_reader(archive, entry, quota, ctx)?;

    let mut buf = Vec::with_capacity(4096);
    let mut xml_depth = 0usize;
    let mut cur_idx = 0usize;
    let mut in_si = false;
    let mut in_t = false;
    let mut phonetic_depth = 0usize;
    let mut cur_text = String::new();

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(ref s)) => {
                xml_depth += 1;
                if xml_depth > MAX_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "XLSX sharedStrings.xml depth exceeded",
                    )));
                }
                match s.local_name().as_ref() {
                    b"si" => {
                        in_si = true;
                        in_t = false;
                        phonetic_depth = 0;
                        cur_text.clear();
                    }
                    b"rPh" if in_si => phonetic_depth += 1,
                    b"t" if in_si && phonetic_depth == 0 => in_t = true,
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) if e.local_name().as_ref() == b"si" => {
                if indices.contains(&cur_idx) {
                    out.insert(cur_idx, String::new());
                }
                if cur_idx >= max_idx {
                    break;
                }
                cur_idx += 1;
            }
            Ok(Event::End(ref e)) => {
                xml_depth = xml_depth.saturating_sub(1);
                match e.local_name().as_ref() {
                    b"si" if in_si => {
                        if indices.contains(&cur_idx) {
                            out.insert(cur_idx, std::mem::take(&mut cur_text));
                        } else {
                            cur_text.clear();
                        }
                        in_si = false;
                        in_t = false;
                        phonetic_depth = 0;
                        if cur_idx >= max_idx {
                            break;
                        }
                        cur_idx += 1;
                    }
                    b"rPh" if in_si => phonetic_depth = phonetic_depth.saturating_sub(1),
                    b"t" if in_si && phonetic_depth == 0 => in_t = false,
                    _ => {}
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if in_si
                    && in_t
                    && phonetic_depth == 0
                    && indices.contains(&cur_idx)
                    && let Some(piece) = resolve_xml_text_event(&ev, xml.decoder())?
                {
                    cur_text.push_str(&piece);
                }
            }
            Ok(_) => {}
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                return Err(map_xml_error(err));
            }
        }
    }
    Ok(out)
}

/// Resolves `ODT` / `ODP` / `ODS` text or aux stream `[ArchiveEntry { path }, FileByteRange]`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_odf_part_range(
    archive: &ZipArchive,
    format_name: &str,
    part_path: &str,
    is_ods_aux_content: bool,
    raw_start: u64,
    raw_end: u64,
    archive_path: Option<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let meta = ResolvedContextMeta {
        format: Some(String::from(format_name)),
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    let Some(entry) = find_zip_entry(archive, part_path) else {
        return ResolveOutcome::IoError(format!("ODF part not found: {part_path}"));
    };
    if !is_supported_zip_entry(entry) {
        return ResolveOutcome::IoError(format!("unsupported or encrypted ODF part: {part_path}"));
    }
    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let mut sink = BoundedRangeSink::new(raw_start, raw_end, pad);

    let res = if is_ods_aux_content {
        extract_ods_aux_text_to_sink(archive, entry, quota, ctx, &mut sink)
    } else {
        let headers_footers_only = part_path.eq_ignore_ascii_case("styles.xml");
        extract_odf_text_part_to_sink(
            archive,
            entry,
            quota,
            ctx,
            None,
            headers_footers_only,
            &mut sink,
        )
        .map(|_| ())
    };
    if let Err(e) = res {
        return ResolveOutcome::IoError(e.to_string());
    }

    verify_canonical_range(&sink, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `ODS` `[ArchiveEntry { path: "content.xml" }, SpreadsheetCell { sheet, row, col }]` (**1-based**),
/// with optional trailing `Utf8Span`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_ods_cell(
    archive: &ZipArchive,
    part_path: &str,
    sheet_name: &str,
    target_row: u32,
    target_col: u32,
    utf8_span: Option<(u64, u64)>,
    archive_path: Option<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let Some(entry) = find_zip_entry(archive, part_path) else {
        return ResolveOutcome::IoError(format!("ODS part not found: {part_path}"));
    };
    if !is_supported_zip_entry(entry) {
        return ResolveOutcome::IoError(format!("unsupported or encrypted ODS part: {part_path}"));
    }

    let (has_headers, header_opt, cell_opt) = match scan_ods_content_for_cell(
        archive, entry, sheet_name, target_row, target_col, quota, ctx,
    ) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let column_name = if has_headers {
        Some(header_opt.unwrap_or_else(|| format!("col_{target_col}")))
    } else {
        None
    };
    let meta = ResolvedContextMeta {
        format: Some(String::from("ods")),
        sheet_name: Some(sheet_name.to_owned()),
        row: Some(target_row),
        col: Some(target_col),
        column_name,
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    let text = cell_opt.unwrap_or_default();
    verify_leaf_text_with_optional_range(&text, utf8_span, true, req, rule, master_key, meta)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OdsCellPhase {
    Outside,
    InCell,
    InText,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OdsHeaderStatus {
    Unchecked,
    HasHeaders,
    Headerless,
}

struct OdsCellScanState<'a> {
    target_sheet: &'a str,
    target_row: u32,
    target_col: u32,
    sheet_count: u64,
    in_target_sheet: bool,
    row_idx: u64,
    header_status: OdsHeaderStatus,
    header_val: Option<String>,
    in_row: bool,
    row_repeat: u64,
    col_idx: u64,
    row_cells: Vec<(u64, u64, String)>,
    cell_phase: OdsCellPhase,
    col_repeat: u64,
    cell_fallback: String,
    cell_text: String,
    cell_para_count: usize,
}

impl<'a> OdsCellScanState<'a> {
    const fn new(target_sheet: &'a str, target_row: u32, target_col: u32) -> Self {
        Self {
            target_sheet,
            target_row,
            target_col,
            sheet_count: 0,
            in_target_sheet: false,
            row_idx: 1,
            header_status: OdsHeaderStatus::Unchecked,
            header_val: None,
            in_row: false,
            row_repeat: 1,
            col_idx: 1,
            row_cells: Vec::new(),
            cell_phase: OdsCellPhase::Outside,
            col_repeat: 1,
            cell_fallback: String::new(),
            cell_text: String::new(),
            cell_para_count: 0,
        }
    }

    fn handle_start(
        &mut self,
        start: &quick_xml::events::BytesStart<'_>,
        dec: quick_xml::Decoder,
    ) -> Result<(), ExtractError> {
        let in_cell = self.cell_phase != OdsCellPhase::Outside;
        let in_text = self.cell_phase == OdsCellPhase::InText;
        match start.local_name().as_ref() {
            b"table" => {
                self.sheet_count = self.sheet_count.saturating_add(1);
                let name = parse_ods_table_name(start, dec)?
                    .unwrap_or_else(|| format!("Sheet{}", self.sheet_count));
                self.in_target_sheet = name == self.target_sheet;
                self.row_idx = 1;
                self.header_status = OdsHeaderStatus::Unchecked;
                self.header_val = None;
            }
            b"table-row" if self.in_target_sheet => {
                self.in_row = true;
                self.row_repeat = parse_repeat_attr(start, b"number-rows-repeated", dec)?;
                self.col_idx = 1;
                self.row_cells.clear();
            }
            b"table-cell" | b"covered-table-cell" if self.in_row => {
                self.cell_phase = OdsCellPhase::InCell;
                self.col_repeat = parse_repeat_attr(start, b"number-columns-repeated", dec)?;
                self.cell_fallback = parse_ods_cell_fallback_value(start, dec)?;
                self.cell_text.clear();
                self.cell_para_count = 0;
            }
            b"p" | b"h" if in_cell => {
                self.cell_phase = OdsCellPhase::InText;
                if self.cell_para_count > 0 {
                    self.cell_text.push('\n');
                }
                self.cell_para_count += 1;
            }
            b"tab" if in_text => self.cell_text.push('\t'),
            b"line-break" if in_text => self.cell_text.push('\n'),
            b"s" if in_text => {
                let c = parse_odf_space_count(start, dec)?;
                for _ in 0..c {
                    self.cell_text.push(' ');
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_empty(
        &mut self,
        empty: &quick_xml::events::BytesStart<'_>,
        dec: quick_xml::Decoder,
    ) -> Result<(), ExtractError> {
        let in_text = self.cell_phase == OdsCellPhase::InText;
        match empty.local_name().as_ref() {
            b"table-row" if self.in_target_sheet => {
                let repeat = parse_repeat_attr(empty, b"number-rows-repeated", dec)?;
                self.row_idx = self.row_idx.saturating_add(repeat);
            }
            b"table-cell" | b"covered-table-cell" if self.in_row => {
                let repeat = parse_repeat_attr(empty, b"number-columns-repeated", dec)?;
                let fallback = parse_ods_cell_fallback_value(empty, dec)?;
                if !fallback.is_empty() {
                    self.row_cells.push((
                        self.col_idx,
                        repeat.min(MAX_NON_EMPTY_COL_REPEAT),
                        fallback,
                    ));
                }
                self.col_idx = self.col_idx.saturating_add(repeat);
            }
            b"tab" if in_text => self.cell_text.push('\t'),
            b"line-break" if in_text => self.cell_text.push('\n'),
            b"s" if in_text => {
                let c = parse_odf_space_count(empty, dec)?;
                for _ in 0..c {
                    self.cell_text.push(' ');
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_end(&mut self, end: &quick_xml::events::BytesEnd<'_>) -> (bool, Option<String>) {
        let in_cell = self.cell_phase != OdsCellPhase::Outside;
        match end.local_name().as_ref() {
            b"p" | b"h" if in_cell => self.cell_phase = OdsCellPhase::InCell,
            b"table-cell" | b"covered-table-cell" if in_cell => {
                self.cell_phase = OdsCellPhase::Outside;
                let effective = if self.cell_text.is_empty() {
                    std::mem::take(&mut self.cell_fallback)
                } else {
                    std::mem::take(&mut self.cell_text)
                };
                if !effective.is_empty() {
                    self.row_cells.push((
                        self.col_idx,
                        self.col_repeat.min(MAX_NON_EMPTY_COL_REPEAT),
                        effective,
                    ));
                }
                self.col_idx = self.col_idx.saturating_add(self.col_repeat);
                self.cell_text.clear();
                self.cell_fallback.clear();
            }
            b"table-row" if self.in_row => {
                self.in_row = false;
                if !self.row_cells.is_empty() {
                    let max_rows = self.row_repeat.min(MAX_NON_EMPTY_ROW_REPEAT);
                    let mut emit_start = 0u64;
                    let tc = u64::from(self.target_col);
                    if self.header_status == OdsHeaderStatus::Unchecked {
                        let mut cell_strs: Vec<&str> = Vec::new();
                        for (_, c_rep, val) in &self.row_cells {
                            for _ in 0..*c_rep {
                                cell_strs.push(val.as_str());
                            }
                        }
                        if looks_like_header_row(&cell_strs) {
                            self.header_status = OdsHeaderStatus::HasHeaders;
                            for (c_start, c_rep, val) in &self.row_cells {
                                if tc >= *c_start && tc < c_start.saturating_add(*c_rep) {
                                    self.header_val = Some(val.clone());
                                    break;
                                }
                            }
                            emit_start = 1;
                        } else {
                            self.header_status = OdsHeaderStatus::Headerless;
                        }
                    }
                    let tr = u64::from(self.target_row);
                    if tr >= self.row_idx.saturating_add(emit_start)
                        && tr < self.row_idx.saturating_add(max_rows)
                    {
                        for (c_start, c_rep, val) in &self.row_cells {
                            if tc >= *c_start && tc < c_start.saturating_add(*c_rep) {
                                return (true, Some(val.clone()));
                            }
                        }
                    }
                    self.row_cells.clear();
                }
                self.row_idx = self.row_idx.saturating_add(self.row_repeat);
            }
            b"table" if self.in_target_sheet => return (true, None),
            _ => {}
        }
        (false, None)
    }
}

struct NoopCanonicalSink;

impl CanonicalTextSink for NoopCanonicalSink {
    fn on_text_chunk(
        &mut self,
        _part_path: &str,
        _text: String,
        _start: u64,
        _end: u64,
    ) -> Result<(), ExtractError> {
        Ok(())
    }
}

fn scan_ods_content_for_cell(
    archive: &ZipArchive,
    entry: &crate::zip::ZipEntryMeta,
    target_sheet: &str,
    target_row: u32,
    target_col: u32,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(bool, Option<String>, Option<String>), ExtractError> {
    let mut xml = open_zip_xml_reader(archive, entry, quota, ctx)?;
    let mut buf = Vec::with_capacity(4096);
    let mut xml_depth = 0usize;
    let mut aux_parser = OdsAuxTextParser::new();
    let mut noop_sink = NoopCanonicalSink;
    let mut dummy_state = crate::office::CanonicalTextState::new(entry.name.clone());
    let mut st = OdsCellScanState::new(target_sheet, target_row, target_col);

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();
        let ev = match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                return Err(map_xml_error(err));
            }
        };

        let aux_was_active = aux_parser.is_active();
        aux_parser.handle_event(&ev, xml.decoder(), &mut dummy_state, &mut noop_sink)?;
        let aux_active = aux_was_active || aux_parser.is_active();

        let dec = xml.decoder();
        match &ev {
            Event::Start(start) => {
                xml_depth += 1;
                if xml_depth > MAX_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "ODS XML depth exceeded",
                    )));
                }
                if !aux_active {
                    st.handle_start(start, dec)?;
                }
            }
            Event::Empty(empty) => {
                if !aux_active {
                    st.handle_empty(empty, dec)?;
                }
            }
            Event::End(end) => {
                xml_depth = xml_depth.saturating_sub(1);
                if !aux_active {
                    let (stop, found) = st.handle_end(end);
                    if let Some(val) = found {
                        return Ok((
                            st.header_status == OdsHeaderStatus::HasHeaders,
                            st.header_val,
                            Some(val),
                        ));
                    }
                    if stop {
                        break;
                    }
                }
            }
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
                if !aux_active
                    && st.cell_phase == OdsCellPhase::InText
                    && let Some(piece) = resolve_xml_text_event(&ev, dec)?
                {
                    st.cell_text.push_str(&piece);
                }
            }
            _ => {}
        }
    }

    Ok((
        st.header_status == OdsHeaderStatus::HasHeaders,
        st.header_val,
        None,
    ))
}

fn merge_pdf_leaf_meta(base: &mut ResolvedContextMeta, extra: ResolvedContextMeta) {
    if extra.format.is_some() {
        base.format = extra.format;
    }
    if extra.part_path.is_some() {
        base.part_path = extra.part_path;
    }
    if extra.schema.is_some() {
        base.schema = extra.schema;
    }
    if extra.table.is_some() {
        base.table = extra.table;
    }
    if extra.row_locator.is_some() {
        base.row_locator = extra.row_locator;
    }
    if extra.column_name.is_some() {
        base.column_name = extra.column_name;
    }
    if extra.header_line.is_some() {
        base.header_line = extra.header_line;
    }
}

enum PdfDelegateSearchOutcome {
    Verified(Box<ResolveOutcome>),
    Abort(String),
    Fallback {
        first_resolved: Option<Box<ResolveOutcome>>,
        first_empty_resolved: Option<Box<ResolveOutcome>>,
        last_err: Option<String>,
    },
}

#[allow(clippy::too_many_arguments)]
fn resolve_pdf_page_via_delegates(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    page: u32,
    range_opt: Option<(u64, u64)>,
    delegate_range: Option<(u64, u64)>,
    base_meta: &ResolvedContextMeta,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    delegates: &[Arc<dyn LocatorResolverDelegate>],
) -> PdfDelegateSearchOutcome {
    let leaf_segments: Vec<ads_types::LocatorSegment> = match delegate_range {
        Some((start, end)) => vec![
            ads_types::LocatorSegment::DocumentPage { page },
            ads_types::LocatorSegment::FileByteRange { start, end },
        ],
        None => vec![ads_types::LocatorSegment::DocumentPage { page }],
    };
    let hint = name_hint.unwrap_or("");

    let mut first_resolved: Option<ResolveOutcome> = None;
    let mut first_empty_resolved: Option<ResolveOutcome> = None;
    let mut last_err: Option<String> = None;

    for delegate in delegates {
        let candidate = match delegate.resolve_document_page_text(source, name_hint, page, ctx) {
            Ok(Some(text)) => Some((text, None)),
            Ok(None) => {
                let mut src_handle = Arc::clone(source);
                match delegate.resolve_locator_text_leaf(&mut src_handle, hint, &leaf_segments, ctx)
                {
                    Ok(Some(leaf)) => Some((leaf.text, Some(leaf.metadata))),
                    Ok(None) => None,
                    Err(err @ (ExtractError::Cancelled | ExtractError::Quota(_))) => {
                        return PdfDelegateSearchOutcome::Abort(err.to_string());
                    }
                    Err(err) => {
                        last_err = Some(err.to_string());
                        None
                    }
                }
            }
            Err(err @ (ExtractError::Cancelled | ExtractError::Quota(_))) => {
                return PdfDelegateSearchOutcome::Abort(err.to_string());
            }
            Err(err) => {
                last_err = Some(err.to_string());
                None
            }
        };

        let Some((text, opt_meta)) = candidate else {
            continue;
        };

        let mut delegate_meta = base_meta.clone();
        if let Some(m) = opt_meta {
            merge_pdf_leaf_meta(&mut delegate_meta, m);
        }

        if text.trim().is_empty() {
            if first_empty_resolved.is_none() {
                let outcome = verify_leaf_text_with_optional_range(
                    &text,
                    range_opt,
                    false,
                    req,
                    rule,
                    master_key,
                    delegate_meta,
                );
                if matches!(&outcome, ResolveOutcome::Resolved(_)) {
                    first_empty_resolved = Some(outcome);
                } else if let ResolveOutcome::IoError(msg) = outcome {
                    last_err = Some(msg);
                }
            }
            continue;
        }

        let outcome = verify_leaf_text_with_optional_range(
            &text,
            range_opt,
            false,
            req,
            rule,
            master_key,
            delegate_meta,
        );
        if matches!(
            &outcome,
            ResolveOutcome::Resolved(span) if span.status == SpanVerifyStatus::Verified
        ) {
            return PdfDelegateSearchOutcome::Verified(Box::new(outcome));
        }
        if first_resolved.is_none() && matches!(&outcome, ResolveOutcome::Resolved(_)) {
            first_resolved = Some(outcome);
        } else if let ResolveOutcome::IoError(msg) = outcome {
            last_err = Some(msg);
        }
    }

    PdfDelegateSearchOutcome::Fallback {
        first_resolved: first_resolved.map(Box::new),
        first_empty_resolved: first_empty_resolved.map(Box::new),
        last_err,
    }
}

/// Resolves `PDF` `[DocumentPage { page }]` or `[DocumentPage { page }, FileByteRange { start, end }]`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn resolve_pdf_page_from_source(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    page: u32,
    range_opt: Option<(u64, u64)>,
    archive_path: Option<String>,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    delegates: &[Arc<dyn LocatorResolverDelegate>],
) -> ResolveOutcome {
    // 1. Try built-in pure-Rust PDF page extractor first.
    let mut input = ExtractInput::from_random_access(Arc::clone(source));
    let builtin_res = extract_pdf_page_text(&mut input, ctx, page);

    let leaf_meta = ResolvedContextMeta {
        format: Some(String::from("pdf")),
        part_path: Some(format!("page/{page}")),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    let delegate_range = (!has_trailing_utf8_span(req.locator))
        .then_some(range_opt)
        .flatten();
    match builtin_res {
        Ok(Some(text)) => {
            let primary = verify_leaf_text_with_optional_range(
                &text,
                range_opt,
                false,
                req,
                rule,
                master_key,
                leaf_meta.clone(),
            );
            if matches!(
                &primary,
                ResolveOutcome::Resolved(span) if span.status == SpanVerifyStatus::Verified
            ) || delegates.is_empty()
            {
                return primary;
            }
            // Built-in PDF text did not verify (e.g. scan ran with PDFium-first or escalated
            // on another page); try delegates and prefer a verified delegate span.
            match resolve_pdf_page_via_delegates(
                source,
                name_hint,
                page,
                range_opt,
                delegate_range,
                &leaf_meta,
                ctx,
                req,
                rule,
                master_key,
                delegates,
            ) {
                PdfDelegateSearchOutcome::Verified(outcome) => *outcome,
                PdfDelegateSearchOutcome::Abort(err) => ResolveOutcome::IoError(err),
                PdfDelegateSearchOutcome::Fallback { .. } => primary,
            }
        }
        other => {
            if let Err(PdfFail::Hard(err @ (ExtractError::Cancelled | ExtractError::Quota(_)))) =
                &other
            {
                return ResolveOutcome::IoError(err.to_string());
            }
            match resolve_pdf_page_via_delegates(
                source,
                name_hint,
                page,
                range_opt,
                delegate_range,
                &leaf_meta,
                ctx,
                req,
                rule,
                master_key,
                delegates,
            ) {
                PdfDelegateSearchOutcome::Verified(outcome) => *outcome,
                PdfDelegateSearchOutcome::Abort(err) => ResolveOutcome::IoError(err),
                PdfDelegateSearchOutcome::Fallback {
                    first_resolved,
                    first_empty_resolved,
                    last_err,
                } => {
                    if let Some(fallback) = first_resolved {
                        return *fallback;
                    }
                    if let Some(err) = last_err {
                        return ResolveOutcome::IoError(err);
                    }
                    if let Some(empty_fallback) = first_empty_resolved {
                        return *empty_fallback;
                    }
                    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
                    match other {
                        Ok(None) => ResolveOutcome::Resolved(ResolvedLocatorSpan {
                            matched_value: Zeroizing::new(String::new()),
                            status: if is_ext {
                                SpanVerifyStatus::Unverifiable
                            } else {
                                SpanVerifyStatus::NotAMatch
                            },
                            context_window: Zeroizing::new(String::new()),
                            match_range_in_window: 0..0,
                            leaf_window_byte_offset: 0,
                            leaf_coordinates_non_utf8: false,
                            metadata: leaf_meta,
                        }),
                        Err(PdfFail::Escalate(reason)) => ResolveOutcome::IoError(format!(
                            "PDF unsupported in fast resolver: {reason:?}"
                        )),
                        Err(PdfFail::Hard(err)) => ResolveOutcome::IoError(err.to_string()),
                        Ok(Some(_)) => unreachable!(),
                    }
                }
            }
        }
    }
}

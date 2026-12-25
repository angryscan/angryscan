//! Read-only Office (`OOXML`, `ODF`), `PDF`, `RTF`, and `EML` locator content extraction.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{BufReader, Read as _};
use std::sync::Arc;

use quick_xml::events::Event;
use quick_xml::reader::Reader;

use crate::archive::ContainerQuotaState;
use crate::context::ExtractContext;
use crate::contracts::{EscalateReason, ExtractError};
use crate::email::extract_eml_header_value;
use crate::odf::{
    OdsAuxTextParser, extract_odf_text_part_to_sink, extract_ods_aux_text_to_sink,
    parse_odf_space_count, parse_ods_cell_fallback_value, parse_ods_table_name, parse_repeat_attr,
};
use crate::office::{
    CanonicalTextSink, CanonicalTextState, MAX_XML_DEPTH, find_zip_entry, is_supported_zip_entry,
    map_xml_error, resolve_xml_text_event,
};
use crate::ooxml::{
    OoxmlPartDialect, XlsxAuxPartKind, XlsxCellType, extract_ooxml_text_part_to_sink,
    extract_xlsx_aux_part_to_sink, parse_cell_attrs, parse_row_attr,
};
use crate::pdf::{PdfFail, extract_pdf_page_text};
use crate::rtf::decode_rtf_stream;
use crate::source::{ExtractInput, RandomAccessReader, RandomAccessSource};
use crate::structured::looks_like_header_row;
use crate::zip::{ZipArchive, ZipEntryMeta};

const MAX_NON_EMPTY_COL_REPEAT: u64 = 64;
const MAX_NON_EMPTY_ROW_REPEAT: u64 = 64;

/// Target canonical logical UTF-8 text stream to slice via [`read_canonical_text_window`].
#[derive(Clone, Copy)]
pub enum CanonicalTextSource<'a> {
    /// `DOCX` XML text part (`word/document.xml`, headers, footers, comments, footnotes, endnotes).
    DocxPart {
        /// Opened `OOXML` ZIP container.
        archive: &'a ZipArchive,
        /// Exact or case-insensitive archive part path.
        part_path: &'a str,
    },
    /// `PPTX` slide or notes XML part (`ppt/slides/slide*.xml`, `ppt/notesSlides/notesSlide*.xml`).
    PptxPart {
        /// Opened `OOXML` ZIP container.
        archive: &'a ZipArchive,
        /// Exact or case-insensitive archive part path.
        part_path: &'a str,
    },
    /// `XLSX` auxiliary XML part (`comments`, `threadedComments`, `revisions`, `pivotCache`).
    XlsxAuxPart {
        /// Opened `OOXML` ZIP container.
        archive: &'a ZipArchive,
        /// Exact or case-insensitive archive part path.
        part_path: &'a str,
        /// Classified auxiliary part dialect.
        kind: XlsxAuxPartKind,
    },
    /// `ODT` / `ODP` / `ODS` canonical XML text part (`content.xml` or `styles.xml`).
    OdfTextPart {
        /// Opened `ODF` ZIP container.
        archive: &'a ZipArchive,
        /// Exact or case-insensitive archive part path.
        part_path: &'a str,
        /// Restrict extraction to master-page headers/footers (`true` for `styles.xml`).
        headers_footers_only: bool,
    },
    /// `ODS` auxiliary annotation/shape text stream inside `content.xml`.
    OdsAuxContent {
        /// Opened `ODS` ZIP container.
        archive: &'a ZipArchive,
        /// Exact or case-insensitive archive part path (`content.xml`).
        part_path: &'a str,
    },
    /// Decoded `RTF` logical UTF-8 stream.
    RtfStream {
        /// Underlying random-access `RTF` byte source.
        source: &'a dyn RandomAccessSource,
    },
}

impl fmt::Debug for CanonicalTextSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DocxPart { part_path, .. } => f
                .debug_struct("CanonicalTextSource::DocxPart")
                .field("part_path", part_path)
                .finish_non_exhaustive(),
            Self::PptxPart { part_path, .. } => f
                .debug_struct("CanonicalTextSource::PptxPart")
                .field("part_path", part_path)
                .finish_non_exhaustive(),
            Self::XlsxAuxPart {
                part_path, kind, ..
            } => f
                .debug_struct("CanonicalTextSource::XlsxAuxPart")
                .field("part_path", part_path)
                .field("kind", kind)
                .finish_non_exhaustive(),
            Self::OdfTextPart {
                part_path,
                headers_footers_only,
                ..
            } => f
                .debug_struct("CanonicalTextSource::OdfTextPart")
                .field("part_path", part_path)
                .field("headers_footers_only", headers_footers_only)
                .finish_non_exhaustive(),
            Self::OdsAuxContent { part_path, .. } => f
                .debug_struct("CanonicalTextSource::OdsAuxContent")
                .field("part_path", part_path)
                .finish_non_exhaustive(),
            Self::RtfStream { source } => f
                .debug_struct("CanonicalTextSource::RtfStream")
                .field("len", &source.len())
                .finish(),
        }
    }
}

/// Bounded UTF-8 window captured from a format's canonical logical text stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTextWindow {
    /// UTF-8 substring covering `[actual_start, actual_start + text.len())`.
    pub text: String,
    /// Logical byte offset where `text` begins (`None` if no bytes intersected the window).
    pub actual_start: Option<u64>,
    /// Total logical UTF-8 byte length of the canonical stream.
    pub total_len: u64,
}

/// Decoded UTF-8 cell value and optional detected header column name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedCell {
    /// Decoded UTF-8 text of the addressed cell (empty if blank or absent).
    pub text: String,
    /// Header column name when the sheet/table begins with a header row (`None` if headerless).
    pub column_name: Option<String>,
}

/// Error returned when built-in pure-Rust `PDF` page or attachment reading cannot satisfy a locator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfLocateError {
    /// Built-in fast `PDF` reader requires higher-tier plugin escalation (e.g. `PDFium` / `OCR`).
    Escalate(EscalateReason),
    /// Hard extraction, cancellation, or anti-bomb quota failure.
    Hard(ExtractError),
}

struct BoundedRangeSink {
    keep_start: u64,
    keep_end: u64,
    actual_start: Option<u64>,
    next_expected: u64,
    total_len: u64,
    buf: String,
}

impl BoundedRangeSink {
    fn new(target_start: u64, target_end: u64, pad: u64) -> Self {
        Self {
            keep_start: target_start.saturating_sub(pad),
            keep_end: target_end.saturating_add(pad),
            actual_start: None,
            next_expected: 0,
            total_len: 0,
            buf: String::new(),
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

fn require_supported_part<'a>(
    archive: &'a ZipArchive,
    part_path: &str,
    not_found_prefix: &str,
    unsupported_prefix: &str,
) -> Result<&'a ZipEntryMeta, ExtractError> {
    let Some(entry) = find_zip_entry(archive, part_path) else {
        return Err(ExtractError::Corrupt(format!(
            "{not_found_prefix}: {part_path}"
        )));
    };
    if !is_supported_zip_entry(entry) {
        return Err(ExtractError::Corrupt(format!(
            "{unsupported_prefix}: {part_path}"
        )));
    }
    Ok(entry)
}

/// Streams `source` and captures the bounded UTF-8 slice surrounding `[target_start, target_end)`
/// with `pad_bytes` of context on each side.
pub fn read_canonical_text_window(
    source: CanonicalTextSource<'_>,
    target_start: u64,
    target_end: u64,
    pad_bytes: u64,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<CanonicalTextWindow, ExtractError> {
    let mut sink = BoundedRangeSink::new(target_start, target_end, pad_bytes);
    match source {
        CanonicalTextSource::DocxPart { archive, part_path } => {
            let entry = require_supported_part(
                archive,
                part_path,
                "OOXML part not found",
                "unsupported or encrypted OOXML part",
            )?;
            extract_ooxml_text_part_to_sink(
                archive,
                entry,
                quota,
                ctx,
                None,
                OoxmlPartDialect::Docx,
                &mut sink,
            )?;
        }
        CanonicalTextSource::PptxPart { archive, part_path } => {
            let entry = require_supported_part(
                archive,
                part_path,
                "OOXML part not found",
                "unsupported or encrypted OOXML part",
            )?;
            extract_ooxml_text_part_to_sink(
                archive,
                entry,
                quota,
                ctx,
                None,
                OoxmlPartDialect::Pptx,
                &mut sink,
            )?;
        }
        CanonicalTextSource::XlsxAuxPart {
            archive,
            part_path,
            kind,
        } => {
            let entry = require_supported_part(
                archive,
                part_path,
                "XLSX aux part not found",
                "unsupported or encrypted XLSX aux part",
            )?;
            extract_xlsx_aux_part_to_sink(archive, entry, kind, quota, ctx, &mut sink)?;
        }
        CanonicalTextSource::OdfTextPart {
            archive,
            part_path,
            headers_footers_only,
        } => {
            let entry = require_supported_part(
                archive,
                part_path,
                "ODF part not found",
                "unsupported or encrypted ODF part",
            )?;
            let _ = extract_odf_text_part_to_sink(
                archive,
                entry,
                quota,
                ctx,
                None,
                headers_footers_only,
                &mut sink,
            )?;
        }
        CanonicalTextSource::OdsAuxContent { archive, part_path } => {
            let entry = require_supported_part(
                archive,
                part_path,
                "ODF part not found",
                "unsupported or encrypted ODF part",
            )?;
            extract_ods_aux_text_to_sink(archive, entry, quota, ctx, &mut sink)?;
        }
        CanonicalTextSource::RtfStream { source: rtf_src } => {
            let _ = decode_rtf_stream(RandomAccessReader::new(rtf_src), ctx, quota, &mut sink)?;
        }
    }

    Ok(CanonicalTextWindow {
        text: sink.buf,
        actual_start: sink.actual_start,
        total_len: sink.total_len,
    })
}

/// Identifies the canonical `ODF` format (`"ods"`, `"odt"`, or `"odp"`) of `archive` from its
/// `mimetype` entry or optional `ext_lower` filename extension hint.
#[must_use]
pub fn detect_odf_format(
    archive: &ZipArchive,
    ext_lower: Option<&str>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Option<&'static str> {
    if let Some(mime_entry) = find_zip_entry(archive, "mimetype")
        && is_supported_zip_entry(mime_entry)
        && mime_entry.uncompressed_size <= 256
        && let Ok(mut reader) = archive.open_quota_entry_reader(
            mime_entry,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
        )
    {
        let mut buf = Vec::with_capacity(128);
        if reader.by_ref().take(256).read_to_end(&mut buf).is_ok()
            && let Ok(s) = std::str::from_utf8(&buf)
        {
            let trimmed = s.trim();
            if trimmed.starts_with("application/vnd.oasis.opendocument.spreadsheet") {
                return Some("ods");
            }
            if trimmed.starts_with("application/vnd.oasis.opendocument.text") {
                return Some("odt");
            }
            if trimmed.starts_with("application/vnd.oasis.opendocument.presentation") {
                return Some("odp");
            }
        }
    }

    match ext_lower {
        Some("ods" | "ots") => Some("ods"),
        Some("odt" | "ott") => Some("odt"),
        Some("odp" | "otp") => Some("odp"),
        _ => None,
    }
}

/// Reads a single 1-based `(target_row, target_col)` cell and optional header column name from an
/// `XLSX` worksheet `part_path` inside `archive`.
pub fn read_xlsx_cell(
    archive: &ZipArchive,
    part_path: &str,
    target_row: u32,
    target_col: u32,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<LocatedCell, ExtractError> {
    let entry = require_supported_part(
        archive,
        part_path,
        "XLSX worksheet not found",
        "unsupported or encrypted XLSX worksheet",
    )?;
    let (first_row_cells, target_cell_raw) =
        scan_xlsx_sheet_for_cell(archive, entry, target_row, target_col, quota, ctx)?;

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
        load_selected_shared_strings(archive, &needed_sst, quota, ctx)?
    };

    let mut first_row_cols: Vec<(u32, &str)> = Vec::with_capacity(first_row_cells.len());
    for (col, (ctype, raw)) in &first_row_cells {
        let val =
            resolve_raw_cell_borrowed(*ctype, raw, &sst_map).map_err(ExtractError::Corrupt)?;
        if !val.is_empty() {
            first_row_cols.push((*col, val));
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
    let text = match target_cell_raw {
        Some((ctype, ref raw)) => resolve_raw_cell_borrowed(ctype, raw, &sst_map)
            .map(str::to_owned)
            .map_err(ExtractError::Corrupt)?,
        None => String::new(),
    };

    Ok(LocatedCell { text, column_name })
}

/// Reads a single 1-based `(target_row, target_col)` cell and optional header column name from an
/// `ODS` table `sheet_name` inside `part_path` (`content.xml`).
pub fn read_ods_cell(
    archive: &ZipArchive,
    part_path: &str,
    sheet_name: &str,
    target_row: u32,
    target_col: u32,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<LocatedCell, ExtractError> {
    let entry = require_supported_part(
        archive,
        part_path,
        "ODS part not found",
        "unsupported or encrypted ODS part",
    )?;
    let (has_headers, header_opt, cell_opt) = scan_ods_content_for_cell(
        archive, entry, sheet_name, target_row, target_col, quota, ctx,
    )?;
    let column_name = if has_headers {
        Some(header_opt.unwrap_or_else(|| format!("col_{target_col}")))
    } else {
        None
    };
    Ok(LocatedCell {
        text: cell_opt.unwrap_or_default(),
        column_name,
    })
}

/// Extracts the canonical UTF-8 text of a 1-based `PDF` page using [`crate::PdfFastExtractor`]'s
/// pure-Rust preflight and content-stream interpreter.
pub fn read_pdf_page_text(
    source: &Arc<dyn RandomAccessSource>,
    page_num_1_based: u32,
    ctx: &ExtractContext<'_>,
) -> Result<Option<String>, PdfLocateError> {
    let mut input = ExtractInput::from_random_access(Arc::clone(source));
    match extract_pdf_page_text(&mut input, ctx, page_num_1_based) {
        Ok(opt) => Ok(opt),
        Err(PdfFail::Escalate(reason)) => Err(PdfLocateError::Escalate(reason)),
        Err(PdfFail::Hard(err)) => Err(PdfLocateError::Hard(err)),
    }
}

/// Extracts the decoded UTF-8 value of an `EML` RFC 5322 header (`column`) from `source`.
pub fn read_eml_header_value(
    source: &dyn RandomAccessSource,
    column: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Option<String>, ExtractError> {
    extract_eml_header_value(source, column, quota, ctx)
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
    entry: &'a ZipEntryMeta,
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
    entry: &ZipEntryMeta,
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
    entry: &ZipEntryMeta,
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
    let mut dummy_state = CanonicalTextState::new(entry.name.clone());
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

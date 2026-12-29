//! Read-only format-aware resolvers for `XLSX`, `ODS`, `DOCX`, `PPTX`, `ODT`, `ODP`, `RTF`, and `PDF`.

use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;

use ads_mem::{BufferLease, LeaseOutcome};
use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus, has_trailing_utf8_span, is_external_analyzer_locator,
};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event as XmlEvent;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use ads_extract::archive::ContainerQuotaState;
use ads_extract::context::ExtractContext;
use ads_extract::contracts::ExtractError;
use ads_extract::locate::{
    CanonicalTextSource, CanonicalTextWindow, PdfLocateError, read_canonical_text_window,
    read_ods_cell, read_pdf_page_text, read_xlsx_cell,
};
use ads_extract::looks_like_header_row;
use ads_extract::office::{find_zip_entry, is_supported_zip_entry, resolve_xml_text_event};
use ads_extract::ooxml::{XlsxAuxPartKind, XlsxCellType, parse_cell_attrs, parse_row_attr};
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::{ZipArchive, ZipEntryMeta};

use super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window,
    verify_leaf_text_with_optional_range, verify_utf8_span_window,
};
use super::{FileRandomAccessSource, LocatorResolverDelegate, create_private_stage_file};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OoxmlTextPartKind {
    Docx,
    Pptx,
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
fn verify_canonical_window(
    window: CanonicalTextWindow,
    target_start: u64,
    target_end: u64,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
    meta: ResolvedContextMeta,
) -> ResolveOutcome {
    let buf = Zeroizing::new(window.text);
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let max_match = rule.effective_max_match_bytes(is_ext) as u64;
    if target_start > target_end
        || target_end > window.total_len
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

    let Some(base) = window.actual_start else {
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

    if target_start < base || target_end > base + buf.len() as u64 {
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
    if !buf.is_char_boundary(rel_s) || !buf.is_char_boundary(rel_e) {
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
    let is_at_end = base + buf.len() as u64 >= window.total_len;
    let status = match verify_utf8_span_window(
        &buf,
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

    let matched_value = Zeroizing::new(String::from(&buf[rel_s..rel_e]));
    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let (context_window, match_range_in_window) = build_context_window(&buf, rel_s..rel_e, radius);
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

fn check_part_exists_and_supported(
    archive: &ZipArchive,
    part_path: &str,
    not_found_prefix: &str,
    unsupported_prefix: &str,
) -> Option<ResolveOutcome> {
    let Some(entry) = find_zip_entry(archive, part_path) else {
        return Some(ResolveOutcome::IoError(format!(
            "{not_found_prefix}: {part_path}"
        )));
    };
    if !is_supported_zip_entry(entry) {
        return Some(ResolveOutcome::IoError(format!(
            "{unsupported_prefix}: {part_path}"
        )));
    }
    None
}

/// Resolves `DOCX` / `PPTX` `[ArchiveEntry { path }, FileByteRange { start, end }]`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_ooxml_text_part(
    archive: &ZipArchive,
    part_path: &str,
    kind: OoxmlTextPartKind,
    raw_start: u64,
    raw_end: u64,
    archive_path: Option<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    if let Some(outcome) = check_part_exists_and_supported(
        archive,
        part_path,
        "OOXML part not found",
        "unsupported or encrypted OOXML part",
    ) {
        return outcome;
    }

    let (format, source) = match kind {
        OoxmlTextPartKind::Docx => ("docx", CanonicalTextSource::DocxPart { archive, part_path }),
        OoxmlTextPartKind::Pptx => ("pptx", CanonicalTextSource::PptxPart { archive, part_path }),
    };
    let meta = ResolvedContextMeta {
        format: Some(String::from(format)),
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let window = match read_canonical_text_window(source, raw_start, raw_end, pad, quota, ctx) {
        Ok(w) => w,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    verify_canonical_window(window, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `RTF` logical UTF-8 `[FileByteRange { start, end }]` at `depth >= 0`.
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
    let window = match read_canonical_text_window(
        CanonicalTextSource::RtfStream { source },
        raw_start,
        raw_end,
        pad,
        &quota,
        ctx,
    ) {
        Ok(w) => w,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    verify_canonical_window(window, raw_start, raw_end, req, rule, master_key, meta)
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
    if let Some(outcome) = check_part_exists_and_supported(
        archive,
        part_path,
        "XLSX aux part not found",
        "unsupported or encrypted XLSX aux part",
    ) {
        return outcome;
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("xlsx")),
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let window = match read_canonical_text_window(
        CanonicalTextSource::XlsxAuxPart {
            archive,
            part_path,
            kind,
        },
        raw_start,
        raw_end,
        pad,
        quota,
        ctx,
    ) {
        Ok(w) => w,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    verify_canonical_window(window, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `XLSX` `[ArchiveEntry { path }, SpreadsheetCell { sheet, row, col }]` (**1-based**).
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
    let cell = match read_xlsx_cell(archive, part_path, target_row, target_col, quota, ctx) {
        Ok(c) => c,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let cell_text = Zeroizing::new(cell.text);
    let meta = ResolvedContextMeta {
        format: Some(String::from("xlsx")),
        sheet_name: Some(sheet_name.to_owned()),
        row: Some(target_row),
        col: Some(target_col),
        column_name: cell.column_name,
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    verify_leaf_text_with_optional_range(&cell_text, utf8_span, true, req, rule, master_key, meta)
}

const MAX_BATCH_XML_DEPTH: usize = 256;
const INITIAL_BATCH_SST_LEASE_BYTES: u64 = 64 * 1024;

enum BatchXlsxSstBacking {
    InMemory {
        entries: Vec<Zeroizing<String>>,
        _leases: Vec<BufferLease>,
    },
    Spilled {
        spans: Vec<(u64, usize)>,
        file: FileRandomAccessSource,
        _temp: NamedTempFile,
    },
}

enum BatchXlsxSstBuilder {
    InMemory {
        entries: Vec<Zeroizing<String>>,
        leases: Vec<BufferLease>,
        leased_bytes: u64,
        used_bytes: u64,
    },
    Spilled {
        spans: Vec<(u64, usize)>,
        writer: BufWriter<NamedTempFile>,
        offset: u64,
    },
}

impl BatchXlsxSstBuilder {
    fn new(ctx: &ExtractContext<'_>, stage_dir: Option<&Path>) -> Result<Self, ExtractError> {
        match ctx
            .governor
            .try_acquire_child_budget(ctx.depth, INITIAL_BATCH_SST_LEASE_BYTES)?
            .into_outcome()
        {
            LeaseOutcome::InMemory(lease) => Ok(Self::InMemory {
                entries: Vec::new(),
                leases: vec![lease],
                leased_bytes: INITIAL_BATCH_SST_LEASE_BYTES,
                used_bytes: 0,
            }),
            LeaseOutcome::SpillToDisk => Self::new_spilled(stage_dir),
        }
    }

    fn new_spilled(stage_dir: Option<&Path>) -> Result<Self, ExtractError> {
        let tmp =
            create_private_stage_file(stage_dir, "ads-reveal-sst-").map_err(ExtractError::Io)?;
        Ok(Self::Spilled {
            spans: Vec::new(),
            writer: BufWriter::with_capacity(64 * 1024, tmp),
            offset: 0,
        })
    }

    fn push(
        &mut self,
        entry: Zeroizing<String>,
        ctx: &ExtractContext<'_>,
        stage_dir: Option<&Path>,
    ) -> Result<(), ExtractError> {
        let entry_mem = (entry.capacity() as u64)
            .saturating_add(std::mem::size_of::<Zeroizing<String>>() as u64);

        let should_spill = match self {
            Self::InMemory {
                leases,
                leased_bytes,
                used_bytes,
                ..
            } => {
                let next_used = used_bytes.saturating_add(entry_mem);
                if next_used > *leased_bytes {
                    let grow = (next_used - *leased_bytes).max(INITIAL_BATCH_SST_LEASE_BYTES);
                    match ctx
                        .governor
                        .try_acquire_child_budget(ctx.depth, grow)?
                        .into_outcome()
                    {
                        LeaseOutcome::InMemory(extra) => {
                            leases.push(extra);
                            *leased_bytes = leased_bytes.saturating_add(grow);
                            false
                        }
                        LeaseOutcome::SpillToDisk => true,
                    }
                } else {
                    false
                }
            }
            Self::Spilled { .. } => false,
        };

        if should_spill {
            let existing = match std::mem::replace(self, Self::new_spilled(stage_dir)?) {
                Self::InMemory { entries, .. } => entries,
                Self::Spilled { .. } => Vec::new(),
            };
            for prev in existing {
                self.write_spilled_entry(&prev)?;
            }
        }

        match self {
            Self::InMemory {
                entries,
                used_bytes,
                ..
            } => {
                *used_bytes = used_bytes.saturating_add(entry_mem);
                entries.push(entry);
                Ok(())
            }
            Self::Spilled { .. } => self.write_spilled_entry(&entry),
        }
    }

    fn write_spilled_entry(&mut self, entry: &Zeroizing<String>) -> Result<(), ExtractError> {
        let Self::Spilled {
            spans,
            writer,
            offset,
        } = self
        else {
            unreachable!();
        };
        let bytes = entry.as_bytes();
        writer.write_all(bytes)?;
        let start = *offset;
        let len = bytes.len();
        *offset = offset.saturating_add(len as u64);
        spans.push((start, len));
        Ok(())
    }

    fn finish(self) -> Result<BatchXlsxSst, ExtractError> {
        match self {
            Self::InMemory {
                entries, leases, ..
            } => Ok(BatchXlsxSst {
                backing: BatchXlsxSstBacking::InMemory {
                    entries,
                    _leases: leases,
                },
            }),
            Self::Spilled {
                spans,
                mut writer,
                offset,
            } => {
                writer.flush()?;
                let tmp = writer
                    .into_inner()
                    .map_err(|e| ExtractError::Io(e.into_error().to_string()))?;
                let read_file = tmp.reopen()?;
                Ok(BatchXlsxSst {
                    backing: BatchXlsxSstBacking::Spilled {
                        spans,
                        file: FileRandomAccessSource::from_file(read_file, offset),
                        _temp: tmp,
                    },
                })
            }
        }
    }
}

/// Strictly batch-scoped XLSX `sharedStrings.xml` table, bounded by `MemoryGovernor` with
/// private `stage_dir` spill-to-disk, zeroized and dropped when the enclosing file group finishes.
pub(crate) struct BatchXlsxSst {
    backing: BatchXlsxSstBacking,
}

impl BatchXlsxSst {
    fn empty() -> Self {
        Self {
            backing: BatchXlsxSstBacking::InMemory {
                entries: Vec::new(),
                _leases: Vec::new(),
            },
        }
    }

    #[allow(clippy::too_many_lines)]
    fn load(
        archive: &ZipArchive,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
        stage_dir: Option<&Path>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self, ExtractError> {
        let Some(entry) = find_zip_entry(archive, "xl/sharedStrings.xml") else {
            return Ok(Self::empty());
        };
        if !is_supported_zip_entry(entry) {
            return Err(ExtractError::Corrupt(String::from(
                "unsupported or encrypted xl/sharedStrings.xml",
            )));
        }

        let quota_reader = archive.open_quota_entry_reader(
            entry,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
        )?;
        let mut xml = XmlReader::from_reader(BufReader::with_capacity(64 * 1024, quota_reader));
        xml.config_mut().check_end_names = true;

        let mut builder = BatchXlsxSstBuilder::new(ctx, stage_dir)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(4096));
        let mut xml_depth = 0usize;
        let mut in_si = false;
        let mut in_t = false;
        let mut phonetic_depth = 0usize;
        let mut cur_text = Zeroizing::new(String::new());

        loop {
            if cancel() {
                return Err(ExtractError::Cancelled);
            }
            ctx.check_cancelled()?;
            quota.tripwire.check()?;
            buf.clear();
            match xml.read_event_into(&mut buf) {
                Ok(XmlEvent::Eof) => break,
                Ok(XmlEvent::Start(ref s)) => {
                    xml_depth += 1;
                    if xml_depth > MAX_BATCH_XML_DEPTH {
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
                Ok(XmlEvent::Empty(ref e)) if e.local_name().as_ref() == b"si" => {
                    builder.push(Zeroizing::new(String::new()), ctx, stage_dir)?;
                }
                Ok(XmlEvent::End(ref e)) => {
                    xml_depth = xml_depth.saturating_sub(1);
                    match e.local_name().as_ref() {
                        b"si" if in_si => {
                            let val =
                                std::mem::replace(&mut cur_text, Zeroizing::new(String::new()));
                            builder.push(val, ctx, stage_dir)?;
                            in_si = false;
                            in_t = false;
                            phonetic_depth = 0;
                        }
                        b"rPh" if in_si => phonetic_depth = phonetic_depth.saturating_sub(1),
                        b"t" if in_si && phonetic_depth == 0 => in_t = false,
                        _ => {}
                    }
                }
                Ok(ev @ (XmlEvent::Text(_) | XmlEvent::CData(_) | XmlEvent::GeneralRef(_))) => {
                    if in_si
                        && in_t
                        && phonetic_depth == 0
                        && let Some(piece) = resolve_xml_text_event(&ev, xml.decoder())?
                    {
                        cur_text.push_str(&piece);
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    if cancel() {
                        return Err(ExtractError::Cancelled);
                    }
                    ctx.check_cancelled()?;
                    quota.tripwire.check()?;
                    return Err(ExtractError::Corrupt(format!(
                        "XLSX sharedStrings.xml parse error: {err}"
                    )));
                }
            }
        }

        builder.finish()
    }

    fn get(&self, idx: usize) -> Result<Option<Zeroizing<String>>, ExtractError> {
        match &self.backing {
            BatchXlsxSstBacking::InMemory { entries, .. } => Ok(entries.get(idx).cloned()),
            BatchXlsxSstBacking::Spilled { spans, file, .. } => {
                let Some(&(offset, len)) = spans.get(idx) else {
                    return Ok(None);
                };
                let mut raw = Zeroizing::new(vec![0u8; len]);
                if len > 0 {
                    file.read_exact_at(offset, &mut raw)?;
                }
                let s = String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
                    ExtractError::Corrupt(format!("spilled XLSX shared string invalid UTF-8: {e}"))
                })?;
                Ok(Some(Zeroizing::new(s)))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchXlsxPhase {
    None,
    Value,
    InlineOuter,
    InlineText,
}

type BatchRawCellVal = (XlsxCellType, Zeroizing<String>);
type BatchXlsxCellScanResult = (Vec<(u32, BatchRawCellVal)>, Option<BatchRawCellVal>);

struct BatchXlsxCellScanState {
    target_row: u32,
    target_col: u32,
    in_row: bool,
    cur_row: u32,
    cur_col: u32,
    row_cells: Vec<(u32, BatchRawCellVal)>,
    first_row_checked: bool,
    first_row_cells: Vec<(u32, BatchRawCellVal)>,
    target_val: Option<BatchRawCellVal>,
    in_cell: bool,
    cell_row: u32,
    cell_col: u32,
    cell_type: XlsxCellType,
    phase: BatchXlsxPhase,
    phonetic_depth: usize,
    cell_buf: Zeroizing<String>,
}

impl BatchXlsxCellScanState {
    fn new(target_row: u32, target_col: u32) -> Self {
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
            phase: BatchXlsxPhase::None,
            phonetic_depth: 0,
            cell_buf: Zeroizing::new(String::new()),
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
                self.phase = BatchXlsxPhase::None;
                self.phonetic_depth = 0;
                self.cell_buf.clear();
                let (pc, pr, ct) = parse_cell_attrs(s, dec)?;
                self.cell_col = pc.unwrap_or_else(|| self.cur_col.saturating_add(1));
                self.cur_col = self.cell_col;
                self.cell_row = pr.unwrap_or(self.cur_row);
                self.cell_type = ct;
            }
            b"v" if self.in_cell => self.phase = BatchXlsxPhase::Value,
            b"is" if self.in_cell && self.cell_type == XlsxCellType::InlineStr => {
                self.phase = BatchXlsxPhase::InlineOuter;
            }
            b"rPh"
                if matches!(
                    self.phase,
                    BatchXlsxPhase::InlineOuter | BatchXlsxPhase::InlineText
                ) =>
            {
                self.phonetic_depth += 1;
            }
            b"t" if self.phase == BatchXlsxPhase::InlineOuter && self.phonetic_depth == 0 => {
                self.phase = BatchXlsxPhase::InlineText;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_end(&mut self, e: &quick_xml::events::BytesEnd<'_>) -> bool {
        match e.local_name().as_ref() {
            b"v" if self.phase == BatchXlsxPhase::Value => self.phase = BatchXlsxPhase::None,
            b"t" if self.phase == BatchXlsxPhase::InlineText && self.phonetic_depth == 0 => {
                self.phase = BatchXlsxPhase::InlineOuter;
            }
            b"rPh"
                if matches!(
                    self.phase,
                    BatchXlsxPhase::InlineOuter | BatchXlsxPhase::InlineText
                ) =>
            {
                self.phonetic_depth = self.phonetic_depth.saturating_sub(1);
            }
            b"is"
                if matches!(
                    self.phase,
                    BatchXlsxPhase::InlineOuter | BatchXlsxPhase::InlineText
                ) =>
            {
                self.phase = BatchXlsxPhase::None;
            }
            b"c" if self.in_cell => {
                self.in_cell = false;
                self.phase = BatchXlsxPhase::None;
                let row_num = self.cell_row.max(self.cur_row);
                let raw = std::mem::replace(&mut self.cell_buf, Zeroizing::new(String::new()));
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

fn scan_batch_xlsx_sheet_for_cell(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    target_row: u32,
    target_col: u32,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    cancel: &dyn Fn() -> bool,
) -> Result<BatchXlsxCellScanResult, ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let mut xml = XmlReader::from_reader(BufReader::with_capacity(64 * 1024, quota_reader));
    xml.config_mut().check_end_names = true;

    let mut buf = Zeroizing::new(Vec::with_capacity(4096));
    let mut xml_depth = 0usize;
    let mut st = BatchXlsxCellScanState::new(target_row, target_col);

    loop {
        if cancel() {
            return Err(ExtractError::Cancelled);
        }
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(XmlEvent::Eof) => break,
            Ok(XmlEvent::Start(ref s)) => {
                xml_depth += 1;
                if xml_depth > MAX_BATCH_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "XLSX worksheet XML depth exceeded",
                    )));
                }
                st.handle_start(s, xml.decoder())?;
            }
            Ok(XmlEvent::Empty(ref e)) => {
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
            Ok(XmlEvent::End(ref e)) => {
                xml_depth = xml_depth.saturating_sub(1);
                if st.handle_end(e) {
                    break;
                }
            }
            Ok(ev @ (XmlEvent::Text(_) | XmlEvent::CData(_) | XmlEvent::GeneralRef(_))) => {
                let capture = matches!(
                    (st.phase, st.cell_type),
                    (BatchXlsxPhase::Value, ctype) if ctype != XlsxCellType::InlineStr
                ) || (st.phase == BatchXlsxPhase::InlineText
                    && st.phonetic_depth == 0);
                if capture && let Some(piece) = resolve_xml_text_event(&ev, xml.decoder())? {
                    st.cell_buf.push_str(&piece);
                }
            }
            Ok(_) => {}
            Err(err) => {
                if cancel() {
                    return Err(ExtractError::Cancelled);
                }
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                return Err(ExtractError::Corrupt(format!(
                    "XLSX worksheet XML parse error: {err}"
                )));
            }
        }
    }

    Ok((st.first_row_cells, st.target_val))
}

fn resolve_batch_raw_cell(
    ctype: XlsxCellType,
    raw: &Zeroizing<String>,
    sst: Option<&BatchXlsxSst>,
) -> Result<Zeroizing<String>, ExtractError> {
    match ctype {
        XlsxCellType::SharedString => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(Zeroizing::new(String::new()));
            }
            let idx = trimmed.parse::<usize>().map_err(|_| {
                ExtractError::Corrupt(format!("invalid shared string index '{trimmed}'"))
            })?;
            match sst {
                Some(table) => Ok(table
                    .get(idx)?
                    .unwrap_or_else(|| Zeroizing::new(String::new()))),
                None => Ok(Zeroizing::new(String::new())),
            }
        }
        XlsxCellType::InlineStr | XlsxCellType::StringOrNumber => Ok(raw.clone()),
    }
}

/// Resolves an `XLSX` cell reusing a batch-scoped [`BatchXlsxSst`] so `xl/sharedStrings.xml`
/// is decompressed and parsed at most once per file group in `resolve_batch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_xlsx_cell_with_batch_sst(
    archive: &ZipArchive,
    sst_slot: &mut Option<Result<BatchXlsxSst, String>>,
    stage_dir: Option<&Path>,
    cancel: &dyn Fn() -> bool,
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

    let (first_row_cells, target_cell_raw) = match scan_batch_xlsx_sheet_for_cell(
        archive, entry, target_row, target_col, quota, ctx, cancel,
    ) {
        Ok(v) => v,
        Err(ExtractError::Cancelled) => {
            return ResolveOutcome::IoError(String::from(ads_reveal::REVEAL_CANCELLED_MESSAGE));
        }
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let needs_sst = first_row_cells
        .iter()
        .any(|(_, (ct, _))| *ct == XlsxCellType::SharedString)
        || matches!(target_cell_raw, Some((XlsxCellType::SharedString, _)));

    let sst_ref: Option<&BatchXlsxSst> = if needs_sst {
        if sst_slot.is_none() {
            match BatchXlsxSst::load(archive, quota, ctx, stage_dir, cancel) {
                Ok(sst) => *sst_slot = Some(Ok(sst)),
                Err(ExtractError::Cancelled) => {
                    return ResolveOutcome::IoError(String::from(
                        ads_reveal::REVEAL_CANCELLED_MESSAGE,
                    ));
                }
                Err(e) => *sst_slot = Some(Err(e.to_string())),
            }
        }
        match sst_slot.as_ref().expect("initialized above") {
            Ok(sst) => Some(sst),
            Err(msg) => return ResolveOutcome::IoError(msg.clone()),
        }
    } else {
        None
    };

    let mut first_row_vals: Vec<(u32, Zeroizing<String>)> =
        Vec::with_capacity(first_row_cells.len());
    for (col, (ctype, raw)) in &first_row_cells {
        let val = match resolve_batch_raw_cell(*ctype, raw, sst_ref) {
            Ok(v) => v,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };
        if !val.is_empty() {
            first_row_vals.push((*col, val));
        }
    }
    let first_row_strs: Vec<&str> = first_row_vals.iter().map(|(_, v)| v.as_str()).collect();
    let column_name = if looks_like_header_row(&first_row_strs) {
        let header = first_row_vals
            .iter()
            .find(|(col, _)| *col == target_col)
            .map(|(_, val)| val.as_str().to_owned())
            .filter(|val| !val.is_empty());
        Some(header.unwrap_or_else(|| format!("col_{target_col}")))
    } else {
        None
    };

    let cell_text = match target_cell_raw {
        Some((ctype, ref raw)) => match resolve_batch_raw_cell(ctype, raw, sst_ref) {
            Ok(v) => v,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        },
        None => Zeroizing::new(String::new()),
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
    if let Some(outcome) = check_part_exists_and_supported(
        archive,
        part_path,
        "ODF part not found",
        "unsupported or encrypted ODF part",
    ) {
        return outcome;
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from(format_name)),
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    if let Some(outcome) = preflight_canonical_range(raw_start, raw_end, req, rule, &meta) {
        return outcome;
    }

    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let pad = (radius as u64).saturating_mul(4).saturating_add(256);
    let source = if is_ods_aux_content {
        CanonicalTextSource::OdsAuxContent { archive, part_path }
    } else {
        CanonicalTextSource::OdfTextPart {
            archive,
            part_path,
            headers_footers_only: part_path.eq_ignore_ascii_case("styles.xml"),
        }
    };
    let window = match read_canonical_text_window(source, raw_start, raw_end, pad, quota, ctx) {
        Ok(w) => w,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    verify_canonical_window(window, raw_start, raw_end, req, rule, master_key, meta)
}

/// Resolves `ODS` `[ArchiveEntry { path: "content.xml" }, SpreadsheetCell { sheet, row, col }]` (**1-based**).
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
    let cell = match read_ods_cell(
        archive, part_path, sheet_name, target_row, target_col, quota, ctx,
    ) {
        Ok(c) => c,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let cell_text = Zeroizing::new(cell.text);
    let meta = ResolvedContextMeta {
        format: Some(String::from("ods")),
        sheet_name: Some(sheet_name.to_owned()),
        row: Some(target_row),
        col: Some(target_col),
        column_name: cell.column_name,
        part_path: Some(part_path.to_owned()),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    verify_leaf_text_with_optional_range(&cell_text, utf8_span, true, req, rule, master_key, meta)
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
        let text = Zeroizing::new(text);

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
    let builtin_res = read_pdf_page_text(source, page, ctx);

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
            let text = Zeroizing::new(text);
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
            if let Err(PdfLocateError::Hard(
                err @ (ExtractError::Cancelled | ExtractError::Quota(_)),
            )) = &other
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
                        Err(PdfLocateError::Escalate(reason)) => ResolveOutcome::IoError(format!(
                            "PDF unsupported in fast resolver: {reason:?}"
                        )),
                        Err(PdfLocateError::Hard(err)) => ResolveOutcome::IoError(err.to_string()),
                        Ok(Some(_)) => unreachable!(),
                    }
                }
            }
        }
    }
}

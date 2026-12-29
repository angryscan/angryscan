//! Read-only format-aware resolvers for `XLSX`, `ODS`, `DOCX`, `PPTX`, `ODT`, `ODP`, `RTF`, and `PDF`.

use std::io::{BufReader, Write};
use std::path::Path;
use std::sync::Arc;

use ads_mem::{BufferLease, ContainerQuotaGuard, LeaseOutcome};
use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus, has_trailing_utf8_span, is_external_analyzer_locator,
};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event as XmlEvent;
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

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
const SPILL_WRITE_BUF_CAP: usize = 64 * 1024;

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
        tmp: NamedTempFile,
        buf: Zeroizing<Vec<u8>>,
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
            tmp,
            buf: Zeroizing::new(Vec::with_capacity(SPILL_WRITE_BUF_CAP)),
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
            tmp,
            buf,
            offset,
        } = self
        else {
            unreachable!();
        };
        let bytes = entry.as_bytes();
        if buf.len().saturating_add(bytes.len()) > SPILL_WRITE_BUF_CAP {
            if !buf.is_empty() {
                tmp.write_all(buf)?;
                buf.zeroize();
            }
            if bytes.len() >= SPILL_WRITE_BUF_CAP {
                tmp.write_all(bytes)?;
            } else {
                buf.extend_from_slice(bytes);
            }
        } else {
            buf.extend_from_slice(bytes);
        }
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
                mut tmp,
                mut buf,
                offset,
            } => {
                if !buf.is_empty() {
                    tmp.write_all(&buf)?;
                    buf.zeroize();
                }
                tmp.flush()?;
                drop(buf);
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
            let sst_session = Arc::new(std::sync::Mutex::new(
                ContainerQuotaGuard::new(quota.limits).session(),
            ));
            let mut sst_ctx = ExtractContext::new(Arc::clone(&ctx.governor))
                .with_container_limits(quota.limits)
                .with_quota_session(sst_session);
            sst_ctx.depth = ctx.depth;
            sst_ctx.cancel = ctx.cancel;
            let sst_load_res = ContainerQuotaState::from_context(&sst_ctx).and_then(|sst_quota| {
                BatchXlsxSst::load(archive, &sst_quota, &sst_ctx, stage_dir, cancel)
            });
            match sst_load_res {
                Ok(sst) => *sst_slot = Some(Ok(sst)),
                Err(ExtractError::Cancelled) => {
                    return ResolveOutcome::IoError(String::from(
                        ads_reveal::REVEAL_CANCELLED_MESSAGE,
                    ));
                }
                Err(e @ (ExtractError::Corrupt(_) | ExtractError::Quota(_))) => {
                    *sst_slot = Some(Err(e.to_string()));
                }
                Err(e) => return ResolveOutcome::IoError(e.to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use ads_extract::ZipWriter;
    use ads_mem::{AntiBombLimits, ContainerQuotaGuard, MemoryGovernor, MemoryProfile};
    use ads_reveal::{UserSigBoundary, UserSignatureSpec};
    use ads_types::{Locator, LocatorSegment, NORMALIZER_VERSION_V1};

    struct BytesSource(Vec<u8>);

    impl RandomAccessSource for BytesSource {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = usize::try_from(offset).unwrap_or(self.0.len());
            if start >= self.0.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.0.len() - start);
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resolve_xlsx_cell_with_batch_sst_does_not_poison_slot_on_quota_error() {
        let sheet_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c></row>
  </sheetData>
</worksheet>"#;
        let sst_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>SECRET_SST_TOKEN_999</t></si><si><t>{}</t></si></sst>"#,
            "P".repeat(2048)
        );

        let mut zw = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zw.write_stored_bytes("xl/worksheets/sheet1.xml", None, sheet_xml)
            .expect("write sheet1");
        zw.write_stored_bytes("xl/sharedStrings.xml", None, sst_xml.as_bytes())
            .expect("write sharedStrings");
        let zip_bytes = zw.finish().expect("finish zip").into_inner();

        let source: Arc<dyn RandomAccessSource> = Arc::new(BytesSource(zip_bytes));
        let archive = ZipArchive::open(source).expect("open zip");

        let key = LedgerMasterKey::from_bytes([0x44; 32]);
        let hmac = key.compute_value_hmac(
            "user.sst_tok",
            NORMALIZER_VERSION_V1,
            b"SECRET_SST_TOKEN_999",
        );
        let loc = Locator::new(
            "book.xlsx",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("xl/worksheets/sheet1.xml"),
                },
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Sheet1"),
                    row: 1,
                    col: 1,
                },
            ],
        );
        let req = ResolveLocatorRequest::new(
            Path::new("book.xlsx"),
            &loc,
            "user.sst_tok",
            *key.key_id(),
            hmac,
        );
        let sig = UserSignatureSpec {
            key: String::from("user.sst_tok"),
            literal: String::from("SECRET_SST_TOKEN_999"),
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: ads_mask::MaskConfig::default(),
        };
        let rule = CatalogRule::UserSignature(&sig);

        let mut sst_slot: Option<Result<BatchXlsxSst, String>> = None;

        // 1. Prior worksheet consumption in `quota` must NOT cause SST load to fail when
        //    `sharedStrings.xml` itself fits within `quota.limits` (isolated fresh SST quota).
        let fit_limits = AntiBombLimits {
            max_expanded_bytes: (sst_xml.len() as u64) + 128,
            ..AntiBombLimits::default()
        };
        let fit_gov = Arc::new(
            MemoryGovernor::new(MemoryProfile::Balanced, 64 * 1024 * 1024, None, 1)
                .with_anti_bomb_limits(fit_limits),
        );
        let fit_session = Arc::new(Mutex::new(ContainerQuotaGuard::new(fit_limits).session()));
        // Simulate a prior worksheet having already consumed nearly all of the shared quota budget.
        fit_session
            .lock()
            .unwrap()
            .record_expansion(0, 100, (sst_xml.len() as u64) - 256)
            .expect("pre-consume quota");
        let fit_ctx = ExtractContext::new(fit_gov)
            .with_container_limits(fit_limits)
            .with_quota_session(fit_session);
        let fit_quota = ContainerQuotaState::from_context(&fit_ctx).expect("fit quota");

        let resolved = resolve_xlsx_cell_with_batch_sst(
            &archive,
            &mut sst_slot,
            None,
            &|| false,
            "xl/worksheets/sheet1.xml",
            "Sheet1",
            1,
            1,
            None,
            None,
            &fit_quota,
            &fit_ctx,
            &req,
            rule,
            &key,
        );
        match resolved {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), "SECRET_SST_TOKEN_999");
            }
            other => panic!("expected Verified with isolated SST quota, got {other:?}"),
        }
        assert!(
            matches!(sst_slot, Some(Ok(_))),
            "sst_slot must cache Ok(sst)"
        );

        // 2. When `sharedStrings.xml` ITSELF exceeds `quota.limits`, Quota error is cached once
        //    so subsequent cells in the batch do not re-decompress it N times.
        let mut bomb_slot: Option<Result<BatchXlsxSst, String>> = None;
        let tight_limits = AntiBombLimits {
            max_expanded_bytes: 512,
            ..AntiBombLimits::default()
        };
        let tight_gov = Arc::new(
            MemoryGovernor::new(MemoryProfile::Balanced, 64 * 1024 * 1024, None, 1)
                .with_anti_bomb_limits(tight_limits),
        );
        let tight_session = Arc::new(Mutex::new(ContainerQuotaGuard::new(tight_limits).session()));
        let tight_ctx = ExtractContext::new(tight_gov)
            .with_container_limits(tight_limits)
            .with_quota_session(tight_session);
        let tight_quota = ContainerQuotaState::from_context(&tight_ctx).expect("tight quota");

        let bomb_res = resolve_xlsx_cell_with_batch_sst(
            &archive,
            &mut bomb_slot,
            None,
            &|| false,
            "xl/worksheets/sheet1.xml",
            "Sheet1",
            1,
            1,
            None,
            None,
            &tight_quota,
            &tight_ctx,
            &req,
            rule,
            &key,
        );
        assert!(
            matches!(bomb_res, ResolveOutcome::IoError(_)),
            "oversized sharedStrings.xml must fail SST load, got {bomb_res:?}"
        );
        assert!(
            matches!(bomb_slot, Some(Err(_))),
            "deterministic over-limit sharedStrings.xml Quota error must be cached in sst_slot"
        );
    }

    #[test]
    fn batch_xlsx_sst_builder_spilled_roundtrips_across_buffer_boundary_and_large_entries() {
        use ads_mem::{MemoryPlan, PoolCapacities};

        // Zero container_state pool forces LeaseOutcome::SpillToDisk immediately in BatchXlsxSstBuilder::new.
        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 16 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 16 * 1024 * 1024,
            total_budget_bytes: 4 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 1024 * 1024,
                chunk_slab_arena: 1024 * 1024,
                container_state: 0,
                findings_stream: 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 1,
        };
        let gov = Arc::new(MemoryGovernor::from_plan(plan));
        let ctx = ExtractContext::new(gov);
        let stage_dir = tempfile::tempdir().expect("stage tempdir");

        let mut builder =
            BatchXlsxSstBuilder::new(&ctx, Some(stage_dir.path())).expect("new spilled builder");
        assert!(
            matches!(builder, BatchXlsxSstBuilder::Spilled { .. }),
            "zero container_state budget must force Spilled backing"
        );

        let mut expected: Vec<String> = Vec::new();
        // 1. Multiple small entries crossing the 64 KiB SPILL_WRITE_BUF_CAP boundary (forces flush + zeroize).
        for i in 0..80 {
            let s = format!("entry-{i:03}-{}", "a".repeat(1024));
            expected.push(s.clone());
            builder
                .push(Zeroizing::new(s), &ctx, Some(stage_dir.path()))
                .expect("push small entry");
        }
        // 2. Single large entry >= SPILL_WRITE_BUF_CAP (direct write bypassing buf).
        let huge = format!("HUGE-{}", "Z".repeat(SPILL_WRITE_BUF_CAP + 1234));
        expected.push(huge.clone());
        builder
            .push(Zeroizing::new(huge), &ctx, Some(stage_dir.path()))
            .expect("push huge entry");
        // 3. Trailing small entry flushed in finish().
        let tail = String::from("trailing-secret-entry");
        expected.push(tail.clone());
        builder
            .push(Zeroizing::new(tail), &ctx, Some(stage_dir.path()))
            .expect("push tail entry");

        let sst = builder.finish().expect("finish spilled sst");
        assert!(
            matches!(sst.backing, BatchXlsxSstBacking::Spilled { .. }),
            "finished SST must remain Spilled"
        );
        for (idx, exp) in expected.iter().enumerate() {
            let got = sst
                .get(idx)
                .expect("read spilled entry")
                .expect("entry present");
            assert_eq!(got.as_str(), exp.as_str(), "mismatch at SST index {idx}");
        }
        assert!(sst.get(expected.len()).expect("oob get").is_none());
    }
}

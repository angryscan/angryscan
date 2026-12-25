//! Read-only format locator navigation and canonical content extraction primitives.
//!
//! Provides pure read-only format helpers (`locate`) for unwrapping container entries,
//! reading canonical logical UTF-8 text windows (`DOCX`, `PPTX`, `XLSX` aux parts, `ODF`, `RTF`),
//! reading spreadsheet cells (`XLSX`, `ODS`, `HTML`), extracting `PDF` pages and `EML` headers,
//! parsing `CSV` header/cell bounds, and visiting `JSON`/`JSONL`/`YAML`/`XML`/`HTML` paths
//! without coupling `ads-extract` to reveal/masking verification or ledger keys.

mod office_pdf;
mod structured;

use std::fmt;
use std::sync::Arc;

use ads_types::LocatorSegment;
use bzip2_rs::DecoderReader as Bzip2DecoderReader;
use flate2::read::MultiGzDecoder;

use crate::archive::{
    CompressedCountingReader, ContainerQuotaState, MultiFrameZstdReader, QuotaLimitedReader,
    classify_container_io_error, materialize_child_stream,
};
use crate::context::ExtractContext;
use crate::contracts::{ChildStreamData, ExtractError};
use crate::csv::{ParseRowOutcome, parse_single_row};
use crate::email::{
    extract_eml_part_by_name, extract_mbox_message_by_name, is_eml_magic, is_mbox_magic,
};
use crate::office::{find_zip_entry, is_supported_zip_entry};
use crate::pdf::{PdfFail, extract_pdf_embedded_file};
use crate::sevenz::{extract_7z_entry_by_name, is_7z_magic};
use crate::source::{ExtractInput, RandomAccessReader, RandomAccessSource};
use crate::structured::looks_like_header_row;
use crate::text::TextEncoding;
use crate::zip::ZipArchive;

pub use office_pdf::{
    CanonicalTextSource, CanonicalTextWindow, LocatedCell, PdfLocateError, detect_odf_format,
    read_canonical_text_window, read_eml_header_value, read_ods_cell, read_pdf_page_text,
    read_xlsx_cell,
};
pub use structured::{
    StructuredPathFormat, extract_html_fragment_text, read_html_table_cell, visit_structured_path,
};

/// Outcome of attempting built-in extraction of a single non-ZIP, non-PDF container entry.
#[derive(Clone)]
pub enum ContainerEntryOutcome {
    /// Entry was extracted by a built-in container decoder (`GZIP`, `ZSTD`, `BZIP2`, `7Z`, `TAR`, `MBOX`, `EML`).
    Extracted(Arc<dyn RandomAccessSource>),
    /// Container matched `7z` but built-in decoding failed with a non-cancelled, non-quota error
    /// that an external plugin delegate (such as `libarchive`) may still handle.
    DelegateFallback(ExtractError),
    /// Container magic/extension did not match any built-in stream/archive decoder.
    UnsupportedFormat,
}

impl fmt::Debug for ContainerEntryOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Extracted(src) => f
                .debug_tuple("ContainerEntryOutcome::Extracted")
                .field(&src.len())
                .finish(),
            Self::DelegateFallback(err) => f
                .debug_tuple("ContainerEntryOutcome::DelegateFallback")
                .field(err)
                .finish(),
            Self::UnsupportedFormat => f.write_str("ContainerEntryOutcome::UnsupportedFormat"),
        }
    }
}

fn child_data_to_source(data: ChildStreamData) -> Arc<dyn RandomAccessSource> {
    match data {
        ChildStreamData::RandomAccess(ra) => ra,
        ChildStreamData::Bytes(b) => Arc::new(b),
        ChildStreamData::Reader(_) => {
            unreachable!("materialize_child_stream never emits ChildStreamData::Reader")
        }
    }
}

/// Extracts a single named child stream from a built-in non-ZIP, non-PDF container
/// (`GZIP`, `ZSTD`, `BZIP2`, `7Z`, `TAR`, `MBOX`, or `EML`) under `quota` and `ctx`.
pub fn extract_container_entry(
    source: &Arc<dyn RandomAccessSource>,
    head: &[u8],
    ext_lower: Option<&str>,
    entry_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<ContainerEntryOutcome, ExtractError> {
    if head.starts_with(&[0x1F, 0x8B]) {
        extract_gzip_child(&**source, entry_path, quota, ctx).map(ContainerEntryOutcome::Extracted)
    } else if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        extract_zstd_child(&**source, entry_path, quota, ctx).map(ContainerEntryOutcome::Extracted)
    } else if head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]) {
        extract_bzip2_child(&**source, entry_path, quota, ctx).map(ContainerEntryOutcome::Extracted)
    } else if is_7z_magic(head) || ext_lower == Some("7z") {
        match extract_7z_entry_by_name(source, entry_path, quota, ctx) {
            Ok(child) => Ok(ContainerEntryOutcome::Extracted(child)),
            Err(err @ (ExtractError::Cancelled | ExtractError::Quota(_))) => Err(err),
            Err(err) => Ok(ContainerEntryOutcome::DelegateFallback(err)),
        }
    } else if (head.len() >= 262 && &head[257..262] == b"ustar") || ext_lower == Some("tar") {
        extract_tar_child(&**source, entry_path, quota, ctx).map(ContainerEntryOutcome::Extracted)
    } else if is_mbox_magic(head) || ext_lower == Some("mbox") {
        extract_mbox_message_by_name(&**source, entry_path, quota, ctx)
            .map(ContainerEntryOutcome::Extracted)
    } else if is_eml_magic(head) || ext_lower == Some("eml") {
        extract_eml_part_by_name(&**source, entry_path, quota, ctx)
            .map(ContainerEntryOutcome::Extracted)
    } else {
        Ok(ContainerEntryOutcome::UnsupportedFormat)
    }
}

/// Extracts a single `entry_path` from an opened [`ZipArchive`] under `quota` and `ctx`.
///
/// Returns `Ok(Some(child))` when the entry uses a supported unencrypted method (`STORE`/`DEFLATE`),
/// `Ok(None)` when the entry exists in the archive but is encrypted or uses an unsupported
/// compression method (allowing callers to consult plugin delegates), or `Err(ExtractError)` if the
/// entry is missing or decompression fails.
pub fn extract_zip_entry(
    archive: &ZipArchive,
    entry_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
    let Some(entry) = find_zip_entry(archive, entry_path) else {
        return Err(ExtractError::Corrupt(format!(
            "ZIP archive entry not found: {entry_path}"
        )));
    };
    if !is_supported_zip_entry(entry) {
        return Ok(None);
    }
    let entry_reader = archive.open_entry_reader(entry)?;
    let counter = entry_reader.compressed_counter();
    let io_error = entry_reader.io_error();
    let mut guarded = QuotaLimitedReader::new(
        entry_reader,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );
    let data = materialize_child_stream(&mut guarded, Some(entry.uncompressed_size), ctx)?;
    Ok(Some(child_data_to_source(data)))
}

/// Extracts a single `/EmbeddedFiles` attachment `entry_path` from a `PDF` [`RandomAccessSource`].
///
/// Acquires its own root container admission permit when `ctx.depth == 0`, so callers must not hold
/// an outer root admission permit across this call.
pub fn extract_pdf_embedded_entry(
    source: &Arc<dyn RandomAccessSource>,
    entry_path: &str,
    ctx: &ExtractContext<'_>,
) -> Result<Option<Arc<dyn RandomAccessSource>>, PdfLocateError> {
    let mut input = ExtractInput::from_random_access(Arc::clone(source));
    match extract_pdf_embedded_file(&mut input, ctx, entry_path) {
        Ok(opt) => Ok(opt.map(child_data_to_source)),
        Err(PdfFail::Escalate(reason)) => Err(PdfLocateError::Escalate(reason)),
        Err(PdfFail::Hard(err)) => Err(PdfLocateError::Hard(err)),
    }
}

/// Inspects the leading non-blank `CSV`/`TSV` row in `body` (decoded under `encoding` at `base_offset`),
/// returning `(has_headers, headers, header_line)` using the same header heuristic as [`crate::CsvExtractor`].
#[must_use]
pub fn parse_csv_header_row(
    body: &[u8],
    base_offset: u64,
    delimiter: u8,
    is_eof: bool,
    encoding: TextEncoding,
) -> (bool, Vec<String>, Option<String>) {
    let mut pos = 0usize;
    while pos < body.len() {
        match parse_single_row(body, pos, base_offset, delimiter, &[], 0, is_eof, encoding) {
            ParseRowOutcome::Complete { next_pos, row } => {
                if row.is_blank {
                    pos = next_pos;
                    continue;
                }
                let mut raw_end = next_pos;
                if raw_end > pos && body[raw_end - 1] == b'\n' {
                    raw_end -= 1;
                }
                if raw_end > pos && body[raw_end - 1] == b'\r' {
                    raw_end -= 1;
                }
                let headers: Vec<String> = row.fields.into_iter().map(|f| f.value).collect();
                let header_strs: Vec<&str> = headers.iter().map(String::as_str).collect();
                if looks_like_header_row(&header_strs) {
                    let header_line = encoding.decode_without_bom(&body[pos..raw_end]);
                    return (true, headers, Some(header_line));
                }
                return (false, Vec::new(), None);
            }
            ParseRowOutcome::Incomplete { .. } => {
                return (false, Vec::new(), None);
            }
        }
    }
    (false, Vec::new(), None)
}

/// Resolves the 0-based column index and optional `[start, end)` raw cell byte bounds enclosing
/// `[raw_start, raw_end)` within a single `CSV`/`TSV` `line_bytes` starting at `line_base`.
#[must_use]
pub fn locate_csv_cell_in_line(
    line_bytes: &[u8],
    line_base: u64,
    delimiter: u8,
    headers: &[String],
    encoding: TextEncoding,
    raw_start: u64,
    raw_end: u64,
) -> (u32, Option<(u64, u64)>) {
    if let ParseRowOutcome::Complete { row, .. } = parse_single_row(
        line_bytes, 0, line_base, delimiter, headers, 1, true, encoding,
    ) {
        for (idx, field) in row.fields.iter().enumerate() {
            if let Some(LocatorSegment::FileByteRange { start, end }) =
                field.locator_segments.last()
                && *start <= raw_start
                && raw_end <= *end
            {
                return (u32::try_from(idx).unwrap_or(u32::MAX), Some((*start, *end)));
            }
        }
    }

    let rel = usize::try_from(raw_start.saturating_sub(line_base)).unwrap_or(line_bytes.len());
    let prefix = &line_bytes[..rel.min(line_bytes.len())];
    let mut col = 0u32;
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < prefix.len() {
        if prefix[i] == b'"' {
            if in_quotes && i + 1 < prefix.len() && prefix[i + 1] == b'"' {
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
        } else if !in_quotes && prefix[i] == delimiter {
            col = col.saturating_add(1);
        }
        i += 1;
    }
    (col, None)
}

fn extract_gzip_child(
    source: &dyn RandomAccessSource,
    entry_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    let counting = CompressedCountingReader::new(
        RandomAccessReader::new(source),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    );
    let counter = counting.counter();
    let io_error = counting.io_error();
    let decoder = MultiGzDecoder::new(counting);
    let actual_name = decoder
        .header()
        .and_then(|h| h.filename())
        .filter(|n| !n.is_empty())
        .map_or_else(
            || String::from("gzip"),
            |n| String::from_utf8_lossy(n).into_owned(),
        );
    if actual_name != entry_path && entry_path != "gzip" {
        return Err(ExtractError::Corrupt(format!(
            "GZIP entry '{actual_name}' does not match requested '{entry_path}'"
        )));
    }
    let mut guarded = QuotaLimitedReader::new(
        decoder,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );
    let child_data = materialize_child_stream(&mut guarded, None, ctx)?;
    Ok(child_data_to_source(child_data))
}

fn extract_zstd_child(
    source: &dyn RandomAccessSource,
    entry_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    if entry_path != "zstd" {
        return Err(ExtractError::Corrupt(format!(
            "ZSTD entry must be 'zstd', got '{entry_path}'"
        )));
    }
    let counting = CompressedCountingReader::new(
        RandomAccessReader::new(source),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    );
    let counter = counting.counter();
    let io_error = counting.io_error();
    let decoder = MultiFrameZstdReader::new(counting)
        .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;
    let mut guarded = QuotaLimitedReader::new(
        decoder,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );
    let child_data = materialize_child_stream(&mut guarded, None, ctx)?;
    Ok(child_data_to_source(child_data))
}

fn extract_bzip2_child(
    source: &dyn RandomAccessSource,
    entry_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    if entry_path != "bzip2" {
        return Err(ExtractError::Corrupt(format!(
            "BZIP2 entry must be 'bzip2', got '{entry_path}'"
        )));
    }
    let counting = CompressedCountingReader::new(
        RandomAccessReader::new(source),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    );
    let counter = counting.counter();
    let io_error = counting.io_error();
    let decoder = Bzip2DecoderReader::new(counting);
    let mut guarded = QuotaLimitedReader::new(
        decoder,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );
    let child_data = materialize_child_stream(&mut guarded, None, ctx)?;
    Ok(child_data_to_source(child_data))
}

fn extract_tar_child(
    source: &dyn RandomAccessSource,
    target_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    let counting = CompressedCountingReader::new(
        RandomAccessReader::new(source),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    );
    let counter = counting.counter();
    let io_error = counting.io_error();
    let mut archive = tar::Archive::new(counting);
    let entries = archive
        .entries()
        .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;

    for entry_res in entries {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        let entry = entry_res
            .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;
        if path_str != target_path {
            continue;
        }
        let entry_size = entry
            .header()
            .size()
            .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;
        let initial_compressed = counter.load(std::sync::atomic::Ordering::Relaxed);
        let mut guarded = QuotaLimitedReader::new(
            entry,
            Arc::clone(&counter),
            initial_compressed,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
            Some(Arc::clone(&io_error)),
        );
        let child_data = materialize_child_stream(&mut guarded, Some(entry_size), ctx)?;
        return Ok(child_data_to_source(child_data));
    }

    Err(ExtractError::Corrupt(format!(
        "TAR archive entry not found: {target_path}"
    )))
}

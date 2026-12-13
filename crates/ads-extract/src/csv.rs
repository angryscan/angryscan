//! Zero-DOM, SIMD (`memchr3`) RFC-4180 `CSV`/`TSV` streaming and speculative-striped extractor.

use ads_sink::{SkipReason, StructuralUnit};
use ads_types::{ByteWindow, LocatorSegment};
use memchr::{memchr, memchr2, memchr3};

use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{
    ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, fast_scan_byte_cap, read_chunk, read_up_to,
};
use crate::structured::{PLAIN_TEXT_AND_CODE_EXTENSIONS, ext_matches};
use crate::text::{
    DetectedSample, TextEncoding, decode_slice_with_map, detect_text_encoding,
    sanitize_utf8_with_sub,
};

/// Maximum byte length allowed inside an unclosed quoted CSV field (`1 MiB`) before recovery.
pub const MAX_QUOTED_FIELD_BYTES: usize = 1024 * 1024;

/// Default file size threshold (`32 MiB`) above which `RandomAccess` CSV files use speculative striping.
pub const SPECULATIVE_STRIPE_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Default stripe size (`4 MiB`) for speculative CSV striping.
pub const STRIPE_SIZE: usize = 4 * 1024 * 1024;

const PROGRESS_ROW_INTERVAL: u64 = 256;
const SEQUENTIAL_CHUNK_BYTES: usize = 512 * 1024;

const DELIMITERS: &[u8; 4] = b",;\t|";

const STRUCTURED_NON_CSV_EXTENSIONS: &[&str] = &[
    "json", "jsonl", "ndjson", "yaml", "yml", "xml", "xsd", "wsdl", "svg", "html", "htm", "xhtml",
];

/// Quote state at the end of a striped CSV chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripeQuoteState {
    /// Outside any quoted field, positioned at a field boundary (start of row or right after delimiter).
    Outside,
    /// Outside any quoted field, positioned in the middle of an unquoted field or after a closing quote.
    OutsideMidField,
    /// Strictly inside a quoted field.
    Inside {
        /// Absolute file offset of the opening `"` quote.
        quote_open_abs: u64,
        /// Absolute file offset of the first `\n` after `quote_open_abs`, if seen within `MAX_QUOTED_FIELD_BYTES`.
        first_nl_after_open_abs: Option<u64>,
    },
    /// Inside a quoted field where the final byte of the stripe is `"` (could be `""` or closing quote).
    InsidePendingQuote {
        /// Absolute file offset of the opening `"` quote.
        quote_open_abs: u64,
        /// Absolute file offset of the first `\n` after `quote_open_abs`, if seen within `MAX_QUOTED_FIELD_BYTES`.
        first_nl_after_open_abs: Option<u64>,
    },
}

/// A parsed CSV data row with its local or global 1-based row index and extracted fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCsvRow {
    /// Row index (`0` = header, `1..` = data rows).
    pub row_index: u32,
    /// Fields extracted from this row.
    pub fields: Vec<OwnedRecordField>,
}

/// Result of speculatively scanning a single CSV stripe under an assumed entry quote state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpeculativeStripeScan {
    /// Assumed `in_quotes` state at byte 0 of this stripe.
    pub assumed_in_quotes: bool,
    /// Byte offset inside the stripe where the straddling row ends (right after the first unquoted `\n`),
    /// or `stripe.len()` if no unquoted `\n` was encountered in this stripe.
    pub prefix_end: usize,
    /// `true` if `assumed_in_quotes == true` exceeded [`MAX_QUOTED_FIELD_BYTES`] before closing.
    pub prefix_exceeded_quote_limit: bool,
    /// Complete rows strictly inside `[prefix_end .. tail_start)`, with 0-based local row offsets.
    pub complete_rows: Vec<ParsedCsvRow>,
    /// Start offset inside the stripe of the incomplete trailing row (`stripe.len()` if none).
    pub tail_start: usize,
    /// Exact parser quote state at the end of the stripe.
    pub end_state: StripeQuoteState,
}

/// Pure-Rust zero-DOM SIMD (`memchr3`) RFC-4180 `CSV`/`TSV` extractor (`builtin.csv`).
#[derive(Debug, Clone, Copy)]
pub struct CsvExtractor {
    stripe_threshold_bytes: u64,
    stripe_size: usize,
}

impl Default for CsvExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl CsvExtractor {
    /// Creates a [`CsvExtractor`] with default `32 MiB` speculative-striping threshold and `4 MiB` stripes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stripe_threshold_bytes: SPECULATIVE_STRIPE_THRESHOLD,
            stripe_size: STRIPE_SIZE,
        }
    }

    /// Creates a [`CsvExtractor`] with custom speculative-striping threshold and stripe size.
    ///
    /// Useful in tests to exercise speculative striping on smaller (`64 KiB`–`4 MiB`) inputs.
    #[must_use]
    pub fn with_striping_config(stripe_threshold_bytes: u64, stripe_size: usize) -> Self {
        Self {
            stripe_threshold_bytes,
            stripe_size: stripe_size.max(1),
        }
    }

    /// Returns the configured byte threshold above which `RandomAccess` CSV uses speculative striping.
    #[must_use]
    pub const fn stripe_threshold_bytes(&self) -> u64 {
        self.stripe_threshold_bytes
    }

    /// Returns the configured stripe size in bytes.
    #[must_use]
    pub const fn stripe_size(&self) -> usize {
        self.stripe_size
    }
}

impl FormatExtractor for CsvExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.csv", "csv", ExtractorTier::BuiltinStandard)
            .with_priority(50)
            .with_random_access_striping(true)
            .with_fast_scan(true)
            .with_structured_records(true)
            .with_extensions(["csv", "tsv"])
            .with_mime_types(["text/csv", "text/tab-separated-values", "application/csv"])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") {
            return ProbeMatch::None;
        }

        let has_more = info
            .total_len
            .is_some_and(|len| len > u64::try_from(info.head.len()).unwrap_or(u64::MAX));
        let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(info.head, has_more)
        else {
            return ProbeMatch::None;
        };
        if !is_csv_supported_encoding(encoding) {
            return ProbeMatch::None;
        }

        let ext = info.effective_extension();
        let ext_is_csv =
            ext.is_some_and(|e| e.eq_ignore_ascii_case("csv") || e.eq_ignore_ascii_case("tsv"));
        let mime_is_csv = info.mime_hint.is_some_and(is_csv_mime);

        if ext.is_some_and(is_non_csv_text_ext) {
            return ProbeMatch::None;
        }

        let body = &info.head[bom_len..];
        let trimmed = trim_ascii_leading_ws(body);
        if !trimmed.is_empty()
            && !matches!(trimmed.first(), Some(b'{' | b'[' | b'<'))
            && has_strong_csv_structure(body, ext_is_csv || mime_is_csv, has_more)
        {
            return ProbeMatch::Magic;
        }

        if ext_is_csv || mime_is_csv {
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

        if input.is_random_access() {
            self.extract_random_access(input, ctx, emitter)
        } else {
            extract_sequential(input, ctx, emitter)
        }
    }
}

impl CsvExtractor {
    fn extract_random_access(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let total_len = input.known_len().unwrap_or(0);
        let head = read_head_random_access(input, total_len)?;
        let has_more = total_len > u64::try_from(head.len()).unwrap_or(u64::MAX);
        let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(&head, has_more)
        else {
            return Ok(ExtractOutcome::Skipped(SkipReason::BinaryUnsupported));
        };
        if !is_csv_supported_encoding(encoding) {
            return Ok(ExtractOutcome::Skipped(SkipReason::BinaryUnsupported));
        }

        let bom_u64 = u64::try_from(bom_len).unwrap_or(u64::MAX);
        let delimiter = detect_delimiter(&head[bom_len..], false);

        let planned = ctx
            .read_plan
            .plan(total_len)
            .map_err(|err| ExtractError::Corrupt(err.to_string()))?;

        emitter.mark_committed()?;

        if total_len <= bom_u64 {
            if bom_u64 > 0 {
                emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: bom_u64,
                    structural: Some((StructuralUnit::Rows, 0, None)),
                })?;
            }
            return Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(encoding.name().to_string()),
            });
        }

        if planned.estimated {
            return extract_random_access_fast_scan(
                input,
                ctx,
                emitter,
                &planned.windows,
                total_len,
                bom_u64,
                delimiter,
                encoding,
            );
        }

        let data_len = total_len - bom_u64;
        if data_len > self.stripe_threshold_bytes {
            return extract_speculative_striped(
                input,
                ctx,
                emitter,
                total_len,
                bom_u64,
                delimiter,
                self.stripe_size,
                encoding,
            );
        }

        extract_random_access_full(input, ctx, emitter, total_len, bom_u64, delimiter, encoding)
    }
}

fn is_csv_mime(mime: &str) -> bool {
    let base = mime.split(';').next().unwrap_or(mime).trim();
    base.eq_ignore_ascii_case("text/csv")
        || base.eq_ignore_ascii_case("text/tab-separated-values")
        || base.eq_ignore_ascii_case("application/csv")
}

fn is_non_csv_text_ext(ext: &str) -> bool {
    ext_matches(Some(ext), PLAIN_TEXT_AND_CODE_EXTENSIONS)
        || ext_matches(Some(ext), STRUCTURED_NON_CSV_EXTENSIONS)
}

const fn is_csv_supported_encoding(encoding: TextEncoding) -> bool {
    matches!(
        encoding,
        TextEncoding::Utf8
            | TextEncoding::Windows1251
            | TextEncoding::Koi8R
            | TextEncoding::Windows1252
    )
}

pub(crate) fn decode_csv_cell(bytes: &[u8], encoding: TextEncoding) -> String {
    match encoding {
        TextEncoding::Windows1251 | TextEncoding::Koi8R | TextEncoding::Windows1252 => {
            let (cow, _) = encoding.encoding_rs().decode_without_bom_handling(bytes);
            cow.into_owned()
        }
        _ => sanitize_utf8_with_sub(bytes).into_owned(),
    }
}

fn trim_ascii_leading_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[derive(Clone, Copy)]
struct SampleLineStats {
    fields: usize,
    non_empty_fields: usize,
    ended_with_empty_last: bool,
}

fn slice_has_csv_cell_content(bytes: &[u8], delim: u8) -> bool {
    bytes
        .iter()
        .any(|&b| b != b' ' && b != b'\r' && b != b'"' && (delim == b'\t' || b != b'\t'))
}

fn sample_line_stats(
    sample: &[u8],
    delim: u8,
    max_lines: Option<usize>,
    skip_incomplete_tail: bool,
) -> Vec<SampleLineStats> {
    let mut lines = Vec::new();
    let mut pos = 0usize;
    let mut in_quotes = false;
    let mut fields_in_line = 1usize;
    let mut non_empty_fields = 0usize;
    let mut field_non_empty = false;
    let mut at_field_start = true;

    while pos < sample.len() && max_lines.is_none_or(|limit| lines.len() < limit) {
        if in_quotes {
            let Some(q_rel) = memchr(b'"', &sample[pos..]) else {
                break;
            };
            let q = pos + q_rel;
            if !field_non_empty && slice_has_csv_cell_content(&sample[pos..q], delim) {
                field_non_empty = true;
            }
            if q + 1 < sample.len() && sample[q + 1] == b'"' {
                pos = q + 2;
            } else {
                in_quotes = false;
                at_field_start = false;
                pos = q + 1;
            }
            continue;
        }

        let Some(hit_rel) = memchr3(delim, b'"', b'\n', &sample[pos..]) else {
            if !field_non_empty && slice_has_csv_cell_content(&sample[pos..], delim) {
                field_non_empty = true;
            }
            break;
        };
        let hit = pos + hit_rel;
        if hit > pos {
            if !field_non_empty && slice_has_csv_cell_content(&sample[pos..hit], delim) {
                field_non_empty = true;
            }
            at_field_start = false;
        }
        match sample[hit] {
            b'\n' => {
                let ended_with_empty_last = fields_in_line >= 2 && !field_non_empty;
                if field_non_empty {
                    non_empty_fields += 1;
                }
                if non_empty_fields > 0 || fields_in_line > 1 {
                    lines.push(SampleLineStats {
                        fields: fields_in_line,
                        non_empty_fields,
                        ended_with_empty_last,
                    });
                }
                fields_in_line = 1;
                non_empty_fields = 0;
                field_non_empty = false;
                at_field_start = true;
                pos = hit + 1;
            }
            b'"' => {
                if at_field_start {
                    in_quotes = true;
                }
                at_field_start = false;
                pos = hit + 1;
            }
            _ => {
                if field_non_empty {
                    non_empty_fields += 1;
                }
                fields_in_line += 1;
                field_non_empty = false;
                at_field_start = true;
                pos = hit + 1;
            }
        }
    }

    if !in_quotes
        && max_lines.is_none_or(|limit| lines.len() < limit)
        && (!skip_incomplete_tail || lines.is_empty())
    {
        let ended_with_empty_last = fields_in_line >= 2 && !field_non_empty;
        if field_non_empty {
            non_empty_fields += 1;
        }
        if non_empty_fields > 0 || fields_in_line > 1 {
            lines.push(SampleLineStats {
                fields: fields_in_line,
                non_empty_fields,
                ended_with_empty_last,
            });
        }
    }

    lines
}

fn has_strong_csv_structure(sample: &[u8], has_csv_hint: bool, has_more: bool) -> bool {
    let min_matching = if has_csv_hint { 2 } else { 3 };
    for &delim in DELIMITERS {
        let lines = sample_line_stats(sample, delim, None, has_more);
        let total_lines = lines.len();
        if total_lines < min_matching {
            continue;
        }
        let header = lines[0];
        let header_cols = header.fields;
        if header_cols < 2 {
            continue;
        }
        if delim == b';' && header.ended_with_empty_last {
            continue;
        }
        if !has_csv_hint && header.non_empty_fields < header_cols {
            continue;
        }

        let matching = lines
            .iter()
            .filter(|line| {
                line.fields == header_cols
                    && !(delim == b';' && line.ended_with_empty_last)
                    && (has_csv_hint || line.non_empty_fields == header_cols)
            })
            .count();

        let ratio_ok = if total_lines <= 3 {
            matching == total_lines
        } else {
            matching.saturating_mul(5) >= total_lines.saturating_mul(4)
        };

        if matching >= min_matching && ratio_ok {
            return true;
        }
    }
    false
}

/// Auto-detects the CSV/TSV delimiter from `sample` (after any UTF-8 BOM).
#[must_use]
pub fn detect_delimiter(sample: &[u8], prefer_tsv: bool) -> u8 {
    if prefer_tsv {
        let first_line_end = memchr(b'\n', sample).unwrap_or(sample.len());
        if memchr(b'\t', &sample[..first_line_end]).is_some() {
            return b'\t';
        }
    }

    let mut best_delim = if prefer_tsv { b'\t' } else { b',' };
    let mut best_score = (0usize, 0usize, 0usize);

    for (priority_rev, &delim) in DELIMITERS.iter().enumerate() {
        let lines = sample_line_stats(sample, delim, Some(10), false);
        if lines.is_empty() {
            continue;
        }
        let header_cols = lines[0].fields;
        if header_cols < 2 {
            continue;
        }
        let matching_lines = lines.iter().filter(|l| l.fields == header_cols).count();
        let multi_col_lines = lines.iter().filter(|l| l.fields >= 2).count();
        let score = (matching_lines, multi_col_lines, header_cols);
        let better = score > best_score || (score == best_score && priority_rev == 0);
        if better {
            best_score = score;
            best_delim = delim;
        }
    }

    best_delim
}

fn read_head_random_access(
    input: &ExtractInput<'_>,
    total_len: u64,
) -> Result<Vec<u8>, ExtractError> {
    let head_len =
        usize::try_from(total_len.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)))
            .unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut buf = vec![0u8; head_len];
    if head_len > 0 {
        input.read_exact_at(0, &mut buf)?;
    }
    Ok(buf)
}

#[derive(Debug)]
pub(crate) struct RowOutput {
    pub(crate) fields: Vec<OwnedRecordField>,
    pub(crate) is_blank: bool,
}

#[derive(Debug)]
pub(crate) enum ParseRowOutcome {
    Complete { next_pos: usize, row: RowOutput },
    Incomplete { end_state: StripeQuoteState },
}

#[inline]
fn column_name(headers: &[String], col: usize) -> String {
    if let Some(name) = headers.get(col) {
        name.clone()
    } else {
        format!("col_{}", col + 1)
    }
}

fn unescape_quoted_field(content: &[u8], encoding: TextEncoding) -> String {
    let mut unescaped = Vec::with_capacity(content.len());
    let mut pos = 0usize;
    while pos < content.len() {
        let Some(q_rel) = memchr(b'"', &content[pos..]) else {
            unescaped.extend_from_slice(&content[pos..]);
            break;
        };
        let q = pos + q_rel;
        unescaped.extend_from_slice(&content[pos..q]);
        if q + 1 < content.len() && content[q + 1] == b'"' {
            unescaped.push(b'"');
            pos = q + 2;
        } else {
            unescaped.push(b'"');
            pos = q + 1;
        }
    }
    decode_csv_cell(&unescaped, encoding)
}

struct QuotedFieldSpan {
    base_offset: u64,
    field_start: usize,
    content_start: usize,
    content_end: usize,
    raw_cell_end: usize,
    row_index: u32,
    col_idx: u32,
    has_escaped_quotes: bool,
}

fn build_mapped_csv_field(
    col_name: String,
    raw_bytes: &[u8],
    raw_start: u64,
    raw_end: u64,
    encoding: TextEncoding,
) -> OwnedRecordField {
    let locator = vec![LocatorSegment::FileByteRange {
        start: raw_start,
        end: raw_end,
    }];
    if encoding.is_utf8() {
        let text = decode_csv_cell(raw_bytes, encoding);
        OwnedRecordField::new(col_name, text, locator)
    } else {
        let decoded = decode_slice_with_map(raw_bytes, raw_start, encoding);
        OwnedRecordField::new(col_name, decoded.text, locator)
            .with_offset_map(Some(decoded.offset_map))
    }
}

fn build_quoted_record_field(
    col_name: String,
    content: &[u8],
    span: &QuotedFieldSpan,
    encoding: TextEncoding,
) -> OwnedRecordField {
    if span.has_escaped_quotes {
        let unescaped = unescape_quoted_field(content, encoding);
        let raw_s = span
            .base_offset
            .saturating_add(u64::try_from(span.field_start).unwrap_or(u64::MAX));
        let raw_e = span
            .base_offset
            .saturating_add(u64::try_from(span.raw_cell_end).unwrap_or(u64::MAX));
        OwnedRecordField::new(
            col_name,
            unescaped,
            vec![
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("csv"),
                    row: span.row_index,
                    col: span.col_idx,
                },
                LocatorSegment::FileByteRange {
                    start: raw_s,
                    end: raw_e,
                },
            ],
        )
    } else {
        let c_s = span
            .base_offset
            .saturating_add(u64::try_from(span.content_start).unwrap_or(u64::MAX));
        let c_e = span
            .base_offset
            .saturating_add(u64::try_from(span.content_end).unwrap_or(u64::MAX));
        build_mapped_csv_field(col_name, content, c_s, c_e, encoding)
    }
}

enum FieldStep {
    NextCol(usize),
    RowEnd(usize),
    Outcome(ParseRowOutcome),
}

#[allow(clippy::too_many_arguments)]
fn finish_quoted_field(
    buf: &[u8],
    quote_open: usize,
    close_idx: usize,
    has_escaped_quotes: bool,
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    row_index: u32,
    col_idx: u32,
    fields: &mut Vec<OwnedRecordField>,
    is_eof: bool,
    encoding: TextEncoding,
) -> FieldStep {
    let after_quote = close_idx + 1;
    let (term_pos, term_kind) =
        if let Some(rel_term) = memchr2(delimiter, b'\n', &buf[after_quote..]) {
            let t = after_quote + rel_term;
            (t, Some(buf[t]))
        } else {
            if !is_eof {
                return FieldStep::Outcome(ParseRowOutcome::Incomplete {
                    end_state: StripeQuoteState::OutsideMidField,
                });
            }
            (buf.len(), None)
        };

    let raw_cell_end =
        if term_kind == Some(b'\n') && term_pos > after_quote && buf[term_pos - 1] == b'\r' {
            term_pos - 1
        } else {
            term_pos
        };

    let span = QuotedFieldSpan {
        base_offset,
        field_start: quote_open,
        content_start: quote_open + 1,
        content_end: close_idx,
        raw_cell_end,
        row_index,
        col_idx,
        has_escaped_quotes,
    };
    let field = build_quoted_record_field(
        column_name(headers, col_idx as usize),
        &buf[quote_open + 1..close_idx],
        &span,
        encoding,
    );
    fields.push(field);

    match term_kind {
        Some(b'\n') => FieldStep::RowEnd(term_pos + 1),
        Some(_) => FieldStep::NextCol(term_pos + 1),
        None => FieldStep::RowEnd(buf.len()),
    }
}

fn incomplete_quote_step(
    base_offset: u64,
    quote_open_abs: u64,
    first_nl_in_quote: Option<usize>,
    pending_quote: bool,
) -> FieldStep {
    let first_nl_after_open_abs = first_nl_in_quote
        .map(|nl| base_offset.saturating_add(u64::try_from(nl).unwrap_or(u64::MAX)));
    let end_state = if pending_quote {
        StripeQuoteState::InsidePendingQuote {
            quote_open_abs,
            first_nl_after_open_abs,
        }
    } else {
        StripeQuoteState::Inside {
            quote_open_abs,
            first_nl_after_open_abs,
        }
    };
    FieldStep::Outcome(ParseRowOutcome::Incomplete { end_state })
}

#[allow(clippy::too_many_arguments)]
fn parse_quoted_field(
    buf: &[u8],
    quote_open: usize,
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    row_index: u32,
    col_idx: u32,
    fields: &mut Vec<OwnedRecordField>,
    is_eof: bool,
    encoding: TextEncoding,
) -> FieldStep {
    let quote_open_abs = base_offset.saturating_add(u64::try_from(quote_open).unwrap_or(u64::MAX));
    let mut scan = quote_open + 1;
    let mut has_escaped_quotes = false;
    let mut first_nl_in_quote: Option<usize> = None;

    let recover =
        |first_nl: Option<usize>, known_nl: Option<usize>, f: &mut Vec<OwnedRecordField>| {
            FieldStep::Outcome(recover_unclosed_quoted_field(
                buf,
                quote_open,
                first_nl,
                known_nl,
                base_offset,
                delimiter,
                headers,
                std::mem::take(f),
                col_idx,
                is_eof,
                encoding,
            ))
        };

    loop {
        let search_limit = (quote_open + 1 + MAX_QUOTED_FIELD_BYTES + 2).min(buf.len());
        let Some(rel) = memchr2(b'"', b'\n', &buf[scan..search_limit]) else {
            if !is_eof && search_limit.saturating_sub(quote_open + 1) <= MAX_QUOTED_FIELD_BYTES {
                return incomplete_quote_step(
                    base_offset,
                    quote_open_abs,
                    first_nl_in_quote,
                    false,
                );
            }
            return recover(first_nl_in_quote, None, fields);
        };

        let idx = scan + rel;
        if buf[idx] == b'\n' {
            if first_nl_in_quote.is_none()
                && idx.saturating_sub(quote_open + 1) <= MAX_QUOTED_FIELD_BYTES
            {
                first_nl_in_quote = Some(idx);
            }
            if idx.saturating_sub(quote_open + 1) > MAX_QUOTED_FIELD_BYTES {
                return recover(first_nl_in_quote, Some(idx), fields);
            }
            scan = idx + 1;
            continue;
        }

        if idx.saturating_sub(quote_open + 1) > MAX_QUOTED_FIELD_BYTES {
            return recover(first_nl_in_quote, None, fields);
        }

        if idx + 1 >= buf.len() {
            if !is_eof {
                return incomplete_quote_step(base_offset, quote_open_abs, first_nl_in_quote, true);
            }
            let field_meta = QuotedFieldSpan {
                base_offset,
                field_start: quote_open,
                content_start: quote_open + 1,
                content_end: idx,
                raw_cell_end: idx + 1,
                row_index,
                col_idx,
                has_escaped_quotes,
            };
            let field = build_quoted_record_field(
                column_name(headers, col_idx as usize),
                &buf[quote_open + 1..idx],
                &field_meta,
                encoding,
            );
            fields.push(field);
            return FieldStep::RowEnd(buf.len());
        }

        if buf[idx + 1] == b'"' {
            has_escaped_quotes = true;
            scan = idx + 2;
            continue;
        }

        return finish_quoted_field(
            buf,
            quote_open,
            idx,
            has_escaped_quotes,
            base_offset,
            delimiter,
            headers,
            row_index,
            col_idx,
            fields,
            is_eof,
            encoding,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_unquoted_field(
    buf: &[u8],
    field_start: usize,
    base_offset: u64,
    delimiter: u8,
    col_name: String,
    fields: &mut Vec<OwnedRecordField>,
    is_eof: bool,
    encoding: TextEncoding,
) -> Result<usize, ParseRowOutcome> {
    let mut scan = field_start;
    loop {
        let Some(rel) = memchr3(delimiter, b'"', b'\n', &buf[scan..]) else {
            if !is_eof {
                return Err(ParseRowOutcome::Incomplete {
                    end_state: StripeQuoteState::OutsideMidField,
                });
            }
            push_unquoted_field(
                buf,
                field_start,
                buf.len(),
                base_offset,
                col_name,
                fields,
                encoding,
            );
            return Err(ParseRowOutcome::Complete {
                next_pos: buf.len(),
                row: RowOutput {
                    fields: std::mem::take(fields),
                    is_blank: false,
                },
            });
        };
        let hit = scan + rel;
        let ch = buf[hit];
        if ch == b'"' {
            scan = hit + 1;
            continue;
        }
        if ch == b'\n' {
            let raw_end = if hit > field_start && buf[hit - 1] == b'\r' {
                hit - 1
            } else {
                hit
            };
            push_unquoted_field(
                buf,
                field_start,
                raw_end,
                base_offset,
                col_name,
                fields,
                encoding,
            );
            return Err(ParseRowOutcome::Complete {
                next_pos: hit + 1,
                row: RowOutput {
                    fields: std::mem::take(fields),
                    is_blank: false,
                },
            });
        }
        push_unquoted_field(
            buf,
            field_start,
            hit,
            base_offset,
            col_name,
            fields,
            encoding,
        );
        return Ok(hit + 1);
    }
}

fn push_unquoted_field(
    buf: &[u8],
    start: usize,
    end: usize,
    base_offset: u64,
    col_name: String,
    fields: &mut Vec<OwnedRecordField>,
    encoding: TextEncoding,
) {
    let s = base_offset.saturating_add(u64::try_from(start).unwrap_or(u64::MAX));
    let e = base_offset.saturating_add(u64::try_from(end).unwrap_or(u64::MAX));
    fields.push(build_mapped_csv_field(
        col_name,
        &buf[start..end],
        s,
        e,
        encoding,
    ));
}

/// Parses a single RFC-4180 row starting at `row_start` in `buf` (whose byte 0 sits at `base_offset`).
///
/// Enforces [`MAX_QUOTED_FIELD_BYTES`] recovery without unbounded memory growth.
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_single_row(
    buf: &[u8],
    row_start: usize,
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    row_index: u32,
    is_eof: bool,
    encoding: TextEncoding,
) -> ParseRowOutcome {
    if row_start >= buf.len() {
        return ParseRowOutcome::Incomplete {
            end_state: StripeQuoteState::Outside,
        };
    }

    let mut pos = row_start;
    let mut col = 0u32;
    let mut fields = Vec::with_capacity(headers.len().max(4));
    let mut ended_with_delimiter = false;

    loop {
        if pos >= buf.len() {
            if !is_eof {
                return ParseRowOutcome::Incomplete {
                    end_state: StripeQuoteState::Outside,
                };
            }
            if ended_with_delimiter {
                let abs_pos = base_offset.saturating_add(u64::try_from(pos).unwrap_or(u64::MAX));
                fields.push(OwnedRecordField::new(
                    column_name(headers, col as usize),
                    String::new(),
                    vec![LocatorSegment::FileByteRange {
                        start: abs_pos,
                        end: abs_pos,
                    }],
                ));
                return ParseRowOutcome::Complete {
                    next_pos: pos,
                    row: RowOutput {
                        fields,
                        is_blank: false,
                    },
                };
            }
            let is_blank = fields.is_empty() || (fields.len() == 1 && fields[0].value.is_empty());
            return ParseRowOutcome::Complete {
                next_pos: pos,
                row: RowOutput { fields, is_blank },
            };
        }

        if buf[pos] == b'"' {
            match parse_quoted_field(
                buf,
                pos,
                base_offset,
                delimiter,
                headers,
                row_index,
                col,
                &mut fields,
                is_eof,
                encoding,
            ) {
                FieldStep::NextCol(next) => {
                    pos = next;
                    ended_with_delimiter = true;
                    col = col.saturating_add(1);
                }
                FieldStep::RowEnd(next) => {
                    return ParseRowOutcome::Complete {
                        next_pos: next,
                        row: RowOutput {
                            fields,
                            is_blank: false,
                        },
                    };
                }
                FieldStep::Outcome(outcome) => return outcome,
            }
        } else {
            let col_name = column_name(headers, col as usize);
            match parse_unquoted_field(
                buf,
                pos,
                base_offset,
                delimiter,
                col_name,
                &mut fields,
                is_eof,
                encoding,
            ) {
                Ok(next) => {
                    pos = next;
                    ended_with_delimiter = true;
                    col = col.saturating_add(1);
                }
                Err(mut outcome) => {
                    if let ParseRowOutcome::Complete { row, .. } = &mut outcome {
                        row.is_blank = row.fields.len() == 1
                            && row.fields[0].value.is_empty()
                            && !ended_with_delimiter;
                    }
                    return outcome;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn recover_unclosed_quoted_field(
    buf: &[u8],
    quote_open: usize,
    first_nl_in_quote: Option<usize>,
    known_nl_after_limit: Option<usize>,
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    mut fields: Vec<OwnedRecordField>,
    mut col: u32,
    is_eof: bool,
    encoding: TextEncoding,
) -> ParseRowOutcome {
    if let Some(nl_pos) = first_nl_in_quote {
        let mut pos = quote_open;
        while pos <= nl_pos {
            let field_start = pos;
            let col_name = column_name(headers, col as usize);
            let Some(rel) = memchr2(delimiter, b'\n', &buf[pos..=nl_pos]) else {
                break;
            };
            let hit = pos + rel;
            if buf[hit] == b'\n' {
                let raw_end = if hit > field_start && buf[hit - 1] == b'\r' {
                    hit - 1
                } else {
                    hit
                };
                push_unquoted_field(
                    buf,
                    field_start,
                    raw_end,
                    base_offset,
                    col_name,
                    &mut fields,
                    encoding,
                );
                return ParseRowOutcome::Complete {
                    next_pos: hit + 1,
                    row: RowOutput {
                        fields,
                        is_blank: false,
                    },
                };
            }
            push_unquoted_field(
                buf,
                field_start,
                hit,
                base_offset,
                col_name,
                &mut fields,
                encoding,
            );
            pos = hit + 1;
            col = col.saturating_add(1);
        }
        return ParseRowOutcome::Complete {
            next_pos: nl_pos + 1,
            row: RowOutput {
                fields,
                is_blank: false,
            },
        };
    }

    let search_from = (quote_open + 1 + MAX_QUOTED_FIELD_BYTES).min(buf.len());
    let nl_opt = known_nl_after_limit
        .or_else(|| memchr(b'\n', &buf[search_from..]).map(|rel| search_from + rel));

    if let Some(nl_pos) = nl_opt {
        let truncated_end = (quote_open + MAX_QUOTED_FIELD_BYTES).min(nl_pos);
        let raw_end = if truncated_end > quote_open && buf[truncated_end - 1] == b'\r' {
            truncated_end - 1
        } else {
            truncated_end
        };
        let col_name = column_name(headers, col as usize);
        push_unquoted_field(
            buf,
            quote_open,
            raw_end,
            base_offset,
            col_name,
            &mut fields,
            encoding,
        );
        return ParseRowOutcome::Complete {
            next_pos: nl_pos + 1,
            row: RowOutput {
                fields,
                is_blank: false,
            },
        };
    }

    if !is_eof {
        let quote_open_abs =
            base_offset.saturating_add(u64::try_from(quote_open).unwrap_or(u64::MAX));
        return ParseRowOutcome::Incomplete {
            end_state: StripeQuoteState::Inside {
                quote_open_abs,
                first_nl_after_open_abs: None,
            },
        };
    }

    let truncated_end = (quote_open + MAX_QUOTED_FIELD_BYTES).min(buf.len());
    let col_name = column_name(headers, col as usize);
    push_unquoted_field(
        buf,
        quote_open,
        truncated_end,
        base_offset,
        col_name,
        &mut fields,
        encoding,
    );
    ParseRowOutcome::Complete {
        next_pos: buf.len(),
        row: RowOutput {
            fields,
            is_blank: false,
        },
    }
}

fn extract_random_access_full(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    total_len: u64,
    bom_len: u64,
    delimiter: u8,
    encoding: TextEncoding,
) -> Result<ExtractOutcome, ExtractError> {
    if bom_len > 0 {
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: bom_len,
            structural: None,
        })?;
    }

    if let Some(full_slice) = input.as_slice() {
        let data_slice = &full_slice[usize::try_from(bom_len).unwrap_or(full_slice.len())..];
        let mut state = StripedEmitState::new(bom_len, encoding);
        let _ = state.consume_rows(data_slice, bom_len, delimiter, true, ctx, emitter)?;
        state.emit_progress_if_needed(emitter)?;
        return Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(encoding.name().to_string()),
        });
    }

    // RandomAccessSource smaller than threshold: stream in bounded chunks.
    extract_random_access_streaming(input, ctx, emitter, total_len, bom_len, delimiter, encoding)
}

fn extract_random_access_streaming(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    total_len: u64,
    bom_len: u64,
    delimiter: u8,
    encoding: TextEncoding,
) -> Result<ExtractOutcome, ExtractError> {
    let mut state = StripedEmitState::new(bom_len, encoding);
    let mut pos_abs = bom_len;
    let mut buf = vec![0u8; SEQUENTIAL_CHUNK_BYTES];

    while pos_abs < total_len {
        ctx.check_cancelled()?;
        let to_read = usize::try_from(
            (total_len - pos_abs).min(u64::try_from(SEQUENTIAL_CHUNK_BYTES).unwrap_or(u64::MAX)),
        )
        .unwrap_or(SEQUENTIAL_CHUNK_BYTES);
        input.read_exact_at(pos_abs, &mut buf[..to_read])?;
        let chunk = &buf[..to_read];

        if state.skip_to_newline {
            if let Some(nl) = memchr(b'\n', chunk) {
                let after_nl = nl + 1;
                let delta = u64::try_from(after_nl).unwrap_or(u64::MAX);
                state.bytes_since_progress = state.bytes_since_progress.saturating_add(delta);
                state.carry_bytes.clear();
                state.carry_bytes.extend_from_slice(&chunk[after_nl..]);
                state.carry_base = pos_abs.saturating_add(delta);
                state.skip_to_newline = false;
            } else {
                let delta = u64::try_from(to_read).unwrap_or(u64::MAX);
                state.bytes_since_progress = state.bytes_since_progress.saturating_add(delta);
                state.carry_base = pos_abs.saturating_add(delta);
                pos_abs = pos_abs.saturating_add(delta);
                continue;
            }
        } else {
            state.carry_bytes.extend_from_slice(chunk);
        }

        pos_abs = pos_abs.saturating_add(u64::try_from(to_read).unwrap_or(u64::MAX));
        let at_eof = pos_abs >= total_len;
        let snapshot = std::mem::take(&mut state.carry_bytes);
        let consumed =
            state.consume_rows(&snapshot, state.carry_base, delimiter, at_eof, ctx, emitter)?;
        if consumed > 0 {
            state.carry_bytes = snapshot[consumed..].to_vec();
            state.carry_base = state
                .carry_base
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
        } else if !at_eof && snapshot.len() > MAX_QUOTED_FIELD_BYTES + SEQUENTIAL_CHUNK_BYTES {
            state.flush_oversized_prefix(&snapshot, delimiter, ctx, emitter)?;
        } else {
            state.carry_bytes = snapshot;
        }
    }

    if !state.carry_bytes.is_empty() && !state.skip_to_newline {
        let tail = std::mem::take(&mut state.carry_bytes);
        let _ = state.consume_rows(&tail, state.carry_base, delimiter, true, ctx, emitter)?;
    }

    state.emit_progress_if_needed(emitter)?;

    Ok(ExtractOutcome::Completed {
        estimated: false,
        encoding: Some(encoding.name().to_string()),
    })
}

/// Speculatively scans a single stripe slice `[base_offset .. base_offset + stripe.len())`
/// under `assumed_in_quotes` (`false` or `true`).
#[must_use]
pub fn scan_stripe_speculative(
    stripe: &[u8],
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    assumed_in_quotes: bool,
    is_last_stripe: bool,
) -> SpeculativeStripeScan {
    scan_stripe_speculative_with_entry(
        stripe,
        base_offset,
        delimiter,
        headers,
        assumed_in_quotes,
        !assumed_in_quotes,
        is_last_stripe,
    )
}

fn scan_stripe_speculative_with_entry(
    stripe: &[u8],
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    assumed_in_quotes: bool,
    entry_at_field_start: bool,
    is_last_stripe: bool,
) -> SpeculativeStripeScan {
    scan_stripe_speculative_with_entry_encoded(
        stripe,
        base_offset,
        delimiter,
        headers,
        assumed_in_quotes,
        entry_at_field_start,
        is_last_stripe,
        TextEncoding::Utf8,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_stripe_speculative_with_entry_encoded(
    stripe: &[u8],
    base_offset: u64,
    delimiter: u8,
    headers: &[String],
    assumed_in_quotes: bool,
    entry_at_field_start: bool,
    is_last_stripe: bool,
    encoding: TextEncoding,
) -> SpeculativeStripeScan {
    let (prefix_end, prefix_exceeded_quote_limit) =
        find_speculative_prefix_end(stripe, delimiter, assumed_in_quotes, entry_at_field_start);

    if prefix_end >= stripe.len() {
        return SpeculativeStripeScan {
            assumed_in_quotes,
            prefix_end: stripe.len(),
            prefix_exceeded_quote_limit,
            complete_rows: Vec::new(),
            tail_start: stripe.len(),
            end_state: StripeQuoteState::Outside,
        };
    }

    let mut complete_rows = Vec::new();
    let mut pos = prefix_end;
    let mut local_row = 0u32;
    let end_state;

    loop {
        if pos >= stripe.len() {
            end_state = StripeQuoteState::Outside;
            break;
        }
        match parse_single_row(
            stripe,
            pos,
            base_offset,
            delimiter,
            headers,
            local_row,
            is_last_stripe,
            encoding,
        ) {
            ParseRowOutcome::Complete { next_pos, row } => {
                pos = next_pos;
                if !row.is_blank {
                    complete_rows.push(ParsedCsvRow {
                        row_index: local_row,
                        fields: row.fields,
                    });
                    local_row = local_row.saturating_add(1);
                }
            }
            ParseRowOutcome::Incomplete {
                end_state: incomplete_state,
            } => {
                end_state = incomplete_state;
                break;
            }
        }
    }

    SpeculativeStripeScan {
        assumed_in_quotes,
        prefix_end,
        prefix_exceeded_quote_limit,
        complete_rows,
        tail_start: pos,
        end_state,
    }
}

fn find_speculative_prefix_end(
    stripe: &[u8],
    delimiter: u8,
    assumed_in_quotes: bool,
    entry_at_field_start: bool,
) -> (usize, bool) {
    let mut pos = 0usize;
    let mut in_quotes = assumed_in_quotes;
    let mut quote_bytes = 0usize;
    let mut at_field_start = !assumed_in_quotes && entry_at_field_start;

    while pos < stripe.len() {
        if in_quotes {
            let remaining_limit = MAX_QUOTED_FIELD_BYTES.saturating_sub(quote_bytes);
            let search_end = (pos + remaining_limit + 2).min(stripe.len());
            if let Some(rel) = memchr(b'"', &stripe[pos..search_end]) {
                let q = pos + rel;
                quote_bytes += q - pos;
                if quote_bytes > MAX_QUOTED_FIELD_BYTES {
                    return (stripe.len(), true);
                }
                if q + 1 < stripe.len() && stripe[q + 1] == b'"' {
                    quote_bytes += 2;
                    pos = q + 2;
                    continue;
                }
                in_quotes = false;
                at_field_start = false;
                pos = q + 1;
            } else {
                quote_bytes += search_end - pos;
                if quote_bytes >= MAX_QUOTED_FIELD_BYTES {
                    return (stripe.len(), true);
                }
                return (stripe.len(), false);
            }
        } else {
            let Some(rel) = memchr3(delimiter, b'"', b'\n', &stripe[pos..]) else {
                return (stripe.len(), false);
            };
            let hit = pos + rel;
            if hit > pos {
                at_field_start = false;
            }
            match stripe[hit] {
                b'\n' => return (hit + 1, false),
                b'"' => {
                    if at_field_start {
                        in_quotes = true;
                        quote_bytes = 0;
                    }
                    at_field_start = false;
                    pos = hit + 1;
                }
                _ => {
                    at_field_start = true;
                    pos = hit + 1;
                }
            }
        }
    }

    (stripe.len(), false)
}

struct StripedEmitState {
    headers: Vec<String>,
    global_row: u32,
    emitted_rows: u64,
    bytes_since_progress: u64,
    carry_bytes: Vec<u8>,
    carry_base: u64,
    carry_state: StripeQuoteState,
    skip_to_newline: bool,
    encoding: TextEncoding,
}

impl StripedEmitState {
    const fn new(bom_len: u64, encoding: TextEncoding) -> Self {
        Self {
            headers: Vec::new(),
            global_row: 0,
            emitted_rows: 0,
            bytes_since_progress: 0,
            carry_bytes: Vec::new(),
            carry_base: bom_len,
            carry_state: StripeQuoteState::Outside,
            skip_to_newline: false,
            encoding,
        }
    }

    fn consume_rows(
        &mut self,
        buf: &[u8],
        base_offset: u64,
        delimiter: u8,
        is_eof: bool,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<usize, ExtractError> {
        let mut pos = 0usize;
        loop {
            ctx.check_cancelled()?;
            match parse_single_row(
                buf,
                pos,
                base_offset,
                delimiter,
                &self.headers,
                self.global_row,
                is_eof,
                self.encoding,
            ) {
                ParseRowOutcome::Complete { next_pos, row } => {
                    let delta = u64::try_from(next_pos.saturating_sub(pos)).unwrap_or(u64::MAX);
                    self.bytes_since_progress = self.bytes_since_progress.saturating_add(delta);
                    pos = next_pos;

                    if self.global_row == 0 && self.headers.is_empty() {
                        if row.is_blank {
                            continue;
                        }
                        self.headers = row.fields.into_iter().map(|f| f.value).collect();
                        self.global_row = 1;
                    } else if !row.is_blank {
                        emitter.emit(ExtractEvent::RecordBatch { fields: row.fields })?;
                        self.emitted_rows = self.emitted_rows.saturating_add(1);
                        self.global_row = self.global_row.saturating_add(1);
                        if self.emitted_rows % PROGRESS_ROW_INTERVAL == 0 {
                            emitter.emit(ExtractEvent::Progress {
                                scanned_bytes_delta: self.bytes_since_progress,
                                structural: Some((StructuralUnit::Rows, self.emitted_rows, None)),
                            })?;
                            self.bytes_since_progress = 0;
                        }
                    }
                }
                ParseRowOutcome::Incomplete { end_state } => {
                    self.carry_state = end_state;
                    break;
                }
            }
        }
        Ok(pos)
    }

    fn flush_oversized_prefix(
        &mut self,
        oversized_buf: &[u8],
        delimiter: u8,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<(), ExtractError> {
        let prefix_len = oversized_buf.len().min(MAX_QUOTED_FIELD_BYTES);
        let _ = self.consume_rows(
            &oversized_buf[..prefix_len],
            self.carry_base,
            delimiter,
            true,
            ctx,
            emitter,
        )?;
        let dropped = oversized_buf.len().saturating_sub(prefix_len);
        self.bytes_since_progress = self
            .bytes_since_progress
            .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        self.carry_base = self
            .carry_base
            .saturating_add(u64::try_from(oversized_buf.len()).unwrap_or(u64::MAX));
        self.carry_bytes.clear();
        self.carry_state = StripeQuoteState::Outside;
        self.skip_to_newline = true;
        Ok(())
    }

    fn emit_progress_if_needed(
        &mut self,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<(), ExtractError> {
        if self.bytes_since_progress > 0 || self.emitted_rows > 0 {
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: self.bytes_since_progress,
                structural: Some((StructuralUnit::Rows, self.emitted_rows, None)),
            })?;
            self.bytes_since_progress = 0;
        }
        Ok(())
    }
}

fn rescan_stripe_if_needed(
    stripe_bytes: &[u8],
    si: u64,
    delimiter: u8,
    headers: &[String],
    carry_state: StripeQuoteState,
    is_last_stripe: bool,
    encoding: TextEncoding,
) -> SpeculativeStripeScan {
    // Speculatively scan with hypothesis `P_i = false` (entry at field start) first,
    // then verify `E_{i-1} == P_i`.
    let speculative = scan_stripe_speculative_with_entry_encoded(
        stripe_bytes,
        si,
        delimiter,
        headers,
        false,
        true,
        is_last_stripe,
        encoding,
    );

    match carry_state {
        StripeQuoteState::Outside => speculative,
        StripeQuoteState::OutsideMidField => {
            if stripe_bytes.first() == Some(&b'"') {
                scan_stripe_speculative_with_entry_encoded(
                    stripe_bytes,
                    si,
                    delimiter,
                    headers,
                    false,
                    false,
                    is_last_stripe,
                    encoding,
                )
            } else {
                speculative
            }
        }
        StripeQuoteState::Inside { .. } => scan_stripe_speculative_with_entry_encoded(
            stripe_bytes,
            si,
            delimiter,
            headers,
            true,
            false,
            is_last_stripe,
            encoding,
        ),
        StripeQuoteState::InsidePendingQuote { .. } => {
            if stripe_bytes.first() == Some(&b'"') {
                let mut shifted = scan_stripe_speculative_with_entry_encoded(
                    &stripe_bytes[1..],
                    si.saturating_add(1),
                    delimiter,
                    headers,
                    true,
                    false,
                    is_last_stripe,
                    encoding,
                );
                shifted.prefix_end = shifted.prefix_end.saturating_add(1);
                shifted.tail_start = shifted.tail_start.saturating_add(1);
                shifted
            } else {
                scan_stripe_speculative_with_entry_encoded(
                    stripe_bytes,
                    si,
                    delimiter,
                    headers,
                    false,
                    false,
                    is_last_stripe,
                    encoding,
                )
            }
        }
    }
}

fn build_stripe_ranges(bom_len: u64, total_len: u64, stripe_size: usize) -> Vec<(u64, u64)> {
    let stripe_size_u64 = u64::try_from(stripe_size.max(1)).unwrap_or(u64::MAX);
    let mut stripe_ranges = Vec::new();
    let mut cursor = bom_len;
    while cursor < total_len {
        let end = cursor.saturating_add(stripe_size_u64).min(total_len);
        stripe_ranges.push((cursor, end));
        cursor = end;
    }
    stripe_ranges
}

fn process_combined_seam(
    state: &mut StripedEmitState,
    combined: &[u8],
    base_offset: u64,
    delimiter: u8,
    is_last_stripe: bool,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let consumed = state.consume_rows(
        combined,
        base_offset,
        delimiter,
        is_last_stripe,
        ctx,
        emitter,
    )?;
    if consumed == 0 && !is_last_stripe && combined.len() > MAX_QUOTED_FIELD_BYTES {
        state.carry_base = base_offset;
        state.flush_oversized_prefix(combined, delimiter, ctx, emitter)?;
        return Ok(());
    }
    state.carry_bytes = combined[consumed..].to_vec();
    state.carry_base = base_offset.saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
    if state.carry_bytes.is_empty() {
        state.carry_state = StripeQuoteState::Outside;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct StripeWindowMeta {
    si: u64,
    ei: u64,
    delimiter: u8,
    is_last_stripe: bool,
}

fn skip_stripe_to_newline(
    state: &mut StripedEmitState,
    stripe_bytes: &[u8],
    meta: StripeWindowMeta,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    if let Some(nl) = memchr(b'\n', stripe_bytes) {
        let after_nl = nl + 1;
        let delta = u64::try_from(after_nl).unwrap_or(u64::MAX);
        state.bytes_since_progress = state.bytes_since_progress.saturating_add(delta);
        state.skip_to_newline = false;
        state.carry_bytes.clear();
        state.carry_state = StripeQuoteState::Outside;
        let rest_base = meta.si.saturating_add(delta);
        process_combined_seam(
            state,
            &stripe_bytes[after_nl..],
            rest_base,
            meta.delimiter,
            meta.is_last_stripe,
            ctx,
            emitter,
        )?;
    } else {
        let delta = u64::try_from(stripe_bytes.len()).unwrap_or(u64::MAX);
        state.bytes_since_progress = state.bytes_since_progress.saturating_add(delta);
        state.carry_base = meta.ei;
    }
    state.emit_progress_if_needed(emitter)
}

fn emit_speculative_stripe_rows(
    state: &mut StripedEmitState,
    stripe_bytes: &[u8],
    speculative: SpeculativeStripeScan,
    prefix_len: usize,
    meta: StripeWindowMeta,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let row_offset = state.global_row;
    for mut row in speculative.complete_rows {
        let adjusted_row = row_offset.saturating_add(row.row_index);
        adjust_row_locators(&mut row.fields, adjusted_row);
        emitter.emit(ExtractEvent::RecordBatch { fields: row.fields })?;
        state.emitted_rows = state.emitted_rows.saturating_add(1);
        state.global_row = state.global_row.saturating_add(1);
    }

    let tail_start = speculative.tail_start.min(stripe_bytes.len());
    if tail_start > prefix_len {
        state.bytes_since_progress = state
            .bytes_since_progress
            .saturating_add(u64::try_from(tail_start - prefix_len).unwrap_or(u64::MAX));
    }
    if state.emitted_rows > 0 && state.bytes_since_progress > 0 {
        state.emit_progress_if_needed(emitter)?;
    }

    if tail_start < stripe_bytes.len() {
        state.carry_bytes = stripe_bytes[tail_start..].to_vec();
        state.carry_base = meta
            .si
            .saturating_add(u64::try_from(tail_start).unwrap_or(u64::MAX));
        state.carry_state = speculative.end_state;
    } else {
        state.carry_bytes.clear();
        state.carry_base = meta.ei;
        state.carry_state = StripeQuoteState::Outside;
    }
    Ok(())
}

fn process_subsequent_stripe(
    state: &mut StripedEmitState,
    stripe_bytes: &[u8],
    meta: StripeWindowMeta,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    if state.skip_to_newline {
        return skip_stripe_to_newline(state, stripe_bytes, meta, ctx, emitter);
    }

    let speculative = rescan_stripe_if_needed(
        stripe_bytes,
        meta.si,
        meta.delimiter,
        &state.headers,
        state.carry_state,
        meta.is_last_stripe,
        state.encoding,
    );

    let quote_dist_exceeded = match state.carry_state {
        StripeQuoteState::Inside { quote_open_abs, .. }
        | StripeQuoteState::InsidePendingQuote { quote_open_abs, .. } => {
            let prefix_abs_end = meta
                .si
                .saturating_add(u64::try_from(speculative.prefix_end).unwrap_or(u64::MAX));
            speculative.prefix_exceeded_quote_limit
                || prefix_abs_end.saturating_sub(quote_open_abs) > MAX_QUOTED_FIELD_BYTES as u64
        }
        StripeQuoteState::Outside | StripeQuoteState::OutsideMidField => {
            speculative.prefix_exceeded_quote_limit
        }
    };
    let no_newline_in_stripe = speculative.prefix_end >= stripe_bytes.len() && !meta.is_last_stripe;

    if quote_dist_exceeded || no_newline_in_stripe || state.headers.is_empty() {
        let mut combined = Vec::with_capacity(state.carry_bytes.len() + stripe_bytes.len());
        combined.extend_from_slice(&state.carry_bytes);
        combined.extend_from_slice(stripe_bytes);
        return process_combined_seam(
            state,
            &combined,
            state.carry_base,
            meta.delimiter,
            meta.is_last_stripe,
            ctx,
            emitter,
        );
    }

    let prefix_len = speculative.prefix_end.min(stripe_bytes.len());
    if !state.carry_bytes.is_empty() || prefix_len > 0 {
        let mut stitched = Vec::with_capacity(state.carry_bytes.len() + prefix_len);
        stitched.extend_from_slice(&state.carry_bytes);
        stitched.extend_from_slice(&stripe_bytes[..prefix_len]);
        let seam_eof = meta.is_last_stripe && prefix_len == stripe_bytes.len();
        let headers_before = state.headers.is_empty();
        let consumed = state.consume_rows(
            &stitched,
            state.carry_base,
            meta.delimiter,
            seam_eof,
            ctx,
            emitter,
        )?;
        if consumed != stitched.len() || headers_before != state.headers.is_empty() {
            let mut rest =
                Vec::with_capacity((stitched.len() - consumed) + (stripe_bytes.len() - prefix_len));
            rest.extend_from_slice(&stitched[consumed..]);
            rest.extend_from_slice(&stripe_bytes[prefix_len..]);
            let rest_base = state
                .carry_base
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            return process_combined_seam(
                state,
                &rest,
                rest_base,
                meta.delimiter,
                meta.is_last_stripe,
                ctx,
                emitter,
            );
        }
        state.carry_bytes.clear();
    }

    emit_speculative_stripe_rows(state, stripe_bytes, speculative, prefix_len, meta, emitter)
}

#[allow(clippy::too_many_arguments)]
fn extract_speculative_striped(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    total_len: u64,
    bom_len: u64,
    delimiter: u8,
    stripe_size: usize,
    encoding: TextEncoding,
) -> Result<ExtractOutcome, ExtractError> {
    if bom_len > 0 {
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: bom_len,
            structural: None,
        })?;
    }

    let stripe_ranges = build_stripe_ranges(bom_len, total_len, stripe_size);
    let num_stripes = stripe_ranges.len();
    let mut state = StripedEmitState::new(bom_len, encoding);

    let (s0, e0) = stripe_ranges[0];
    let stripe0 = read_stripe(input, s0, e0)?;
    let pos0 = state.consume_rows(&stripe0, s0, delimiter, num_stripes == 1, ctx, emitter)?;
    if pos0 == 0 && num_stripes > 1 && stripe0.len() > MAX_QUOTED_FIELD_BYTES {
        state.carry_base = s0;
        state.flush_oversized_prefix(&stripe0, delimiter, ctx, emitter)?;
    } else {
        state.carry_bytes = stripe0[pos0..].to_vec();
        state.carry_base = s0.saturating_add(u64::try_from(pos0).unwrap_or(u64::MAX));
    }

    for (idx, &(si, ei)) in stripe_ranges.iter().enumerate().skip(1) {
        ctx.check_cancelled()?;
        let stripe_bytes = read_stripe(input, si, ei)?;
        let is_last_stripe = idx + 1 == num_stripes;
        process_subsequent_stripe(
            &mut state,
            &stripe_bytes,
            StripeWindowMeta {
                si,
                ei,
                delimiter,
                is_last_stripe,
            },
            ctx,
            emitter,
        )?;
    }

    if !state.carry_bytes.is_empty() && !state.skip_to_newline {
        let carry_snapshot = std::mem::take(&mut state.carry_bytes);
        let _ = state.consume_rows(
            &carry_snapshot,
            state.carry_base,
            delimiter,
            true,
            ctx,
            emitter,
        )?;
    }

    state.emit_progress_if_needed(emitter)?;

    Ok(ExtractOutcome::Completed {
        estimated: false,
        encoding: Some(encoding.name().to_string()),
    })
}

fn adjust_row_locators(fields: &mut [OwnedRecordField], adjusted_row: u32) {
    for field in fields {
        for seg in &mut field.locator_segments {
            if let LocatorSegment::SpreadsheetCell { row, .. } = seg {
                *row = adjusted_row;
            }
        }
    }
}

fn read_stripe(input: &ExtractInput<'_>, start: u64, end: u64) -> Result<Vec<u8>, ExtractError> {
    let len = usize::try_from(end.saturating_sub(start)).map_err(|_| {
        ExtractError::Corrupt(String::from("stripe length exceeds platform address space"))
    })?;
    if let Some(slice) = input.as_slice() {
        let s = usize::try_from(start).unwrap_or(slice.len());
        let e = usize::try_from(end).unwrap_or(slice.len()).min(slice.len());
        return Ok(slice[s..e].to_vec());
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        input.read_exact_at(start, &mut buf)?;
    }
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn extract_random_access_fast_scan(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    windows: &[ByteWindow],
    total_len: u64,
    bom_len: u64,
    delimiter: u8,
    encoding: TextEncoding,
) -> Result<ExtractOutcome, ExtractError> {
    if bom_len > 0 {
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: bom_len,
            structural: None,
        })?;
    }

    let header_probe_len = usize::try_from(
        total_len
            .saturating_sub(bom_len)
            .min(u64::try_from(PROBE_HEAD_MAX_BYTES * 8).unwrap_or(u64::MAX)),
    )
    .unwrap_or(PROBE_HEAD_MAX_BYTES);
    let header_buf = read_stripe(
        input,
        bom_len,
        bom_len + u64::try_from(header_probe_len).unwrap_or(u64::MAX),
    )?;
    let mut state = StripedEmitState::new(bom_len, encoding);
    let mut header_end_abs = bom_len;
    let header_at_eof = bom_len + u64::try_from(header_buf.len()).unwrap_or(0) >= total_len;
    let mut header_pos = 0usize;
    while let ParseRowOutcome::Complete { next_pos, row } = parse_single_row(
        &header_buf,
        header_pos,
        bom_len,
        delimiter,
        &state.headers,
        0,
        header_at_eof,
        encoding,
    ) {
        header_pos = next_pos;
        if !row.is_blank {
            state.headers = row.fields.into_iter().map(|f| f.value).collect();
            state.global_row = 1;
            header_end_abs = bom_len.saturating_add(u64::try_from(next_pos).unwrap_or(u64::MAX));
            break;
        }
        if next_pos >= header_buf.len() {
            break;
        }
    }

    for win in windows {
        ctx.check_cancelled()?;
        let start = win.start.max(header_end_abs);
        let end = win.end.min(total_len);
        if start >= end {
            continue;
        }
        let slice = read_stripe(input, start, end)?;
        let mut local_start = 0usize;
        if win.start > header_end_abs {
            if let Some(nl) = memchr(b'\n', &slice) {
                local_start = nl + 1;
            } else {
                continue;
            }
        }
        let at_eof = end >= total_len;
        let _ = state.consume_rows(
            &slice[local_start..],
            start.saturating_add(u64::try_from(local_start).unwrap_or(u64::MAX)),
            delimiter,
            at_eof,
            ctx,
            emitter,
        )?;
        state.emit_progress_if_needed(emitter)?;
    }

    Ok(ExtractOutcome::Completed {
        estimated: true,
        encoding: Some(encoding.name().to_string()),
    })
}

struct SequentialCsvFeed {
    max_bytes: Option<u64>,
    total_read: u64,
    stream_eof: bool,
    hit_cap: bool,
    skip_to_newline: bool,
}

impl SequentialCsvFeed {
    fn pull_chunk(
        &mut self,
        input: &mut ExtractInput<'_>,
        read_buf: &mut [u8],
        carry: &mut Vec<u8>,
        carry_base: &mut u64,
        bytes_since_progress: &mut u64,
    ) -> Result<bool, ExtractError> {
        let allowed = match self.max_bytes {
            Some(cap) => usize::try_from(
                (cap - self.total_read).min(u64::try_from(read_buf.len()).unwrap_or(u64::MAX)),
            )
            .unwrap_or(read_buf.len()),
            None => read_buf.len(),
        };
        if allowed == 0 {
            self.hit_cap = true;
            return Ok(false);
        }
        let n = read_chunk(input, &mut read_buf[..allowed])?;
        if n == 0 {
            self.stream_eof = true;
            return Ok(false);
        }
        self.total_read = self
            .total_read
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if self.max_bytes.is_some_and(|cap| self.total_read >= cap) {
            self.hit_cap = true;
        }
        if self.skip_to_newline {
            if let Some(nl) = memchr(b'\n', &read_buf[..n]) {
                let after_nl = nl + 1;
                let delta = u64::try_from(after_nl).unwrap_or(u64::MAX);
                *bytes_since_progress = bytes_since_progress.saturating_add(delta);
                *carry_base = carry_base.saturating_add(delta);
                carry.extend_from_slice(&read_buf[after_nl..n]);
                self.skip_to_newline = false;
                return Ok(false);
            }
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            *bytes_since_progress = bytes_since_progress.saturating_add(n_u64);
            *carry_base = carry_base.saturating_add(n_u64);
            return Ok(true);
        }
        carry.extend_from_slice(&read_buf[..n]);
        Ok(false)
    }
}

fn extract_sequential(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let known_len = input.known_len();
    let max_bytes = fast_scan_byte_cap(ctx.read_plan)?;
    let sample_cap = match max_bytes {
        Some(cap) => {
            usize::try_from(cap.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)))
                .unwrap_or(PROBE_HEAD_MAX_BYTES)
        }
        None => PROBE_HEAD_MAX_BYTES,
    };

    let mut initial = Vec::with_capacity(sample_cap.min(PROBE_HEAD_MAX_BYTES));
    let stream_eof = read_up_to(input, sample_cap, &mut initial, ctx)?;

    let has_more = !stream_eof
        || known_len.is_some_and(|len| len > u64::try_from(initial.len()).unwrap_or(u64::MAX));
    let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(&initial, has_more)
    else {
        return Ok(ExtractOutcome::Skipped(SkipReason::BinaryUnsupported));
    };
    if !is_csv_supported_encoding(encoding) {
        return Ok(ExtractOutcome::Skipped(SkipReason::BinaryUnsupported));
    }

    emitter.mark_committed()?;
    input.commit_stream();

    let bom_u64 = u64::try_from(bom_len).unwrap_or(u64::MAX);
    if bom_u64 > 0 {
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: bom_u64,
            structural: None,
        })?;
    }

    let delimiter = detect_delimiter(&initial[bom_len..], false);
    let mut state = StripedEmitState::new(bom_u64, encoding);
    state.carry_bytes = initial[bom_len..].to_vec();
    let mut feed = SequentialCsvFeed {
        max_bytes,
        total_read: u64::try_from(initial.len()).unwrap_or(u64::MAX),
        stream_eof,
        hit_cap: max_bytes
            .is_some_and(|cap| u64::try_from(initial.len()).unwrap_or(u64::MAX) >= cap),
        skip_to_newline: false,
    };
    drive_sequential_csv(input, delimiter, &mut state, &mut feed, ctx, emitter)?;
    state.emit_progress_if_needed(emitter)?;

    let estimated = max_bytes.is_some_and(|cap| {
        feed.hit_cap && !feed.stream_eof && known_len.is_none_or(|len| len > cap)
    });

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(encoding.name().to_string()),
    })
}

fn drive_sequential_csv(
    input: &mut ExtractInput<'_>,
    delimiter: u8,
    state: &mut StripedEmitState,
    feed: &mut SequentialCsvFeed,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let mut read_buf = vec![0u8; SEQUENTIAL_CHUNK_BYTES];
    let mut need_more_bytes = state.carry_bytes.is_empty();

    loop {
        ctx.check_cancelled()?;
        if !feed.stream_eof && !feed.hit_cap && need_more_bytes {
            let mut carry = std::mem::take(&mut state.carry_bytes);
            let skip_still_active = feed.pull_chunk(
                input,
                &mut read_buf,
                &mut carry,
                &mut state.carry_base,
                &mut state.bytes_since_progress,
            )?;
            state.carry_bytes = carry;
            if skip_still_active {
                need_more_bytes = true;
                continue;
            }
        }

        if state.carry_bytes.is_empty() {
            if feed.stream_eof || feed.hit_cap {
                break;
            }
            need_more_bytes = true;
            continue;
        }

        let at_end = feed.stream_eof || feed.hit_cap;
        let buf = std::mem::take(&mut state.carry_bytes);
        let consumed =
            state.consume_rows(&buf, state.carry_base, delimiter, at_end, ctx, emitter)?;
        state.carry_bytes = buf;
        if consumed > 0 {
            state.carry_bytes.drain(..consumed);
            state.carry_base = state
                .carry_base
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            need_more_bytes = state.carry_bytes.len() < SEQUENTIAL_CHUNK_BYTES;
        } else if !at_end
            && state.carry_bytes.len() > MAX_QUOTED_FIELD_BYTES + SEQUENTIAL_CHUNK_BYTES
        {
            let oversized = std::mem::take(&mut state.carry_bytes);
            state.flush_oversized_prefix(&oversized, delimiter, ctx, emitter)?;
            state.skip_to_newline = false;
            feed.skip_to_newline = true;
            need_more_bytes = true;
        } else {
            need_more_bytes = true;
        }

        if at_end && (state.carry_bytes.is_empty() || consumed == 0) {
            break;
        }
    }
    Ok(())
}

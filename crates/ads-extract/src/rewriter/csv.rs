//! Format-aware transactional rewriter for `CSV`/`TSV` (`CsvFormatRewriter`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use ads_reveal::{
    DetectorCatalog, FormatRewriter, KeyLookup, MaskItem, MaskOptions, MaskOutcome, MaskWarning,
    SpanVerifyStatus, TransactionalMasker, apply_mask,
};
use ads_types::{LocatorSegment, ObjectFlags};
use memchr::{memchr, memchr2, memchr3};
use zeroize::Zeroizing;

use crate::csv::{MAX_QUOTED_FIELD_BYTES, detect_delimiter};
use crate::resolver::{decode_without_bom, resolve_csv_encoding, verify_raw_slice_in_window};
use crate::text::TextEncoding;

use super::{
    PreparedTarget, RewriteResult, abort_rewrite, apply_text_edits,
    assign_explicit_targets_in_text, find_all_verified_matches_in_text, has_overlapping_u64_ranges,
    prepare_targets,
};

/// Format-aware transactional rewriter for `CSV` and `TSV` files.
///
/// Enforces unquoted delimiter/quote/newline injection protection (`AbortedCsvDelimiterInjection`),
/// allows safe delimiters inside quoted cells, supports RFC-4180 `""`-escaped cells
/// (`[SpreadsheetCell { sheet: "csv", .. }, FileByteRange]`), and handles UTF-8 as well as
/// reversible non-UTF-8 encodings (`CP1251`, `KOI8-R`, `Windows-1252`, `UTF-16LE/BE`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CsvFormatRewriter;

impl CsvFormatRewriter {
    /// Creates a new [`CsvFormatRewriter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

enum CsvLocatorKind {
    Flat { start: u64, end: u64 },
    EscapedCell { start: u64, end: u64 },
}

fn classify_csv_locator(item: &MaskItem) -> Option<CsvLocatorKind> {
    match item.locator.segments.as_slice() {
        [LocatorSegment::FileByteRange { start, end }] => Some(CsvLocatorKind::Flat {
            start: *start,
            end: *end,
        }),
        [
            LocatorSegment::SpreadsheetCell { sheet, .. },
            LocatorSegment::FileByteRange { start, end },
        ] if sheet == "csv" => Some(CsvLocatorKind::EscapedCell {
            start: *start,
            end: *end,
        }),
        _ => None,
    }
}

fn is_csv_or_tsv_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("csv") || ext.eq_ignore_ascii_case("tsv"))
}

impl FormatRewriter for CsvFormatRewriter {
    fn rewriter_name(&self) -> &'static str {
        "csv-format"
    }

    fn supports(&self, file_path: &Path, items: &[MaskItem], _options: &MaskOptions<'_>) -> bool {
        is_csv_or_tsv_path(file_path) && items.iter().all(|i| classify_csv_locator(i).is_some())
    }

    fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        if !items.iter().all(|i| classify_csv_locator(i).is_some()) {
            return MaskOutcome::UnsupportedLocator;
        }

        let prepared = match prepare_targets(items, catalog, keys) {
            Ok(p) => p,
            Err(outcome) => return *outcome,
        };

        let mut flat_items: Vec<(usize, u64, u64)> = Vec::new();
        let mut escaped_groups: BTreeMap<(u64, u64), Vec<usize>> = BTreeMap::new();
        let mut distinct_ranges: Vec<(u64, u64)> = Vec::new();

        for (idx, item) in items.iter().enumerate() {
            match classify_csv_locator(item) {
                Some(CsvLocatorKind::Flat { start, end }) => {
                    flat_items.push((idx, start, end));
                    distinct_ranges.push((start, end));
                }
                Some(CsvLocatorKind::EscapedCell { start, end }) => {
                    escaped_groups
                        .entry((start, end))
                        .or_insert_with(|| {
                            distinct_ranges.push((start, end));
                            Vec::new()
                        })
                        .push(idx);
                }
                None => return MaskOutcome::UnsupportedLocator,
            }
        }

        let truncated = options
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED);

        if !truncated && has_overlapping_u64_ranges(distinct_ranges.into_iter()) {
            return MaskOutcome::AbortedOverlappingLocators;
        }

        let prefer_tsv = file_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tsv"));

        TransactionalMasker::run_transactional_rewrite(
            file_path,
            options,
            |resolved_source, temp_file| {
                rewrite_csv_file(
                    resolved_source,
                    temp_file,
                    prefer_tsv,
                    &prepared,
                    &flat_items,
                    &escaped_groups,
                    truncated,
                    options,
                )
            },
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct CsvFieldSpan {
    raw_start: usize,
    raw_end: usize,
    content_start: usize,
    content_end: usize,
    is_quoted: bool,
}

#[derive(Debug, Clone)]
struct ByteReplacement {
    start: usize,
    end: usize,
    bytes: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn rewrite_csv_file(
    resolved_source: &Path,
    temp_file: Option<&mut File>,
    prefer_tsv: bool,
    prepared: &[PreparedTarget<'_>],
    flat_items: &[(usize, u64, u64)],
    escaped_groups: &BTreeMap<(u64, u64), Vec<usize>>,
    truncated: bool,
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    if prepared.is_empty() && (temp_file.is_none() || options.output_path.is_none()) {
        return Ok((0, Vec::new()));
    }

    let raw_bytes = Zeroizing::new(
        fs::read(resolved_source).map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?,
    );
    if prepared.is_empty() {
        if let Some(out_file) = temp_file {
            out_file
                .write_all(&raw_bytes)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        }
        return Ok((0, Vec::new()));
    }

    let (encoding, bom_len) = resolve_csv_encoding(options.encoding.as_deref(), &raw_bytes, false)
        .map_err(|msg| Box::new(MaskOutcome::AbortedInvalidOptions(msg)))?;

    let body = &raw_bytes[bom_len.min(raw_bytes.len())..];
    let delimiter = if encoding.is_utf16() {
        let sample_len = body.len().min(64 * 1024) & !1;
        let head_utf8 = Zeroizing::new(decode_without_bom(encoding, &body[..sample_len]));
        detect_delimiter(head_utf8.as_bytes(), prefer_tsv)
    } else {
        detect_delimiter(body, prefer_tsv)
    };

    let fields = scan_csv_field_spans(&raw_bytes, bom_len, delimiter, encoding);

    if truncated {
        return rewrite_csv_truncated(
            temp_file, &raw_bytes, encoding, delimiter, &fields, prepared, options,
        );
    }

    let mut replacements: Vec<ByteReplacement> = Vec::with_capacity(prepared.len());
    let mut replaced_count = 0usize;

    for &(item_idx, start, end) in flat_items {
        let rep = plan_flat_csv_replacement(
            &raw_bytes,
            bom_len,
            encoding,
            delimiter,
            &fields,
            &prepared[item_idx],
            start,
            end,
            options,
        )?;
        replacements.push(rep);
        replaced_count += 1;
    }

    for (&(cell_start, cell_end), item_indices) in escaped_groups {
        let (rep, cnt) = plan_escaped_csv_replacement(
            &raw_bytes,
            bom_len,
            encoding,
            prepared,
            cell_start,
            cell_end,
            item_indices,
            options,
        )?;
        replacements.push(rep);
        replaced_count += cnt;
    }

    write_byte_replacements(temp_file, &raw_bytes, &mut replacements)?;
    Ok((replaced_count, Vec::new()))
}

#[allow(clippy::too_many_arguments)]
fn plan_flat_csv_replacement(
    raw_bytes: &[u8],
    bom_len: usize,
    encoding: TextEncoding,
    delimiter: u8,
    fields: &[CsvFieldSpan],
    target: &PreparedTarget<'_>,
    start: u64,
    end: u64,
    options: &MaskOptions<'_>,
) -> RewriteResult<ByteReplacement> {
    let total_len = raw_bytes.len() as u64;
    if start < bom_len as u64 || start > end || end > total_len {
        return abort_rewrite(MaskOutcome::AbortedSourceModified);
    }
    let s_usize =
        usize::try_from(start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let e_usize = usize::try_from(end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;

    let field = find_enclosing_field(fields, s_usize, e_usize)
        .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;

    let cell_bytes = &raw_bytes[field.content_start..field.content_end];
    let cell_len = cell_bytes.len() as u64;
    let rel_start = start - field.content_start as u64;
    let rel_end = end - field.content_start as u64;

    let (_, status) = verify_raw_slice_in_window(
        cell_bytes,
        0,
        cell_len,
        cell_len,
        0,
        rel_start,
        rel_end,
        encoding,
        target.rule,
        options.custom_validator,
        &target.master_key,
        target.expected_value_hmac,
    )
    .map_err(|err| match *err {
        ads_reveal::ResolveOutcome::UnsupportedDetector => {
            Box::new(MaskOutcome::UnsupportedDetector)
        }
        ads_reveal::ResolveOutcome::DetectorNotFound => Box::new(MaskOutcome::DetectorNotFound),
        ads_reveal::ResolveOutcome::KeyUnavailable => Box::new(MaskOutcome::AbortedKeyUnavailable),
        ads_reveal::ResolveOutcome::IoError(msg) => Box::new(MaskOutcome::IoError(msg)),
        _ => Box::new(MaskOutcome::AbortedSourceModified),
    })?;

    match status {
        SpanVerifyStatus::Verified => {}
        SpanVerifyStatus::UnverifiedPluginError => {
            return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
        }
        SpanVerifyStatus::NotAMatch
        | SpanVerifyStatus::BoundaryBroken
        | SpanVerifyStatus::ValueChanged => {
            return abort_rewrite(MaskOutcome::AbortedSourceModified);
        }
    }

    let live_str = Zeroizing::new(decode_without_bom(encoding, &raw_bytes[s_usize..e_usize]));
    let masked = apply_mask(&live_str, &target.mask_config);

    let final_masked = if !field.is_quoted {
        if has_unquoted_csv_injection(&masked, delimiter) {
            return abort_rewrite(MaskOutcome::AbortedCsvDelimiterInjection);
        }
        masked
    } else if masked.contains('"') {
        Zeroizing::new(masked.replace('"', "\"\""))
    } else {
        masked
    };

    let encoded = encoding.encode_str(&final_masked).ok_or_else(|| {
        Box::new(MaskOutcome::AbortedEncodingUnmappable {
            encoding: encoding.name().to_string(),
            mask_char: target.mask_config.mask_char,
        })
    })?;

    Ok(ByteReplacement {
        start: s_usize,
        end: e_usize,
        bytes: encoded,
    })
}

fn has_unquoted_csv_injection(masked: &str, delimiter: u8) -> bool {
    masked.contains(delimiter as char)
        || masked.contains('"')
        || masked.contains('\r')
        || masked.contains('\n')
}

#[allow(clippy::too_many_arguments)]
fn plan_escaped_csv_replacement(
    raw_bytes: &[u8],
    bom_len: usize,
    encoding: TextEncoding,
    prepared: &[PreparedTarget<'_>],
    cell_start: u64,
    cell_end: u64,
    item_indices: &[usize],
    options: &MaskOptions<'_>,
) -> RewriteResult<(ByteReplacement, usize)> {
    let total_len = raw_bytes.len() as u64;
    if cell_start < bom_len as u64 || cell_start >= cell_end || cell_end > total_len {
        return abort_rewrite(MaskOutcome::AbortedSourceModified);
    }
    let s_usize =
        usize::try_from(cell_start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let e_usize =
        usize::try_from(cell_end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;

    let raw_cell = &raw_bytes[s_usize..e_usize];
    let (cell_text, trailing_ws) = unescape_quoted_cell_with_tail(raw_cell, encoding)
        .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;

    let group_targets: Vec<&PreparedTarget<'_>> =
        item_indices.iter().map(|&idx| &prepared[idx]).collect();
    let edits = assign_explicit_targets_in_text(
        &cell_text,
        true,
        &group_targets,
        options.custom_validator,
    )?;

    for edit in &edits {
        let t = group_targets[edit.target_index];
        if encoding.encode_str(&edit.masked_value).is_none() {
            return abort_rewrite(MaskOutcome::AbortedEncodingUnmappable {
                encoding: encoding.name().to_string(),
                mask_char: t.mask_config.mask_char,
            });
        }
    }

    let masked_cell = apply_text_edits(&cell_text, &edits);
    let encoded =
        encode_quoted_csv_cell(&masked_cell, &trailing_ws, encoding).ok_or_else(|| {
            let mask_char = edits
                .first()
                .map_or('*', |e| group_targets[e.target_index].mask_config.mask_char);
            Box::new(MaskOutcome::AbortedEncodingUnmappable {
                encoding: encoding.name().to_string(),
                mask_char,
            })
        })?;

    Ok((
        ByteReplacement {
            start: s_usize,
            end: e_usize,
            bytes: encoded,
        },
        edits.len(),
    ))
}

fn encode_quoted_csv_cell(
    masked_cell: &str,
    trailing_ws: &str,
    encoding: TextEncoding,
) -> Option<Vec<u8>> {
    let escaped_inner = Zeroizing::new(masked_cell.replace('"', "\"\""));
    let mut wrapped = Zeroizing::new(String::with_capacity(
        escaped_inner.len() + 2 + trailing_ws.len(),
    ));
    wrapped.push('"');
    wrapped.push_str(&escaped_inner);
    wrapped.push('"');
    wrapped.push_str(trailing_ws);
    encoding.encode_str(&wrapped)
}

fn rewrite_csv_truncated(
    temp_file: Option<&mut File>,
    raw_bytes: &[u8],
    encoding: TextEncoding,
    delimiter: u8,
    fields: &[CsvFieldSpan],
    prepared: &[PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    let unique_targets = super::dedup_targets(prepared);

    let mut replacements = Vec::new();
    let mut replaced_count = 0usize;

    for field in fields {
        let raw_slice = &raw_bytes[field.raw_start..field.raw_end];
        if let Some((encoded, count)) = rewrite_single_truncated_field(
            raw_slice,
            field.is_quoted,
            encoding,
            delimiter,
            &unique_targets,
            options,
        )? {
            replacements.push(ByteReplacement {
                start: field.raw_start,
                end: field.raw_end,
                bytes: encoded,
            });
            replaced_count += count;
        }
    }

    write_byte_replacements(temp_file, raw_bytes, &mut replacements)?;
    Ok((replaced_count, Vec::new()))
}

fn rewrite_single_truncated_field(
    raw_slice: &[u8],
    is_quoted: bool,
    encoding: TextEncoding,
    delimiter: u8,
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<Option<(Vec<u8>, usize)>> {
    let (cell_text, trailing_ws) = if is_quoted {
        let Some(pair) = unescape_quoted_cell_with_tail(raw_slice, encoding) else {
            return Ok(None);
        };
        pair
    } else {
        (
            Zeroizing::new(decode_without_bom(encoding, raw_slice)),
            String::new(),
        )
    };

    let (edits, saw_unverified) = find_all_verified_matches_in_text(
        &cell_text,
        true,
        unique_targets,
        options.custom_validator,
    )?;
    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }
    if edits.is_empty() {
        return Ok(None);
    }

    for edit in &edits {
        let t = unique_targets[edit.target_index];
        if !is_quoted && has_unquoted_csv_injection(&edit.masked_value, delimiter) {
            return abort_rewrite(MaskOutcome::AbortedCsvDelimiterInjection);
        }
        if encoding.encode_str(&edit.masked_value).is_none() {
            return abort_rewrite(MaskOutcome::AbortedEncodingUnmappable {
                encoding: encoding.name().to_string(),
                mask_char: t.mask_config.mask_char,
            });
        }
    }

    let masked_cell = apply_text_edits(&cell_text, &edits);
    let encoded_opt = if is_quoted {
        encode_quoted_csv_cell(&masked_cell, &trailing_ws, encoding)
    } else {
        encoding.encode_str(&masked_cell)
    };
    let encoded = encoded_opt.ok_or_else(|| {
        Box::new(MaskOutcome::AbortedEncodingUnmappable {
            encoding: encoding.name().to_string(),
            mask_char: unique_targets[edits[0].target_index].mask_config.mask_char,
        })
    })?;
    Ok(Some((encoded, edits.len())))
}

fn write_byte_replacements(
    mut temp_file: Option<&mut File>,
    raw_bytes: &[u8],
    replacements: &mut [ByteReplacement],
) -> RewriteResult<()> {
    replacements.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let mut cursor = 0usize;
    for rep in replacements.iter() {
        if rep.start < cursor || rep.end > raw_bytes.len() {
            return abort_rewrite(MaskOutcome::AbortedOverlappingLocators);
        }
        if let Some(out_file) = temp_file.as_deref_mut() {
            if rep.start > cursor {
                out_file
                    .write_all(&raw_bytes[cursor..rep.start])
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            out_file
                .write_all(&rep.bytes)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        }
        cursor = rep.end;
    }
    if cursor < raw_bytes.len()
        && let Some(out_file) = temp_file
    {
        out_file
            .write_all(&raw_bytes[cursor..])
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    }
    Ok(())
}

fn find_enclosing_field(
    fields: &[CsvFieldSpan],
    start: usize,
    end: usize,
) -> Option<&CsvFieldSpan> {
    let idx = fields.partition_point(|f| f.raw_start <= start);
    if idx == 0 {
        return None;
    }
    let field = &fields[idx - 1];
    if field.is_quoted {
        (start >= field.content_start && end <= field.content_end).then_some(field)
    } else {
        (start >= field.raw_start && end <= field.raw_end).then_some(field)
    }
}

fn unescape_quoted_cell_with_tail(
    raw: &[u8],
    encoding: TextEncoding,
) -> Option<(Zeroizing<String>, String)> {
    let decoded_raw = Zeroizing::new(decode_without_bom(encoding, raw));
    let after_open = decoded_raw.strip_prefix('"')?;
    let trimmed_len = after_open
        .trim_end_matches(|c: char| c.is_ascii_whitespace())
        .len();
    let trailing_ws = after_open[trimmed_len..].to_owned();
    let without_tail = &after_open[..trimmed_len];
    let inner = without_tail.strip_suffix('"')?;

    let mut out = Zeroizing::new(String::with_capacity(inner.len()));
    let bytes = inner.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(q_rel) = memchr(b'"', &bytes[pos..]) else {
            out.push_str(&inner[pos..]);
            break;
        };
        let q = pos + q_rel;
        out.push_str(&inner[pos..q]);
        out.push('"');
        if q + 1 < bytes.len() && bytes[q + 1] == b'"' {
            pos = q + 2;
        } else {
            pos = q + 1;
        }
    }
    Some((out, trailing_ws))
}

fn scan_csv_field_spans(
    raw: &[u8],
    bom_len: usize,
    delimiter: u8,
    encoding: TextEncoding,
) -> Vec<CsvFieldSpan> {
    if encoding.is_utf16() {
        return scan_csv_field_spans_utf16(
            raw,
            bom_len,
            delimiter,
            encoding == TextEncoding::Utf16Be,
        );
    }

    let mut fields = Vec::new();
    let mut pos = bom_len.min(raw.len());
    while pos < raw.len() {
        if raw[pos] == b'"'
            && let Some((span, next_pos)) = try_scan_quoted_span(raw, pos, delimiter)
        {
            fields.push(span);
            pos = next_pos;
            continue;
        }
        let (span, next_pos) = scan_unquoted_span(raw, pos, delimiter);
        fields.push(span);
        pos = next_pos;
    }
    fields
}

fn try_scan_quoted_span(
    raw: &[u8],
    quote_open: usize,
    delimiter: u8,
) -> Option<(CsvFieldSpan, usize)> {
    let mut scan = quote_open + 1;
    let mut close_idx = None;
    while scan < raw.len() {
        let limit = (quote_open + 1 + MAX_QUOTED_FIELD_BYTES + 2).min(raw.len());
        if scan >= limit {
            break;
        }
        let q_rel = memchr(b'"', &raw[scan..limit])?;
        let q = scan + q_rel;
        if q + 1 < raw.len() && raw[q + 1] == b'"' {
            scan = q + 2;
            continue;
        }
        close_idx = Some(q);
        break;
    }
    let c_idx = close_idx?;
    let after = c_idx + 1;
    let (next_pos, term_pos) = if let Some(rel) = memchr2(delimiter, b'\n', &raw[after..]) {
        let t = after + rel;
        if raw[t] == delimiter {
            (t + 1, t)
        } else {
            let end = if t > after && raw[t - 1] == b'\r' {
                t - 1
            } else {
                t
            };
            (t + 1, end)
        }
    } else {
        (raw.len(), raw.len())
    };
    Some((
        CsvFieldSpan {
            raw_start: quote_open,
            raw_end: term_pos,
            content_start: quote_open + 1,
            content_end: c_idx,
            is_quoted: true,
        },
        next_pos,
    ))
}

fn scan_unquoted_span(raw: &[u8], field_start: usize, delimiter: u8) -> (CsvFieldSpan, usize) {
    let mut scan = field_start;
    loop {
        let Some(rel) = memchr3(delimiter, b'"', b'\n', &raw[scan..]) else {
            return (
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end: raw.len(),
                    content_start: field_start,
                    content_end: raw.len(),
                    is_quoted: false,
                },
                raw.len(),
            );
        };
        let hit = scan + rel;
        if raw[hit] == b'"' {
            scan = hit + 1;
            continue;
        }
        if raw[hit] == b'\n' {
            let raw_end = if hit > field_start && raw[hit - 1] == b'\r' {
                hit - 1
            } else {
                hit
            };
            return (
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end,
                    content_start: field_start,
                    content_end: raw_end,
                    is_quoted: false,
                },
                hit + 1,
            );
        }
        return (
            CsvFieldSpan {
                raw_start: field_start,
                raw_end: hit,
                content_start: field_start,
                content_end: hit,
                is_quoted: false,
            },
            hit + 1,
        );
    }
}

fn read_u16_unit(raw: &[u8], off: usize, big_endian: bool) -> u16 {
    if big_endian {
        u16::from_be_bytes([raw[off], raw[off + 1]])
    } else {
        u16::from_le_bytes([raw[off], raw[off + 1]])
    }
}

fn scan_csv_field_spans_utf16(
    raw: &[u8],
    bom_len: usize,
    delimiter: u8,
    big_endian: bool,
) -> Vec<CsvFieldSpan> {
    let mut fields = Vec::new();
    let end_even = raw.len() & !1;
    let mut pos = bom_len.min(end_even);
    let quote_u16 = u16::from(b'"');

    while pos + 2 <= end_even {
        if read_u16_unit(raw, pos, big_endian) == quote_u16
            && let Some((span, next_pos)) =
                try_scan_quoted_span_utf16(raw, pos, end_even, delimiter, big_endian)
        {
            fields.push(span);
            pos = next_pos;
            continue;
        }
        let (span, next_pos) = scan_unquoted_span_utf16(raw, pos, end_even, delimiter, big_endian);
        fields.push(span);
        pos = next_pos;
    }
    fields
}

fn try_scan_quoted_span_utf16(
    raw: &[u8],
    quote_open: usize,
    end_even: usize,
    delimiter: u8,
    big_endian: bool,
) -> Option<(CsvFieldSpan, usize)> {
    let quote_u16 = u16::from(b'"');
    let delim_u16 = u16::from(delimiter);
    let nl_u16 = u16::from(b'\n');
    let cr_u16 = u16::from(b'\r');

    let mut scan = quote_open + 2;
    let mut close_idx = None;
    while scan + 2 <= end_even {
        if read_u16_unit(raw, scan, big_endian) == quote_u16 {
            if scan + 4 <= end_even && read_u16_unit(raw, scan + 2, big_endian) == quote_u16 {
                scan += 4;
                continue;
            }
            close_idx = Some(scan);
            break;
        }
        scan += 2;
    }
    let c_idx = close_idx?;
    let mut cur = c_idx + 2;
    let mut term_pos = end_even;
    let mut next_pos = end_even;
    while cur + 2 <= end_even {
        let u = read_u16_unit(raw, cur, big_endian);
        if u == delim_u16 {
            term_pos = cur;
            next_pos = cur + 2;
            break;
        }
        if u == nl_u16 {
            term_pos = if cur > c_idx + 2 && read_u16_unit(raw, cur - 2, big_endian) == cr_u16 {
                cur - 2
            } else {
                cur
            };
            next_pos = cur + 2;
            break;
        }
        cur += 2;
    }
    Some((
        CsvFieldSpan {
            raw_start: quote_open,
            raw_end: term_pos,
            content_start: quote_open + 2,
            content_end: c_idx,
            is_quoted: true,
        },
        next_pos,
    ))
}

fn scan_unquoted_span_utf16(
    raw: &[u8],
    field_start: usize,
    end_even: usize,
    delimiter: u8,
    big_endian: bool,
) -> (CsvFieldSpan, usize) {
    let delim_u16 = u16::from(delimiter);
    let nl_u16 = u16::from(b'\n');
    let cr_u16 = u16::from(b'\r');
    let mut cur = field_start;
    while cur + 2 <= end_even {
        let u = read_u16_unit(raw, cur, big_endian);
        if u == delim_u16 {
            return (
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end: cur,
                    content_start: field_start,
                    content_end: cur,
                    is_quoted: false,
                },
                cur + 2,
            );
        }
        if u == nl_u16 {
            let raw_end = if cur > field_start && read_u16_unit(raw, cur - 2, big_endian) == cr_u16
            {
                cur - 2
            } else {
                cur
            };
            return (
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end,
                    content_start: field_start,
                    content_end: raw_end,
                    is_quoted: false,
                },
                cur + 2,
            );
        }
        cur += 2;
    }
    (
        CsvFieldSpan {
            raw_start: field_start,
            raw_end: end_even,
            content_start: field_start,
            content_end: end_even,
            is_quoted: false,
        },
        end_even,
    )
}

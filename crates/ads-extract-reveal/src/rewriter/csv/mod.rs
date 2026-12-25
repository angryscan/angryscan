//! Format-aware transactional rewriter for `CSV`/`TSV` (`CsvFormatRewriter`).

mod scanner;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

use ads_reveal::{
    DetectorCatalog, FormatRewriter, KeyLookup, MaskItem, MaskOptions, MaskOutcome, MaskWarning,
    STREAMING_MASK_THRESHOLD_BYTES, SpanVerifyStatus, TransactionalMasker, apply_mask_for_detector,
};
use ads_types::{LocatorSegment, ObjectFlags};
use memchr::memchr;
use zeroize::Zeroizing;

use crate::resolver::{decode_without_bom, resolve_csv_encoding, verify_raw_slice_in_window};
use ads_extract::csv::detect_delimiter;
use ads_extract::text::TextEncoding;

use super::{
    PreparedTarget, PreparedTextMatcher, RewriteResult, abort_rewrite, apply_text_edits,
    assign_explicit_targets_in_text, has_overlapping_u64_ranges, prepare_targets,
};

use scanner::{
    CSV_STREAM_CHUNK_BYTES, ChunkedCsvCursor, CsvFieldSpan, copy_file_range, io_err_box,
    read_file_range_into, read_head_up_to, scan_csv_field_spans, scan_next_csv_field,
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
    let (base, _) = ads_reveal::strip_trailing_utf8_span(&item.locator.segments);
    match base {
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
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("csv")
                || ext.eq_ignore_ascii_case("tsv")
                || ext.eq_ignore_ascii_case("tab")
        })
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
            .is_some_and(|e| e.eq_ignore_ascii_case("tsv") || e.eq_ignore_ascii_case("tab"));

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

#[derive(Debug, Clone)]
struct ByteReplacement {
    start: u64,
    end: u64,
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

    let mut src_file = File::open(resolved_source).map_err(io_err_box)?;
    if prepared.is_empty() {
        if let Some(out_file) = temp_file {
            io::copy(&mut src_file, out_file).map_err(io_err_box)?;
        }
        return Ok((0, Vec::new()));
    }

    let file_len = src_file.metadata().map_err(io_err_box)?.len();
    let threshold = options
        .streaming_mask_threshold_bytes
        .unwrap_or(STREAMING_MASK_THRESHOLD_BYTES);

    if file_len > threshold {
        return rewrite_csv_file_streaming(
            resolved_source,
            src_file,
            file_len,
            temp_file,
            prefer_tsv,
            prepared,
            flat_items,
            escaped_groups,
            truncated,
            options,
        );
    }

    drop(src_file);
    let raw_bytes = Zeroizing::new(fs::read(resolved_source).map_err(io_err_box)?);

    let (encoding, bom_len) = resolve_csv_encoding(options.encoding.as_deref(), &raw_bytes, false)
        .map_err(|msg| Box::new(MaskOutcome::AbortedInvalidOptions(msg)))?;

    let body = &raw_bytes[bom_len.min(raw_bytes.len())..];
    let delimiter = detect_csv_delimiter(body, encoding, prefer_tsv);

    let fields = scan_csv_field_spans(&raw_bytes, bom_len, delimiter, encoding)?;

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

fn detect_csv_delimiter(body: &[u8], encoding: TextEncoding, prefer_tsv: bool) -> u8 {
    if encoding.is_utf16() {
        let sample_len = body.len().min(CSV_STREAM_CHUNK_BYTES) & !1;
        let head_utf8 = Zeroizing::new(decode_without_bom(encoding, &body[..sample_len]));
        detect_delimiter(head_utf8.as_bytes(), prefer_tsv)
    } else {
        detect_delimiter(body, prefer_tsv)
    }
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
        return abort_rewrite(if target.is_external_analyzer() {
            MaskOutcome::AbortedUnverifiable
        } else {
            MaskOutcome::AbortedSourceModified
        });
    }

    let field = find_enclosing_field(fields, start, end)
        .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;

    let c_start = usize::try_from(field.content_start)
        .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let c_end = usize::try_from(field.content_end)
        .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let cell_bytes = &raw_bytes[c_start..c_end];
    let rel_start = start - field.content_start;
    let rel_end = end - field.content_start;
    let encoded = plan_flat_csv_replacement_from_cell(
        cell_bytes,
        rel_start,
        rel_end,
        field.is_quoted,
        encoding,
        delimiter,
        target,
        options,
    )?;

    Ok(ByteReplacement {
        start,
        end,
        bytes: encoded,
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_flat_csv_replacement_from_cell(
    cell_bytes: &[u8],
    rel_start: u64,
    rel_end: u64,
    is_quoted: bool,
    encoding: TextEncoding,
    delimiter: u8,
    target: &PreparedTarget<'_>,
    options: &MaskOptions<'_>,
) -> RewriteResult<Vec<u8>> {
    let is_ext = target.is_external_analyzer();
    let max_match = target.rule.effective_max_match_bytes(is_ext) as u64;
    let max_raw_span = if encoding.is_utf16() {
        max_match.saturating_mul(2)
    } else {
        max_match
    };
    let cell_len = cell_bytes.len() as u64;
    if rel_start > rel_end || rel_end > cell_len || (rel_end - rel_start) > max_raw_span {
        return abort_rewrite(if is_ext {
            MaskOutcome::AbortedUnverifiable
        } else {
            MaskOutcome::AbortedSourceModified
        });
    }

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
        is_ext,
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
        SpanVerifyStatus::Unverifiable => {
            return abort_rewrite(MaskOutcome::AbortedUnverifiable);
        }
        SpanVerifyStatus::NotAMatch
        | SpanVerifyStatus::BoundaryBroken
        | SpanVerifyStatus::ValueChanged => {
            return abort_rewrite(MaskOutcome::AbortedSourceModified);
        }
    }

    let r_s =
        usize::try_from(rel_start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let r_e = usize::try_from(rel_end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let live_str = Zeroizing::new(decode_without_bom(encoding, &cell_bytes[r_s..r_e]));
    let masked = apply_mask_for_detector(&live_str, &target.mask_config, target.detector_key());

    let final_masked = if !is_quoted {
        if has_unquoted_csv_injection(&masked, delimiter) {
            return abort_rewrite(MaskOutcome::AbortedCsvDelimiterInjection);
        }
        masked
    } else if masked.contains('"') {
        Zeroizing::new(masked.replace('"', "\"\""))
    } else {
        masked
    };

    encoding.encode_str(&final_masked).ok_or_else(|| {
        Box::new(MaskOutcome::AbortedEncodingUnmappable {
            encoding: encoding.name().to_string(),
            mask_char: target.mask_config.mask_char,
        })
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
        let has_ext = item_indices
            .iter()
            .any(|&idx| prepared[idx].is_external_analyzer());
        return abort_rewrite(if has_ext {
            MaskOutcome::AbortedUnverifiable
        } else {
            MaskOutcome::AbortedSourceModified
        });
    }
    let s_usize =
        usize::try_from(cell_start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    let e_usize =
        usize::try_from(cell_end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;

    let raw_cell = &raw_bytes[s_usize..e_usize];
    let (encoded, cnt) = plan_escaped_csv_replacement_from_cell(
        raw_cell,
        encoding,
        prepared,
        item_indices,
        options,
    )?;

    Ok((
        ByteReplacement {
            start: cell_start,
            end: cell_end,
            bytes: encoded,
        },
        cnt,
    ))
}

fn plan_escaped_csv_replacement_from_cell(
    raw_cell: &[u8],
    encoding: TextEncoding,
    prepared: &[PreparedTarget<'_>],
    item_indices: &[usize],
    options: &MaskOptions<'_>,
) -> RewriteResult<(Vec<u8>, usize)> {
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

    Ok((encoded, edits.len()))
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
    if prepared.iter().any(PreparedTarget::is_external_analyzer) {
        return abort_rewrite(MaskOutcome::AbortedUnverifiable);
    }
    let unique_targets = super::dedup_targets(prepared);
    let mut text_matcher = PreparedTextMatcher::new(&unique_targets)?;

    let mut replacements = Vec::new();
    let mut replaced_count = 0usize;

    for field in fields {
        let r_s = usize::try_from(field.raw_start)
            .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let r_e = usize::try_from(field.raw_end)
            .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let raw_slice = &raw_bytes[r_s..r_e];
        if let Some((encoded, count)) = rewrite_single_truncated_field(
            raw_slice,
            field.is_quoted,
            encoding,
            delimiter,
            &mut text_matcher,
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
    text_matcher: &mut PreparedTextMatcher<'_>,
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

    let (edits, saw_unverified) =
        text_matcher.find_all_verified_matches(&cell_text, true, options.custom_validator)?;
    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }
    if edits.is_empty() {
        return Ok(None);
    }

    let targets = text_matcher.targets();
    for edit in &edits {
        let t = targets[edit.target_index];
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
            mask_char: targets[edits[0].target_index].mask_config.mask_char,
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
    let total_len = raw_bytes.len() as u64;
    let mut cursor = 0u64;
    for rep in replacements.iter() {
        if rep.start < cursor || rep.end > total_len {
            return abort_rewrite(MaskOutcome::AbortedOverlappingLocators);
        }
        if let Some(out_file) = temp_file.as_deref_mut() {
            if rep.start > cursor {
                let c_u = usize::try_from(cursor)
                    .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
                let s_u = usize::try_from(rep.start)
                    .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
                out_file
                    .write_all(&raw_bytes[c_u..s_u])
                    .map_err(io_err_box)?;
            }
            out_file.write_all(&rep.bytes).map_err(io_err_box)?;
        }
        cursor = rep.end;
    }
    if cursor < total_len
        && let Some(out_file) = temp_file
    {
        let c_u =
            usize::try_from(cursor).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        out_file.write_all(&raw_bytes[c_u..]).map_err(io_err_box)?;
    }
    Ok(())
}

fn find_enclosing_field(fields: &[CsvFieldSpan], start: u64, end: u64) -> Option<&CsvFieldSpan> {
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

#[allow(clippy::too_many_arguments)]
fn rewrite_csv_file_streaming(
    resolved_source: &Path,
    mut src_file: File,
    file_len: u64,
    temp_file: Option<&mut File>,
    prefer_tsv: bool,
    prepared: &[PreparedTarget<'_>],
    flat_items: &[(usize, u64, u64)],
    escaped_groups: &BTreeMap<(u64, u64), Vec<usize>>,
    truncated: bool,
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    let head = read_head_up_to(&mut src_file, CSV_STREAM_CHUNK_BYTES)?;
    let has_more = file_len > head.len() as u64;
    let (encoding, bom_len) = resolve_csv_encoding(options.encoding.as_deref(), &head, has_more)
        .map_err(|msg| Box::new(MaskOutcome::AbortedInvalidOptions(msg)))?;

    let body_head = &head[bom_len.min(head.len())..];
    let delimiter = detect_csv_delimiter(body_head, encoding, prefer_tsv);
    let bom_u64 = bom_len as u64;

    if truncated {
        if prepared.iter().any(PreparedTarget::is_external_analyzer) {
            return abort_rewrite(MaskOutcome::AbortedUnverifiable);
        }
        return rewrite_csv_truncated_streaming(
            resolved_source,
            src_file,
            file_len,
            temp_file,
            bom_u64,
            encoding,
            delimiter,
            prepared,
            options,
        );
    }

    for &(idx, start, end) in flat_items {
        if start < bom_u64 || start > end || end > file_len {
            return abort_rewrite(if prepared[idx].is_external_analyzer() {
                MaskOutcome::AbortedUnverifiable
            } else {
                MaskOutcome::AbortedSourceModified
            });
        }
    }
    for (&(cell_start, cell_end), indices) in escaped_groups {
        if cell_start < bom_u64 || cell_start >= cell_end || cell_end > file_len {
            let has_ext = indices
                .iter()
                .any(|&idx| prepared[idx].is_external_analyzer());
            return abort_rewrite(if has_ext {
                MaskOutcome::AbortedUnverifiable
            } else {
                MaskOutcome::AbortedSourceModified
            });
        }
    }

    let mut copy_src = File::open(resolved_source).map_err(io_err_box)?;
    let mut cell_buf = Zeroizing::new(Vec::new());
    let mut replacements: Vec<ByteReplacement> = Vec::with_capacity(prepared.len());
    let mut replaced_count = 0usize;

    if flat_items.is_empty() {
        drop(src_file);
    } else {
        replaced_count += collect_streaming_flat_csv_replacements(
            src_file,
            &mut copy_src,
            file_len,
            bom_u64,
            encoding,
            delimiter,
            prepared,
            flat_items,
            options,
            &mut cell_buf,
            &mut replacements,
        )?;
    }

    for (&(cell_start, cell_end), item_indices) in escaped_groups {
        read_file_range_into(&mut copy_src, cell_start, cell_end, &mut cell_buf)?;
        let (bytes, cnt) = plan_escaped_csv_replacement_from_cell(
            &cell_buf,
            encoding,
            prepared,
            item_indices,
            options,
        )?;
        replacements.push(ByteReplacement {
            start: cell_start,
            end: cell_end,
            bytes,
        });
        replaced_count += cnt;
    }

    write_byte_replacements_streaming(temp_file, &mut copy_src, file_len, &mut replacements)?;
    Ok((replaced_count, Vec::new()))
}

#[allow(clippy::too_many_arguments)]
fn collect_streaming_flat_csv_replacements(
    src_file: File,
    copy_src: &mut File,
    file_len: u64,
    bom_u64: u64,
    encoding: TextEncoding,
    delimiter: u8,
    prepared: &[PreparedTarget<'_>],
    flat_items: &[(usize, u64, u64)],
    options: &MaskOptions<'_>,
    cell_buf: &mut Zeroizing<Vec<u8>>,
    replacements: &mut Vec<ByteReplacement>,
) -> RewriteResult<usize> {
    let mut sorted_flats = flat_items.to_vec();
    sorted_flats.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));

    let mut cursor = ChunkedCsvCursor::new(src_file, file_len);
    let mut pos = bom_u64.min(if encoding.is_utf16() {
        file_len & !1
    } else {
        file_len
    });
    let mut flat_idx = 0usize;
    let mut replaced = 0usize;

    while flat_idx < sorted_flats.len()
        && let Some((field, next_pos)) = scan_next_csv_field(&mut cursor, pos, delimiter, encoding)?
    {
        pos = next_pos;
        let mut loaded_field = false;
        while flat_idx < sorted_flats.len() {
            let (item_idx, f_start, f_end) = sorted_flats[flat_idx];
            if f_start < field.raw_start {
                return abort_rewrite(MaskOutcome::AbortedSourceModified);
            }
            if f_start >= field.raw_end {
                break;
            }
            let enclosed = if field.is_quoted {
                f_start >= field.content_start && f_end <= field.content_end
            } else {
                f_start >= field.raw_start && f_end <= field.raw_end
            };
            if !enclosed {
                return abort_rewrite(MaskOutcome::AbortedSourceModified);
            }
            if !loaded_field {
                cursor.read_range_into(
                    copy_src,
                    field.content_start,
                    field.content_end,
                    cell_buf,
                )?;
                loaded_field = true;
            }
            let rel_start = f_start - field.content_start;
            let rel_end = f_end - field.content_start;
            let bytes = plan_flat_csv_replacement_from_cell(
                cell_buf,
                rel_start,
                rel_end,
                field.is_quoted,
                encoding,
                delimiter,
                &prepared[item_idx],
                options,
            )?;
            replacements.push(ByteReplacement {
                start: f_start,
                end: f_end,
                bytes,
            });
            replaced += 1;
            flat_idx += 1;
        }
    }

    if flat_idx < sorted_flats.len() {
        return abort_rewrite(MaskOutcome::AbortedSourceModified);
    }
    Ok(replaced)
}

#[allow(clippy::too_many_arguments)]
fn rewrite_csv_truncated_streaming(
    resolved_source: &Path,
    src_file: File,
    file_len: u64,
    mut temp_file: Option<&mut File>,
    bom_u64: u64,
    encoding: TextEncoding,
    delimiter: u8,
    prepared: &[PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    let unique_targets = super::dedup_targets(prepared);
    let mut text_matcher = PreparedTextMatcher::new(&unique_targets)?;
    let mut cursor = ChunkedCsvCursor::new(src_file, file_len);
    let mut copy_src = File::open(resolved_source).map_err(io_err_box)?;
    let mut field_buf = Zeroizing::new(Vec::new());
    let mut copy_buf = Zeroizing::new(vec![0u8; CSV_STREAM_CHUNK_BYTES]);

    let mut pos = bom_u64.min(if encoding.is_utf16() {
        file_len & !1
    } else {
        file_len
    });
    let mut write_cursor = 0u64;
    let mut replaced_count = 0usize;

    while let Some((field, next_pos)) = scan_next_csv_field(&mut cursor, pos, delimiter, encoding)?
    {
        pos = next_pos;
        cursor.read_range_into(
            &mut copy_src,
            field.raw_start,
            field.raw_end,
            &mut field_buf,
        )?;
        if let Some((encoded, count)) = rewrite_single_truncated_field(
            &field_buf,
            field.is_quoted,
            encoding,
            delimiter,
            &mut text_matcher,
            options,
        )? {
            if let Some(out_file) = temp_file.as_deref_mut() {
                copy_file_range(
                    &mut copy_src,
                    out_file,
                    write_cursor,
                    field.raw_start,
                    &mut copy_buf,
                )?;
                out_file.write_all(&encoded).map_err(io_err_box)?;
            }
            write_cursor = field.raw_end;
            replaced_count += count;
        }
    }

    if let Some(out_file) = temp_file
        && (replaced_count > 0 || options.output_path.is_some())
        && write_cursor < file_len
    {
        copy_file_range(
            &mut copy_src,
            out_file,
            write_cursor,
            file_len,
            &mut copy_buf,
        )?;
    }

    Ok((replaced_count, Vec::new()))
}

fn write_byte_replacements_streaming(
    mut temp_file: Option<&mut File>,
    copy_src: &mut File,
    file_len: u64,
    replacements: &mut [ByteReplacement],
) -> RewriteResult<()> {
    replacements.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let mut copy_buf = Zeroizing::new(vec![0u8; CSV_STREAM_CHUNK_BYTES]);
    let mut cursor = 0u64;
    for rep in replacements.iter() {
        if rep.start < cursor || rep.end > file_len {
            return abort_rewrite(MaskOutcome::AbortedOverlappingLocators);
        }
        if let Some(out_file) = temp_file.as_deref_mut() {
            if rep.start > cursor {
                copy_file_range(copy_src, out_file, cursor, rep.start, &mut copy_buf)?;
            }
            out_file.write_all(&rep.bytes).map_err(io_err_box)?;
        }
        cursor = rep.end;
    }
    if cursor < file_len
        && let Some(out_file) = temp_file
    {
        copy_file_range(copy_src, out_file, cursor, file_len, &mut copy_buf)?;
    }
    Ok(())
}

//! O(1) 2-seek read-only resolver for `CSV` and `TSV` files (`[FileByteRange]` and
//! `[SpreadsheetCell { sheet: "csv", row, col }, FileByteRange]`).

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus, is_external_analyzer_locator,
};
use ads_types::LocatorSegment;
use memchr::{memchr, memrchr};
use zeroize::Zeroizing;

use crate::csv::{MAX_QUOTED_FIELD_BYTES, ParseRowOutcome, detect_delimiter, parse_single_row};
use crate::source::RandomAccessSource;
use crate::structured::looks_like_header_row;
use crate::text::{DetectedSample, TextEncoding, detect_text_encoding};

use super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, align_window_affix_bytes, bom_len_for_encoding,
    build_context_window, build_prefixed_context_window, decode_without_bom, head_chars,
    parse_encoding_label, search_and_verify_in_text, verify_raw_slice_in_window,
    verify_utf8_span_window,
};

const CSV_HEAD_READ_BYTES: usize = 64 * 1024;
const CSV_WINDOW_PAD_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct CsvTarget {
    pub(crate) cell: Option<(u32, u32)>,
    pub(crate) raw_start: u64,
    pub(crate) raw_end: u64,
    pub(crate) utf8_span: Option<(u64, u64)>,
}

struct CsvHeaderInfo {
    encoding: TextEncoding,
    bom_len: usize,
    bom_u64: u64,
    delimiter: u8,
    has_headers: bool,
    headers: Vec<String>,
    header_line: Option<String>,
    is_rtf: bool,
}

fn is_tsv_or_tab_file_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 4
        && (bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".tsv")
            || bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".tab"))
}

fn read_csv_header_info(
    source: &dyn RandomAccessSource,
    total_len: u64,
    file_name_hint: Option<&str>,
    explicit_encoding: Option<&str>,
) -> Result<CsvHeaderInfo, Box<ResolveOutcome>> {
    // Read #1: bounded prefix from offset 0 for encoding, delimiter, and header row.
    let head_len =
        usize::try_from(total_len.min(CSV_HEAD_READ_BYTES as u64)).unwrap_or(CSV_HEAD_READ_BYTES);
    let mut head = vec![0u8; head_len];
    if let Err(e) = source.read_exact_at(0, &mut head) {
        return Err(Box::new(ResolveOutcome::IoError(e.to_string())));
    }

    let has_more = total_len > head_len as u64;
    let (encoding, bom_len) = resolve_csv_encoding(explicit_encoding, &head, has_more)
        .map_err(|msg| Box::new(ResolveOutcome::IoError(msg)))?;
    let bom_u64 = u64::try_from(bom_len).unwrap_or(0);
    let prefer_tsv = file_name_hint.is_some_and(is_tsv_or_tab_file_name);
    let body_head = &head[bom_len.min(head.len())..];
    let (delimiter, has_headers, headers, header_line) = if encoding.is_utf16() {
        let even_len = body_head.len() & !1;
        let head_utf8 = Zeroizing::new(decode_without_bom(encoding, &body_head[..even_len]));
        let delim = detect_delimiter(head_utf8.as_bytes(), prefer_tsv);
        let (has_hdr, hdrs, h_line) = parse_header_row(
            head_utf8.as_bytes(),
            0,
            delim,
            !has_more,
            TextEncoding::Utf8,
        );
        (delim, has_hdr, hdrs, h_line)
    } else {
        let delim = detect_delimiter(body_head, prefer_tsv);
        let (has_hdr, hdrs, h_line) =
            parse_header_row(body_head, bom_u64, delim, !has_more, encoding);
        (delim, has_hdr, hdrs, h_line)
    };
    let is_rtf = crate::rtf::is_rtf_magic(&head);
    Ok(CsvHeaderInfo {
        encoding,
        bom_len,
        bom_u64,
        delimiter,
        has_headers,
        headers,
        header_line,
        is_rtf,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn resolve_csv_from_source(
    source: &dyn RandomAccessSource,
    target: CsvTarget,
    file_name_hint: Option<&str>,
    archive_path: Option<String>,
    rtf_ctx: Option<&crate::context::ExtractContext<'_>>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let total_len = source.len();
    if total_len == 0 {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: ResolvedContextMeta {
                format: Some(String::from("csv")),
                archive_path,
                ..ResolvedContextMeta::default()
            },
        });
    }

    let hdr = match read_csv_header_info(source, total_len, file_name_hint, req.encoding.as_deref())
    {
        Ok(h) => h,
        Err(outcome) => return *outcome,
    };
    if target.cell.is_none()
        && hdr.is_rtf
        && let Some(ctx) = rtf_ctx
    {
        return super::office_pdf_resolver::resolve_rtf_range_from_source(
            source,
            target.raw_start,
            target.raw_end,
            archive_path,
            ctx,
            req,
            rule,
            master_key,
        );
    }

    let base_quoted = MAX_QUOTED_FIELD_BYTES as u64;
    let max_span_allowed = if target.cell.is_some() {
        if hdr.encoding.is_utf16() {
            base_quoted.saturating_mul(2).saturating_add(64)
        } else {
            base_quoted.saturating_add(64)
        }
    } else {
        let m = rule.effective_max_match_bytes(is_ext) as u64;
        if hdr.encoding.is_utf16() {
            m.saturating_mul(2)
        } else {
            m
        }
    };

    if target.raw_start < hdr.bom_u64
        || target.raw_start > target.raw_end
        || target.raw_end > total_len
        || (target.raw_end - target.raw_start) > max_span_allowed
    {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: invalid_status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: hdr.encoding != TextEncoding::Utf8,
            metadata: ResolvedContextMeta {
                format: Some(String::from("csv")),
                archive_path,
                header_line: hdr.header_line,
                row: target.cell.map(|(r, _)| r),
                col: target.cell.map(|(_, c)| c),
                column_name: target
                    .cell
                    .and_then(|(_, c)| hdr.has_headers.then(|| col_name_for(&hdr.headers, c))),
                ..ResolvedContextMeta::default()
            },
        });
    }

    // Read #2: bounded window around [raw_start, raw_end).
    let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let win = match read_csv_row_window(
        source,
        target.raw_start,
        target.raw_end,
        hdr.bom_u64,
        total_len,
        hdr.encoding,
        radius,
    ) {
        Ok(v) => v,
        Err(outcome) => return *outcome,
    };

    match target.cell {
        None => resolve_csv_flat_span(
            &win,
            &hdr,
            total_len,
            archive_path,
            target.raw_start,
            target.raw_end,
            radius,
            req,
            rule,
            master_key,
        ),
        Some((row, col)) => resolve_csv_escaped_cell(
            &win,
            &hdr,
            total_len,
            archive_path,
            row,
            col,
            target.utf8_span,
            radius,
            req,
            rule,
            master_key,
        ),
    }
}

struct CsvRowWindow {
    win_start: u64,
    win_end: u64,
    win_bytes: Zeroizing<Vec<u8>>,
    rel_start: usize,
    rel_end: usize,
    line_start_rel: usize,
    line_end_no_nl: usize,
    line_end_with_nl: usize,
}

fn read_csv_row_window(
    source: &dyn RandomAccessSource,
    raw_start: u64,
    raw_end: u64,
    bom_u64: u64,
    total_len: u64,
    encoding: TextEncoding,
    radius: usize,
) -> Result<CsvRowWindow, Box<ResolveOutcome>> {
    let bytes_per_char: u64 = if encoding == TextEncoding::Utf8 || encoding.is_utf16() {
        4
    } else {
        1
    };
    let pad = CSV_WINDOW_PAD_BYTES.max(
        (radius as u64)
            .saturating_mul(bytes_per_char)
            .saturating_add(64),
    );
    let (win_start, win_end) = if encoding.is_utf16() {
        let s_rel = raw_start.saturating_sub(bom_u64).saturating_sub(pad) & !1;
        let s = bom_u64.saturating_add(s_rel).min(raw_start);
        let raw_e = raw_end.saturating_add(pad).min(total_len);
        let e = if raw_e >= total_len {
            total_len
        } else {
            let e_rel = raw_e.saturating_sub(bom_u64) & !1;
            bom_u64.saturating_add(e_rel).max(raw_end)
        };
        (s, e)
    } else {
        (
            raw_start.saturating_sub(pad).max(bom_u64),
            raw_end.saturating_add(pad).min(total_len),
        )
    };
    let Ok(win_len) = usize::try_from(win_end - win_start) else {
        return Err(Box::new(ResolveOutcome::IoError(String::from(
            "CSV window length overflow",
        ))));
    };
    let mut win_bytes = Zeroizing::new(vec![0u8; win_len]);
    if win_len > 0
        && let Err(e) = source.read_exact_at(win_start, &mut win_bytes)
    {
        return Err(Box::new(ResolveOutcome::IoError(e.to_string())));
    }
    let Some(rel_start) = raw_start
        .checked_sub(win_start)
        .and_then(|d| usize::try_from(d).ok())
    else {
        return Err(Box::new(ResolveOutcome::IoError(String::from(
            "CSV span start precedes window start",
        ))));
    };
    let Some(rel_end) = raw_end
        .checked_sub(win_start)
        .and_then(|d| usize::try_from(d).ok())
    else {
        return Err(Box::new(ResolveOutcome::IoError(String::from(
            "CSV span end precedes window start",
        ))));
    };
    let (line_start_rel, line_end_no_nl, line_end_with_nl) =
        find_line_bounds(&win_bytes, rel_start, rel_end, encoding);
    Ok(CsvRowWindow {
        win_start,
        win_end,
        win_bytes,
        rel_start,
        rel_end,
        line_start_rel,
        line_end_no_nl,
        line_end_with_nl,
    })
}

fn find_line_bounds(
    win_bytes: &[u8],
    rel_start: usize,
    rel_end: usize,
    encoding: TextEncoding,
) -> (usize, usize, usize) {
    if encoding.is_utf16() {
        let nl = if encoding == TextEncoding::Utf16Le {
            [0x0A, 0x00]
        } else {
            [0x00, 0x0A]
        };
        let cr = if encoding == TextEncoding::Utf16Le {
            [0x0D, 0x00]
        } else {
            [0x00, 0x0D]
        };
        let even_start = (rel_start & !1).min(win_bytes.len());
        let line_start_rel = win_bytes[..even_start]
            .chunks_exact(2)
            .rposition(|pair| pair == nl)
            .map_or(0, |idx| (idx + 1) * 2);
        let even_end = rel_end.saturating_add(1) & !1;
        let line_end_with_nl = if even_end < win_bytes.len() {
            win_bytes[even_end..]
                .chunks_exact(2)
                .position(|pair| pair == nl)
                .map_or(win_bytes.len(), |idx| even_end + (idx + 1) * 2)
        } else {
            win_bytes.len()
        };
        let mut line_end_no_nl = if line_end_with_nl >= line_start_rel + 2
            && win_bytes[line_end_with_nl - 2..line_end_with_nl] == nl
        {
            line_end_with_nl - 2
        } else {
            line_end_with_nl
        };
        if line_end_no_nl >= line_start_rel + 2
            && win_bytes[line_end_no_nl - 2..line_end_no_nl] == cr
        {
            line_end_no_nl -= 2;
        }
        line_end_no_nl = line_end_no_nl.max(rel_end.min(win_bytes.len()));
        return (line_start_rel, line_end_no_nl, line_end_with_nl);
    }

    let line_start_rel = memrchr(b'\n', &win_bytes[..rel_start]).map_or(0, |p| p + 1);
    let line_end_with_nl =
        memchr(b'\n', &win_bytes[rel_end..]).map_or(win_bytes.len(), |p| rel_end + p + 1);
    let mut line_end_no_nl =
        if line_end_with_nl > line_start_rel && win_bytes[line_end_with_nl - 1] == b'\n' {
            line_end_with_nl - 1
        } else {
            line_end_with_nl
        };
    if line_end_no_nl > line_start_rel && win_bytes[line_end_no_nl - 1] == b'\r' {
        line_end_no_nl -= 1;
    }
    (line_start_rel, line_end_no_nl, line_end_with_nl)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_csv_flat_span(
    win: &CsvRowWindow,
    hdr: &CsvHeaderInfo,
    total_len: u64,
    archive_path: Option<String>,
    raw_start: u64,
    raw_end: u64,
    radius: usize,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let (matched_value, status) = match verify_raw_slice_in_window(
        &win.win_bytes,
        win.win_start,
        win.win_end,
        total_len,
        hdr.bom_len,
        raw_start,
        raw_end,
        hdr.encoding,
        rule,
        is_ext,
        req.custom_validator,
        master_key,
        req.expected_value_hmac,
    ) {
        Ok(res) => res,
        Err(err) => return *err,
    };

    let line_starts_at_row_start = !(win.line_start_rel == 0 && win.win_start > hdr.bom_u64);
    let line_ends_at_row_end =
        !(win.line_end_no_nl == win.win_bytes.len() && win.win_end < total_len);

    let (col_idx, prefix_str, suffix_str) = if hdr.encoding.is_utf16() {
        let (prefix_bytes, suffix_bytes) = align_window_affix_bytes(
            &win.win_bytes[win.line_start_rel..win.rel_start],
            &win.win_bytes[win.rel_end..win.line_end_no_nl],
            win.win_start,
            0,
            line_starts_at_row_start,
            line_ends_at_row_end,
            hdr.encoding,
        );
        let mut prefix_str = Zeroizing::new(decode_without_bom(hdr.encoding, prefix_bytes));
        let mut suffix_str = Zeroizing::new(decode_without_bom(hdr.encoding, suffix_bytes));

        let mut line_utf8 = Zeroizing::new(String::with_capacity(
            prefix_str.len() + matched_value.len() + suffix_str.len(),
        ));
        line_utf8.push_str(&prefix_str);
        let match_start_utf8 = line_utf8.len();
        let span_s = u64::try_from(match_start_utf8).unwrap_or(u64::MAX);
        line_utf8.push_str(&matched_value);
        let match_end_utf8 = line_utf8.len();
        let span_e = u64::try_from(match_end_utf8).unwrap_or(u64::MAX);
        line_utf8.push_str(&suffix_str);

        let (col_idx, cell_range) = locate_csv_col_and_cell_range(
            line_utf8.as_bytes(),
            0,
            hdr.delimiter,
            &hdr.headers,
            TextEncoding::Utf8,
            span_s,
            span_e,
        );
        if req.restrict_context_to_leaf {
            if line_starts_at_row_start
                && line_ends_at_row_end
                && let Some((cs, ce)) = cell_range
                && let (Ok(cs), Ok(ce)) = (usize::try_from(cs), usize::try_from(ce))
                && cs <= match_start_utf8
                && match_end_utf8 <= ce
                && ce <= line_utf8.len()
                && line_utf8.is_char_boundary(cs)
                && line_utf8.is_char_boundary(ce)
            {
                prefix_str = Zeroizing::new(line_utf8[cs..match_start_utf8].to_owned());
                suffix_str = Zeroizing::new(line_utf8[match_end_utf8..ce].to_owned());
            } else {
                prefix_str.clear();
                suffix_str.clear();
            }
        }
        (col_idx, prefix_str, suffix_str)
    } else {
        let (col_idx, cell_range) = locate_csv_col_and_cell_range(
            &win.win_bytes[win.line_start_rel..win.line_end_with_nl],
            win.win_start + u64::try_from(win.line_start_rel).unwrap_or(0),
            hdr.delimiter,
            &hdr.headers,
            hdr.encoding,
            raw_start,
            raw_end,
        );
        let (prefix_bytes, suffix_bytes) = if req.restrict_context_to_leaf {
            if line_starts_at_row_start
                && line_ends_at_row_end
                && let Some((cell_start, cell_end)) = cell_range
            {
                let c_start_rel = usize::try_from(cell_start.saturating_sub(win.win_start))
                    .unwrap_or(win.rel_start)
                    .clamp(win.line_start_rel, win.rel_start);
                let c_end_rel = usize::try_from(cell_end.saturating_sub(win.win_start))
                    .unwrap_or(win.rel_end)
                    .clamp(win.rel_end, win.line_end_no_nl);
                align_window_affix_bytes(
                    &win.win_bytes[c_start_rel..win.rel_start],
                    &win.win_bytes[win.rel_end..c_end_rel],
                    win.win_start,
                    0,
                    true,
                    true,
                    hdr.encoding,
                )
            } else {
                (&[][..], &[][..])
            }
        } else {
            align_window_affix_bytes(
                &win.win_bytes[win.line_start_rel..win.rel_start],
                &win.win_bytes[win.rel_end..win.line_end_no_nl],
                win.win_start,
                0,
                line_starts_at_row_start,
                line_ends_at_row_end,
                hdr.encoding,
            )
        };
        let prefix_str = Zeroizing::new(decode_without_bom(hdr.encoding, prefix_bytes));
        let suffix_str = Zeroizing::new(decode_without_bom(hdr.encoding, suffix_bytes));
        (col_idx, prefix_str, suffix_str)
    };
    let column_name = hdr.has_headers.then(|| col_name_for(&hdr.headers, col_idx));

    let (context_window, match_range_in_window) =
        build_prefixed_context_window(&prefix_str, &matched_value, &suffix_str, radius);
    let leaf_window_byte_offset =
        raw_start.saturating_sub(u64::try_from(match_range_in_window.start).unwrap_or(0));

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8: hdr.encoding != TextEncoding::Utf8,
        metadata: ResolvedContextMeta {
            format: Some(String::from("csv")),
            column_name,
            col: Some(col_idx),
            archive_path,
            header_line: hdr.header_line.clone(),
            ..ResolvedContextMeta::default()
        },
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_csv_escaped_cell(
    win: &CsvRowWindow,
    hdr: &CsvHeaderInfo,
    total_len: u64,
    archive_path: Option<String>,
    row: u32,
    col: u32,
    utf8_span: Option<(u64, u64)>,
    radius: usize,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let raw_cell = &win.win_bytes[win.rel_start..win.rel_end];
    let cell_text = Zeroizing::new(unescape_raw_quoted_cell(raw_cell, hdr.encoding));
    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let invalid_status = if is_ext {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };

    let (span_in_cell, matched_value, status) = if let Some((us, ue)) = utf8_span {
        let len_u64 = cell_text.len() as u64;
        let max_match = rule.effective_max_match_bytes(is_ext) as u64;
        if us > ue || ue > len_u64 || (ue - us) > max_match {
            (0..0, Zeroizing::new(String::new()), invalid_status)
        } else {
            let s = usize::try_from(us).unwrap_or(0);
            let e = usize::try_from(ue).unwrap_or(0);
            if !cell_text.is_char_boundary(s) || !cell_text.is_char_boundary(e) {
                (0..0, Zeroizing::new(String::new()), invalid_status)
            } else {
                let st = match verify_utf8_span_window(
                    &cell_text,
                    s..e,
                    true,
                    true,
                    rule,
                    is_ext,
                    req.custom_validator,
                    master_key,
                    req.expected_value_hmac,
                ) {
                    Ok(st) => st,
                    Err(err) => return *err,
                };
                (s..e, Zeroizing::new(String::from(&cell_text[s..e])), st)
            }
        }
    } else if is_ext {
        (
            0..0,
            Zeroizing::new(String::new()),
            SpanVerifyStatus::Unverifiable,
        )
    } else {
        match search_and_verify_in_text(
            &cell_text,
            true,
            rule,
            req.custom_validator,
            master_key,
            req.expected_value_hmac,
        ) {
            Ok(res) => res,
            Err(err) => return *err,
        }
    };

    let (row_prefix_bytes, row_suffix_bytes) = align_window_affix_bytes(
        &win.win_bytes[win.line_start_rel..win.rel_start],
        &win.win_bytes[win.rel_end..win.line_end_no_nl],
        win.win_start,
        0,
        !(win.line_start_rel == 0 && win.win_start > hdr.bom_u64),
        !(win.line_end_no_nl == win.win_bytes.len() && win.win_end < total_len),
        hdr.encoding,
    );

    let row_prefix_str = Zeroizing::new(decode_without_bom(hdr.encoding, row_prefix_bytes));
    let row_suffix_str = Zeroizing::new(decode_without_bom(hdr.encoding, row_suffix_bytes));

    let (context_window, match_range_in_window, leaf_window_byte_offset) =
        if req.restrict_context_to_leaf || is_ext {
            if span_in_cell.start < span_in_cell.end || !matched_value.is_empty() {
                let (win_s, range) = build_context_window(&cell_text, span_in_cell.clone(), radius);
                let off =
                    u64::try_from(span_in_cell.start.saturating_sub(range.start)).unwrap_or(0);
                (win_s, range, off)
            } else {
                let trunc = head_chars(&cell_text, radius.saturating_mul(2).max(128));
                (Zeroizing::new(String::from(trunc)), 0..0, 0)
            }
        } else if span_in_cell.start < span_in_cell.end || !matched_value.is_empty() {
            let mut full_prefix = Zeroizing::new(String::with_capacity(
                row_prefix_str.len() + span_in_cell.start,
            ));
            full_prefix.push_str(&row_prefix_str);
            full_prefix.push_str(&cell_text[..span_in_cell.start]);

            let mut full_suffix = Zeroizing::new(String::with_capacity(
                cell_text.len().saturating_sub(span_in_cell.end) + row_suffix_str.len(),
            ));
            full_suffix.push_str(&cell_text[span_in_cell.end..]);
            full_suffix.push_str(&row_suffix_str);

            let (win_s, range) =
                build_prefixed_context_window(&full_prefix, &matched_value, &full_suffix, radius);
            let off = u64::try_from(span_in_cell.start.saturating_sub(range.start)).unwrap_or(0);
            (win_s, range, off)
        } else {
            let mut row_full = Zeroizing::new(String::with_capacity(
                row_prefix_str.len() + cell_text.len() + row_suffix_str.len(),
            ));
            row_full.push_str(&row_prefix_str);
            row_full.push_str(&cell_text);
            row_full.push_str(&row_suffix_str);
            let trunc = head_chars(&row_full, radius.saturating_mul(2).max(128));
            (Zeroizing::new(String::from(trunc)), 0..0, 0)
        };

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8: false,
        metadata: ResolvedContextMeta {
            format: Some(String::from("csv")),
            column_name: hdr.has_headers.then(|| col_name_for(&hdr.headers, col)),
            row: Some(row),
            col: Some(col),
            archive_path,
            header_line: hdr.header_line.clone(),
            ..ResolvedContextMeta::default()
        },
    })
}

pub(crate) fn resolve_csv_encoding(
    explicit: Option<&str>,
    head: &[u8],
    has_more: bool,
) -> Result<(TextEncoding, usize), String> {
    if let Some(label) = explicit {
        let enc = parse_encoding_label(label)?;
        let bom_len = bom_len_for_encoding(enc, head);
        return Ok((enc, bom_len));
    }
    match detect_text_encoding(head, has_more) {
        DetectedSample::Text { encoding, bom_len } => Ok((encoding, bom_len)),
        DetectedSample::Binary => Ok((
            TextEncoding::Utf8,
            bom_len_for_encoding(TextEncoding::Utf8, head),
        )),
    }
}

fn parse_header_row(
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
                    let header_line = decode_without_bom(encoding, &body[pos..raw_end]);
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

fn locate_csv_col_and_cell_range(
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

    // Fallback: count unquoted delimiters before raw_start.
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

fn unescape_raw_quoted_cell(raw: &[u8], encoding: TextEncoding) -> String {
    if encoding.is_utf16() {
        let utf8 = Zeroizing::new(decode_without_bom(encoding, raw));
        return unescape_raw_quoted_cell(utf8.as_bytes(), TextEncoding::Utf8);
    }
    let inner = if let Some(after_open) = raw.strip_prefix(b"\"") {
        // Trim any trailing unquoted spaces after closing quote, then strip closing quote.
        let mut end = after_open.len();
        while end > 0 && after_open[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        if end > 0 && after_open[end - 1] == b'"' {
            &after_open[..end - 1]
        } else {
            after_open
        }
    } else {
        raw
    };

    let mut out = Vec::with_capacity(inner.len());
    let mut pos = 0usize;
    while pos < inner.len() {
        let Some(q_rel) = memchr(b'"', &inner[pos..]) else {
            out.extend_from_slice(&inner[pos..]);
            break;
        };
        let q = pos + q_rel;
        out.extend_from_slice(&inner[pos..q]);
        if q + 1 < inner.len() && inner[q + 1] == b'"' {
            out.push(b'"');
            pos = q + 2;
        } else {
            out.push(b'"');
            pos = q + 1;
        }
    }
    decode_without_bom(encoding, &out)
}

#[inline]
fn col_name_for(headers: &[String], col: u32) -> String {
    if let Some(name) = headers.get(col as usize) {
        name.clone()
    } else {
        format!("col_{}", col + 1)
    }
}

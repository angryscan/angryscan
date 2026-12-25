//! Read-only format-aware resolvers for `HTML`.

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus,
};
use zeroize::Zeroizing;

use ads_extract::locate::{
    StructuredPathFormat, extract_html_fragment_text, read_html_table_cell, visit_structured_path,
};
use ads_extract::source::RandomAccessSource;

use super::super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window, resolve_flat_range_from_source,
    resolve_text_from_cell_or_node, search_and_verify_in_text, skip_leading_utf8_continuations,
    trim_trailing_incomplete_utf8, verify_leaf_text_with_optional_range, verify_utf8_span_window,
};
use super::{BestCandidate, last_member_from_json_path};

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
    if let Some((sheet, row, col)) = target_sheet_cell {
        let cell_opt = match read_html_table_cell(source, req.encoding.as_deref(), sheet, row, col)
        {
            Ok(opt) => opt,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };
        if let Some(cell) = cell_opt {
            let cell_text = Zeroizing::new(cell.text);
            let meta = ResolvedContextMeta {
                format: Some(String::from("html")),
                sheet_name: Some(sheet.to_owned()),
                row: Some(row),
                col: Some(col),
                column_name: cell.column_name,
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
            sheet_name: Some(sheet.to_owned()),
            row: Some(row),
            col: Some(col),
            archive_path,
            ..ResolvedContextMeta::default()
        };
        return BestCandidate::empty().into_outcome(meta);
    }

    let mut best = BestCandidate::empty();
    if let Some(form_path) = target_form_path {
        let mut abort_outcome: Option<Box<ResolveOutcome>> = None;
        if let Err(e) = visit_structured_path(
            source,
            req.encoding.as_deref(),
            StructuredPathFormat::HtmlForm,
            form_path,
            &mut |scalar, is_cell| match best
                .update_from_text(scalar, is_cell, req, rule, master_key)
            {
                Ok(stop) => stop,
                Err(outcome) => {
                    abort_outcome = Some(outcome);
                    true
                }
            },
        ) {
            return ResolveOutcome::IoError(e.to_string());
        }
        if let Some(outcome) = abort_outcome {
            return *outcome;
        }
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("html")),
        column_name: target_form_path.and_then(last_member_from_json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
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
    if ads_reveal::is_external_analyzer_locator(req.finding_flags, req.locator)
        || !matches!(
            direct,
            ResolveOutcome::Resolved(ref span) if span.status == SpanVerifyStatus::NotAMatch
        )
    {
        return direct;
    }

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
    let Ok((extracted_raw, is_form_control)) = extract_html_fragment_text(&slice) else {
        return direct;
    };
    let extracted = Zeroizing::new(extracted_raw);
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

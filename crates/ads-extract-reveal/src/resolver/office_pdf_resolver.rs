//! Read-only format-aware resolvers for `XLSX`, `ODS`, `DOCX`, `PPTX`, `ODT`, `ODP`, `RTF`, and `PDF`.

use std::sync::Arc;

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus, has_trailing_utf8_span, is_external_analyzer_locator,
};
use zeroize::Zeroizing;

use ads_extract::archive::ContainerQuotaState;
use ads_extract::context::ExtractContext;
use ads_extract::contracts::ExtractError;
use ads_extract::locate::{
    CanonicalTextSource, CanonicalTextWindow, PdfLocateError, read_canonical_text_window,
    read_ods_cell, read_pdf_page_text, read_xlsx_cell,
};
use ads_extract::office::{find_zip_entry, is_supported_zip_entry};
use ads_extract::ooxml::XlsxAuxPartKind;
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::ZipArchive;

use super::LocatorResolverDelegate;
use super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window,
    verify_leaf_text_with_optional_range, verify_utf8_span_window,
};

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

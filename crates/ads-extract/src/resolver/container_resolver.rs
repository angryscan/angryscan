//! Recursive container/archive unwrapping and leaf format dispatch for [`super::FormatLocatorResolver`].

use std::io::{self, Read};
use std::sync::Arc;

use ads_reveal::{
    DetectorCatalog, KeyLookup, LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome,
    ResolvedContextMeta, SpanVerifyStatus,
};
use ads_types::LocatorSegment;
use bzip2_rs::DecoderReader as Bzip2DecoderReader;
use flate2::read::MultiGzDecoder;

use crate::archive::{
    CompressedCountingReader, ContainerQuotaState, MultiFrameZstdReader, QuotaLimitedReader,
    acquire_root_admission_if_needed, classify_container_io_error, materialize_child_stream,
};
use crate::context::ExtractContext;
use crate::contracts::{ChildStreamData, ExtractError, FormatExtractor, ProbeMatch};
use crate::csv::CsvExtractor;
use crate::email::{
    extract_eml_header_value, extract_eml_part_by_name, extract_mbox_message_by_name, is_eml_magic,
    is_mbox_magic,
};
use crate::html::HtmlExtractor;
use crate::json::JsonExtractor;
use crate::office::{find_zip_entry, has_xml_ext, is_supported_zip_entry, is_zip_magic};
use crate::ooxml::{OoxmlPartDialect, classify_xlsx_aux_part};
use crate::pdf::{PdfFail, extract_pdf_embedded_file};
use crate::rtf::is_rtf_magic;
use crate::sevenz::{extract_7z_entry_by_name, is_7z_magic};
use crate::source::{ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, RandomAccessSource};
use crate::xml::XmlExtractor;
use crate::yaml::YamlExtractor;
use crate::zip::ZipArchive;

use super::csv_resolver::{CsvTarget, resolve_csv_from_source};
use super::office_pdf_resolver::{
    resolve_odf_part_range, resolve_ods_cell, resolve_ooxml_text_part,
    resolve_pdf_page_from_source, resolve_rtf_range_from_source, resolve_xlsx_aux_part,
    resolve_xlsx_cell,
};
use super::structured::{
    SourceReader, resolve_html_file_range_from_source, resolve_html_structured_from_source,
    resolve_json_from_source, resolve_jsonl_from_source, resolve_xml_from_source,
    resolve_yaml_from_source,
};
use super::verify_util::{
    CatalogRule, resolve_flat_range_from_source, verify_leaf_text_with_optional_range,
};
use super::{LocatorResolverDelegate, ResolvedPluginLeafText};

pub(crate) fn validate_archive_entry_path(path: &str) -> Result<(), Box<ResolveOutcome>> {
    crate::archive::validate_safe_archive_entry_path(path)
        .map_err(|msg| Box::new(ResolveOutcome::IoError(msg)))
}

fn read_probe_head_tail(
    source: &dyn RandomAccessSource,
) -> io::Result<(Vec<u8>, Option<Vec<u8>>, u64)> {
    let total_len = source.len();
    let head_len =
        usize::try_from(total_len.min(PROBE_HEAD_MAX_BYTES as u64)).unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        source.read_exact_at(0, &mut head)?;
    }
    let tail = if total_len > PROBE_HEAD_MAX_BYTES as u64 {
        let tail_start = total_len.saturating_sub(PROBE_HEAD_MAX_BYTES as u64);
        let tail_len = usize::try_from(total_len - tail_start).unwrap_or(PROBE_HEAD_MAX_BYTES);
        let mut t = vec![0u8; tail_len];
        source.read_exact_at(tail_start, &mut t)?;
        Some(t)
    } else {
        None
    };
    Ok((head, tail, total_len))
}

fn ext_lower(name: Option<&str>) -> Option<String> {
    let n = name?;
    let base = n.rsplit(['/', '\\']).next().unwrap_or(n);
    let (stem, ext) = base.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

pub(crate) fn is_docx_text_part(path: &str) -> bool {
    path.eq_ignore_ascii_case("word/document.xml")
        || (path.starts_with("word/header") && has_xml_ext(path))
        || (path.starts_with("word/footer") && has_xml_ext(path))
        || matches!(
            path,
            "word/comments.xml" | "word/footnotes.xml" | "word/endnotes.xml"
        )
}

fn is_pptx_text_part(path: &str) -> bool {
    (path.starts_with("ppt/slides/slide") && has_xml_ext(path))
        || (path.starts_with("ppt/notesSlides/notesSlide") && has_xml_ext(path))
}

fn detect_odf_format(
    archive: &ZipArchive,
    name_hint: Option<&str>,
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

    match ext_lower(name_hint).as_deref() {
        Some("ods" | "ots") => Some("ods"),
        Some("odt" | "ott") => Some("odt"),
        Some("odp" | "otp") => Some("odp"),
        _ => None,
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

#[derive(Clone, Copy)]
pub(crate) struct ResolveEnv<'a> {
    pub(crate) req: &'a ResolveLocatorRequest<'a>,
    pub(crate) rule: CatalogRule<'a>,
    pub(crate) master_key: &'a LedgerMasterKey,
    pub(crate) delegates: &'a [Arc<dyn LocatorResolverDelegate>],
    pub(crate) catalog: &'a dyn DetectorCatalog,
    pub(crate) keys: &'a dyn KeyLookup,
}

fn try_delegates_archive_entry(
    delegates: &[Arc<dyn LocatorResolverDelegate>],
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    entry_path: &str,
    ctx: &ExtractContext<'_>,
) -> Option<Result<Arc<dyn RandomAccessSource>, ExtractError>> {
    let mut last_err = None;
    for delegate in delegates {
        match delegate.resolve_archive_entry(source, name_hint, entry_path, ctx) {
            Ok(Some(child)) => return Some(Ok(child)),
            Ok(None) => {}
            Err(err @ (ExtractError::Cancelled | ExtractError::Quota(_))) => {
                return Some(Err(err));
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }
    last_err.map(Err)
}

fn resolve_pdf_embedded_file_with_fallback(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    entry_path: &str,
    ctx: &ExtractContext<'_>,
    delegates: &[Arc<dyn LocatorResolverDelegate>],
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    let mut input = ExtractInput::from_random_access(Arc::clone(source));
    // `extract_pdf_embedded_file` acquires root admission (when `ctx.depth == 0`) and initializes
    // `ContainerQuotaState::from_context(ctx)` itself, so callers must NOT hold an outer admission
    // permit when invoking this helper.
    let builtin_err = match extract_pdf_embedded_file(&mut input, ctx, entry_path) {
        Ok(Some(data)) => return Ok(child_data_to_source(data)),
        Err(PdfFail::Hard(ExtractError::Cancelled)) => return Err(ExtractError::Cancelled),
        Err(PdfFail::Hard(ExtractError::Quota(e))) => return Err(ExtractError::Quota(e)),
        Ok(None) => ExtractError::Corrupt(format!("PDF embedded file not found: {entry_path}")),
        Err(PdfFail::Escalate(r)) => ExtractError::Corrupt(format!("PDF error: {r:?}")),
        Err(PdfFail::Hard(e)) => e,
    };

    if !delegates.is_empty() {
        let _admission_permit = acquire_root_admission_if_needed(ctx)?;
        let _quota = ContainerQuotaState::from_context(ctx)?;
        if let Some(delegated) =
            try_delegates_archive_entry(delegates, source, name_hint, entry_path, ctx)
        {
            return delegated;
        }
    }
    Err(builtin_err)
}

fn advance_to_child_entry(
    child: &Arc<dyn RandomAccessSource>,
    entry_path: &str,
    segments: &[LocatorSegment],
    mut archive_chain: Vec<String>,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> ResolveOutcome {
    archive_chain.push(entry_path.to_owned());
    let child_ctx = ctx.child_context(ctx.depth.saturating_add(1));
    resolve_segments_recursive(
        child,
        Some(entry_path),
        &segments[1..],
        archive_chain,
        &child_ctx,
        env,
    )
}

pub(crate) fn resolve_segments_recursive(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    segments: &[LocatorSegment],
    archive_chain: Vec<String>,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> ResolveOutcome {
    for seg in segments {
        if let LocatorSegment::ArchiveEntry { path } = seg
            && let Err(err) = validate_archive_entry_path(path)
        {
            return *err;
        }
    }

    let archive_path = (!archive_chain.is_empty()).then(|| archive_chain.join("/"));
    for delegate in env.delegates {
        if let Some(outcome) = delegate.resolve_custom(
            source,
            name_hint,
            segments,
            archive_path.as_deref(),
            ctx,
            env.req,
            env.catalog,
            env.keys,
        ) {
            return outcome;
        }
    }

    if let Some(LocatorSegment::ArchiveEntry { path }) = segments.first() {
        return resolve_archive_entry_step(
            source,
            name_hint,
            path,
            segments,
            archive_chain,
            ctx,
            env,
        );
    }

    resolve_leaf_segments(source, name_hint, segments, archive_path, ctx, env)
}

fn resolve_archive_entry_step(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    entry_path: &str,
    segments: &[LocatorSegment],
    archive_chain: Vec<String>,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> ResolveOutcome {
    let (head, _, _) = match read_probe_head_tail(&**source) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let child_source = if head.starts_with(b"%PDF-") && crate::has_safe_pdf_header(&head) {
        resolve_pdf_embedded_file_with_fallback(source, name_hint, entry_path, ctx, env.delegates)
    } else {
        let admission_permit = match acquire_root_admission_if_needed(ctx) {
            Ok(p) => p,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };
        let quota = match ContainerQuotaState::from_context(ctx) {
            Ok(q) => q,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };

        if is_zip_magic(&head) {
            return resolve_zip_or_office_step(
                source,
                name_hint,
                entry_path,
                segments,
                archive_chain,
                &quota,
                ctx,
                env,
            );
        }

        if head.starts_with(&[0x1F, 0x8B]) {
            extract_gzip_child(&**source, entry_path, &quota, ctx)
        } else if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
            extract_zstd_child(&**source, entry_path, &quota, ctx)
        } else if head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]) {
            extract_bzip2_child(&**source, entry_path, &quota, ctx)
        } else if is_7z_magic(&head) || ext_lower(name_hint).as_deref() == Some("7z") {
            match extract_7z_entry_by_name(source, entry_path, &quota, ctx) {
                Ok(child) => Ok(child),
                Err(e) => {
                    if !matches!(e, ExtractError::Cancelled | ExtractError::Quota(_))
                        && let Some(delegated) = try_delegates_archive_entry(
                            env.delegates,
                            source,
                            name_hint,
                            entry_path,
                            ctx,
                        )
                    {
                        delegated
                    } else {
                        Err(e)
                    }
                }
            }
        } else if (head.len() >= 262 && &head[257..262] == b"ustar")
            || ext_lower(name_hint).as_deref() == Some("tar")
        {
            extract_tar_child(&**source, entry_path, &quota, ctx)
        } else if is_mbox_magic(&head) || ext_lower(name_hint).as_deref() == Some("mbox") {
            extract_mbox_message_by_name(&**source, entry_path, &quota, ctx)
        } else if is_eml_magic(&head) || ext_lower(name_hint).as_deref() == Some("eml") {
            extract_eml_part_by_name(&**source, entry_path, &quota, ctx)
        } else if crate::has_safe_pdf_header_with_hints(
            &head,
            ext_lower(name_hint).as_deref(),
            ctx.mime_hint.as_deref(),
        ) {
            drop(quota);
            drop(admission_permit);
            resolve_pdf_embedded_file_with_fallback(
                source,
                name_hint,
                entry_path,
                ctx,
                env.delegates,
            )
        } else if let Some(delegated) =
            try_delegates_archive_entry(env.delegates, source, name_hint, entry_path, ctx)
        {
            delegated
        } else {
            return ResolveOutcome::UnsupportedLocator;
        }
    };

    let child = match child_source {
        Ok(src) => src,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    advance_to_child_entry(&child, entry_path, segments, archive_chain, ctx, env)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn try_resolve_ooxml_zip_leaf(
    archive: &ZipArchive,
    ext: Option<&str>,
    segments: &[LocatorSegment],
    archive_path: Option<&str>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> Option<ResolveOutcome> {
    let arch_owned = || archive_path.map(str::to_owned);

    let (base_segments, utf8_span) = ads_reveal::strip_trailing_utf8_span(segments);
    let is_docx = find_zip_entry(archive, "word/document.xml").is_some()
        || matches!(ext, Some("docx" | "docm" | "dotx" | "dotm"));
    if is_docx {
        match (base_segments, utf8_span) {
            (
                [
                    LocatorSegment::ArchiveEntry { path },
                    LocatorSegment::FileByteRange { start, end },
                ],
                _,
            ) if is_docx_text_part(path) => {
                return Some(resolve_ooxml_text_part(
                    archive,
                    path,
                    OoxmlPartDialect::Docx,
                    *start,
                    *end,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            ([LocatorSegment::ArchiveEntry { path }], Some((start, end)))
                if is_docx_text_part(path) =>
            {
                return Some(resolve_ooxml_text_part(
                    archive,
                    path,
                    OoxmlPartDialect::Docx,
                    start,
                    end,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            _ => {}
        }
    }

    let is_pptx = find_zip_entry(archive, "ppt/presentation.xml").is_some()
        || matches!(ext, Some("pptx" | "pptm" | "potx" | "potm"));
    if is_pptx {
        match (base_segments, utf8_span) {
            (
                [
                    LocatorSegment::ArchiveEntry { path },
                    LocatorSegment::FileByteRange { start, end },
                ],
                _,
            ) if is_pptx_text_part(path) => {
                return Some(resolve_ooxml_text_part(
                    archive,
                    path,
                    OoxmlPartDialect::Pptx,
                    *start,
                    *end,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            ([LocatorSegment::ArchiveEntry { path }], Some((start, end)))
                if is_pptx_text_part(path) =>
            {
                return Some(resolve_ooxml_text_part(
                    archive,
                    path,
                    OoxmlPartDialect::Pptx,
                    start,
                    end,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            _ => {}
        }
    }

    let is_xlsx = find_zip_entry(archive, "xl/workbook.xml").is_some()
        || matches!(ext, Some("xlsx" | "xlsm" | "xltx" | "xltm"));
    if is_xlsx {
        match (base_segments, utf8_span) {
            (
                [
                    LocatorSegment::ArchiveEntry { path },
                    LocatorSegment::SpreadsheetCell { sheet, row, col },
                ],
                utf8_span,
            ) => {
                return Some(resolve_xlsx_cell(
                    archive,
                    path,
                    sheet,
                    *row,
                    *col,
                    utf8_span,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            (
                [
                    LocatorSegment::ArchiveEntry { path },
                    LocatorSegment::FileByteRange { start, end },
                ],
                _,
            ) if classify_xlsx_aux_part(path).is_some() => {
                let kind = classify_xlsx_aux_part(path).expect("checked above");
                return Some(resolve_xlsx_aux_part(
                    archive,
                    path,
                    kind,
                    *start,
                    *end,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            ([LocatorSegment::ArchiveEntry { path }], Some((start, end)))
                if classify_xlsx_aux_part(path).is_some() =>
            {
                let kind = classify_xlsx_aux_part(path).expect("checked above");
                return Some(resolve_xlsx_aux_part(
                    archive,
                    path,
                    kind,
                    start,
                    end,
                    arch_owned(),
                    quota,
                    ctx,
                    req,
                    rule,
                    master_key,
                ));
            }
            _ => {}
        }
    }

    let _ = (is_docx, is_pptx, is_xlsx);
    None
}

#[allow(clippy::too_many_arguments)]
fn try_resolve_odf_zip_leaf(
    archive: &ZipArchive,
    name_hint: Option<&str>,
    segments: &[LocatorSegment],
    archive_path: Option<&str>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> Option<ResolveOutcome> {
    let odf_fmt = detect_odf_format(archive, name_hint, quota, ctx)?;
    let arch_owned = archive_path.map(str::to_owned);
    let (base_segments, utf8_span) = ads_reveal::strip_trailing_utf8_span(segments);
    match (base_segments, utf8_span) {
        (
            [
                LocatorSegment::ArchiveEntry { path },
                LocatorSegment::SpreadsheetCell { sheet, row, col },
            ],
            utf8_span,
        ) if odf_fmt == "ods" && path.eq_ignore_ascii_case("content.xml") => {
            Some(resolve_ods_cell(
                archive, path, sheet, *row, *col, utf8_span, arch_owned, quota, ctx, req, rule,
                master_key,
            ))
        }
        (
            [
                LocatorSegment::ArchiveEntry { path },
                LocatorSegment::FileByteRange { start, end },
            ],
            _,
        ) if path.eq_ignore_ascii_case("content.xml")
            || path.eq_ignore_ascii_case("styles.xml") =>
        {
            let is_ods_aux = odf_fmt == "ods" && path.eq_ignore_ascii_case("content.xml");
            Some(resolve_odf_part_range(
                archive, odf_fmt, path, is_ods_aux, *start, *end, arch_owned, quota, ctx, req,
                rule, master_key,
            ))
        }
        ([LocatorSegment::ArchiveEntry { path }], Some((start, end)))
            if path.eq_ignore_ascii_case("content.xml")
                || path.eq_ignore_ascii_case("styles.xml") =>
        {
            let is_ods_aux = odf_fmt == "ods" && path.eq_ignore_ascii_case("content.xml");
            Some(resolve_odf_part_range(
                archive, odf_fmt, path, is_ods_aux, start, end, arch_owned, quota, ctx, req, rule,
                master_key,
            ))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_zip_or_office_step(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    entry_path: &str,
    segments: &[LocatorSegment],
    archive_chain: Vec<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> ResolveOutcome {
    let archive = match ZipArchive::open_with_cancel(Arc::clone(source), quota.limits, ctx.cancel) {
        Ok(a) => a,
        Err(e) => {
            if !matches!(e, ExtractError::Cancelled | ExtractError::Quota(_))
                && let Some(delegated) =
                    try_delegates_archive_entry(env.delegates, source, name_hint, entry_path, ctx)
            {
                return match delegated {
                    Ok(child) => advance_to_child_entry(
                        &child,
                        entry_path,
                        segments,
                        archive_chain,
                        ctx,
                        env,
                    ),
                    Err(d_err) => ResolveOutcome::IoError(d_err.to_string()),
                };
            }
            return ResolveOutcome::IoError(e.to_string());
        }
    };

    let archive_path = (!archive_chain.is_empty()).then(|| archive_chain.join("/"));
    let ext = ext_lower(name_hint);

    if let Some(outcome) = try_resolve_ooxml_zip_leaf(
        &archive,
        ext.as_deref(),
        segments,
        archive_path.as_deref(),
        quota,
        ctx,
        env.req,
        env.rule,
        env.master_key,
    ) {
        return outcome;
    }

    if let Some(outcome) = try_resolve_odf_zip_leaf(
        &archive,
        name_hint,
        segments,
        archive_path.as_deref(),
        quota,
        ctx,
        env.req,
        env.rule,
        env.master_key,
    ) {
        return outcome;
    }

    unwrap_zip_entry_and_recurse(
        source,
        name_hint,
        &archive,
        entry_path,
        segments,
        archive_chain,
        quota,
        ctx,
        env,
    )
}

#[allow(clippy::too_many_arguments)]
fn unwrap_zip_entry_and_recurse(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    archive: &ZipArchive,
    entry_path: &str,
    segments: &[LocatorSegment],
    archive_chain: Vec<String>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> ResolveOutcome {
    if segments.len() < 2 {
        return ResolveOutcome::UnsupportedLocator;
    }
    let Some(entry) = find_zip_entry(archive, entry_path) else {
        return ResolveOutcome::IoError(format!("ZIP archive entry not found: {entry_path}"));
    };
    let child_source = if is_supported_zip_entry(entry) {
        let entry_reader = match archive.open_entry_reader(entry) {
            Ok(r) => r,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };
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
        match materialize_child_stream(&mut guarded, Some(entry.uncompressed_size), ctx) {
            Ok(d) => child_data_to_source(d),
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        }
    } else if let Some(delegated) =
        try_delegates_archive_entry(env.delegates, source, name_hint, entry_path, ctx)
    {
        match delegated {
            Ok(src) => src,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        }
    } else {
        return ResolveOutcome::IoError(format!(
            "unsupported or encrypted ZIP archive entry: {entry_path}"
        ));
    };

    advance_to_child_entry(&child_source, entry_path, segments, archive_chain, ctx, env)
}

fn extract_gzip_child(
    source: &dyn RandomAccessSource,
    entry_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    let counting = CompressedCountingReader::new(
        SourceReader::new(source),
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
        SourceReader::new(source),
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
        SourceReader::new(source),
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
        SourceReader::new(source),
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

#[allow(clippy::too_many_lines)]
fn resolve_leaf_segments(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    segments: &[LocatorSegment],
    archive_path: Option<String>,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> ResolveOutcome {
    let ext = ext_lower(name_hint);
    let req = env.req;
    let rule = env.rule;
    let master_key = env.master_key;
    let (base_segments, utf8_span) = ads_reveal::strip_trailing_utf8_span(segments);
    match base_segments {
        [LocatorSegment::DocumentPage { page }] => {
            if source_has_pdf_magic(&**source) {
                resolve_pdf_page_from_source(
                    source,
                    name_hint,
                    *page,
                    utf8_span,
                    archive_path,
                    ctx,
                    req,
                    rule,
                    master_key,
                    env.delegates,
                )
            } else {
                try_resolve_leaf_via_delegates(
                    source,
                    name_hint,
                    base_segments,
                    utf8_span,
                    false,
                    archive_path.as_deref(),
                    ctx,
                    env,
                )
                .unwrap_or(ResolveOutcome::UnsupportedLocator)
            }
        }
        [
            LocatorSegment::DocumentPage { page },
            LocatorSegment::FileByteRange { start, end },
        ] => {
            let effective_range = utf8_span.or(Some((*start, *end)));
            if source_has_pdf_magic(&**source) {
                resolve_pdf_page_from_source(
                    source,
                    name_hint,
                    *page,
                    effective_range,
                    archive_path,
                    ctx,
                    req,
                    rule,
                    master_key,
                    env.delegates,
                )
            } else {
                try_resolve_leaf_via_delegates(
                    source,
                    name_hint,
                    base_segments,
                    effective_range,
                    false,
                    archive_path.as_deref(),
                    ctx,
                    env,
                )
                .unwrap_or(ResolveOutcome::UnsupportedLocator)
            }
        }
        [
            LocatorSegment::SpreadsheetCell { sheet, row, col },
            LocatorSegment::FileByteRange { start, end },
        ] if sheet == "csv" => resolve_csv_from_source(
            &**source,
            CsvTarget {
                cell: Some((*row, *col)),
                raw_start: *start,
                raw_end: *end,
                utf8_span,
            },
            name_hint,
            archive_path,
            None,
            req,
            rule,
            master_key,
        ),
        [
            LocatorSegment::SpreadsheetCell { .. },
            LocatorSegment::FileByteRange { start, end },
        ] => try_resolve_leaf_via_delegates(
            source,
            name_hint,
            base_segments,
            utf8_span.or(Some((*start, *end))),
            true,
            archive_path.as_deref(),
            ctx,
            env,
        )
        .unwrap_or(ResolveOutcome::UnsupportedLocator),
        [
            LocatorSegment::FileByteRange { start, end },
            LocatorSegment::JsonPath { path },
        ] => resolve_jsonl_from_source(
            &**source,
            *start..*end,
            path,
            archive_path,
            req,
            rule,
            master_key,
        ),
        [
            LocatorSegment::JsonPath { path },
            LocatorSegment::FileByteRange { .. },
        ] => resolve_xml_from_source(&**source, path, archive_path, req, rule, master_key),
        [LocatorSegment::JsonPath { path }] => resolve_json_path_leaf(
            &**source,
            name_hint,
            ext.as_deref(),
            path,
            archive_path,
            req,
            rule,
            master_key,
        ),
        [LocatorSegment::SpreadsheetCell { sheet, row, col }] => {
            if !env.delegates.is_empty()
                && let Some(outcome) = try_resolve_leaf_via_delegates(
                    source,
                    name_hint,
                    base_segments,
                    utf8_span,
                    true,
                    archive_path.as_deref(),
                    ctx,
                    env,
                )
            {
                return outcome;
            }
            resolve_html_structured_from_source(
                &**source,
                Some((sheet, *row, *col)),
                None,
                archive_path,
                req,
                rule,
                master_key,
            )
        }
        [
            LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                byte_range,
            },
        ] if schema.as_deref() == Some("eml") && table == "headers" => {
            let quota = match ContainerQuotaState::from_context(ctx) {
                Ok(q) => q,
                Err(e) => return ResolveOutcome::IoError(e.to_string()),
            };
            let header_val = match extract_eml_header_value(&**source, column, &quota, ctx) {
                Ok(Some(v)) => v,
                Ok(None) => String::new(),
                Err(e) => return ResolveOutcome::IoError(e.to_string()),
            };
            let meta = ResolvedContextMeta {
                format: Some(String::from("eml")),
                schema: schema.clone(),
                table: Some(table.clone()),
                row_locator: Some(row_locator.clone()),
                column_name: Some(column.clone()),
                archive_path,
                ..ResolvedContextMeta::default()
            };
            verify_leaf_text_with_optional_range(
                &header_val,
                utf8_span.or(*byte_range),
                true,
                req,
                rule,
                master_key,
                meta,
            )
        }
        [LocatorSegment::DbRecord { byte_range, .. }] => try_resolve_leaf_via_delegates(
            source,
            name_hint,
            base_segments,
            utf8_span.or(*byte_range),
            true,
            archive_path.as_deref(),
            ctx,
            env,
        )
        .unwrap_or(ResolveOutcome::UnsupportedLocator),
        [LocatorSegment::DbCell { .. }] => try_resolve_leaf_via_delegates(
            source,
            name_hint,
            base_segments,
            utf8_span,
            true,
            archive_path.as_deref(),
            ctx,
            env,
        )
        .unwrap_or(ResolveOutcome::UnsupportedLocator),
        [LocatorSegment::FileByteRange { start, end }] => resolve_leaf_file_byte_range(
            &**source,
            name_hint,
            ext.as_deref(),
            *start,
            *end,
            archive_path,
            ctx,
            req,
            rule,
            master_key,
        ),
        [] if utf8_span.is_some() => {
            let (start, end) = utf8_span.expect("checked above");
            resolve_leaf_file_byte_range(
                &**source,
                name_hint,
                ext.as_deref(),
                start,
                end,
                archive_path,
                ctx,
                req,
                rule,
                master_key,
            )
        }
        _ => ResolveOutcome::UnsupportedLocator,
    }
}

fn source_has_pdf_magic(source: &dyn RandomAccessSource) -> bool {
    let head_len = usize::try_from(source.len().min(PROBE_HEAD_MAX_BYTES as u64))
        .unwrap_or(PROBE_HEAD_MAX_BYTES);
    if head_len < 5 {
        return false;
    }
    let mut head = vec![0u8; head_len];
    source.read_exact_at(0, &mut head).is_ok() && crate::has_safe_pdf_header(&head)
}

#[allow(clippy::too_many_arguments)]
fn try_resolve_leaf_via_delegates(
    source: &Arc<dyn RandomAccessSource>,
    name_hint: Option<&str>,
    segments: &[LocatorSegment],
    byte_range: Option<(u64, u64)>,
    is_cell: bool,
    archive_path: Option<&str>,
    ctx: &ExtractContext<'_>,
    env: ResolveEnv<'_>,
) -> Option<ResolveOutcome> {
    let hint = name_hint.unwrap_or("");
    let mut first_resolved_fallback: Option<ResolveOutcome> = None;
    let mut last_err: Option<String> = None;
    for delegate in env.delegates {
        let mut src_handle = Arc::clone(source);
        match delegate.resolve_locator_text_leaf(&mut src_handle, hint, segments, ctx) {
            Ok(Some(ResolvedPluginLeafText { text, mut metadata })) => {
                if metadata.archive_path.is_none() {
                    metadata.archive_path = archive_path.map(str::to_owned);
                }
                enrich_leaf_meta_from_segments(&mut metadata, segments);
                let outcome = verify_leaf_text_with_optional_range(
                    &text,
                    byte_range,
                    is_cell,
                    env.req,
                    env.rule,
                    env.master_key,
                    metadata,
                );
                if matches!(
                    &outcome,
                    ResolveOutcome::Resolved(span) if span.status == SpanVerifyStatus::Verified
                ) {
                    return Some(outcome);
                }
                if matches!(&outcome, ResolveOutcome::Resolved(_)) {
                    first_resolved_fallback.get_or_insert(outcome);
                } else if let ResolveOutcome::IoError(msg) = outcome {
                    last_err = Some(msg);
                }
            }
            Ok(None) => {}
            Err(err @ (ExtractError::Cancelled | ExtractError::Quota(_))) => {
                return Some(ResolveOutcome::IoError(err.to_string()));
            }
            Err(err) => {
                last_err = Some(err.to_string());
            }
        }
    }
    first_resolved_fallback.or_else(|| last_err.map(ResolveOutcome::IoError))
}

fn enrich_leaf_meta_from_segments(meta: &mut ResolvedContextMeta, segments: &[LocatorSegment]) {
    for seg in segments {
        match seg {
            LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                ..
            } => {
                if meta.schema.is_none() {
                    meta.schema.clone_from(schema);
                }
                if meta.table.is_none() {
                    meta.table = Some(table.clone());
                }
                if meta.row_locator.is_none() {
                    meta.row_locator = Some(row_locator.clone());
                }
                if meta.column_name.is_none() {
                    meta.column_name = Some(column.clone());
                }
            }
            LocatorSegment::DbCell { table, column, .. } => {
                if meta.table.is_none() {
                    meta.table = Some(table.clone());
                }
                if meta.column_name.is_none() {
                    meta.column_name = Some(column.clone());
                }
            }
            LocatorSegment::SpreadsheetCell { sheet, row, col } => {
                if meta.sheet_name.is_none() {
                    meta.sheet_name = Some(sheet.clone());
                }
                if meta.row.is_none() {
                    meta.row = Some(*row);
                }
                if meta.col.is_none() {
                    meta.col = Some(*col);
                }
            }
            LocatorSegment::DocumentPage { page } if meta.part_path.is_none() => {
                meta.part_path = Some(format!("page/{page}"));
            }
            _ => {}
        }
    }
}

fn source_has_rtf_magic(source: &dyn RandomAccessSource) -> bool {
    let head_len = usize::try_from(source.len().min(64)).unwrap_or(64);
    if head_len < 5 {
        return false;
    }
    let mut head = [0u8; 64];
    source.read_exact_at(0, &mut head[..head_len]).is_ok() && is_rtf_magic(&head[..head_len])
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_leaf_file_byte_range(
    source: &dyn RandomAccessSource,
    name_hint: Option<&str>,
    ext: Option<&str>,
    start: u64,
    end: u64,
    archive_path: Option<String>,
    ctx: &ExtractContext<'_>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    if ext == Some("rtf") {
        return resolve_rtf_range_from_source(
            source,
            start,
            end,
            archive_path,
            ctx,
            req,
            rule,
            master_key,
        );
    }
    if matches!(ext, Some("csv" | "tsv" | "tab")) {
        return resolve_csv_from_source(
            source,
            CsvTarget {
                cell: None,
                raw_start: start,
                raw_end: end,
                utf8_span: None,
            },
            name_hint,
            archive_path,
            Some(ctx),
            req,
            rule,
            master_key,
        );
    }
    if matches!(ext, Some("html" | "htm" | "xhtml")) {
        if source_has_rtf_magic(source) {
            return resolve_rtf_range_from_source(
                source,
                start,
                end,
                archive_path,
                ctx,
                req,
                rule,
                master_key,
            );
        }
        return resolve_html_file_range_from_source(
            source,
            start,
            end,
            archive_path.as_deref(),
            req,
            rule,
            master_key,
        );
    }
    if ctx.depth > 0 {
        let (head, tail, total_len) = match read_probe_head_tail(source) {
            Ok(res) => res,
            Err(e) => return ResolveOutcome::IoError(e.to_string()),
        };
        if is_rtf_magic(&head) {
            return resolve_rtf_range_from_source(
                source,
                start,
                end,
                archive_path,
                ctx,
                req,
                rule,
                master_key,
            );
        }
        let mut probe = ProbeInfo::new(&head).with_total_len(total_len);
        if let Some(n) = name_hint {
            probe = probe.with_file_name(n);
        }
        if let Some(t) = tail.as_deref() {
            probe = probe.with_tail(t);
        }
        if CsvExtractor::new().probe(&probe) != ProbeMatch::None {
            return resolve_csv_from_source(
                source,
                CsvTarget {
                    cell: None,
                    raw_start: start,
                    raw_end: end,
                    utf8_span: None,
                },
                name_hint,
                archive_path,
                Some(ctx),
                req,
                rule,
                master_key,
            );
        }
        if HtmlExtractor::new().probe(&probe) != ProbeMatch::None {
            return resolve_html_file_range_from_source(
                source,
                start,
                end,
                archive_path.as_deref(),
                req,
                rule,
                master_key,
            );
        }
        return resolve_flat_range_from_source(
            source,
            start,
            end,
            req,
            rule,
            master_key,
            ResolvedContextMeta {
                archive_path,
                ..ResolvedContextMeta::default()
            },
        );
    }
    if source_has_rtf_magic(source) {
        return resolve_rtf_range_from_source(
            source,
            start,
            end,
            archive_path,
            ctx,
            req,
            rule,
            master_key,
        );
    }
    ResolveOutcome::UnsupportedLocator
}

#[allow(clippy::too_many_arguments)]
fn resolve_json_path_leaf(
    source: &dyn RandomAccessSource,
    name_hint: Option<&str>,
    ext: Option<&str>,
    path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    if matches!(ext, Some("html" | "htm" | "xhtml")) && path.starts_with("$.form.") {
        return resolve_html_structured_from_source(
            source,
            None,
            Some(path),
            archive_path,
            req,
            rule,
            master_key,
        );
    }
    if ext == Some("json") {
        return resolve_json_from_source(source, path, archive_path, req, rule, master_key);
    }
    if matches!(ext, Some("yaml" | "yml")) {
        return resolve_yaml_from_source(source, path, archive_path, req, rule, master_key);
    }
    if matches!(ext, Some("xml" | "xsd" | "wsdl" | "svg")) {
        return resolve_xml_from_source(source, path, archive_path, req, rule, master_key);
    }

    let (head, tail, total_len) = match read_probe_head_tail(source) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let mut probe = ProbeInfo::new(&head).with_total_len(total_len);
    if let Some(n) = name_hint {
        probe = probe.with_file_name(n);
    }
    if let Some(t) = tail.as_deref() {
        probe = probe.with_tail(t);
    }

    if path.starts_with("$.form.") && HtmlExtractor::new().probe(&probe) != ProbeMatch::None {
        resolve_html_structured_from_source(
            source,
            None,
            Some(path),
            archive_path,
            req,
            rule,
            master_key,
        )
    } else if JsonExtractor::new().probe(&probe) == ProbeMatch::Magic {
        resolve_json_from_source(source, path, archive_path, req, rule, master_key)
    } else if XmlExtractor::new().probe(&probe) == ProbeMatch::Magic {
        resolve_xml_from_source(source, path, archive_path, req, rule, master_key)
    } else if YamlExtractor::new().probe(&probe) != ProbeMatch::None {
        resolve_yaml_from_source(source, path, archive_path, req, rule, master_key)
    } else {
        resolve_json_from_source(source, path, archive_path, req, rule, master_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ads_mask::MaskConfig;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_reveal::{
        InMemoryDetectorCatalog, SpanVerifyStatus, UserSigBoundary, UserSignatureSpec,
    };
    use ads_types::{Hmac256, Locator};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pdf_delegate_returning_none_releases_single_admission_slot_before_fallback() {
        struct NoneDelegate {
            calls: AtomicUsize,
            observed_active: AtomicUsize,
        }

        impl LocatorResolverDelegate for NoneDelegate {
            fn delegate_name(&self) -> &'static str {
                "none-delegate"
            }

            fn resolve_archive_entry(
                &self,
                _source: &Arc<dyn RandomAccessSource>,
                _name_hint: Option<&str>,
                _entry_path: &str,
                ctx: &ExtractContext<'_>,
            ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.observed_active
                    .store(ctx.governor.admission_stats().active, Ordering::SeqCst);
                Ok(None)
            }
        }

        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 16 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 16 * 1024 * 1024,
            total_budget_bytes: 8 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 1024 * 1024,
                chunk_slab_arena: 2 * 1024 * 1024,
                container_state: 4 * 1024 * 1024,
                findings_stream: 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 1,
        };
        let governor = Arc::new(MemoryGovernor::from_plan(plan));
        let ctx = ExtractContext::new(Arc::clone(&governor));

        let sig = UserSignatureSpec {
            key: String::from("user.sig.test"),
            literal: String::from("SECRET"),
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact_label(),
        };
        let mut catalog = InMemoryDetectorCatalog::new();
        catalog.insert_user_signature(sig.clone());
        let key = LedgerMasterKey::from_bytes([0x44u8; 32]);

        let loc = Locator::new(
            "file:///doc.pdf",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("missing.txt"),
                },
                LocatorSegment::FileByteRange { start: 0, end: 6 },
            ],
        );
        let req = ResolveLocatorRequest::new(
            Path::new("doc.pdf"),
            &loc,
            &sig.key,
            *key.key_id(),
            Hmac256([0u8; 32]),
        );

        let delegate = Arc::new(NoneDelegate {
            calls: AtomicUsize::new(0),
            observed_active: AtomicUsize::new(0),
        });
        let delegates: Vec<Arc<dyn LocatorResolverDelegate>> =
            vec![Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>];
        let env = ResolveEnv {
            req: &req,
            rule: CatalogRule::UserSignature(&sig),
            master_key: &key,
            delegates: &delegates,
            catalog: &catalog,
            keys: &key,
        };

        let mut pdf = Vec::from(b"%PDF-1.7\n".as_slice());
        let obj1_off = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let obj2_off = pdf.len();
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
        let xref_off = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n0 3\n0000000000 65535 f \n{obj1_off:010} 00000 n \n{obj2_off:010} 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let pdf_bytes: Arc<dyn RandomAccessSource> = Arc::new(pdf);
        let outcome = resolve_segments_recursive(
            &pdf_bytes,
            Some("doc.pdf"),
            &loc.segments,
            Vec::new(),
            &ctx,
            env,
        );
        assert!(
            matches!(outcome, ResolveOutcome::IoError(ref msg) if msg.contains("PDF embedded file not found")),
            "expected fallback into extract_pdf_embedded_file without deadlock, got: {outcome:?}"
        );
        assert_eq!(delegate.calls.load(Ordering::SeqCst), 1);
        assert_eq!(delegate.observed_active.load(Ordering::SeqCst), 1);
        assert_eq!(governor.admission_stats().active, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sevenz_reveal_falls_back_to_delegate_on_non_quota_error() {
        struct SevenzFallbackDelegate {
            calls: AtomicUsize,
        }

        impl LocatorResolverDelegate for SevenzFallbackDelegate {
            fn delegate_name(&self) -> &'static str {
                "sevenz-fallback-delegate"
            }

            fn resolve_archive_entry(
                &self,
                _source: &Arc<dyn RandomAccessSource>,
                _name_hint: Option<&str>,
                entry_path: &str,
                _ctx: &ExtractContext<'_>,
            ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if entry_path == "inner.txt" {
                    Ok(Some(Arc::new(b"SECRET-7Z-FALLBACK".to_vec())))
                } else {
                    Ok(None)
                }
            }
        }

        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 16 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 16 * 1024 * 1024,
            total_budget_bytes: 8 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 1024 * 1024,
                chunk_slab_arena: 2 * 1024 * 1024,
                container_state: 4 * 1024 * 1024,
                findings_stream: 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 2,
        };
        let governor = Arc::new(MemoryGovernor::from_plan(plan));
        let ctx = ExtractContext::new(governor);

        let sig = UserSignatureSpec {
            key: String::from("user.sig.sevenz"),
            literal: String::from("SECRET-7Z-FALLBACK"),
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact_label(),
        };
        let mut catalog = InMemoryDetectorCatalog::new();
        catalog.insert_user_signature(sig.clone());
        let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
        let expected_hmac = key.compute_value_hmac(
            &sig.key,
            ads_types::NORMALIZER_VERSION_V1,
            sig.normalizer().normalize(&sig.literal).as_bytes(),
        );

        let loc = Locator::new(
            "file:///archive.7z",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("inner.txt"),
                },
                LocatorSegment::FileByteRange { start: 0, end: 18 },
            ],
        );
        let req = ResolveLocatorRequest::new(
            Path::new("archive.7z"),
            &loc,
            &sig.key,
            *key.key_id(),
            expected_hmac,
        );

        let delegate = Arc::new(SevenzFallbackDelegate {
            calls: AtomicUsize::new(0),
        });
        let delegates: Vec<Arc<dyn LocatorResolverDelegate>> =
            vec![Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>];
        let env = ResolveEnv {
            req: &req,
            rule: CatalogRule::UserSignature(&sig),
            master_key: &key,
            delegates: &delegates,
            catalog: &catalog,
            keys: &key,
        };

        // 7z magic header with corrupt/unsupported body so built-in `extract_7z_entry_by_name` fails.
        let fake_7z: Arc<dyn RandomAccessSource> =
            Arc::new(b"7z\xBC\xAF\x27\x1C\x00\x04corrupt-7z-body".to_vec());
        let outcome = resolve_segments_recursive(
            &fake_7z,
            Some("archive.7z"),
            &loc.segments,
            Vec::new(),
            &ctx,
            env,
        );
        match outcome {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), "SECRET-7Z-FALLBACK");
            }
            other => panic!("expected Verified span via 7z delegate fallback, got: {other:?}"),
        }
        assert_eq!(delegate.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn resolve_pdf_embedded_file_with_fallback_skips_delegates_on_cancelled() {
        use std::path::Path;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use ads_mem::{MemoryGovernor, MemoryProfile};
        use ads_types::Locator;

        struct CountingDelegate(AtomicUsize);
        impl LocatorResolverDelegate for CountingDelegate {
            fn delegate_name(&self) -> &'static str {
                "must-not-run-on-cancel"
            }
            fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
                true
            }
            fn resolve_archive_entry(
                &self,
                _source: &Arc<dyn RandomAccessSource>,
                _name_hint: Option<&str>,
                _entry_path: &str,
                _ctx: &ExtractContext<'_>,
            ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Some(Arc::new(b"should-not-happen".to_vec())))
            }
        }

        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            1,
        ));
        let cancelled = AtomicBool::new(true);
        let ctx = ExtractContext::new(gov).with_cancel_flag(&cancelled);
        let source: Arc<dyn RandomAccessSource> =
            Arc::new(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF".to_vec());
        let delegate = Arc::new(CountingDelegate(AtomicUsize::new(0)));
        let delegates: Vec<Arc<dyn LocatorResolverDelegate>> =
            vec![Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>];

        let res = resolve_pdf_embedded_file_with_fallback(
            &source,
            Some("doc.pdf"),
            "note.txt",
            &ctx,
            &delegates,
        );
        let err = res.err();
        assert!(
            matches!(err, Some(ExtractError::Cancelled)),
            "expected ExtractError::Cancelled, got {err:?}"
        );
        assert_eq!(
            delegate.0.load(Ordering::SeqCst),
            0,
            "delegates must NOT be called when extract_pdf_embedded_file returns Cancelled"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn offset_pdf_embedded_file_does_not_deadlock_with_single_admission_slot() {
        use std::path::Path;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ads_mask::MaskConfig;
        use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
        use ads_reveal::{
            InMemoryDetectorCatalog, LedgerMasterKey, ResolveLocatorRequest, UserSigBoundary,
            UserSignatureSpec,
        };
        use ads_types::{Hmac256, Locator};

        struct NoneDelegate {
            calls: AtomicUsize,
            observed_active: AtomicUsize,
        }
        impl LocatorResolverDelegate for NoneDelegate {
            fn delegate_name(&self) -> &'static str {
                "offset-single-slot-none"
            }
            fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
                true
            }
            fn resolve_archive_entry(
                &self,
                _source: &Arc<dyn RandomAccessSource>,
                _name_hint: Option<&str>,
                _entry_path: &str,
                ctx: &ExtractContext<'_>,
            ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.observed_active
                    .store(ctx.governor.admission_stats().active, Ordering::SeqCst);
                Ok(None)
            }
        }

        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 16 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 16 * 1024 * 1024,
            total_budget_bytes: 8 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 1024 * 1024,
                chunk_slab_arena: 2 * 1024 * 1024,
                container_state: 4 * 1024 * 1024,
                findings_stream: 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 1,
        };
        let governor = Arc::new(MemoryGovernor::from_plan(plan));
        let ctx = ExtractContext::new(Arc::clone(&governor));

        let sig = UserSignatureSpec {
            key: String::from("user.sig.offset"),
            literal: String::from("SECRET"),
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact_label(),
        };
        let mut catalog = InMemoryDetectorCatalog::new();
        catalog.insert_user_signature(sig.clone());
        let key = LedgerMasterKey::from_bytes([0x45u8; 32]);

        let loc = Locator::new(
            "file:///offset_doc.pdf",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("missing.txt"),
                },
                LocatorSegment::FileByteRange { start: 0, end: 6 },
            ],
        );
        let req = ResolveLocatorRequest::new(
            Path::new("offset_doc.pdf"),
            &loc,
            &sig.key,
            *key.key_id(),
            Hmac256([0u8; 32]),
        );

        let delegate = Arc::new(NoneDelegate {
            calls: AtomicUsize::new(0),
            observed_active: AtomicUsize::new(0),
        });
        let delegates: Vec<Arc<dyn LocatorResolverDelegate>> =
            vec![Arc::clone(&delegate) as Arc<dyn LocatorResolverDelegate>];
        let env = ResolveEnv {
            req: &req,
            rule: CatalogRule::UserSignature(&sig),
            master_key: &key,
            delegates: &delegates,
            catalog: &catalog,
            keys: &key,
        };

        let mut offset_stub_pdf = vec![0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        offset_stub_pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF");
        let source: Arc<dyn RandomAccessSource> = Arc::new(offset_stub_pdf);

        let outcome = resolve_segments_recursive(
            &source,
            Some("offset_doc.pdf"),
            &loc.segments,
            Vec::new(),
            &ctx,
            env,
        );
        assert!(
            matches!(outcome, ResolveOutcome::IoError(ref msg) if msg.contains("PDF error:")),
            "expected built-in PDF error from offset-PDF branch without single-slot deadlock, got {outcome:?}"
        );
        assert_eq!(delegate.calls.load(Ordering::SeqCst), 1);
        assert_eq!(delegate.observed_active.load(Ordering::SeqCst), 1);
        assert_eq!(governor.admission_stats().active, 0);
    }
}

//! Strict fail-fast pure-Rust Tier-1 PDF extractor (`builtin.pdf.fast`).
//!
//! Performs full structural preflight across the trailer, catalog, XFA check,
//! page tree, inherited `/Resources/Font` Unicode mappings, stream `/Filter`s,
//! `FlateDecode` with PNG predictors, `/Image` `XObjects`, and `/EmbeddedFiles`.

mod cmap;
mod content;
mod parser;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use ads_sink::StructuralUnit;
use ads_types::LocatorSegment;

use crate::archive::{
    ContainerQuotaState, QuotaLimitedReader, acquire_root_admission_if_needed,
    materialize_child_stream,
};
use crate::context::ExtractContext;
use crate::contracts::{
    ChildStreamData, EscalateReason, ExtractError, ExtractEvent, ExtractOutcome,
    ExtractorCapabilities, ExtractorTier, FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::office::{FastScanConfig, select_fast_scan_indices};
use crate::source::{ExtractInput, ProbeInfo};
use crate::structured::{ext_matches, mime_matches, strip_utf8_bom, trim_ascii_leading_ws};
use crate::text::is_binary_sample;

use cmap::{FontDecoder, build_font_decoder};
use content::{ContentInterpreter, FormXObject, MAX_XOBJECT_DEPTH, PageResources};
#[allow(unused_imports)]
pub(crate) use parser::PdfFail;
use parser::{
    PdfDocument, PdfObj, PdfSliceReader, PdfSource, StreamFilterSpec, build_streaming_filter_chain,
    decode_pdf_text_string, dict_get,
};

const PDF_EXTENSIONS: &[&str] = &["pdf"];
const PDF_MIMES: &[&str] = &["application/pdf"];
const PDF_MAGIC: &[u8] = b"%PDF-";
const PDF_MAGIC_SCAN_LIMIT: usize = 1024;
const MAX_PAGE_TREE_DEPTH: usize = 64;

fn starts_with_container_magic(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
        || head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
        || (head.len() >= 262 && &head[257..262] == b"ustar")
        || head.starts_with(&[0x1F, 0x8B])
        || head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || (head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]))
        || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || head.starts_with(b"Rar!\x1A\x07\x00")
        || head.starts_with(b"Rar!\x1A\x07\x01\x00")
        || head.starts_with(b"070701")
        || head.starts_with(b"070702")
        || head.starts_with(b"070707")
        || head.starts_with(&[0x71, 0xC7])
        || head.starts_with(&[0xC7, 0x71])
}

/// Returns `true` when `head` begins with a recognized raster image magic signature
/// (PNG, TIFF, JPEG, BMP with valid DIB header size, or WebP).
#[must_use]
pub fn has_raster_magic(head: &[u8]) -> bool {
    head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(b"II*\0")
        || head.starts_with(b"MM\0*")
        || head.starts_with(b"II+\0")
        || head.starts_with(b"MM\0+")
        || head.starts_with(&[0xFF, 0xD8, 0xFF])
        || (head.len() >= 18
            && head.starts_with(b"BM")
            && matches!(
                u32::from_le_bytes([head[14], head[15], head[16], head[17]]),
                12 | 40 | 52 | 56 | 108 | 124
            ))
        || (head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP")
}

fn starts_with_container_or_raster_magic(head: &[u8]) -> bool {
    starts_with_container_magic(head) || has_raster_magic(head)
}

fn has_conflicting_pdf_hints(extension: Option<&str>, mime_hint: Option<&str>) -> bool {
    let is_pdf_ext = ext_matches(extension, PDF_EXTENSIONS);
    let is_pdf_mime = mime_matches(mime_hint, PDF_MIMES);
    let has_conflicting_ext = extension.is_some() && !is_pdf_ext;
    let has_conflicting_mime = mime_hint.is_some()
        && !is_pdf_mime
        && !mime_matches(mime_hint, &["application/octet-stream"]);
    has_conflicting_ext || has_conflicting_mime
}

fn is_valid_pdf_version_at(head: &[u8], offset: usize) -> bool {
    let Some(&major) = head.get(offset + PDF_MAGIC.len()) else {
        return false;
    };
    let Some(&dot) = head.get(offset + PDF_MAGIC.len() + 1) else {
        return false;
    };
    let Some(&minor) = head.get(offset + PDF_MAGIC.len() + 2) else {
        return false;
    };
    if !major.is_ascii_digit() || dot != b'.' || !minor.is_ascii_digit() {
        return false;
    }
    head.get(offset + PDF_MAGIC.len() + 3)
        .is_none_or(|&b| parser::is_pdf_ws(b) || b == b'%')
}

fn find_valid_pdf_header_offset(head: &[u8]) -> Option<usize> {
    let limit = head.len().min(PDF_MAGIC_SCAN_LIMIT);
    let mut pos = 0usize;
    while pos + PDF_MAGIC.len() <= limit {
        let Some(rel) = head[pos..limit]
            .windows(PDF_MAGIC.len())
            .position(|w| w == PDF_MAGIC)
        else {
            break;
        };
        let offset = pos + rel;
        if is_valid_pdf_version_at(head, offset) {
            return Some(offset);
        }
        pos = offset + 1;
    }
    None
}

fn has_textual_or_markup_prefix(prefix: &[u8]) -> bool {
    let (_, without_bom) = strip_utf8_bom(prefix);
    let trimmed = trim_ascii_leading_ws(without_bom);
    if trimmed.starts_with(b"<") || trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        return true;
    }
    !is_binary_sample(prefix)
}

/// Returns `true` when `head` contains a safe `%PDF-X.Y` header within the first
/// 1024 bytes, rejecting archive/container/raster magics at offset 0 as well as
/// textual or markup prefixes before an offset `%PDF-X.Y` header.
#[must_use]
pub fn has_safe_pdf_header(head: &[u8]) -> bool {
    has_safe_pdf_header_with_hints(head, None, None)
}

/// Returns `true` when `head` contains a safe `%PDF-X.Y` header (same checks as
/// [`has_safe_pdf_header`]) and, when preceded by non-whitespace bytes (`offset > 0`),
/// neither `extension` nor `mime_hint` conflicts with PDF.
///
/// Unlike [`PdfFastExtractor::probe`] (which allows a textual prefix when `.pdf` extension or
/// `application/pdf` MIME is explicitly supplied so malformed PDFs can escalate), this function
/// intentionally **always** rejects textual/markup prefixes at `offset > 0` so strict magic
/// sniffers (e.g. lazy OCR extractors) never spawn workers on text/HTML files renamed to `.pdf`.
#[must_use]
pub fn has_safe_pdf_header_with_hints(
    head: &[u8],
    extension: Option<&str>,
    mime_hint: Option<&str>,
) -> bool {
    if starts_with_container_or_raster_magic(head) {
        return false;
    }
    let Some(offset) = find_valid_pdf_header_offset(head) else {
        return false;
    };
    let prefix = &head[..offset];
    if offset == 0 || prefix.iter().all(u8::is_ascii_whitespace) {
        return true;
    }
    !has_conflicting_pdf_hints(extension, mime_hint) && !has_textual_or_markup_prefix(prefix)
}
const MAX_NAME_TREE_DEPTH: usize = 32;
const MAX_PAGES: usize = 250_000;

/// Strict fail-fast Tier-1 pure-Rust PDF extractor (`builtin.pdf.fast`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PdfFastExtractor;

impl PdfFastExtractor {
    /// Creates a new [`PdfFastExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for PdfFastExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.pdf.fast", "pdf", ExtractorTier::BuiltinFast)
            .with_priority(10)
            .with_fast_scan(true)
            .with_container(true)
            .with_extensions(PDF_EXTENSIONS.iter().copied())
            .with_mime_types(PDF_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if starts_with_container_or_raster_magic(info.head) {
            return ProbeMatch::None;
        }
        let ext = info.effective_extension();
        let is_pdf_ext = ext_matches(ext, PDF_EXTENSIONS);
        let is_pdf_mime = mime_matches(info.mime_hint, PDF_MIMES);

        if let Some(offset) = find_valid_pdf_header_offset(info.head) {
            let prefix = &info.head[..offset];
            let leading_ws_only = prefix.iter().all(u8::is_ascii_whitespace);
            if offset == 0 || leading_ws_only {
                return ProbeMatch::Magic;
            }
            let has_text_or_markup_prefix =
                !is_pdf_ext && !is_pdf_mime && has_textual_or_markup_prefix(prefix);
            if !has_conflicting_pdf_hints(ext, info.mime_hint) && !has_text_or_markup_prefix {
                return ProbeMatch::Magic;
            }
        }
        if is_pdf_ext || is_pdf_mime {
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
        let fast_scan = FastScanConfig::from_read_plan(ctx.read_plan)?;
        let _admission_permit = acquire_root_admission_if_needed(ctx)?;
        let quota = ContainerQuotaState::from_context(ctx)?;
        let source = PdfSource::from_input(input, ctx)?;

        match run_pdf_extract(&source, fast_scan, &quota, ctx, emitter) {
            Ok(outcome) => Ok(outcome),
            Err(PdfFail::Escalate(reason)) => Ok(ExtractOutcome::Escalate(reason)),
            Err(PdfFail::Hard(err)) => Err(err),
        }
    }
}

#[derive(Debug, Clone)]
struct ContentStreamRef {
    dict: BTreeMap<Vec<u8>, PdfObj>,
    data_offset: u64,
}

#[derive(Debug, Clone)]
struct PreflightPage {
    page_num_1_based: u32,
    contents: Vec<ContentStreamRef>,
    resources: PageResources,
}

#[derive(Debug, Clone)]
struct EmbeddedFileSpec {
    filename: String,
    dict: BTreeMap<Vec<u8>, PdfObj>,
    data_offset: u64,
    filter_specs: Vec<StreamFilterSpec>,
}

struct PreflightCache {
    fonts: HashMap<u32, Arc<FontDecoder>>,
    forms: HashMap<u32, Arc<FormXObject>>,
    has_any_font: bool,
    has_any_image: bool,
}

impl PreflightCache {
    fn new() -> Self {
        Self {
            fonts: HashMap::new(),
            forms: HashMap::new(),
            has_any_font: false,
            has_any_image: false,
        }
    }
}

struct PreflightedPdf<'a> {
    doc: PdfDocument<'a, 'a>,
    catalog_dict: BTreeMap<Vec<u8>, PdfObj>,
    pages: Vec<PreflightPage>,
    cache: PreflightCache,
}

fn open_preflighted_pdf<'a>(
    source: &'a PdfSource<'a>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<PreflightedPdf<'a>, PdfFail> {
    let mut doc = PdfDocument::open(source, quota, ctx)?;

    // Resolve Catalog (/Root)
    let root_obj = dict_get(doc.trailer(), b"Root").cloned().ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "trailer missing /Root",
        )))
    })?;
    let catalog = doc.resolve(&root_obj, quota, ctx)?;
    let catalog_dict = catalog.as_dict().cloned().ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "/Root is not a dictionary",
        )))
    })?;

    // Check /AcroForm -> /XFA
    if let Some(acro_obj) = dict_get(&catalog_dict, b"AcroForm") {
        let acro = doc.resolve(acro_obj, quota, ctx)?;
        if let Some(acro_dict) = acro.as_dict()
            && dict_get(acro_dict, b"XFA").is_some()
        {
            return Err(PdfFail::Escalate(EscalateReason::XfaForm));
        }
    }

    // Collect & preflight ALL pages (inheriting /Resources, validating all fonts/filters/XObjects)
    let pages_root = dict_get(&catalog_dict, b"Pages").cloned().ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "catalog missing /Pages",
        )))
    })?;
    let mut visited_page_nodes = HashSet::new();
    let mut cache = PreflightCache::new();
    let mut pages = Vec::new();
    collect_and_preflight_pages(
        &mut doc,
        &pages_root,
        None,
        0,
        &mut visited_page_nodes,
        &mut cache,
        &mut pages,
        quota,
        ctx,
    )?;

    Ok(PreflightedPdf {
        doc,
        catalog_dict,
        pages,
        cache,
    })
}

fn decode_pdf_page_text(
    doc: &mut PdfDocument<'_, '_>,
    page: &PreflightPage,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(String, u64, bool), PdfFail> {
    let mut page_text = String::new();
    let mut page_raw_bytes = 0u64;
    let mut interpreter = ContentInterpreter::new();
    for content in &page.contents {
        ctx.check_cancelled()?;
        page_raw_bytes = page_raw_bytes
            .saturating_add(doc.stream_byte_len(&content.dict, quota, ctx).unwrap_or(0));
        let decoded = doc.decode_stream_bytes(&content.dict, content.data_offset, quota, ctx)?;
        interpreter.feed_stream(&decoded, &page.resources, doc, quota, ctx, &mut page_text)?;
    }
    let is_scanned_page = interpreter.saw_drawn_image && !interpreter.saw_non_ws_text;
    Ok((page_text, page_raw_bytes, is_scanned_page))
}

/// Extracts the canonical UTF-8 text of a single 1-based PDF page using the exact same
/// preflight and content-stream interpreter as [`PdfFastExtractor`].
#[allow(dead_code)]
pub(crate) fn extract_pdf_page_text(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    page_num_1_based: u32,
) -> Result<Option<String>, PdfFail> {
    ctx.check_cancelled()?;
    let _admission_permit = acquire_root_admission_if_needed(ctx)?;
    let quota = ContainerQuotaState::from_context(ctx)?;
    let source = PdfSource::from_input(input, ctx)?;
    let mut preflight = open_preflighted_pdf(&source, &quota, ctx)?;
    if preflight.cache.has_any_image && !preflight.cache.has_any_font {
        return Err(PdfFail::Escalate(EscalateReason::ScannedImageOnly));
    }
    let Some(page) = preflight
        .pages
        .iter()
        .find(|p| p.page_num_1_based == page_num_1_based)
    else {
        return Ok(None);
    };
    let (text, _, is_scanned_page) = decode_pdf_page_text(&mut preflight.doc, page, &quota, ctx)?;
    if is_scanned_page {
        return Err(PdfFail::Escalate(EscalateReason::ScannedImageOnly));
    }
    Ok(Some(text))
}

pub(crate) fn extract_pdf_embedded_file(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    target_name: &str,
) -> Result<Option<ChildStreamData>, PdfFail> {
    ctx.check_cancelled()?;
    let _admission_permit = acquire_root_admission_if_needed(ctx)?;
    let quota = ContainerQuotaState::from_context(ctx)?;
    let source = PdfSource::from_input(input, ctx)?;
    let mut preflight = open_preflighted_pdf(&source, &quota, ctx)?;
    let embedded_files =
        collect_embedded_files(&mut preflight.doc, &preflight.catalog_dict, &quota, ctx)?;
    let Some(ef) = embedded_files
        .into_iter()
        .find(|f| f.filename == target_name)
    else {
        return Ok(None);
    };
    let raw_len = preflight.doc.stream_byte_len(&ef.dict, &quota, ctx)?;
    let (child_data, _) = materialize_embedded_file_stream(
        &source,
        ef.data_offset,
        raw_len,
        &ef.filter_specs,
        &quota,
        ctx,
    )?;
    Ok(Some(child_data))
}

fn materialize_embedded_file_stream(
    source: &PdfSource<'_>,
    data_offset: u64,
    raw_len: u64,
    filter_specs: &[StreamFilterSpec],
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(ChildStreamData, Option<u64>), PdfFail> {
    let slice_reader = PdfSliceReader::new(source, data_offset, raw_len)?;
    let counter = slice_reader.counter();
    let io_error = slice_reader.io_error();
    let known_len = filter_specs.is_empty().then_some(raw_len);
    let chain = build_streaming_filter_chain(slice_reader, filter_specs);
    let mut limited = QuotaLimitedReader::new(
        chain,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );
    let data = materialize_child_stream(&mut limited, known_len, ctx)?;
    Ok((data, known_len))
}

fn run_pdf_extract(
    source: &PdfSource<'_>,
    fast_scan: Option<FastScanConfig>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, PdfFail> {
    let PreflightedPdf {
        mut doc,
        catalog_dict,
        pages,
        cache,
    } = open_preflighted_pdf(source, quota, ctx)?;

    // Collect & preflight /Names -> /EmbeddedFiles
    let embedded_files = collect_embedded_files(&mut doc, &catalog_dict, quota, ctx)?;

    // Scan-only PDF preflight: image XObjects present and zero fonts across entire document.
    if cache.has_any_image && !cache.has_any_font {
        return Err(PdfFail::Escalate(EscalateReason::ScannedImageOnly));
    }

    // Select pages for Full vs FastScan.
    let total_pages = pages.len();
    let (selected_indices, estimated) = if let Some(fs) = fast_scan {
        select_fast_scan_indices(total_pages, fs.num_windows, fs.seed)
    } else {
        ((0..total_pages).collect(), false)
    };

    let (total_non_ws_chars, emitted_any_text) =
        extract_selected_pages(&mut doc, &pages, &selected_indices, quota, ctx, emitter)?;

    // Secondary scan-PDF check: document had /Image XObjects and extracted 0 non-whitespace chars.
    if total_non_ws_chars == 0 && cache.has_any_image {
        return Err(PdfFail::Escalate(EscalateReason::ScannedImageOnly));
    }

    // Commit if no non-empty TextChunk already triggered commit (e.g. textless PDF or EmbeddedFiles-only).
    if !emitter.is_committed() {
        emitter.mark_committed()?;
    }

    // Emit /EmbeddedFiles as ChildStream events under ContainerState & ArchiveQuotaSession.
    emit_embedded_files(source, &mut doc, embedded_files, quota, ctx, emitter)?;

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: emitted_any_text.then(|| String::from("utf-8")),
        detected_format: None,
    })
}

fn preflight_selected_pages_tm(
    doc: &mut PdfDocument<'_, '_>,
    pages: &[PreflightPage],
    selected_indices: &[usize],
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    for &page_idx in selected_indices {
        ctx.check_cancelled()?;
        let page = &pages[page_idx];
        let mut interpreter = ContentInterpreter::new();
        for content in &page.contents {
            ctx.check_cancelled()?;
            let decoded =
                doc.decode_stream_bytes(&content.dict, content.data_offset, quota, ctx)?;
            interpreter.preflight_stream(
                &decoded,
                &page.resources,
                doc,
                quota,
                ctx,
                ctx.ocr_available,
            )?;
        }
        if ctx.ocr_available && interpreter.saw_drawn_image && !interpreter.saw_non_ws_text {
            return Err(PdfFail::Escalate(EscalateReason::ScannedImageOnly));
        }
    }
    Ok(())
}

fn extract_selected_pages(
    doc: &mut PdfDocument<'_, '_>,
    pages: &[PreflightPage],
    selected_indices: &[usize],
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(usize, bool), PdfFail> {
    let preflight_quota = quota.snapshot_isolated();
    preflight_selected_pages_tm(doc, pages, selected_indices, &preflight_quota, ctx)?;

    let total_pages_u64 = u64::try_from(pages.len()).unwrap_or(u64::MAX);
    emitter.emit(ExtractEvent::Progress {
        scanned_bytes_delta: 0,
        structural: Some((StructuralUnit::Pages, 0, Some(total_pages_u64))),
    })?;

    let mut total_non_ws_chars = 0usize;
    let mut emitted_any_text = false;

    for (step, &page_idx) in selected_indices.iter().enumerate() {
        ctx.check_cancelled()?;
        let page = &pages[page_idx];
        let (page_text, page_raw_bytes, _) = decode_pdf_page_text(doc, page, quota, ctx)?;

        let non_ws = page_text.chars().filter(|c| !c.is_whitespace()).count();
        total_non_ws_chars = total_non_ws_chars.saturating_add(non_ws);

        if non_ws > 0 {
            if !emitter.is_committed() {
                emitter.mark_committed()?;
            }
            emitted_any_text = true;
            emitter.emit(ExtractEvent::TextChunk {
                text: page_text.into(),
                locator_segments: vec![LocatorSegment::DocumentPage {
                    page: page.page_num_1_based,
                }],
                base_offset: None,
                encoding: Some(String::from("utf-8")),
                offset_map: None,
            })?;
        }

        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: page_raw_bytes,
            structural: Some((
                StructuralUnit::Pages,
                u64::try_from(step + 1).unwrap_or(u64::MAX),
                Some(total_pages_u64),
            )),
        })?;
    }

    Ok((total_non_ws_chars, emitted_any_text))
}

fn emit_embedded_files(
    source: &PdfSource<'_>,
    doc: &mut PdfDocument<'_, '_>,
    embedded_files: Vec<EmbeddedFileSpec>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), PdfFail> {
    for ef in embedded_files {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        let raw_len = doc.stream_byte_len(&ef.dict, quota, ctx)?;
        let (child_data, known_len) = materialize_embedded_file_stream(
            source,
            ef.data_offset,
            raw_len,
            &ef.filter_specs,
            quota,
            ctx,
        )?;

        emitter.emit(ExtractEvent::ChildStream {
            entry_path: ef.filename.clone(),
            data: child_data,
            known_len,
            locator_segment: LocatorSegment::ArchiveEntry { path: ef.filename },
        })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_and_preflight_pages(
    doc: &mut PdfDocument<'_, '_>,
    node_obj: &PdfObj,
    inherited_resources: Option<&PageResources>,
    depth: usize,
    visited: &mut HashSet<u32>,
    cache: &mut PreflightCache,
    pages: &mut Vec<PreflightPage>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    ctx.check_cancelled()?;
    if depth > MAX_PAGE_TREE_DEPTH {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("page tree depth exceeded"),
        )));
    }

    if let Some((obj_num, _)) = node_obj.as_ref()
        && !visited.insert(obj_num)
    {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("cycle in /Pages tree"),
        )));
    }

    let resolved = doc.resolve(node_obj, quota, ctx)?;
    let dict = resolved.as_dict().cloned().ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "page tree node is not a dictionary",
        )))
    })?;

    // Resolve /Resources if present on this node, otherwise inherit from parent.
    let own_resources = if let Some(res_obj) = dict_get(&dict, b"Resources") {
        let mut xobj_visited = HashSet::new();
        Some(preflight_resources(
            doc,
            res_obj,
            0,
            &mut xobj_visited,
            cache,
            quota,
            ctx,
        )?)
    } else {
        None
    };
    let effective_res = own_resources.as_ref().or(inherited_resources);

    if let Some(kids_obj) = dict_get(&dict, b"Kids") {
        let resolved_kids = doc.resolve(kids_obj, quota, ctx)?;
        let kids = resolved_kids.as_array().ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "/Pages /Kids is not an array",
            )))
        })?;
        for kid in kids {
            collect_and_preflight_pages(
                doc,
                kid,
                effective_res,
                depth + 1,
                visited,
                cache,
                pages,
                quota,
                ctx,
            )?;
        }
        return Ok(());
    }

    // Leaf /Page node
    let node_type = match dict_get(&dict, b"Type") {
        Some(t) => doc.resolve(t, quota, ctx)?.as_name().map(ToOwned::to_owned),
        None => None,
    };
    if node_type.as_deref() == Some(b"Pages") {
        // /Pages with no /Kids is malformed unless empty
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("/Pages node missing /Kids"),
        )));
    }

    if pages.len() >= MAX_PAGES {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("page count exceeds limit"),
        )));
    }

    let contents = collect_page_contents(doc, &dict, quota, ctx)?;
    let page_num = u32::try_from(pages.len() + 1).unwrap_or(u32::MAX);
    pages.push(PreflightPage {
        page_num_1_based: page_num,
        contents,
        resources: effective_res.cloned().unwrap_or_default(),
    });

    Ok(())
}

fn collect_page_contents(
    doc: &mut PdfDocument<'_, '_>,
    page_dict: &BTreeMap<Vec<u8>, PdfObj>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Vec<ContentStreamRef>, PdfFail> {
    let Some(contents_obj) = dict_get(page_dict, b"Contents") else {
        return Ok(Vec::new());
    };
    let resolved = doc.resolve(contents_obj, quota, ctx)?;
    match resolved {
        PdfObj::Null => Ok(Vec::new()),
        PdfObj::Stream { dict, data_offset } => {
            doc.validate_stream_filter(&dict, quota, ctx)?;
            doc.validate_stream_range(&dict, data_offset, quota, ctx)?;
            Ok(vec![ContentStreamRef { dict, data_offset }])
        }
        PdfObj::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let r = doc.resolve(&item, quota, ctx)?;
                match r {
                    PdfObj::Stream { dict, data_offset } => {
                        doc.validate_stream_filter(&dict, quota, ctx)?;
                        doc.validate_stream_range(&dict, data_offset, quota, ctx)?;
                        out.push(ContentStreamRef { dict, data_offset });
                    }
                    PdfObj::Null => {}
                    _ => {
                        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                            String::from("page /Contents array element is not a stream"),
                        )));
                    }
                }
            }
            Ok(out)
        }
        _ => Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("invalid page /Contents type"),
        ))),
    }
}

fn preflight_resources(
    doc: &mut PdfDocument<'_, '_>,
    res_obj: &PdfObj,
    xobj_depth: usize,
    xobj_visited: &mut HashSet<u32>,
    cache: &mut PreflightCache,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<PageResources, PdfFail> {
    ctx.check_cancelled()?;
    let resolved = doc.resolve(res_obj, quota, ctx)?;
    if matches!(resolved, PdfObj::Null) {
        return Ok(PageResources::default());
    }
    let res_dict = resolved.as_dict().cloned().ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "/Resources is not a dictionary",
        )))
    })?;

    let mut out = PageResources::default();
    if let Some(fonts_obj) = dict_get(&res_dict, b"Font") {
        preflight_fonts(doc, fonts_obj, cache, &mut out, quota, ctx)?;
    }
    if let Some(xobj_obj) = dict_get(&res_dict, b"XObject") {
        preflight_xobjects(
            doc,
            xobj_obj,
            xobj_depth,
            xobj_visited,
            cache,
            &mut out,
            quota,
            ctx,
        )?;
    }
    Ok(out)
}

fn preflight_fonts(
    doc: &mut PdfDocument<'_, '_>,
    fonts_obj: &PdfObj,
    cache: &mut PreflightCache,
    out: &mut PageResources,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    let resolved_fonts = doc.resolve(fonts_obj, quota, ctx)?;
    let Some(fonts_dict) = resolved_fonts.as_dict() else {
        return Ok(());
    };
    for (font_key, font_val) in fonts_dict {
        cache.has_any_font = true;
        let decoder = if let Some((obj_num, _)) = font_val.as_ref() {
            if let Some(cached) = cache.fonts.get(&obj_num) {
                Arc::clone(cached)
            } else {
                let resolved_font = doc.resolve(font_val, quota, ctx)?;
                let f_dict = resolved_font.as_dict().ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::UnmappableFont(
                        String::from_utf8_lossy(font_key).into_owned(),
                    ))
                })?;
                let dec = Arc::new(build_font_decoder(doc, f_dict, quota, ctx)?);
                cache.fonts.insert(obj_num, Arc::clone(&dec));
                dec
            }
        } else {
            let resolved_font = doc.resolve(font_val, quota, ctx)?;
            let f_dict = resolved_font.as_dict().ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::UnmappableFont(
                    String::from_utf8_lossy(font_key).into_owned(),
                ))
            })?;
            Arc::new(build_font_decoder(doc, f_dict, quota, ctx)?)
        };
        out.fonts.insert(font_key.clone(), decoder);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn preflight_xobjects(
    doc: &mut PdfDocument<'_, '_>,
    xobj_obj: &PdfObj,
    xobj_depth: usize,
    xobj_visited: &mut HashSet<u32>,
    cache: &mut PreflightCache,
    out: &mut PageResources,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    let resolved_xobj = doc.resolve(xobj_obj, quota, ctx)?;
    let Some(xobj_dict) = resolved_xobj.as_dict() else {
        return Ok(());
    };
    for (xobj_key, xobj_val) in xobj_dict {
        let ref_id = xobj_val.as_ref().map(|(id, _)| id);
        if let Some(id) = ref_id
            && let Some(cached_form) = cache.forms.get(&id)
        {
            out.forms.insert(xobj_key.clone(), Arc::clone(cached_form));
            continue;
        }

        let resolved_item = doc.resolve(xobj_val, quota, ctx)?;
        let PdfObj::Stream { dict, data_offset } = resolved_item else {
            continue;
        };
        let subtype = match dict_get(&dict, b"Subtype") {
            Some(sub_obj) => doc
                .resolve(sub_obj, quota, ctx)?
                .as_name()
                .map(ToOwned::to_owned),
            None => None,
        };
        match subtype.as_deref() {
            Some(b"Image") => {
                cache.has_any_image = true;
                out.image_xobjects.insert(xobj_key.clone());
            }
            Some(b"Form") => {
                doc.validate_stream_filter(&dict, quota, ctx)?;
                doc.validate_stream_range(&dict, data_offset, quota, ctx)?;
                if xobj_depth >= MAX_XOBJECT_DEPTH {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                        String::from("Form XObject depth exceeded"),
                    )));
                }
                if let Some(id) = ref_id
                    && !xobj_visited.insert(id)
                {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                        String::from("cycle in Form XObject"),
                    )));
                }
                let form_resources = if let Some(nested_res) = dict_get(&dict, b"Resources") {
                    Some(preflight_resources(
                        doc,
                        nested_res,
                        xobj_depth + 1,
                        xobj_visited,
                        cache,
                        quota,
                        ctx,
                    )?)
                } else {
                    None
                };
                if let Some(id) = ref_id {
                    xobj_visited.remove(&id);
                }

                let form = Arc::new(FormXObject {
                    dict,
                    data_offset,
                    resources: form_resources,
                });
                if let Some(id) = ref_id {
                    cache.forms.insert(id, Arc::clone(&form));
                }
                out.forms.insert(xobj_key.clone(), form);
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_embedded_files(
    doc: &mut PdfDocument<'_, '_>,
    catalog_dict: &BTreeMap<Vec<u8>, PdfObj>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Vec<EmbeddedFileSpec>, PdfFail> {
    let Some(names_obj) = dict_get(catalog_dict, b"Names") else {
        return Ok(Vec::new());
    };
    let names = doc.resolve(names_obj, quota, ctx)?;
    let Some(names_dict) = names.as_dict() else {
        return Ok(Vec::new());
    };
    let Some(ef_obj) = dict_get(names_dict, b"EmbeddedFiles") else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    let mut visited = HashSet::new();
    collect_name_tree_files(doc, ef_obj, 0, &mut visited, &mut out, quota, ctx)?;
    Ok(out)
}

fn collect_name_tree_files(
    doc: &mut PdfDocument<'_, '_>,
    node_obj: &PdfObj,
    depth: usize,
    visited: &mut HashSet<u32>,
    out: &mut Vec<EmbeddedFileSpec>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<(), PdfFail> {
    ctx.check_cancelled()?;
    if depth > MAX_NAME_TREE_DEPTH {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("EmbeddedFiles name tree depth exceeded"),
        )));
    }
    if let Some((id, _)) = node_obj.as_ref()
        && !visited.insert(id)
    {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("cycle in EmbeddedFiles name tree"),
        )));
    }
    let resolved = doc.resolve(node_obj, quota, ctx)?;
    let Some(dict) = resolved.as_dict() else {
        return Ok(());
    };

    if let Some(names_arr_obj) = dict_get(dict, b"Names") {
        let resolved_arr = doc.resolve(names_arr_obj, quota, ctx)?;
        if let Some(items) = resolved_arr.as_array() {
            for pair in items.chunks_exact(2) {
                let key_name = doc
                    .resolve(&pair[0], quota, ctx)?
                    .as_bytes()
                    .map(decode_pdf_text_string)
                    .unwrap_or_default();
                let spec_obj = doc.resolve(&pair[1], quota, ctx)?;
                if let Some(spec_dict) = spec_obj.as_dict()
                    && let Some(ef) = parse_filespec(doc, spec_dict, &key_name, quota, ctx)?
                {
                    out.push(ef);
                }
            }
        }
    }

    if let Some(kids_obj) = dict_get(dict, b"Kids") {
        let resolved_kids = doc.resolve(kids_obj, quota, ctx)?;
        if let Some(kids) = resolved_kids.as_array() {
            for kid in kids {
                collect_name_tree_files(doc, kid, depth + 1, visited, out, quota, ctx)?;
            }
        }
    }

    Ok(())
}

fn parse_filespec(
    doc: &mut PdfDocument<'_, '_>,
    spec_dict: &BTreeMap<Vec<u8>, PdfObj>,
    fallback_name: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Option<EmbeddedFileSpec>, PdfFail> {
    let uf_name = match dict_get(spec_dict, b"UF") {
        Some(obj) => doc
            .resolve(obj, quota, ctx)?
            .as_bytes()
            .map(decode_pdf_text_string),
        None => None,
    };
    let f_name = match dict_get(spec_dict, b"F") {
        Some(obj) => doc
            .resolve(obj, quota, ctx)?
            .as_bytes()
            .map(decode_pdf_text_string),
        None => None,
    };
    let filename = uf_name
        .or(f_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if fallback_name.is_empty() {
                String::from("embedded.bin")
            } else {
                fallback_name.to_owned()
            }
        });

    let Some(ef_dict_obj) = dict_get(spec_dict, b"EF") else {
        return Ok(None);
    };
    let ef_resolved = doc.resolve(ef_dict_obj, quota, ctx)?;
    let Some(ef_dict) = ef_resolved.as_dict() else {
        return Ok(None);
    };
    let stream_ref = dict_get(ef_dict, b"UF").or_else(|| dict_get(ef_dict, b"F"));
    let Some(stream_ref) = stream_ref else {
        return Ok(None);
    };

    let stream_obj = doc.resolve(stream_ref, quota, ctx)?;
    let PdfObj::Stream { dict, data_offset } = stream_obj else {
        return Ok(None);
    };

    let filter_specs = doc.validate_stream_filter(&dict, quota, ctx)?;
    if filter_specs.iter().any(|s| s.predictor().is_some()) {
        return Err(PdfFail::Escalate(EscalateReason::UnsupportedFilter(
            String::from("embedded_file_filter"),
        )));
    }
    // Ensure /Length is valid and within source bounds during preflight
    let _ = doc.validate_stream_range(&dict, data_offset, quota, ctx)?;

    Ok(Some(EmbeddedFileSpec {
        filename,
        dict,
        data_offset,
        filter_specs,
    }))
}

//! Streaming `DOCX` (`builtin.docx`) and `PPTX` (`builtin.pptx`) extractors emitting
//! canonical logical UTF-8 text streams and recursive `word/embeddings/*` child streams.

use std::io::BufReader;
use std::sync::Arc;

use ads_sink::{SkipReason, StructuralUnit};
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use super::{classify_quota_xml_error, has_xml_ext};
use crate::archive::{CONTAINER_PROBE_PRIORITY, ContainerQuotaState};
use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::office::{
    ByteCountingReader, CanonicalTextSink, CanonicalTextStreamEmitter, FastScanConfig,
    MAX_PARAGRAPH_BUFFER_BYTES, MAX_XML_DEPTH, OoxmlKind, emit_ooxml_root_flags,
    emit_zip_embeddings, emit_zip_raster_media, find_zip_entry, has_zip_raster_media,
    is_supported_zip_entry, natural_entry_cmp, open_office_zip, probe_ooxml_kind,
    resolve_xml_text_event, select_fast_scan_indices,
};
use crate::source::{ExtractInput, ProbeInfo};
use crate::zip::{ZipArchive, ZipEntryMeta};

const DOCX_EXTENSIONS: &[&str] = &["docx", "docm", "dotx", "dotm"];
const DOCX_MIMES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-word.document.macroenabled.12",
];

const PPTX_EXTENSIONS: &[&str] = &["pptx", "pptm", "potx", "potm"];
const PPTX_MIMES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-powerpoint.presentation.macroenabled.12",
];

/// Pure-Rust streaming `DOCX` extractor (`builtin.docx`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DocxExtractor;

impl DocxExtractor {
    /// Creates a new [`DocxExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for DocxExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.docx", "docx", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_fast_scan(true)
            .with_container(true)
            .with_extensions(DOCX_EXTENSIONS.iter().copied())
            .with_mime_types(DOCX_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        probe_ooxml_kind(info, OoxmlKind::Docx, DOCX_EXTENSIONS, DOCX_MIMES)
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let fast_scan = FastScanConfig::from_read_plan(ctx.read_plan)?;
        let Some(opened) = open_office_zip(input, ctx)? else {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        };
        let archive = &opened.archive;
        let quota = &opened.quota;

        if let Some(doc) = find_zip_entry(archive, "word/document.xml")
            && doc.is_encrypted
        {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }

        let parts = collect_docx_xml_parts(archive);
        let embeddings: Vec<&ZipEntryMeta> = archive
            .entries()
            .iter()
            .filter(|e| !e.is_dir && e.name.starts_with("word/embeddings/"))
            .collect();

        emit_ooxml_root_flags(archive, quota, ctx, emitter)?;
        emitter.mark_committed()?;

        let total_entries = u64::try_from(parts.len() + embeddings.len()).unwrap_or(u64::MAX);
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 0,
            structural: Some((StructuralUnit::Entries, 0, Some(total_entries))),
        })?;

        let mut remaining_budget = fast_scan.map(|fs| fs.total_budget);
        let mut estimated = false;
        let mut done_count = 0u64;

        for part in &parts {
            ctx.check_cancelled()?;
            quota.tripwire.check()?;

            if let Some(0) = remaining_budget {
                estimated = true;
                break;
            }
            let (read_bytes, truncated) = extract_ooxml_text_part(
                archive,
                part,
                quota,
                ctx,
                remaining_budget,
                OoxmlPartDialect::Docx,
                emitter,
            )?;
            if let Some(rem) = remaining_budget.as_mut() {
                *rem = rem.saturating_sub(read_bytes);
            }
            estimated |= truncated;
            done_count = done_count.saturating_add(1);
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: part.compressed_size,
                structural: Some((StructuralUnit::Entries, done_count, Some(total_entries))),
            })?;
            if truncated {
                break;
            }
        }

        if let Some(0) = remaining_budget {
            if !embeddings.is_empty()
                || (ctx.ocr_available && has_zip_raster_media(archive, "word/media/"))
            {
                estimated = true;
            }
        } else if !estimated {
            emit_zip_embeddings(
                archive,
                "word/embeddings/",
                quota,
                ctx,
                emitter,
                Some((StructuralUnit::Entries, done_count, total_entries)),
            )?;
            estimated |= emit_zip_raster_media(archive, "word/media/", quota, ctx, emitter)?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(String::from("UTF-8")),
            detected_format: None,
        })
    }
}

/// Pure-Rust streaming `PPTX` extractor (`builtin.pptx`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PptxExtractor;

impl PptxExtractor {
    /// Creates a new [`PptxExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for PptxExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.pptx", "pptx", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_fast_scan(true)
            .with_container(true)
            .with_extensions(PPTX_EXTENSIONS.iter().copied())
            .with_mime_types(PPTX_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        probe_ooxml_kind(info, OoxmlKind::Pptx, PPTX_EXTENSIONS, PPTX_MIMES)
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let fast_scan = FastScanConfig::from_read_plan(ctx.read_plan)?;
        let Some(opened) = open_office_zip(input, ctx)? else {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        };
        let archive = &opened.archive;
        let quota = &opened.quota;

        if let Some(pres) = find_zip_entry(archive, "ppt/presentation.xml")
            && pres.is_encrypted
        {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }

        let parts = collect_pptx_xml_parts(archive);
        let (selected_indices, mut estimated) = if let Some(fs) = fast_scan {
            select_fast_scan_indices(parts.len(), fs.num_windows, fs.seed)
        } else {
            ((0..parts.len()).collect(), false)
        };

        emit_ooxml_root_flags(archive, quota, ctx, emitter)?;
        emitter.mark_committed()?;

        let selected_count = u64::try_from(selected_indices.len()).unwrap_or(u64::MAX);
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 0,
            structural: Some((StructuralUnit::Pages, 0, Some(selected_count))),
        })?;

        let mut remaining_budget = fast_scan.map(|fs| fs.total_budget);
        let mut done_count = 0u64;

        for idx in selected_indices {
            ctx.check_cancelled()?;
            quota.tripwire.check()?;

            let part = parts[idx];
            if let Some(0) = remaining_budget {
                estimated = true;
                break;
            }
            let (read_bytes, truncated) = extract_ooxml_text_part(
                archive,
                part,
                quota,
                ctx,
                remaining_budget,
                OoxmlPartDialect::Pptx,
                emitter,
            )?;
            if let Some(rem) = remaining_budget.as_mut() {
                *rem = rem.saturating_sub(read_bytes);
            }
            estimated |= truncated;
            done_count = done_count.saturating_add(1);
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: part.compressed_size,
                structural: Some((StructuralUnit::Pages, done_count, Some(selected_count))),
            })?;
            if truncated {
                break;
            }
        }

        if !estimated {
            emit_zip_embeddings(archive, "ppt/embeddings/", quota, ctx, emitter, None)?;
        }
        if let Some(0) = remaining_budget {
            if ctx.ocr_available && has_zip_raster_media(archive, "ppt/media/") {
                estimated = true;
            }
        } else if !estimated {
            estimated |= emit_zip_raster_media(archive, "ppt/media/", quota, ctx, emitter)?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(String::from("UTF-8")),
            detected_format: None,
        })
    }
}

pub(crate) fn collect_docx_xml_parts(archive: &ZipArchive) -> Vec<&ZipEntryMeta> {
    let mut main_doc = Vec::new();
    let mut headers = Vec::new();
    let mut footers = Vec::new();
    let mut notes = Vec::new();

    for entry in archive.entries() {
        if !is_supported_zip_entry(entry) {
            continue;
        }
        let name = entry.name.as_str();
        if name.eq_ignore_ascii_case("word/document.xml") {
            main_doc.push(entry);
        } else if name.starts_with("word/header") && has_xml_ext(name) {
            headers.push(entry);
        } else if name.starts_with("word/footer") && has_xml_ext(name) {
            footers.push(entry);
        } else if matches!(
            name,
            "word/comments.xml" | "word/footnotes.xml" | "word/endnotes.xml"
        ) {
            notes.push(entry);
        }
    }

    headers.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));
    footers.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));
    notes.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));

    let mut out = Vec::with_capacity(main_doc.len() + headers.len() + footers.len() + notes.len());
    out.extend(main_doc);
    out.extend(headers);
    out.extend(footers);
    out.extend(notes);
    out
}

pub(crate) fn collect_pptx_xml_parts(archive: &ZipArchive) -> Vec<&ZipEntryMeta> {
    let mut slides = Vec::new();
    let mut notes = Vec::new();
    for entry in archive.entries() {
        if !is_supported_zip_entry(entry) {
            continue;
        }
        let name = entry.name.as_str();
        if name.starts_with("ppt/slides/slide") && has_xml_ext(name) {
            slides.push(entry);
        } else if name.starts_with("ppt/notesSlides/notesSlide") && has_xml_ext(name) {
            notes.push(entry);
        }
    }
    slides.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));
    notes.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));
    slides.extend(notes);
    slides
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OoxmlPartDialect {
    Docx,
    Pptx,
}

#[derive(Debug, Default)]
struct AltContentState {
    in_choice: bool,
    choice_had_text: bool,
    skipped_branches: usize,
}

#[derive(Debug, Default)]
struct DelFrame {
    buf: String,
    in_del_text_depth: usize,
    streamed_seg_id: Option<u64>,
}

#[derive(Debug, Default)]
struct PendingDeletions {
    items: Vec<String>,
    bytes: usize,
}

impl PendingDeletions {
    fn push_or_flush<S: CanonicalTextSink + ?Sized>(
        &mut self,
        text: String,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        if self.bytes.saturating_add(text.len()) > MAX_PARAGRAPH_BUFFER_BYTES {
            self.flush_to(stream)?;
        }
        if text.len() > MAX_PARAGRAPH_BUFFER_BYTES {
            stream.emit_standalone_segment(&text)?;
        } else {
            self.bytes = self.bytes.saturating_add(text.len());
            self.items.push(text);
        }
        Ok(())
    }

    fn flush_to<S: CanonicalTextSink + ?Sized>(
        &mut self,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        for del_text in self.items.drain(..) {
            stream.emit_standalone_segment(&del_text)?;
        }
        self.bytes = 0;
        Ok(())
    }
}

fn is_paragraph_tag(prefix: Option<&[u8]>, local: &[u8], dialect: OoxmlPartDialect) -> bool {
    if local != b"p" {
        return false;
    }
    match dialect {
        OoxmlPartDialect::Docx => matches!(prefix, Some(b"w" | b"a") | None),
        OoxmlPartDialect::Pptx => matches!(prefix, Some(b"a") | None),
    }
}

fn is_text_run_tag(prefix: Option<&[u8]>, local: &[u8], dialect: OoxmlPartDialect) -> bool {
    if local != b"t" {
        return false;
    }
    match dialect {
        OoxmlPartDialect::Docx => matches!(prefix, Some(b"w" | b"a" | b"m") | None),
        OoxmlPartDialect::Pptx => matches!(prefix, Some(b"a") | None),
    }
}

fn is_deletion_container_tag(
    prefix: Option<&[u8]>,
    local: &[u8],
    dialect: OoxmlPartDialect,
) -> bool {
    dialect == OoxmlPartDialect::Docx && local == b"del" && matches!(prefix, Some(b"w") | None)
}

fn is_deleted_text_tag(prefix: Option<&[u8]>, local: &[u8], dialect: OoxmlPartDialect) -> bool {
    dialect == OoxmlPartDialect::Docx && local == b"delText" && matches!(prefix, Some(b"w") | None)
}

fn is_property_container_tag(local: &[u8]) -> bool {
    matches!(
        local,
        b"pPr" | b"rPr" | b"tabs" | b"tblPr" | b"trPr" | b"tcPr" | b"sectPr" | b"tblGrid"
    )
}

fn extract_ooxml_text_part(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    byte_cap: Option<u64>,
    dialect: OoxmlPartDialect,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(u64, bool), ExtractError> {
    extract_ooxml_text_part_to_sink(archive, entry, quota, ctx, byte_cap, dialect, emitter)
}

pub(crate) fn extract_ooxml_text_part_to_sink<S: CanonicalTextSink + ?Sized>(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    byte_cap: Option<u64>,
    dialect: OoxmlPartDialect,
    sink: &mut S,
) -> Result<(u64, bool), ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let counting = ByteCountingReader::new(quota_reader, byte_cap);
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, counting));
    xml.config_mut().check_end_names = true;

    let mut stream_emitter = CanonicalTextStreamEmitter::new(entry.name.clone(), sink);
    let mut buf = Vec::with_capacity(4096);
    let mut state = OoxmlTextState::new(dialect);
    let mut truncated = false;

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => {
                if xml.get_ref().get_ref().hit_cap() {
                    truncated = true;
                }
                break;
            }
            Ok(ev) => {
                let pos = xml.buffer_position();
                if state.handle_event(&ev, xml.decoder(), pos, byte_cap, &mut stream_emitter)? {
                    truncated = true;
                    break;
                }
            }
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                let counting_ref = xml.get_ref().get_ref();
                if byte_cap.is_some() && counting_ref.hit_cap() {
                    truncated = true;
                    break;
                }
                return Err(classify_quota_xml_error(err, counting_ref.inner_ref(), ctx));
            }
        }
    }

    state.finish(&mut stream_emitter)?;
    let bytes_read = xml.buffer_position();
    Ok((bytes_read, truncated))
}

pub(crate) struct OoxmlTextState {
    dialect: OoxmlPartDialect,
    xml_depth: usize,
    in_text_depth: usize,
    prop_depth: usize,
    alt_stack: Vec<AltContentState>,
    fallback_skip_depth: usize,
    del_stack: Vec<DelFrame>,
    para_deletions: Vec<PendingDeletions>,
}

impl OoxmlTextState {
    pub(crate) const fn new(dialect: OoxmlPartDialect) -> Self {
        Self {
            dialect,
            xml_depth: 0,
            in_text_depth: 0,
            prop_depth: 0,
            alt_stack: Vec::new(),
            fallback_skip_depth: 0,
            del_stack: Vec::new(),
            para_deletions: Vec::new(),
        }
    }

    pub(crate) fn handle_event<S: CanonicalTextSink + ?Sized>(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<bool, ExtractError> {
        match event {
            Event::Start(start) => self.on_start(start, pos, byte_cap, stream),
            Event::Empty(empty) => {
                if self.fallback_skip_depth == 0 && self.prop_depth == 0 {
                    let local = empty.local_name();
                    if let Some(del) = self.del_stack.last_mut() {
                        if local.as_ref() == b"tab" {
                            Self::push_del_char(del, '\t', stream)?;
                        } else if matches!(local.as_ref(), b"br" | b"cr") {
                            Self::push_del_char(del, '\n', stream)?;
                        }
                    } else if stream.in_paragraph() {
                        if local.as_ref() == b"tab" {
                            stream.push_char('\t')?;
                        } else if matches!(local.as_ref(), b"br" | b"cr") {
                            stream.push_char('\n')?;
                        }
                    }
                }
                Ok(false)
            }
            Event::End(end) => {
                self.on_end(end, stream)?;
                Ok(false)
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                if self.fallback_skip_depth == 0 && self.prop_depth == 0 {
                    if let Some(del) = self.del_stack.last_mut() {
                        if del.in_del_text_depth > 0
                            && let Some(piece) = resolve_xml_text_event(ev, decoder)?
                        {
                            if !piece.is_empty() {
                                for frame in &mut self.alt_stack {
                                    if frame.in_choice {
                                        frame.choice_had_text = true;
                                    }
                                }
                            }
                            Self::push_del_str(del, &piece, stream)?;
                        }
                    } else if self.in_text_depth > 0
                        && stream.in_paragraph()
                        && let Some(piece) = resolve_xml_text_event(ev, decoder)?
                    {
                        if !piece.is_empty() {
                            for frame in &mut self.alt_stack {
                                if frame.in_choice {
                                    frame.choice_had_text = true;
                                }
                            }
                        }
                        stream.push_str(&piece)?;
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn flush_giant_del<S: CanonicalTextSink + ?Sized>(
        del: &mut DelFrame,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        if del.buf.len() >= MAX_PARAGRAPH_BUFFER_BYTES {
            let seg_id = *del
                .streamed_seg_id
                .get_or_insert_with(|| stream.alloc_segment_id());
            let chunk = std::mem::take(&mut del.buf);
            stream.emit_segment_piece(seg_id, &chunk)?;
        }
        Ok(())
    }

    fn push_del_char<S: CanonicalTextSink + ?Sized>(
        del: &mut DelFrame,
        ch: char,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        del.buf.push(ch);
        Self::flush_giant_del(del, stream)
    }

    fn push_del_str<S: CanonicalTextSink + ?Sized>(
        del: &mut DelFrame,
        piece: &str,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        if piece.is_empty() {
            return Ok(());
        }
        del.buf.push_str(piece);
        Self::flush_giant_del(del, stream)
    }

    fn finalize_del_frame<S: CanonicalTextSink + ?Sized>(
        &mut self,
        del: DelFrame,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        if let Some(seg_id) = del.streamed_seg_id {
            if !del.buf.is_empty() {
                stream.emit_segment_piece(seg_id, &del.buf)?;
            }
            return Ok(());
        }
        if del.buf.is_empty() {
            return Ok(());
        }
        if let Some(parent) = self.del_stack.last_mut() {
            if !parent.buf.is_empty() || parent.streamed_seg_id.is_some() {
                Self::push_del_char(parent, '\n', stream)?;
            }
            Self::push_del_str(parent, &del.buf, stream)?;
        } else if let Some(pending) = self.para_deletions.last_mut() {
            pending.push_or_flush(del.buf, stream)?;
        } else {
            stream.emit_standalone_segment(&del.buf)?;
        }
        Ok(())
    }

    pub(crate) fn finish<S: CanonicalTextSink + ?Sized>(
        &mut self,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        while let Some(del) = self.del_stack.pop() {
            self.finalize_del_frame(del, stream)?;
        }
        while stream.in_paragraph() {
            stream.pop_paragraph()?;
            if let Some(mut deletions) = self.para_deletions.pop() {
                deletions.flush_to(stream)?;
            }
        }
        for mut deletions in self.para_deletions.drain(..) {
            deletions.flush_to(stream)?;
        }
        stream.finish()
    }

    fn on_start<S: CanonicalTextSink + ?Sized>(
        &mut self,
        start: &BytesStart<'_>,
        pos: u64,
        byte_cap: Option<u64>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<bool, ExtractError> {
        self.xml_depth += 1;
        if self.xml_depth > MAX_XML_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "OOXML part XML nesting depth exceeds limit",
            )));
        }
        let name = start.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if local.as_ref() == b"AlternateContent" {
            self.alt_stack.push(AltContentState::default());
            return Ok(false);
        }
        if local.as_ref() == b"Choice"
            && let Some(top) = self.alt_stack.last_mut()
        {
            top.in_choice = true;
            if top.choice_had_text {
                self.fallback_skip_depth += 1;
                top.skipped_branches += 1;
            }
            return Ok(false);
        }
        if local.as_ref() == b"Fallback"
            && let Some(top) = self.alt_stack.last_mut()
        {
            if top.choice_had_text {
                self.fallback_skip_depth += 1;
                top.skipped_branches += 1;
            }
            return Ok(false);
        }
        if self.fallback_skip_depth > 0 {
            return Ok(false);
        }

        if is_property_container_tag(local.as_ref()) {
            self.prop_depth += 1;
            return Ok(false);
        }
        if self.prop_depth > 0 {
            return Ok(false);
        }

        if is_deletion_container_tag(prefix_bytes, local.as_ref(), self.dialect) {
            self.del_stack.push(DelFrame::default());
            return Ok(false);
        }

        if let Some(del) = self.del_stack.last_mut() {
            if is_deleted_text_tag(prefix_bytes, local.as_ref(), self.dialect)
                || is_text_run_tag(prefix_bytes, local.as_ref(), self.dialect)
            {
                del.in_del_text_depth += 1;
            } else if is_paragraph_tag(prefix_bytes, local.as_ref(), self.dialect) {
                if !del.buf.is_empty() || del.streamed_seg_id.is_some() {
                    Self::push_del_char(del, '\n', stream)?;
                }
            } else if local.as_ref() == b"tab" {
                Self::push_del_char(del, '\t', stream)?;
            } else if matches!(local.as_ref(), b"br" | b"cr") {
                Self::push_del_char(del, '\n', stream)?;
            }
            return Ok(false);
        }

        if is_paragraph_tag(prefix_bytes, local.as_ref(), self.dialect) {
            if byte_cap.is_some_and(|cap| !stream.in_paragraph() && pos >= cap) {
                return Ok(true);
            }
            stream.push_paragraph();
            self.para_deletions.push(PendingDeletions::default());
        } else if is_text_run_tag(prefix_bytes, local.as_ref(), self.dialect)
            && stream.in_paragraph()
        {
            self.in_text_depth += 1;
        } else if local.as_ref() == b"tab" && stream.in_paragraph() {
            stream.push_char('\t')?;
        } else if matches!(local.as_ref(), b"br" | b"cr") && stream.in_paragraph() {
            stream.push_char('\n')?;
        }
        Ok(false)
    }

    fn on_end<S: CanonicalTextSink + ?Sized>(
        &mut self,
        end: &quick_xml::events::BytesEnd<'_>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        self.xml_depth = self.xml_depth.saturating_sub(1);
        let name = end.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if local.as_ref() == b"AlternateContent" {
            self.alt_stack.pop();
            return Ok(());
        }
        if local.as_ref() == b"Choice"
            && let Some(top) = self.alt_stack.last_mut()
        {
            top.in_choice = false;
            if top.skipped_branches > 0 {
                top.skipped_branches -= 1;
                self.fallback_skip_depth = self.fallback_skip_depth.saturating_sub(1);
            }
            return Ok(());
        }
        if local.as_ref() == b"Fallback"
            && let Some(top) = self.alt_stack.last_mut()
        {
            if top.skipped_branches > 0 {
                top.skipped_branches -= 1;
                self.fallback_skip_depth = self.fallback_skip_depth.saturating_sub(1);
            }
            return Ok(());
        }
        if self.fallback_skip_depth > 0 {
            return Ok(());
        }

        if is_property_container_tag(local.as_ref()) {
            self.prop_depth = self.prop_depth.saturating_sub(1);
            return Ok(());
        }
        if self.prop_depth > 0 {
            return Ok(());
        }

        if is_deletion_container_tag(prefix_bytes, local.as_ref(), self.dialect) {
            if let Some(del) = self.del_stack.pop() {
                self.finalize_del_frame(del, stream)?;
            }
            return Ok(());
        }

        if let Some(del) = self.del_stack.last_mut() {
            if is_deleted_text_tag(prefix_bytes, local.as_ref(), self.dialect)
                || is_text_run_tag(prefix_bytes, local.as_ref(), self.dialect)
            {
                del.in_del_text_depth = del.in_del_text_depth.saturating_sub(1);
            }
            return Ok(());
        }

        if is_text_run_tag(prefix_bytes, local.as_ref(), self.dialect) {
            self.in_text_depth = self.in_text_depth.saturating_sub(1);
        } else if is_paragraph_tag(prefix_bytes, local.as_ref(), self.dialect) {
            stream.pop_paragraph()?;
            if let Some(mut deletions) = self.para_deletions.pop() {
                deletions.flush_to(stream)?;
            }
        }
        Ok(())
    }
}

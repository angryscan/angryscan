//! Zero-DOM streaming pull `XML` extractor (`quick-xml`) with XXE/entity-bomb immunity.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{BufReader, Cursor, Read};
use std::rc::Rc;
use std::sync::Arc;

use ads_types::LocatorSegment;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, fast_scan_byte_cap};
use crate::structured::{
    InputReadAdapter, JsonPathBuilder, MAX_INLINE_SCALAR_BYTES, ProgressTracker,
    TranscodingStreamRead, TranscodingStreamShared, decode_probe_text, ext_matches,
    flush_record_batch, is_non_structured_text_and_code_ext, mime_matches, probe_has_more,
    push_record_field, read_initial_head_and_encoding,
};
use crate::text::{DetectedSample, TextEncoding, detect_text_encoding};

const XML_EXTENSIONS: &[&str] = &["xml", "xsd", "wsdl", "svg"];
const XML_MIMES: &[&str] = &[
    "application/xml",
    "text/xml",
    "image/svg+xml",
    "application/wsdl+xml",
];
const OTHER_NON_XML_EXTENSIONS: &[&str] = &[
    "html", "htm", "xhtml", "json", "jsonl", "ndjson", "yaml", "yml",
];
const NON_XML_MIMES: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "text/markdown",
    "application/json",
    "application/yaml",
    "text/yaml",
    "text/csv",
];

const MAX_XML_DEPTH: usize = 256;
const MAX_CHILD_TAG_COUNTERS: usize = 1024;
const MAX_TOTAL_BUFFERED_BATCH_BYTES: usize = 256 * 1024;

/// Pure-Rust zero-DOM streaming pull `XML` extractor (`builtin.xml`).
#[derive(Debug, Default, Clone, Copy)]
pub struct XmlExtractor;

impl XmlExtractor {
    /// Creates a new [`XmlExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for XmlExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.xml", "xml", ExtractorTier::BuiltinStandard)
            .with_priority(20)
            .with_fast_scan(true)
            .with_structured_records(true)
            .with_extensions(XML_EXTENSIONS.iter().copied())
            .with_mime_types(XML_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if is_container_or_pdf_magic(info.head) {
            return ProbeMatch::None;
        }

        let ext = info.effective_extension();
        if is_non_structured_text_and_code_ext(ext)
            || ext_matches(ext, OTHER_NON_XML_EXTENSIONS)
            || mime_matches(info.mime_hint, NON_XML_MIMES)
        {
            return ProbeMatch::None;
        }

        let ext_is_xml = ext_matches(ext, XML_EXTENSIONS);
        let mime_is_xml = mime_matches(info.mime_hint, XML_MIMES);

        let has_more = probe_has_more(info.head.len(), info.total_len);
        let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(info.head, has_more)
        else {
            return ProbeMatch::None;
        };

        let body = &info.head[bom_len..];
        let decoded_cow = decode_probe_text(body, encoding, has_more);

        if let Some(text) = decoded_cow.as_deref()
            && let Some(is_html) = classify_markup_magic(text, has_more)
        {
            if is_html {
                return ProbeMatch::None;
            }
            return ProbeMatch::Magic;
        }

        if ext_is_xml || mime_is_xml {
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

        let byte_cap = fast_scan_byte_cap(ctx.read_plan)?;
        let allow_truncated = byte_cap.is_some();

        let (initial_head, encoding, bom_len) = read_initial_head_and_encoding(input, ctx)?;
        emitter.mark_committed()?;

        if initial_head.is_empty() {
            return Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(encoding.name().to_owned()),
                detected_format: None,
            });
        }

        if is_ascii_compatible_xml_encoding(encoding) {
            let mut chained = Cursor::new(initial_head).chain(input);
            let adapter = InputReadAdapter::new(&mut chained, ctx, byte_cap, false);
            drive_xml_reader(adapter, ctx, emitter, allow_truncated, true, None)
        } else {
            let shared = TranscodingStreamShared::new(bom_len);
            let stream = TranscodingStreamRead::new(
                input,
                ctx,
                encoding,
                initial_head,
                bom_len,
                byte_cap,
                Rc::clone(&shared),
            );
            drive_xml_reader(
                stream,
                ctx,
                emitter,
                allow_truncated,
                false,
                Some(encoding.name()),
            )
        }
    }
}

pub(crate) fn is_ascii_compatible_xml_encoding(encoding: TextEncoding) -> bool {
    !matches!(encoding, TextEncoding::Utf16Le | TextEncoding::Utf16Be)
        && !matches!(
            encoding,
            TextEncoding::Other(enc) if enc == encoding_rs::ISO_2022_JP
        )
}

#[inline]
pub(crate) fn is_xml_prose_leaf_name(local_name: &str) -> bool {
    local_name.eq_ignore_ascii_case("paragraph")
        || local_name.eq_ignore_ascii_case("para")
        || local_name.eq_ignore_ascii_case("p")
}

trait XmlInnerStream: Read {
    fn take_stream_error(&mut self, ctx: &ExtractContext<'_>) -> Option<ExtractError>;
    fn hit_byte_cap(&self) -> bool;
    fn bytes_read_override(&self) -> Option<u64>;
}

impl<R: Read> XmlInnerStream for InputReadAdapter<'_, '_, '_, R> {
    fn take_stream_error(&mut self, ctx: &ExtractContext<'_>) -> Option<ExtractError> {
        if self.was_cancelled() || ctx.is_cancelled() {
            return Some(ExtractError::Cancelled);
        }
        self.take_io_error()
    }

    fn hit_byte_cap(&self) -> bool {
        self.hit_byte_cap()
    }

    fn bytes_read_override(&self) -> Option<u64> {
        None
    }
}

impl XmlInnerStream for TranscodingStreamRead<'_, '_, '_, '_> {
    fn take_stream_error(&mut self, ctx: &ExtractContext<'_>) -> Option<ExtractError> {
        if let Some(err) = self.take_error() {
            return Some(err);
        }
        if ctx.is_cancelled() {
            return Some(ExtractError::Cancelled);
        }
        None
    }

    fn hit_byte_cap(&self) -> bool {
        self.hit_byte_cap()
    }

    fn bytes_read_override(&self) -> Option<u64> {
        Some(self.bytes_read())
    }
}

fn drive_xml_reader<R: XmlInnerStream>(
    stream: R,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    allow_truncated: bool,
    emit_file_ranges: bool,
    forced_encoding_name: Option<&'static str>,
) -> Result<ExtractOutcome, ExtractError> {
    let buf_reader = BufReader::with_capacity(64 * 1024, stream);
    let mut xml_reader = Reader::from_reader(buf_reader);
    xml_reader.config_mut().check_end_names = true;

    let mut buf = Vec::with_capacity(4096);
    let mut state = XmlVisitState::new(emitter, emit_file_ranges);
    let mut progress = ProgressTracker::new();

    loop {
        ctx.check_cancelled()?;
        buf.clear();

        let event_start_pos = xml_reader.buffer_position();
        let ev_res = xml_reader.read_event_into(&mut buf);
        let event_end_pos = xml_reader.buffer_position();

        let progress_pos = xml_reader
            .get_ref()
            .get_ref()
            .bytes_read_override()
            .unwrap_or(event_end_pos);
        progress.maybe_emit(progress_pos, None, state.emitter)?;

        match ev_res {
            Ok(Event::Eof) => break,
            Ok(ev) => {
                let raw_decoder = emit_file_ranges.then(|| xml_reader.decoder());
                state.handle_event(ev, raw_decoder, event_start_pos, event_end_pos)?;
            }
            Err(err) => {
                let inner = xml_reader.get_mut().get_mut();
                if let Some(stream_err) = inner.take_stream_error(ctx) {
                    return Err(stream_err);
                }
                if allow_truncated && inner.hit_byte_cap() {
                    break;
                }
                return Err(map_xml_error(err));
            }
        }
    }

    state.flush_all()?;
    let final_pos = xml_reader
        .get_ref()
        .get_ref()
        .bytes_read_override()
        .unwrap_or_else(|| xml_reader.buffer_position());
    let estimated = allow_truncated && xml_reader.get_ref().get_ref().hit_byte_cap();
    let encoding_name = forced_encoding_name.map_or_else(
        || xml_reader.decoder().encoding().name().to_owned(),
        str::to_owned,
    );
    progress.flush(final_pos, None, state.emitter)?;

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(encoding_name),
        detected_format: None,
    })
}

fn is_container_or_pdf_magic(head: &[u8]) -> bool {
    head.starts_with(b"%PDF-")
        || head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
}

/// Returns `Some(true)` if head is HTML markup, `Some(false)` if XML markup, or `None` if neither.
fn classify_markup_magic(text: &str, has_more: bool) -> Option<bool> {
    let mut rest = text.trim_start();
    while let Some(after_comment_open) = rest.strip_prefix("<!--") {
        let end_idx = after_comment_open.find("-->")?;
        rest = after_comment_open[end_idx + 3..].trim_start();
    }

    if !rest.starts_with('<') {
        return None;
    }

    if starts_with_ci_tag(rest, "<!doctype html")
        || starts_with_ci_tag(rest, "<html")
        || starts_with_ci_tag(rest, "<head")
        || starts_with_ci_tag(rest, "<body")
        || starts_with_ci_tag(rest, "<table")
    {
        return Some(true);
    }

    if starts_with_ci_tag(rest, "<?xml") {
        if let Some(pi_end) = rest.find("?>") {
            let after_pi = rest[pi_end + 2..].trim_start();
            if starts_with_ci_tag(after_pi, "<!doctype html")
                || starts_with_ci_tag(after_pi, "<html")
            {
                return Some(true);
            }
        }
        return Some(false);
    }

    let after_lt = &rest[1..];
    let mut name_len = 0usize;
    for (idx, ch) in after_lt.char_indices() {
        if idx == 0 {
            if !(ch.is_ascii_alphabetic() || ch == '_' || ch == ':') {
                return None;
            }
            name_len = ch.len_utf8();
        } else if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
            name_len = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if name_len == 0 {
        return None;
    }
    let after_name = &after_lt[name_len..];
    let next_ch = after_name.chars().next();
    if !matches!(next_ch, Some('>' | '/' | ' ' | '\t' | '\r' | '\n')) {
        return None;
    }
    let tag_lower = after_lt[..name_len].to_ascii_lowercase();
    if matches!(
        tag_lower.as_str(),
        "html" | "head" | "body" | "table" | "div" | "span" | "p" | "script" | "style" | "form"
    ) {
        return None;
    }

    if after_name.contains('>') || has_more {
        Some(false)
    } else {
        None
    }
}

fn starts_with_ci_tag(haystack: &str, prefix_lower: &str) -> bool {
    let plen = prefix_lower.len();
    if haystack.len() < plen {
        return false;
    }
    if !haystack.as_bytes()[..plen].eq_ignore_ascii_case(prefix_lower.as_bytes()) {
        return false;
    }
    match haystack.as_bytes().get(plen) {
        None => true,
        Some(&b) => b.is_ascii_whitespace() || matches!(b, b'>' | b'/' | b'?'),
    }
}

fn map_xml_error(err: quick_xml::Error) -> ExtractError {
    match err {
        quick_xml::Error::Io(io_err) => {
            if let Ok(inner) = Arc::try_unwrap(io_err) {
                ExtractError::from(inner)
            } else {
                ExtractError::Io(String::from("XML I/O error"))
            }
        }
        other => ExtractError::Corrupt(other.to_string()),
    }
}

struct XmlFrame {
    local_name: String,
    start_offset: u64,
    has_child_elements: bool,
    pushed_index: bool,
    text_buf: String,
    text_start_offset: Option<u64>,
    text_streamed_giant: bool,
    fields: Vec<OwnedRecordField>,
    batch_bytes: usize,
    child_counts: HashMap<String, u64>,
}

struct XmlVisitState<'a, 'b> {
    emitter: &'a mut AttemptEmitter<'b>,
    stack: Vec<XmlFrame>,
    path: JsonPathBuilder,
    total_buffered_bytes: usize,
    emit_file_ranges: bool,
}

impl<'a, 'b> XmlVisitState<'a, 'b> {
    fn new(emitter: &'a mut AttemptEmitter<'b>, emit_file_ranges: bool) -> Self {
        Self {
            emitter,
            stack: Vec::with_capacity(16),
            path: JsonPathBuilder::new(),
            total_buffered_bytes: 0,
            emit_file_ranges,
        }
    }

    fn build_locators(&self, path: String, start: u64, end: u64) -> Vec<LocatorSegment> {
        if self.emit_file_ranges {
            vec![
                LocatorSegment::JsonPath { path },
                LocatorSegment::FileByteRange {
                    start,
                    end: end.max(start),
                },
            ]
        } else {
            vec![LocatorSegment::JsonPath { path }]
        }
    }

    fn handle_event(
        &mut self,
        event: Event<'_>,
        decoder: Option<quick_xml::encoding::Decoder>,
        start_pos: u64,
        end_pos: u64,
    ) -> Result<(), ExtractError> {
        match event {
            Event::Start(start) => self.on_start(&start, decoder, start_pos, end_pos),
            Event::Empty(empty) => self.on_empty(&empty, decoder, start_pos, end_pos),
            Event::End(_) => self.on_end(end_pos),
            Event::Text(text) => {
                let text_str = decode_xml_bytes(text.as_ref(), decoder)?;
                self.append_text(&text_str, start_pos, end_pos)
            }
            Event::CData(cdata) => {
                let cdata_str = decode_xml_bytes(cdata.as_ref(), decoder)?;
                self.append_text(&cdata_str, start_pos, end_pos)
            }
            Event::GeneralRef(gref) => {
                // Strict non-recursive entity handling: only numeric char refs and the 5 XML
                // predefined entities are expanded, neutralizing XXE and billion-laughs bombs.
                let piece: Cow<'_, str> = if gref.is_char_ref() {
                    let ch = gref
                        .resolve_char_ref()
                        .map_err(map_xml_error)?
                        .unwrap_or('\u{FFFD}');
                    Cow::Owned(ch.to_string())
                } else {
                    let entity_name = decode_xml_bytes(gref.as_ref(), decoder)?;
                    if let Some(predef) = resolve_predefined_entity(&entity_name) {
                        Cow::Borrowed(predef)
                    } else {
                        Cow::Owned(format!("&{entity_name};"))
                    }
                };
                self.append_text(&piece, start_pos, end_pos)
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) | Event::Eof => {
                Ok(())
            }
        }
    }

    fn on_start(
        &mut self,
        start: &BytesStart<'_>,
        decoder: Option<quick_xml::encoding::Decoder>,
        start_pos: u64,
        end_pos: u64,
    ) -> Result<(), ExtractError> {
        if self.stack.len() >= MAX_XML_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "XML nesting depth exceeds maximum limit",
            )));
        }
        let local_name = decode_local_name(start.local_name().as_ref(), decoder)?;

        let pushed_index = if let Some(parent) = self.stack.last_mut() {
            if self.total_buffered_bytes >= MAX_TOTAL_BUFFERED_BATCH_BYTES {
                flush_record_batch(
                    &mut parent.fields,
                    &mut parent.batch_bytes,
                    &mut self.total_buffered_bytes,
                    self.emitter,
                )?;
            }
            parent.has_child_elements = true;
            let idx = next_child_index(&mut parent.child_counts, &local_name);
            self.path.push_member(&local_name);
            self.path.push_index(idx);
            true
        } else {
            self.path.push_member(&local_name);
            false
        };

        let mut fields = Vec::new();
        let mut batch_bytes = 0usize;
        collect_attributes(
            start,
            decoder,
            &self.path,
            self.emit_file_ranges.then_some((start_pos, end_pos)),
            &mut fields,
            &mut batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )?;

        self.stack.push(XmlFrame {
            local_name,
            start_offset: start_pos,
            has_child_elements: false,
            pushed_index,
            text_buf: String::new(),
            text_start_offset: None,
            text_streamed_giant: false,
            fields,
            batch_bytes,
            child_counts: HashMap::new(),
        });
        Ok(())
    }

    fn on_empty(
        &mut self,
        empty: &BytesStart<'_>,
        decoder: Option<quick_xml::encoding::Decoder>,
        start_pos: u64,
        end_pos: u64,
    ) -> Result<(), ExtractError> {
        let local_name = decode_local_name(empty.local_name().as_ref(), decoder)?;
        let pushed_index = if let Some(parent) = self.stack.last_mut() {
            parent.has_child_elements = true;
            let idx = next_child_index(&mut parent.child_counts, &local_name);
            self.path.push_member(&local_name);
            self.path.push_index(idx);
            true
        } else {
            self.path.push_member(&local_name);
            false
        };

        let mut fields = Vec::new();
        let mut batch_bytes = 0usize;
        collect_attributes(
            empty,
            decoder,
            &self.path,
            self.emit_file_ranges.then_some((start_pos, end_pos)),
            &mut fields,
            &mut batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )?;
        flush_record_batch(
            &mut fields,
            &mut batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )?;

        if pushed_index {
            self.path.pop();
        }
        self.path.pop();
        Ok(())
    }

    fn on_end(&mut self, end_pos: u64) -> Result<(), ExtractError> {
        let Some(mut frame) = self.stack.pop() else {
            return Ok(());
        };

        let elem_path = self.path.current();
        if frame.pushed_index {
            self.path.pop();
        }
        self.path.pop();

        let trimmed = frame.text_buf.trim();
        let has_text = !trimmed.is_empty();

        if !frame.has_child_elements && frame.fields.is_empty() && !frame.text_streamed_giant {
            if has_text {
                if is_xml_prose_leaf_name(&frame.local_name) {
                    if let Some(parent) = self.stack.last_mut() {
                        flush_record_batch(
                            &mut parent.fields,
                            &mut parent.batch_bytes,
                            &mut self.total_buffered_bytes,
                            self.emitter,
                        )?;
                    }
                    let loc = self.build_locators(elem_path, frame.start_offset, end_pos);
                    self.emitter.emit(ExtractEvent::TextChunk {
                        text: Cow::Borrowed(trimmed),
                        locator_segments: loc,
                        base_offset: None,
                        encoding: Some(String::from("UTF-8")),
                        offset_map: None,
                    })?;
                    return Ok(());
                }
                let loc = self.build_locators(
                    self.path.format_with_member(&frame.local_name),
                    frame.start_offset,
                    end_pos,
                );
                let val = trimmed.to_owned();
                if let Some(parent) = self.stack.last_mut() {
                    push_record_field(
                        &mut parent.fields,
                        &mut parent.batch_bytes,
                        &mut self.total_buffered_bytes,
                        frame.local_name,
                        val,
                        loc,
                        self.emitter,
                    )?;
                } else {
                    push_record_field(
                        &mut frame.fields,
                        &mut frame.batch_bytes,
                        &mut self.total_buffered_bytes,
                        frame.local_name,
                        val,
                        loc,
                        self.emitter,
                    )?;
                    flush_record_batch(
                        &mut frame.fields,
                        &mut frame.batch_bytes,
                        &mut self.total_buffered_bytes,
                        self.emitter,
                    )?;
                }
            }
            return Ok(());
        }

        if has_text {
            let loc = self.build_locators(elem_path, frame.start_offset, end_pos);
            push_record_field(
                &mut frame.fields,
                &mut frame.batch_bytes,
                &mut self.total_buffered_bytes,
                frame.local_name,
                trimmed.to_owned(),
                loc,
                self.emitter,
            )?;
        }

        flush_record_batch(
            &mut frame.fields,
            &mut frame.batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )?;
        Ok(())
    }

    fn append_text(
        &mut self,
        piece: &str,
        start_pos: u64,
        end_pos: u64,
    ) -> Result<(), ExtractError> {
        if piece.is_empty() {
            return Ok(());
        }
        let Some(top) = self.stack.last_mut() else {
            return Ok(());
        };
        if top.text_start_offset.is_none() {
            top.text_start_offset = Some(start_pos);
        }
        if !top.text_streamed_giant
            && top.text_buf.len().saturating_add(piece.len()) <= MAX_INLINE_SCALAR_BYTES
        {
            top.text_buf.push_str(piece);
            return Ok(());
        }

        let len = self.stack.len();
        if len >= 2 {
            let (parents, top_slice) = self.stack.split_at_mut(len - 1);
            let top = &mut top_slice[0];
            if !top.text_streamed_giant
                && is_xml_prose_leaf_name(&top.local_name)
                && !top.has_child_elements
                && top.fields.is_empty()
            {
                let parent = &mut parents[len - 2];
                flush_record_batch(
                    &mut parent.fields,
                    &mut parent.batch_bytes,
                    &mut self.total_buffered_bytes,
                    self.emitter,
                )?;
            }
        }
        let Some(top) = self.stack.last_mut() else {
            return Ok(());
        };
        top.text_streamed_giant = true;
        let pending_start = top.text_start_offset.unwrap_or(start_pos);
        flush_record_batch(
            &mut top.fields,
            &mut top.batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )?;
        let current_path = self.path.current();
        if !top.text_buf.is_empty() {
            let pending = std::mem::take(&mut top.text_buf);
            let pending_loc = self.build_locators(current_path.clone(), pending_start, start_pos);
            self.emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Owned(pending),
                locator_segments: pending_loc,
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
        }
        let piece_loc = self.build_locators(current_path, start_pos, end_pos);
        self.emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed(piece),
            locator_segments: piece_loc,
            base_offset: None,
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
    }

    fn flush_all(&mut self) -> Result<(), ExtractError> {
        while let Some(mut frame) = self.stack.pop() {
            flush_record_batch(
                &mut frame.fields,
                &mut frame.batch_bytes,
                &mut self.total_buffered_bytes,
                self.emitter,
            )?;
            if frame.pushed_index {
                self.path.pop();
            }
            self.path.pop();
        }
        Ok(())
    }
}

fn next_child_index(counts: &mut HashMap<String, u64>, key: &str) -> u64 {
    if let Some(cnt) = counts.get_mut(key) {
        let idx = *cnt;
        *cnt = cnt.saturating_add(1);
        idx
    } else if counts.len() < MAX_CHILD_TAG_COUNTERS {
        counts.insert(key.to_owned(), 1);
        0
    } else {
        0
    }
}

fn decode_xml_bytes(
    raw: &[u8],
    decoder: Option<quick_xml::encoding::Decoder>,
) -> Result<Cow<'_, str>, ExtractError> {
    match decoder {
        Some(dec) => dec
            .decode(raw)
            .map_err(|e| ExtractError::Corrupt(e.to_string())),
        None => std::str::from_utf8(raw)
            .map(Cow::Borrowed)
            .map_err(|e| ExtractError::Corrupt(e.to_string())),
    }
}

fn decode_local_name(
    raw: &[u8],
    decoder: Option<quick_xml::encoding::Decoder>,
) -> Result<String, ExtractError> {
    Ok(decode_xml_bytes(raw, decoder)?.into_owned())
}

#[allow(clippy::too_many_arguments)]
fn collect_attributes(
    tag: &BytesStart<'_>,
    decoder: Option<quick_xml::encoding::Decoder>,
    path: &JsonPathBuilder,
    byte_range: Option<(u64, u64)>,
    fields: &mut Vec<OwnedRecordField>,
    batch_bytes: &mut usize,
    total_buffered_bytes: &mut usize,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        let key = decode_local_name(attr.key.local_name().as_ref(), decoder)?;
        let raw_str = decode_xml_bytes(&attr.value, decoder)?;
        let val_str = normalize_and_unescape_attr(&raw_str)?;
        if val_str.is_empty() {
            continue;
        }
        let mut loc = vec![LocatorSegment::JsonPath {
            path: path.format_with_member(&key),
        }];
        if let Some((start, end)) = byte_range {
            loc.push(LocatorSegment::FileByteRange { start, end });
        }
        push_record_field(
            fields,
            batch_bytes,
            total_buffered_bytes,
            key,
            val_str,
            loc,
            emitter,
        )?;
    }
    Ok(())
}

/// Normalizes XML attribute whitespace and resolves only numeric char refs and the 5 predefined
/// XML entities (`lt`, `gt`, `amp`, `apos`, `quot`), preserving custom DTD entity names intact.
pub(crate) fn normalize_and_unescape_attr(raw: &str) -> Result<String, ExtractError> {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut prev_was_cr = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'&'
            && let Some(semi_rel) = raw[i + 1..].find(';')
        {
            let entity = &raw[i + 1..i + 1 + semi_rel];
            if !entity.is_empty() && !entity.contains(['&', '<']) {
                if let Some(num) = entity.strip_prefix('#') {
                    let cp = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                        u32::from_str_radix(hex, 16)
                    } else {
                        num.parse::<u32>()
                    }
                    .map_err(|e| ExtractError::Corrupt(format!("invalid XML char ref: {e}")))?;
                    if cp == 0 {
                        return Err(ExtractError::Corrupt(String::from(
                            "XML char ref &#0; is forbidden",
                        )));
                    }
                    let ch = char::from_u32(cp).ok_or_else(|| {
                        ExtractError::Corrupt(format!("invalid XML Unicode scalar: {cp}"))
                    })?;
                    out.push(ch);
                    prev_was_cr = false;
                    i += 1 + semi_rel + 1;
                    continue;
                }
                if let Some(predef) = resolve_predefined_entity(entity) {
                    out.push_str(predef);
                    prev_was_cr = false;
                    i += 1 + semi_rel + 1;
                    continue;
                }
                // Unknown/custom DTD entity: preserve literally without DTD expansion.
                out.push('&');
                out.push_str(entity);
                out.push(';');
                prev_was_cr = false;
                i += 1 + semi_rel + 1;
                continue;
            }
        }

        let ch = raw[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
        match ch {
            '\r' => {
                out.push(' ');
                prev_was_cr = true;
            }
            '\n' => {
                if !prev_was_cr {
                    out.push(' ');
                }
                prev_was_cr = false;
            }
            '\t' => {
                out.push(' ');
                prev_was_cr = false;
            }
            other => {
                out.push(other);
                prev_was_cr = false;
            }
        }
    }

    Ok(out)
}

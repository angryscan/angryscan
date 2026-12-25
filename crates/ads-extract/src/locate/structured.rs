//! Read-only structured path/table/chunk visitors (`JSON`, `JSONL`, `YAML`, `XML`, `HTML`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, BufReader, Cursor, Read};
use std::rc::Rc;

use html5gum::{DefaultEmitter, IoReader, Token, Tokenizer};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader as XmlReader;
use saphyr_parser::{BufferedInput, Event as YamlEvent, Parser as YamlParser};
use struson::reader::{JsonReader, JsonStreamReader, ReaderError, ReaderSettings, ValueType};

use crate::contracts::ExtractError;
use crate::html::{attr_name_or_id, get_attr_ci, is_block_separator_tag, normalize_ws};
use crate::source::{PROBE_HEAD_MAX_BYTES, RandomAccessReader, RandomAccessSource};
use crate::structured::{JsonPathBuilder, MAX_INLINE_SCALAR_BYTES, strip_utf8_bom};
use crate::text::{DetectedSample, TextEncoding, detect_text_encoding, incomplete_utf8_tail_len};
use crate::xml::{
    is_ascii_compatible_xml_encoding, is_xml_prose_leaf_name, normalize_and_unescape_attr,
};

use super::LocatedCell;

const MAX_STRUCTURED_LINE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 256;
const MAX_YAML_DEPTH: usize = 128;
const MAX_ANCHORED_SCALARS: usize = 1024;
const MAX_ANCHORED_SCALAR_BYTES: usize = 4096;
const MAX_YAML_ALIASES: usize = 8192;
const MAX_XML_DEPTH: usize = 256;
const MAX_XML_CHILD_COUNTERS: usize = 1024;
const MAX_HTML_TABLE_DEPTH: usize = 32;
const MAX_HTML_HEADERS: usize = 1024;

type StructuredNodeVisitor<'a> = dyn FnMut(&str, bool) -> bool + 'a;

/// Structured document format addressed by a `JsonPath` locator in [`visit_structured_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredPathFormat<'a> {
    /// Multi-root or single-root `JSON` document read from `source`.
    Json,
    /// Pre-sliced UTF-8 `JSONL` line (`source` is unused).
    JsonlLine(&'a str),
    /// Multi-document `YAML` stream with bounded anchor/alias resolution.
    Yaml,
    /// `XML` document supporting element paths, indexed siblings, attributes, and prose leaves.
    Xml,
    /// `HTML` `<input>` / `<textarea>` form controls addressed by `$.form.<name>`.
    HtmlForm,
}

/// Streams a structured document (`JSON`, `JSONL`, `YAML`, `XML`, or `HTML` form controls) and
/// invokes `visitor(scalar_utf8, is_cell)` on every node matching `target_path`.
///
/// Returning `true` from `visitor` stops traversal early.
pub fn visit_structured_path(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
    format: StructuredPathFormat<'_>,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<(), ExtractError> {
    match format {
        StructuredPathFormat::JsonlLine(line_str) => {
            let line_path = normalize_jsonl_line_path(target_path);
            let settings = ReaderSettings {
                allow_multiple_top_level: false,
                track_path: false,
                ..Default::default()
            };
            let mut reader =
                JsonStreamReader::new_custom(Cursor::new(line_str.as_bytes()), settings);
            find_json_path_values(&mut reader, &line_path, false, visitor)
        }
        StructuredPathFormat::Json => {
            let (encoding, bom_len) = read_head_and_detect(source, explicit_encoding)?;
            let settings = ReaderSettings {
                allow_multiple_top_level: true,
                track_path: false,
                ..Default::default()
            };
            if encoding.is_utf8() {
                let bom_skip = u64::try_from(bom_len).unwrap_or(0);
                let mut reader = JsonStreamReader::new_custom(
                    RandomAccessReader::from_offset(source, bom_skip),
                    settings,
                );
                find_json_path_values(&mut reader, target_path, true, visitor)
            } else {
                let transcoder = SourceUtf8Transcoder::new(source, encoding, bom_len);
                let mut reader = JsonStreamReader::new_custom(transcoder, settings);
                find_json_path_values(&mut reader, target_path, true, visitor)
            }
        }
        StructuredPathFormat::Yaml => {
            visit_yaml_path(source, explicit_encoding, target_path, visitor)
        }
        StructuredPathFormat::Xml => {
            visit_xml_path(source, explicit_encoding, target_path, visitor)
        }
        StructuredPathFormat::HtmlForm => {
            let _ = scan_html_structured(
                source,
                explicit_encoding,
                None,
                Some(target_path),
                Some(visitor),
            )?;
            Ok(())
        }
    }
}

/// Scans an `HTML` document for a 0-based `(row, col)` cell in `sheet` (`"table_<id>"`), returning
/// its whitespace-normalized text and detected header column name if found.
pub fn read_html_table_cell(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
    sheet: &str,
    row: u32,
    col: u32,
) -> Result<Option<LocatedCell>, ExtractError> {
    scan_html_structured(
        source,
        explicit_encoding,
        Some((sheet, row, col)),
        None,
        None,
    )
}

/// Tokenizes a raw `HTML` byte fragment, extracting visible UTF-8 text (or `<input value="...">`
/// form values) while skipping `<script>` and `<style>` regions.
///
/// Returns `(extracted_utf8, is_form_control)`.
pub fn extract_html_fragment_text(slice: &[u8]) -> Result<(String, bool), ExtractError> {
    let mut extracted = String::new();
    let mut is_form_control = false;
    let mut skip_region: Option<HtmlSkipRegion> = None;
    let mut em = DefaultEmitter::<usize>::new_with_span();
    em.naively_switch_states(true);
    let tokenizer = Tokenizer::new_with_emitter(IoReader::new(slice), em);
    for tok_res in tokenizer {
        match tok_res {
            Ok(Token::StartTag(tag)) => {
                if skip_region.is_some() {
                    continue;
                }
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                match name.as_str() {
                    "script" => skip_region = Some(HtmlSkipRegion::Script),
                    "style" => skip_region = Some(HtmlSkipRegion::Style),
                    "input" => {
                        if let Some(val) = get_attr_ci(&tag.attributes, b"value")
                            && !val.is_empty()
                        {
                            if !extracted.is_empty() {
                                extracted.push('\n');
                            }
                            extracted.push_str(&val);
                            is_form_control = true;
                        }
                    }
                    "textarea" => {
                        is_form_control = true;
                    }
                    _ if is_block_separator_tag(&name)
                        && !extracted.is_empty()
                        && !extracted.ends_with(char::is_whitespace) =>
                    {
                        extracted.push(' ');
                    }
                    _ => {}
                }
            }
            Ok(Token::EndTag(tag)) => {
                let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
                if let Some(region) = skip_region {
                    if matches!(
                        (region, name.as_str()),
                        (HtmlSkipRegion::Script, "script") | (HtmlSkipRegion::Style, "style")
                    ) {
                        skip_region = None;
                    }
                    continue;
                }
                if is_block_separator_tag(&name)
                    && !extracted.is_empty()
                    && !extracted.ends_with(char::is_whitespace)
                {
                    extracted.push(' ');
                }
            }
            Ok(Token::String(s)) => {
                if skip_region.is_none() {
                    extracted.push_str(&String::from_utf8_lossy(&s.value));
                }
            }
            Ok(_) => {}
            Err(err) => return Err(ExtractError::Io(err.to_string())),
        }
    }
    Ok((extracted, is_form_control))
}

struct SourceUtf8Transcoder<'a> {
    source: &'a dyn RandomAccessSource,
    pos: u64,
    total_len: u64,
    encoding: TextEncoding,
    decoder: Option<encoding_rs::Decoder>,
    decoder_finished: bool,
    raw_buf: Vec<u8>,
    utf8_buf: String,
    utf8_pos: usize,
}

impl<'a> SourceUtf8Transcoder<'a> {
    fn new(source: &'a dyn RandomAccessSource, encoding: TextEncoding, bom_len: usize) -> Self {
        let total_len = source.len();
        let pos = u64::try_from(bom_len).unwrap_or(0).min(total_len);
        let decoder = (!encoding.is_utf8())
            .then(|| encoding.encoding_rs().new_decoder_without_bom_handling());
        Self {
            source,
            pos,
            total_len,
            encoding,
            decoder,
            decoder_finished: false,
            raw_buf: Vec::with_capacity(16 * 1024),
            utf8_buf: String::new(),
            utf8_pos: 0,
        }
    }

    fn refill(&mut self) -> io::Result<bool> {
        self.utf8_buf.clear();
        self.utf8_pos = 0;
        while self.utf8_buf.is_empty() {
            if self.pos < self.total_len && self.raw_buf.len() < 16 * 1024 {
                let mut tmp = [0u8; 16 * 1024];
                let rem = self.total_len - self.pos;
                let want = usize::try_from(rem).unwrap_or(usize::MAX).min(tmp.len());
                let n = self.source.read_at(self.pos, &mut tmp[..want])?;
                if n == 0 {
                    self.total_len = self.pos;
                } else {
                    self.pos = self
                        .pos
                        .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                    self.raw_buf.extend_from_slice(&tmp[..n]);
                }
            }
            let eof = self.pos >= self.total_len;
            if self.raw_buf.is_empty() && eof {
                if let Some(dec) = self.decoder.as_mut()
                    && !self.decoder_finished
                {
                    let _ = dec.decode_to_string(&self.raw_buf, &mut self.utf8_buf, true);
                    self.decoder_finished = true;
                    if !self.utf8_buf.is_empty() {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }

            if self.encoding.is_utf8() {
                let take = if eof {
                    self.raw_buf.len()
                } else {
                    self.raw_buf
                        .len()
                        .saturating_sub(incomplete_utf8_tail_len(&self.raw_buf))
                };
                if take == 0 && !eof {
                    continue;
                }
                self.utf8_buf
                    .push_str(&String::from_utf8_lossy(&self.raw_buf[..take]));
                self.raw_buf.drain(..take);
            } else if let Some(dec) = self.decoder.as_mut() {
                let cap = dec
                    .max_utf8_buffer_length(self.raw_buf.len())
                    .unwrap_or(self.raw_buf.len().saturating_mul(4).saturating_add(16))
                    .max(64);
                self.utf8_buf.reserve(cap);
                let (res, read, _) = dec.decode_to_string(&self.raw_buf, &mut self.utf8_buf, eof);
                if read > 0 {
                    self.raw_buf.drain(..read);
                }
                if matches!(res, encoding_rs::CoderResult::InputEmpty) && eof {
                    self.decoder_finished = true;
                }
            }
        }
        Ok(true)
    }
}

impl Read for SourceUtf8Transcoder<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.utf8_pos >= self.utf8_buf.len() && !self.refill()? {
            return Ok(0);
        }
        let avail = &self.utf8_buf.as_bytes()[self.utf8_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.utf8_pos += n;
        Ok(n)
    }
}

struct TranscodedChars<'a> {
    reader: SourceUtf8Transcoder<'a>,
    buf: String,
    pos: usize,
    io_err: Rc<RefCell<Option<io::Error>>>,
}

impl<'a> TranscodedChars<'a> {
    fn new(reader: SourceUtf8Transcoder<'a>, io_err: Rc<RefCell<Option<io::Error>>>) -> Self {
        Self {
            reader,
            buf: String::new(),
            pos: 0,
            io_err,
        }
    }
}

impl Iterator for TranscodedChars<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            match self.reader.refill() {
                Ok(true) => {
                    self.buf.push_str(&self.reader.utf8_buf);
                    self.reader.utf8_pos = self.reader.utf8_buf.len();
                }
                Ok(false) => return None,
                Err(e) => {
                    *self.io_err.borrow_mut() = Some(e);
                    return None;
                }
            }
        }
        let ch = self.buf[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }
}

fn read_head_and_detect(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
) -> Result<(TextEncoding, usize), ExtractError> {
    let total_len = source.len();
    let head_len =
        usize::try_from(total_len.min(PROBE_HEAD_MAX_BYTES as u64)).unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        source.read_exact_at(0, &mut head)?;
    }
    if let Some(label) = explicit_encoding {
        let enc = TextEncoding::from_label(label).map_err(ExtractError::Io)?;
        return Ok((enc, enc.bom_len(&head)));
    }
    let has_more = total_len > head_len as u64;
    match detect_text_encoding(&head, has_more) {
        DetectedSample::Text { encoding, bom_len } => Ok((encoding, bom_len)),
        DetectedSample::Binary => {
            let (bom, _) = strip_utf8_bom(&head);
            Ok((TextEncoding::Utf8, bom))
        }
    }
}

fn strip_leading_jsonl_record_index(path: &str) -> &str {
    let Some(rest) = path.strip_prefix("$[") else {
        return path;
    };
    let Some(close) = rest.find(']') else {
        return path;
    };
    let idx_part = &rest[..close];
    if idx_part.is_empty() || !idx_part.bytes().all(|b| b.is_ascii_digit()) {
        return path;
    }
    &rest[close + 1..]
}

fn normalize_jsonl_line_path(full_path: &str) -> String {
    let tail = strip_leading_jsonl_record_index(full_path);
    if tail.len() == full_path.len() {
        full_path.to_owned()
    } else if tail.is_empty() {
        String::from("$")
    } else {
        format!("${tail}")
    }
}

fn json_path_could_match(current: &str, target: &str) -> bool {
    if current == target {
        return true;
    }
    let Some(rest) = target.strip_prefix(current) else {
        return false;
    };
    rest.starts_with('.') || rest.starts_with('[')
}

fn find_json_path_values<R: Read>(
    reader: &mut JsonStreamReader<R>,
    target_path: &str,
    allow_multi: bool,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<(), ExtractError> {
    match reader.peek() {
        Ok(_) => {}
        Err(ReaderError::UnexpectedStructure { .. }) => return Ok(()),
        Err(e) => return Err(ExtractError::Io(e.to_string())),
    }

    let mut builder = JsonPathBuilder::new();
    if visit_json_node(reader, &mut builder, target_path, 0, visitor)? {
        return Ok(());
    }
    if allow_multi {
        let mut record_idx = 1u64;
        while reader
            .has_next()
            .map_err(|e| ExtractError::Io(e.to_string()))?
        {
            builder.push_index(record_idx);
            let done = visit_json_node(reader, &mut builder, target_path, 0, visitor)?;
            builder.pop();
            if done {
                return Ok(());
            }
            record_idx = record_idx.saturating_add(1);
        }
    }
    Ok(())
}

fn visit_json_object<R: Read>(
    reader: &mut JsonStreamReader<R>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    depth: usize,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<bool, ExtractError> {
    reader
        .begin_object()
        .map_err(|e| ExtractError::Io(e.to_string()))?;
    let mut found = false;
    while reader
        .has_next()
        .map_err(|e| ExtractError::Io(e.to_string()))?
    {
        let key = reader
            .next_name_owned()
            .map_err(|e| ExtractError::Io(e.to_string()))?;
        path.push_member(&key);
        let stop = visit_json_node(reader, path, target_path, depth + 1, visitor)?;
        path.pop();
        if stop {
            found = true;
            break;
        }
    }
    if !found {
        reader
            .end_object()
            .map_err(|e| ExtractError::Io(e.to_string()))?;
    }
    Ok(found)
}

fn visit_json_array<R: Read>(
    reader: &mut JsonStreamReader<R>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    depth: usize,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<bool, ExtractError> {
    reader
        .begin_array()
        .map_err(|e| ExtractError::Io(e.to_string()))?;
    let mut idx = 0u64;
    let mut found = false;
    while reader
        .has_next()
        .map_err(|e| ExtractError::Io(e.to_string()))?
    {
        path.push_index(idx);
        let stop = visit_json_node(reader, path, target_path, depth + 1, visitor)?;
        path.pop();
        if stop {
            found = true;
            break;
        }
        idx = idx.saturating_add(1);
    }
    if !found {
        reader
            .end_array()
            .map_err(|e| ExtractError::Io(e.to_string()))?;
    }
    Ok(found)
}

fn visit_json_node<R: Read>(
    reader: &mut JsonStreamReader<R>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    depth: usize,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<bool, ExtractError> {
    if depth >= MAX_JSON_DEPTH {
        return Err(ExtractError::Io(String::from(
            "JSON nesting depth exceeds maximum limit",
        )));
    }
    let current = path.current();
    let vtype = reader.peek().map_err(|e| ExtractError::Io(e.to_string()))?;

    if !json_path_could_match(&current, target_path) {
        reader
            .skip_value()
            .map_err(|e| ExtractError::Io(e.to_string()))?;
        return Ok(false);
    }

    match vtype {
        ValueType::Object => visit_json_object(reader, path, target_path, depth, visitor),
        ValueType::Array => visit_json_array(reader, path, target_path, depth, visitor),
        ValueType::String => {
            if current == target_path {
                let s = read_bounded_json_string(reader)?;
                Ok(visitor(&s, true))
            } else {
                reader
                    .skip_value()
                    .map_err(|e| ExtractError::Io(e.to_string()))?;
                Ok(false)
            }
        }
        ValueType::Number => {
            if current == target_path {
                let s = reader
                    .next_number_as_string()
                    .map_err(|e| ExtractError::Io(e.to_string()))?;
                Ok(visitor(&s, true))
            } else {
                reader
                    .skip_value()
                    .map_err(|e| ExtractError::Io(e.to_string()))?;
                Ok(false)
            }
        }
        ValueType::Boolean => {
            if current == target_path {
                let b = reader
                    .next_bool()
                    .map_err(|e| ExtractError::Io(e.to_string()))?;
                Ok(visitor(if b { "true" } else { "false" }, true))
            } else {
                reader
                    .skip_value()
                    .map_err(|e| ExtractError::Io(e.to_string()))?;
                Ok(false)
            }
        }
        ValueType::Null => {
            reader
                .next_null()
                .map_err(|e| ExtractError::Io(e.to_string()))?;
            Ok(false)
        }
    }
}

fn read_bounded_json_string<R: Read>(
    reader: &mut JsonStreamReader<R>,
) -> Result<String, ExtractError> {
    let mut str_reader = reader
        .next_string_reader()
        .map_err(|e| ExtractError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    let mut scratch = [0u8; 8192];
    let limit = usize::try_from(MAX_STRUCTURED_LINE_BYTES).unwrap_or(usize::MAX);
    loop {
        match str_reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > limit {
                    return Err(ExtractError::Io(String::from(
                        "JSON string exceeds maximum size limit",
                    )));
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ExtractError::Io(e.to_string())),
        }
    }
    String::from_utf8(buf).map_err(|e| ExtractError::Io(e.to_string()))
}

enum YamlStackFrame {
    Mapping {
        pushed_path: bool,
        pending_key: Option<String>,
    },
    Sequence {
        pushed_path: bool,
        next_index: u64,
    },
    ComplexKey {
        depth: usize,
    },
}

#[derive(Clone, Copy)]
enum YamlContainerKind {
    Mapping,
    Sequence,
}

struct YamlResolveState {
    stack: Vec<YamlStackFrame>,
    path: JsonPathBuilder,
    anchored: HashMap<usize, String>,
    alias_expansions: usize,
}

impl YamlResolveState {
    fn new() -> Self {
        Self {
            stack: Vec::with_capacity(16),
            path: JsonPathBuilder::new(),
            anchored: HashMap::new(),
            alias_expansions: 0,
        }
    }

    fn reset_document(&mut self) {
        while let Some(frame) = self.stack.pop() {
            if matches!(
                frame,
                YamlStackFrame::Mapping {
                    pushed_path: true,
                    ..
                } | YamlStackFrame::Sequence {
                    pushed_path: true,
                    ..
                }
            ) {
                self.path.pop();
            }
        }
        self.anchored.clear();
        self.alias_expansions = 0;
    }

    fn push_container(&mut self, kind: YamlContainerKind) -> Result<(), ExtractError> {
        if self.stack.len() >= MAX_YAML_DEPTH {
            return Err(ExtractError::Io(String::from("YAML depth exceeds limit")));
        }
        if let Some(YamlStackFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth += 1;
            return Ok(());
        }
        let pushed_path = match self.stack.last_mut() {
            None => false,
            Some(YamlStackFrame::Mapping { pending_key, .. }) => {
                if let Some(key) = pending_key.take() {
                    self.path.push_member(&key);
                    true
                } else {
                    self.stack.push(YamlStackFrame::ComplexKey { depth: 1 });
                    return Ok(());
                }
            }
            Some(YamlStackFrame::Sequence { next_index, .. }) => {
                let idx = *next_index;
                *next_index = next_index.saturating_add(1);
                self.path.push_index(idx);
                true
            }
            Some(YamlStackFrame::ComplexKey { .. }) => unreachable!(),
        };
        let frame = match kind {
            YamlContainerKind::Mapping => YamlStackFrame::Mapping {
                pushed_path,
                pending_key: None,
            },
            YamlContainerKind::Sequence => YamlStackFrame::Sequence {
                pushed_path,
                next_index: 0,
            },
        };
        self.stack.push(frame);
        Ok(())
    }

    fn pop_container(&mut self, kind: YamlContainerKind) {
        if let Some(YamlStackFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth -= 1;
            if *depth == 0 {
                self.stack.pop();
                if let Some(YamlStackFrame::Mapping { pending_key, .. }) = self.stack.last_mut() {
                    *pending_key = Some(String::from("_complex_key"));
                }
            }
            return;
        }
        match (kind, self.stack.pop()) {
            (
                YamlContainerKind::Mapping,
                Some(YamlStackFrame::Mapping {
                    pushed_path: true, ..
                }),
            )
            | (
                YamlContainerKind::Sequence,
                Some(YamlStackFrame::Sequence {
                    pushed_path: true, ..
                }),
            ) => {
                self.path.pop();
            }
            _ => {}
        }
    }
}

fn visit_yaml_path(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<(), ExtractError> {
    let (encoding, bom_len) = read_head_and_detect(source, explicit_encoding)?;
    let io_err: Rc<RefCell<Option<io::Error>>> = Rc::new(RefCell::new(None));
    let transcoder = SourceUtf8Transcoder::new(source, encoding, bom_len);
    let chars = TranscodedChars::new(transcoder, Rc::clone(&io_err));
    let mut parser = YamlParser::new(BufferedInput::new(chars));
    let mut st = YamlResolveState::new();

    while let Some(ev_res) = parser.next_event() {
        let (ev, _) = match ev_res {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(io_e) = io_err.borrow_mut().take() {
                    return Err(ExtractError::Io(io_e.to_string()));
                }
                return Err(ExtractError::Io(e.to_string()));
            }
        };
        match ev {
            YamlEvent::StreamStart | YamlEvent::StreamEnd | YamlEvent::Nothing => {}
            YamlEvent::DocumentStart(_) | YamlEvent::DocumentEnd => st.reset_document(),
            YamlEvent::MappingStart(..) => st.push_container(YamlContainerKind::Mapping)?,
            YamlEvent::MappingEnd => st.pop_container(YamlContainerKind::Mapping),
            YamlEvent::SequenceStart(..) => st.push_container(YamlContainerKind::Sequence)?,
            YamlEvent::SequenceEnd => st.pop_container(YamlContainerKind::Sequence),
            YamlEvent::Scalar(val, _style, anchor_id, _tag) => {
                let s = val.into_owned();
                if anchor_id != 0
                    && s.len() <= MAX_ANCHORED_SCALAR_BYTES
                    && st.anchored.len() < MAX_ANCHORED_SCALARS
                {
                    st.anchored.insert(anchor_id, s.clone());
                }
                if handle_yaml_scalar(s, &mut st.stack, &st.path, target_path, visitor) {
                    break;
                }
            }
            YamlEvent::Alias(anchor_id) => {
                st.alias_expansions = st.alias_expansions.saturating_add(1);
                if st.alias_expansions > MAX_YAML_ALIASES {
                    skip_yaml_alias(&mut st.stack);
                } else if let Some(resolved) = st.anchored.get(&anchor_id).cloned() {
                    if handle_yaml_scalar(resolved, &mut st.stack, &st.path, target_path, visitor) {
                        break;
                    }
                } else {
                    skip_yaml_alias(&mut st.stack);
                }
            }
        }
    }

    if let Some(io_e) = io_err.borrow_mut().take() {
        return Err(ExtractError::Io(io_e.to_string()));
    }
    Ok(())
}

fn handle_yaml_scalar(
    val: String,
    stack: &mut [YamlStackFrame],
    path: &JsonPathBuilder,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> bool {
    let scalar_path = match stack.last_mut() {
        Some(YamlStackFrame::ComplexKey { .. }) => return false,
        None => path.current(),
        Some(YamlStackFrame::Mapping { pending_key, .. }) => {
            let Some(key) = pending_key.take() else {
                *pending_key = Some(val);
                return false;
            };
            path.format_with_member(&key)
        }
        Some(YamlStackFrame::Sequence { next_index, .. }) => {
            let idx = *next_index;
            *next_index = next_index.saturating_add(1);
            path.format_with_index(idx)
        }
    };
    scalar_path == target_path && !val.is_empty() && visitor(&val, true)
}

fn skip_yaml_alias(stack: &mut [YamlStackFrame]) {
    match stack.last_mut() {
        Some(YamlStackFrame::Mapping { pending_key, .. }) => {
            if pending_key.is_none() {
                *pending_key = Some(String::from("_alias"));
            } else {
                *pending_key = None;
            }
        }
        Some(YamlStackFrame::Sequence { next_index, .. }) => {
            *next_index = next_index.saturating_add(1);
        }
        _ => {}
    }
}

struct XmlVisitFrame {
    local_name: String,
    has_child_elements: bool,
    pushed_index: bool,
    has_attrs: bool,
    text_buf: String,
    child_counts: HashMap<String, u64>,
}

fn visit_xml_path(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<(), ExtractError> {
    let (encoding, bom_len) = read_head_and_detect(source, explicit_encoding)?;
    if is_ascii_compatible_xml_encoding(encoding) {
        let mut reader = XmlReader::from_reader(BufReader::with_capacity(
            64 * 1024,
            RandomAccessReader::new(source),
        ));
        scan_xml_reader_for_path(&mut reader, true, target_path, visitor)
    } else {
        let transcoder = SourceUtf8Transcoder::new(source, encoding, bom_len);
        let mut reader = XmlReader::from_reader(BufReader::with_capacity(64 * 1024, transcoder));
        scan_xml_reader_for_path(&mut reader, false, target_path, visitor)
    }
}

fn push_xml_elem_path(
    stack: &mut [XmlVisitFrame],
    path: &mut JsonPathBuilder,
    local_name: &str,
) -> bool {
    if let Some(parent) = stack.last_mut() {
        parent.has_child_elements = true;
        let idx = next_xml_child_idx(&mut parent.child_counts, local_name);
        path.push_member(local_name);
        path.push_index(idx);
        true
    } else {
        path.push_member(local_name);
        false
    }
}

fn append_xml_general_ref(
    gref: &quick_xml::events::BytesRef<'_>,
    dec: Option<quick_xml::encoding::Decoder>,
    buf: &mut String,
    max_text: usize,
) -> Result<(), ExtractError> {
    if gref.is_char_ref() {
        let ch = gref
            .resolve_char_ref()
            .map_err(|e| ExtractError::Io(e.to_string()))?
            .unwrap_or('\u{FFFD}');
        if buf.len().saturating_add(ch.len_utf8()) <= max_text {
            buf.push(ch);
        }
    } else {
        let entity_name = decode_xml_str(gref.as_ref(), dec)?;
        if let Some(predef) = resolve_predefined_entity(&entity_name) {
            if buf.len().saturating_add(predef.len()) <= max_text {
                buf.push_str(predef);
            }
        } else {
            let piece_len = entity_name.len().saturating_add(2);
            if buf.len().saturating_add(piece_len) <= max_text {
                buf.push('&');
                buf.push_str(&entity_name);
                buf.push(';');
            }
        }
    }
    Ok(())
}

fn scan_xml_reader_for_path<R: std::io::BufRead>(
    xml_reader: &mut XmlReader<R>,
    use_xml_decoder: bool,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<(), ExtractError> {
    xml_reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(4096);
    let mut stack: Vec<XmlVisitFrame> = Vec::with_capacity(16);
    let mut path = JsonPathBuilder::new();
    let max_text = usize::try_from(MAX_STRUCTURED_LINE_BYTES).unwrap_or(usize::MAX);

    loop {
        buf.clear();
        let ev = match xml_reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return Err(ExtractError::Io(e.to_string())),
        };
        let dec = use_xml_decoder.then(|| xml_reader.decoder());
        match ev {
            Event::Start(start) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(ExtractError::Io(String::from(
                        "XML nesting depth exceeds limit",
                    )));
                }
                let local_name = decode_xml_str(start.local_name().as_ref(), dec)?;
                let pushed_index = push_xml_elem_path(&mut stack, &mut path, &local_name);
                let (has_attrs, matched_done) =
                    check_xml_attrs(&start, dec, &path, target_path, visitor)?;
                if matched_done {
                    return Ok(());
                }
                stack.push(XmlVisitFrame {
                    local_name,
                    has_child_elements: false,
                    pushed_index,
                    has_attrs,
                    text_buf: String::new(),
                    child_counts: HashMap::new(),
                });
            }
            Event::Empty(empty) => {
                let local_name = decode_xml_str(empty.local_name().as_ref(), dec)?;
                let pushed_index = push_xml_elem_path(&mut stack, &mut path, &local_name);
                let (_, matched_done) = check_xml_attrs(&empty, dec, &path, target_path, visitor)?;
                if pushed_index {
                    path.pop();
                }
                path.pop();
                if matched_done {
                    return Ok(());
                }
            }
            Event::End(_) => {
                if handle_xml_end_event(&mut stack, &mut path, target_path, visitor) {
                    return Ok(());
                }
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    let s = decode_xml_str(t.as_ref(), dec)?;
                    if top.text_buf.len().saturating_add(s.len()) <= max_text {
                        top.text_buf.push_str(&s);
                    }
                }
            }
            Event::CData(c) => {
                if let Some(top) = stack.last_mut() {
                    let s = decode_xml_str(c.as_ref(), dec)?;
                    if top.text_buf.len().saturating_add(s.len()) <= max_text {
                        top.text_buf.push_str(&s);
                    }
                }
            }
            Event::GeneralRef(gref) => {
                if let Some(top) = stack.last_mut() {
                    append_xml_general_ref(&gref, dec, &mut top.text_buf, max_text)?;
                }
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) | Event::Eof => {}
        }
    }
    Ok(())
}

fn handle_xml_end_event(
    stack: &mut Vec<XmlVisitFrame>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> bool {
    let Some(frame) = stack.pop() else {
        return false;
    };
    let elem_path = path.current();
    if frame.pushed_index {
        path.pop();
    }
    path.pop();
    let trimmed = frame.text_buf.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_leaf = !frame.has_child_elements && !frame.has_attrs;
    let is_prose_leaf = is_leaf && is_xml_prose_leaf_name(&frame.local_name);
    let path_matches = elem_path == target_path
        || (is_leaf && !is_prose_leaf && path.format_with_member(&frame.local_name) == target_path);
    let is_cell = !is_prose_leaf && frame.text_buf.len() <= MAX_INLINE_SCALAR_BYTES;
    path_matches && visitor(trimmed, is_cell)
}

fn decode_xml_str(
    raw: &[u8],
    dec: Option<quick_xml::encoding::Decoder>,
) -> Result<String, ExtractError> {
    match dec {
        Some(decoder) => decoder
            .decode(raw)
            .map(std::borrow::Cow::into_owned)
            .map_err(|e| ExtractError::Io(e.to_string())),
        None => std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|e| ExtractError::Io(e.to_string())),
    }
}

fn next_xml_child_idx(counts: &mut HashMap<String, u64>, key: &str) -> u64 {
    if let Some(cnt) = counts.get_mut(key) {
        let idx = *cnt;
        *cnt = cnt.saturating_add(1);
        idx
    } else if counts.len() < MAX_XML_CHILD_COUNTERS {
        counts.insert(key.to_owned(), 1);
        0
    } else {
        0
    }
}

fn check_xml_attrs(
    tag: &BytesStart<'_>,
    dec: Option<quick_xml::encoding::Decoder>,
    path: &JsonPathBuilder,
    target_path: &str,
    visitor: &mut dyn FnMut(&str, bool) -> bool,
) -> Result<(bool, bool), ExtractError> {
    let mut has_non_empty = false;
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Io(e.to_string()))?;
        let key = decode_xml_str(attr.key.local_name().as_ref(), dec)?;
        let raw_val = decode_xml_str(&attr.value, dec)?;
        let val = normalize_and_unescape_attr(&raw_val)?;
        if val.is_empty() {
            continue;
        }
        has_non_empty = true;
        if path.format_with_member(&key) == target_path && visitor(&val, true) {
            return Ok((has_non_empty, true));
        }
    }
    Ok((has_non_empty, false))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlSkipRegion {
    Script,
    Style,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlCellKind {
    Header,
    Data,
}

struct HtmlTableVisit {
    table_id: u32,
    headers: Vec<String>,
    pending_first_td_row: Option<Vec<String>>,
    in_thead: bool,
    in_row: bool,
    row_cells: Vec<(HtmlCellKind, String)>,
    active_cell: Option<HtmlCellKind>,
    cell_text: String,
    data_row_idx: u32,
}

impl HtmlTableVisit {
    const fn new(table_id: u32) -> Self {
        Self {
            table_id,
            headers: Vec::new(),
            pending_first_td_row: None,
            in_thead: false,
            in_row: false,
            row_cells: Vec::new(),
            active_cell: None,
            cell_text: String::new(),
            data_row_idx: 0,
        }
    }

    fn set_headers(&mut self, hdrs: impl IntoIterator<Item = String>) {
        self.headers.clear();
        for h in hdrs {
            if self.headers.len() >= MAX_HTML_HEADERS {
                break;
            }
            self.headers.push(h);
        }
    }
}

struct HtmlResolveState {
    skip_region: Option<HtmlSkipRegion>,
    in_textarea: bool,
    textarea_name: String,
    textarea_buf: String,
    next_table_id: u32,
    tables: Vec<HtmlTableVisit>,
    matched_cell: Option<LocatedCell>,
}

impl HtmlResolveState {
    const fn new() -> Self {
        Self {
            skip_region: None,
            in_textarea: false,
            textarea_name: String::new(),
            textarea_buf: String::new(),
            next_table_id: 0,
            tables: Vec::new(),
            matched_cell: None,
        }
    }

    fn flush_textarea(
        &mut self,
        target_form_path: Option<&str>,
        visitor: Option<&mut StructuredNodeVisitor<'_>>,
    ) -> bool {
        if !self.in_textarea {
            return false;
        }
        self.in_textarea = false;
        let val = std::mem::take(&mut self.textarea_buf);
        if let (Some(target_path), Some(cb)) = (target_form_path, visitor)
            && !val.trim().is_empty()
            && format!("$.form.{}", self.textarea_name) == target_path
        {
            return cb(&val, true);
        }
        false
    }

    fn close_table(&mut self, target_sheet_cell: Option<(&str, u32, u32)>) -> bool {
        let Some(mut t) = self.tables.pop() else {
            return false;
        };
        if t.in_row {
            finish_html_row(&mut t, target_sheet_cell, &mut self.matched_cell);
        }
        if self.matched_cell.is_none()
            && let Some(pending) = t.pending_first_td_row.take()
        {
            check_html_row_cells(
                t.table_id,
                t.data_row_idx,
                &t.headers,
                &pending,
                target_sheet_cell,
                &mut self.matched_cell,
            );
        }
        self.matched_cell.is_some()
    }

    fn finish(
        &mut self,
        target_sheet_cell: Option<(&str, u32, u32)>,
        target_form_path: Option<&str>,
        visitor: Option<&mut StructuredNodeVisitor<'_>>,
    ) {
        while !self.tables.is_empty() {
            if self.close_table(target_sheet_cell) {
                return;
            }
        }
        let _ = self.flush_textarea(target_form_path, visitor);
    }

    fn on_start_tag(
        &mut self,
        tag: &html5gum::StartTag<usize>,
        target_sheet_cell: Option<(&str, u32, u32)>,
        target_form_path: Option<&str>,
        visitor: Option<&mut StructuredNodeVisitor<'_>>,
    ) -> bool {
        if self.skip_region.is_some() {
            return false;
        }
        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
        match name.as_str() {
            "script" => self.skip_region = Some(HtmlSkipRegion::Script),
            "style" => self.skip_region = Some(HtmlSkipRegion::Style),
            "input" => {
                if let (Some(target_path), Some(cb)) = (target_form_path, visitor)
                    && let Some(val) = get_attr_ci(&tag.attributes, b"value")
                    && !val.is_empty()
                {
                    let fname = attr_name_or_id(&tag.attributes, "input");
                    if format!("$.form.{fname}") == target_path && cb(&val, true) {
                        return true;
                    }
                }
            }
            "textarea" => {
                self.in_textarea = true;
                self.textarea_name = attr_name_or_id(&tag.attributes, "textarea");
                self.textarea_buf.clear();
            }
            "table" => {
                if self.tables.len() < MAX_HTML_TABLE_DEPTH {
                    let id = self.next_table_id;
                    self.next_table_id = self.next_table_id.saturating_add(1);
                    self.tables.push(HtmlTableVisit::new(id));
                }
            }
            "thead" => {
                if let Some(t) = self.tables.last_mut() {
                    t.in_thead = true;
                }
            }
            "tbody" | "tfoot" => {
                if let Some(t) = self.tables.last_mut() {
                    t.in_thead = false;
                }
            }
            "tr" => {
                if let Some(t) = self.tables.last_mut() {
                    if t.in_row {
                        finish_html_row(t, target_sheet_cell, &mut self.matched_cell);
                        if self.matched_cell.is_some() {
                            return true;
                        }
                    }
                    t.in_row = true;
                    t.row_cells.clear();
                }
            }
            "th" => begin_html_cell(&mut self.tables, HtmlCellKind::Header),
            "td" => begin_html_cell(&mut self.tables, HtmlCellKind::Data),
            _ => {
                if let Some(t) = self.tables.last_mut()
                    && t.active_cell.is_some()
                    && is_block_separator_tag(&name)
                    && !t.cell_text.is_empty()
                    && !t.cell_text.ends_with(char::is_whitespace)
                {
                    t.cell_text.push(' ');
                }
            }
        }
        false
    }

    fn on_end_tag(
        &mut self,
        tag: &html5gum::EndTag<usize>,
        target_sheet_cell: Option<(&str, u32, u32)>,
        target_form_path: Option<&str>,
        visitor: Option<&mut StructuredNodeVisitor<'_>>,
    ) -> bool {
        let name = String::from_utf8_lossy(&tag.name).to_ascii_lowercase();
        if let Some(region) = self.skip_region {
            if matches!(
                (region, name.as_str()),
                (HtmlSkipRegion::Script, "script") | (HtmlSkipRegion::Style, "style")
            ) {
                self.skip_region = None;
            }
            return false;
        }
        match name.as_str() {
            "textarea" => return self.flush_textarea(target_form_path, visitor),
            "th" | "td" => finish_html_cell(&mut self.tables),
            "tr" => {
                if let Some(t) = self.tables.last_mut() {
                    finish_html_row(t, target_sheet_cell, &mut self.matched_cell);
                    if self.matched_cell.is_some() {
                        return true;
                    }
                }
            }
            "thead" => {
                if let Some(t) = self.tables.last_mut() {
                    t.in_thead = false;
                }
            }
            "table" => {
                if self.close_table(target_sheet_cell) {
                    return true;
                }
            }
            _ => {
                if let Some(t) = self.tables.last_mut()
                    && t.active_cell.is_some()
                    && is_block_separator_tag(&name)
                    && !t.cell_text.is_empty()
                    && !t.cell_text.ends_with(char::is_whitespace)
                {
                    t.cell_text.push(' ');
                }
            }
        }
        false
    }
}

fn scan_html_structured(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
    target_sheet_cell: Option<(&str, u32, u32)>,
    target_form_path: Option<&str>,
    mut visitor: Option<&mut StructuredNodeVisitor<'_>>,
) -> Result<Option<LocatedCell>, ExtractError> {
    let (encoding, bom_len) = read_head_and_detect(source, explicit_encoding)?;
    let utf8_reader = SourceUtf8Transcoder::new(source, encoding, bom_len);
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    let tokenizer = Tokenizer::new_with_emitter(IoReader::new(utf8_reader), emitter);

    let mut st = HtmlResolveState::new();
    let mut hit_early = false;

    for token_res in tokenizer {
        let token = token_res.map_err(|e| ExtractError::Io(e.to_string()))?;
        match token {
            Token::StartTag(tag) => {
                if st.on_start_tag(
                    &tag,
                    target_sheet_cell,
                    target_form_path,
                    visitor
                        .as_mut()
                        .map(|cb| &mut **cb as &mut dyn FnMut(&str, bool) -> bool),
                ) {
                    hit_early = true;
                    break;
                }
            }
            Token::EndTag(tag) => {
                if st.on_end_tag(
                    &tag,
                    target_sheet_cell,
                    target_form_path,
                    visitor
                        .as_mut()
                        .map(|cb| &mut **cb as &mut dyn FnMut(&str, bool) -> bool),
                ) {
                    hit_early = true;
                    break;
                }
            }
            Token::String(s) => {
                if st.skip_region.is_some() {
                    continue;
                }
                let text = String::from_utf8_lossy(&s.value);
                if st.in_textarea {
                    if st.textarea_buf.len() < 64 * 1024 {
                        st.textarea_buf.push_str(&text);
                    }
                } else if let Some(t) = st.tables.last_mut()
                    && t.active_cell.is_some()
                    && t.cell_text.len() < 64 * 1024
                {
                    t.cell_text.push_str(&text);
                }
            }
            Token::Comment(_)
            | Token::Doctype(_)
            | Token::ProcessingInstruction(_)
            | Token::Error(_) => {}
        }
    }

    if !hit_early {
        st.finish(target_sheet_cell, target_form_path, visitor);
    }

    Ok(st.matched_cell)
}

fn begin_html_cell(tables: &mut [HtmlTableVisit], kind: HtmlCellKind) {
    finish_html_cell(tables);
    if let Some(t) = tables.last_mut() {
        if !t.in_row {
            t.in_row = true;
            t.row_cells.clear();
        }
        t.active_cell = Some(kind);
        t.cell_text.clear();
    }
}

fn finish_html_cell(tables: &mut [HtmlTableVisit]) {
    if let Some(t) = tables.last_mut()
        && let Some(kind) = t.active_cell.take()
    {
        let text = normalize_ws(&t.cell_text);
        t.cell_text.clear();
        t.row_cells.push((kind, text));
    }
}

fn finish_html_row(
    table: &mut HtmlTableVisit,
    target: Option<(&str, u32, u32)>,
    matched: &mut Option<LocatedCell>,
) {
    if let Some(kind) = table.active_cell.take() {
        let text = normalize_ws(&table.cell_text);
        table.cell_text.clear();
        table.row_cells.push((kind, text));
    }
    if !table.in_row {
        return;
    }
    table.in_row = false;
    if table.row_cells.is_empty() {
        return;
    }
    let cells = std::mem::take(&mut table.row_cells);
    let all_th = cells.iter().all(|(k, _)| *k == HtmlCellKind::Header);
    let any_th = cells.iter().any(|(k, _)| *k == HtmlCellKind::Header);

    if all_th || table.in_thead {
        if let Some(pending) = table.pending_first_td_row.take() {
            check_html_row_cells(
                table.table_id,
                table.data_row_idx,
                &table.headers,
                &pending,
                target,
                matched,
            );
            table.data_row_idx = table.data_row_idx.saturating_add(1);
        }
        table.set_headers(cells.into_iter().map(|(_, s)| s));
        return;
    }

    if any_th {
        let mut current_key: Option<String> = None;
        let mut emitted = false;
        for (col_idx, (kind, text)) in cells.into_iter().enumerate() {
            if kind == HtmlCellKind::Header {
                current_key = (!text.is_empty()).then_some(text);
            } else if !text.is_empty() {
                emitted = true;
                let col_u32 = u32::try_from(col_idx).unwrap_or(u32::MAX);
                if let Some((t_sheet, t_row, t_col)) = target
                    && t_row == table.data_row_idx
                    && t_col == col_u32
                    && format!("table_{}", table.table_id) == t_sheet
                {
                    let cname = current_key
                        .take()
                        .unwrap_or_else(|| format!("col_{col_idx}"));
                    *matched = Some(LocatedCell {
                        text,
                        column_name: Some(cname),
                    });
                    return;
                }
                let _ = current_key.take();
            }
        }
        if emitted {
            table.data_row_idx = table.data_row_idx.saturating_add(1);
        }
        return;
    }

    let td_vals: Vec<String> = cells.into_iter().map(|(_, s)| s).collect();
    if table.headers.is_empty() && table.pending_first_td_row.is_none() && table.data_row_idx == 0 {
        table.pending_first_td_row = Some(td_vals);
        return;
    }
    if let Some(pending) = table.pending_first_td_row.take() {
        table.set_headers(pending);
    }
    let has_non_empty = td_vals.iter().any(|v| !v.is_empty());
    check_html_row_cells(
        table.table_id,
        table.data_row_idx,
        &table.headers,
        &td_vals,
        target,
        matched,
    );
    if has_non_empty {
        table.data_row_idx = table.data_row_idx.saturating_add(1);
    }
}

fn check_html_row_cells(
    table_id: u32,
    row_idx: u32,
    headers: &[String],
    cells: &[String],
    target: Option<(&str, u32, u32)>,
    matched: &mut Option<LocatedCell>,
) {
    let Some((t_sheet, t_row, t_col)) = target else {
        return;
    };
    if t_row != row_idx || format!("table_{table_id}") != t_sheet {
        return;
    }
    if let Some(val) = cells.get(t_col as usize) {
        let cname = headers
            .get(t_col as usize)
            .filter(|h| !h.is_empty())
            .cloned()
            .unwrap_or_else(|| format!("col_{t_col}"));
        *matched = Some(LocatedCell {
            text: val.clone(),
            column_name: Some(cname),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use encoding_rs::WINDOWS_1251;
    use quick_xml::events::BytesRef;

    use super::*;

    struct TruncatedSource {
        data: Vec<u8>,
        reported_len: u64,
        zero_reads: AtomicUsize,
    }

    impl TruncatedSource {
        fn new(data: Vec<u8>, reported_len: u64) -> Self {
            Self {
                data,
                reported_len,
                zero_reads: AtomicUsize::new(0),
            }
        }
    }

    impl RandomAccessSource for TruncatedSource {
        fn len(&self) -> u64 {
            self.reported_len
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let off = usize::try_from(offset).unwrap_or(usize::MAX);
            if off >= self.data.len() {
                if self.zero_reads.fetch_add(1, Ordering::SeqCst) >= 8 {
                    return Err(io::Error::other("premature EOF loop detected"));
                }
                return Ok(0);
            }
            let avail = &self.data[off..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
    }

    #[test]
    fn f1_transcoder_terminates_on_premature_eof_utf8_and_cp1251() {
        let utf8_src = TruncatedSource::new(b"hello".to_vec(), 64);
        let mut utf8_reader = SourceUtf8Transcoder::new(&utf8_src, TextEncoding::Utf8, 0);
        let mut utf8_out = String::new();
        utf8_reader.read_to_string(&mut utf8_out).unwrap();
        assert_eq!(utf8_out, "hello");
        assert!(utf8_src.zero_reads.load(Ordering::SeqCst) <= 1);

        let mut split_utf8 = b"ok".to_vec();
        split_utf8.push(0xD0);
        let utf8_split_src = TruncatedSource::new(split_utf8, 64);
        let mut utf8_split_reader =
            SourceUtf8Transcoder::new(&utf8_split_src, TextEncoding::Utf8, 0);
        let mut utf8_split_out = String::new();
        utf8_split_reader
            .read_to_string(&mut utf8_split_out)
            .unwrap();
        assert_eq!(utf8_split_out, "ok\u{FFFD}");
        assert!(utf8_split_src.zero_reads.load(Ordering::SeqCst) <= 1);

        let (cp_bytes, _, _) = WINDOWS_1251.encode("Привет");
        let cp_src = TruncatedSource::new(cp_bytes.into_owned(), 64);
        let mut cp_reader = SourceUtf8Transcoder::new(&cp_src, TextEncoding::Windows1251, 0);
        let mut cp_out = String::new();
        cp_reader.read_to_string(&mut cp_out).unwrap();
        assert_eq!(cp_out, "Привет");
        assert!(cp_src.zero_reads.load(Ordering::SeqCst) <= 1);
    }

    #[test]
    fn f3_append_xml_general_ref_respects_max_text() {
        let mut buf = String::from("abcd");
        let max_text = 6;

        append_xml_general_ref(&BytesRef::new("amp"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&");

        append_xml_general_ref(&BytesRef::new("#x1F600"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&");

        append_xml_general_ref(&BytesRef::new("foo"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&");

        append_xml_general_ref(&BytesRef::new("#65"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&A");

        append_xml_general_ref(&BytesRef::new("lt"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&A");
        assert!(buf.len() <= max_text);
    }
}

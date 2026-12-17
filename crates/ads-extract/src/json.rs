//! Zero-DOM streaming pull extractor for `JSON` (`struson`) and `JSONL`/`NDJSON`.

use std::borrow::Cow;
use std::io::{self, BufRead, BufReader, Cursor, Read};
use std::rc::Rc;

use ads_sink::StructuralUnit;
use ads_types::LocatorSegment;
use memchr::memchr;
use struson::reader::{
    JsonReader, JsonStreamReader, ReaderError, ReaderSettings, SyntaxErrorKind, ValueType,
};

use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, fast_scan_byte_cap};
use crate::structured::{
    InputReadAdapter, JsonPathBuilder, MAX_INLINE_SCALAR_BYTES, ProgressTracker,
    TranscodingStreamRead, TranscodingStreamShared, decode_probe_text, ext_matches,
    flush_record_batch, mime_matches, probe_has_more, push_record_field,
    read_initial_head_and_encoding, trim_ascii_leading_ws,
};
use crate::text::{
    DetectedSample, TextEncoding, decode_slice_with_map, detect_text_encoding,
    incomplete_utf8_tail_len,
};

const JSON_EXTENSIONS: &[&str] = &["json", "jsonl", "ndjson"];
const JSON_MIMES: &[&str] = &[
    "application/json",
    "application/x-ndjson",
    "application/jsonl",
    "text/json",
];

const MAX_JSONL_LINE_BYTES: usize = 4 * 1024 * 1024;
const JSONL_PROGRESS_ROW_INTERVAL: u64 = 256;
const MAX_TOTAL_BUFFERED_BATCH_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 256;

/// Pure-Rust zero-DOM streaming extractor for `JSON` and `JSONL`/`NDJSON` (`builtin.json`).
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonExtractor;

impl JsonExtractor {
    /// Creates a new [`JsonExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for JsonExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.json", "json", ExtractorTier::BuiltinStandard)
            .with_priority(10)
            .with_fast_scan(true)
            .with_structured_records(true)
            .with_extensions(JSON_EXTENSIONS.iter().copied())
            .with_mime_types(JSON_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") || info.head.starts_with(b"PK\x03\x04") {
            return ProbeMatch::None;
        }

        let ext = info.effective_extension();
        let ext_is_json = ext_matches(ext, JSON_EXTENSIONS);
        let mime_is_json = mime_matches(info.mime_hint, JSON_MIMES);

        let has_more = probe_has_more(info.head.len(), info.total_len);
        let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(info.head, has_more)
        else {
            return ProbeMatch::None;
        };

        let raw_body = &info.head[bom_len..];
        let decoded_cow;
        let body = if encoding.is_utf16() {
            decoded_cow = decode_probe_text(raw_body, encoding, has_more);
            decoded_cow.as_deref().map_or(&[][..], str::as_bytes)
        } else {
            raw_body
        };

        let trimmed = trim_ascii_leading_ws(body);
        if !trimmed.is_empty() && probe_json_prefix(trimmed, has_more) {
            return ProbeMatch::Magic;
        }

        if ext_is_json || mime_is_json {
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

        // Read a small leading window to auto-detect encoding and JSON vs JSONL vs empty input
        // without loading the whole stream into memory.
        let (head, encoding, bom_len) = read_initial_head_and_encoding(input, ctx)?;
        let confirmed_eof = input
            .known_len()
            .map_or(head.len() < PROBE_HEAD_MAX_BYTES, |total| {
                total <= u64::try_from(head.len()).unwrap_or(u64::MAX)
            });
        let has_more = !confirmed_eof;

        let raw_body = &head[bom_len..];
        let decoded_head;
        let body = if encoding.is_utf16() {
            decoded_head = decode_probe_text(raw_body, encoding, has_more).unwrap_or_default();
            decoded_head.as_bytes()
        } else {
            raw_body
        };

        let trimmed = trim_ascii_leading_ws(body);
        if trimmed.is_empty() && confirmed_eof {
            emitter.mark_committed()?;
            if !head.is_empty() {
                emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: u64::try_from(head.len()).unwrap_or(u64::MAX),
                    structural: None,
                })?;
            }
            return Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(encoding.name().to_owned()),
                detected_format: None,
            });
        }

        let is_jsonl = looks_like_jsonl(body);
        if is_jsonl {
            extract_jsonl(input, &head, encoding, bom_len, ctx, emitter)
        } else {
            extract_json(input, head, encoding, bom_len, ctx, emitter)
        }
    }
}

/// Probes whether `trimmed` starts with valid JSON object/array structure (or JSONL lines).
fn probe_json_prefix(trimmed: &[u8], has_more: bool) -> bool {
    let Some(&first) = trimmed.first() else {
        return false;
    };
    if !matches!(first, b'{' | b'[') {
        return false;
    }

    let settings = ReaderSettings {
        allow_multiple_top_level: true,
        track_path: false,
        ..Default::default()
    };
    let mut reader = JsonStreamReader::new_custom(Cursor::new(trimmed), settings);
    match first {
        b'{' => probe_object_prefix(&mut reader, has_more),
        b'[' => probe_array_prefix(&mut reader, has_more),
        _ => false,
    }
}

fn is_truncated_eof_error(err: &ReaderError, has_more: bool) -> bool {
    if !has_more {
        return false;
    }
    match err {
        ReaderError::SyntaxError(syntax) => {
            matches!(syntax.kind, SyntaxErrorKind::IncompleteDocument)
        }
        ReaderError::IoError { error, .. } => error.kind() == io::ErrorKind::UnexpectedEof,
        _ => false,
    }
}

fn probe_object_prefix<R: Read>(reader: &mut JsonStreamReader<R>, has_more: bool) -> bool {
    if reader.begin_object().is_err() {
        return false;
    }
    match reader.has_next() {
        Ok(false) => reader.end_object().is_ok(),
        Ok(true) => match reader.next_name() {
            Ok(_) => match reader.peek() {
                Ok(_) => true,
                Err(ref err) => is_truncated_eof_error(err, has_more),
            },
            Err(ref err) => is_truncated_eof_error(err, has_more),
        },
        Err(ref err) => is_truncated_eof_error(err, has_more),
    }
}

fn probe_array_prefix<R: Read>(reader: &mut JsonStreamReader<R>, has_more: bool) -> bool {
    for _ in 0..MAX_JSON_DEPTH {
        if reader.begin_array().is_err() {
            return false;
        }
        match reader.has_next() {
            Ok(false) => return reader.end_array().is_ok(),
            Ok(true) => match reader.peek() {
                Ok(ValueType::Object) => return probe_object_prefix(reader, has_more),
                Ok(ValueType::Array) => {}
                Ok(ValueType::String) => {
                    return match reader.next_str() {
                        Ok(_) => true,
                        Err(ref err) => is_truncated_eof_error(err, has_more),
                    };
                }
                Ok(ValueType::Number) => {
                    return match reader.next_number_as_str() {
                        Ok(_) => true,
                        Err(ref err) => is_truncated_eof_error(err, has_more),
                    };
                }
                Ok(ValueType::Boolean) => {
                    return match reader.next_bool() {
                        Ok(_) => true,
                        Err(ref err) => is_truncated_eof_error(err, has_more),
                    };
                }
                Ok(ValueType::Null) => {
                    return match reader.next_null() {
                        Ok(()) => true,
                        Err(ref err) => is_truncated_eof_error(err, has_more),
                    };
                }
                Err(ref err) => return is_truncated_eof_error(err, has_more),
            },
            Err(ref err) => return is_truncated_eof_error(err, has_more),
        }
    }
    false
}

fn looks_like_jsonl(body: &[u8]) -> bool {
    let trimmed = trim_ascii_leading_ws(body);
    let Some(nl_pos) = memchr(b'\n', trimmed) else {
        return false;
    };
    let first_line = &trimmed[..nl_pos];
    let first_trimmed = trim_ascii_leading_ws(first_line);
    if !matches!(first_trimmed.first(), Some(b'{' | b'[')) {
        return false;
    }

    // First line must be a complete standalone JSON value on its own.
    let mut reader = JsonStreamReader::new(Cursor::new(first_trimmed));
    if reader.skip_value().is_err() || reader.consume_trailing_whitespace().is_err() {
        return false;
    }

    // Check that non-empty subsequent content starts another JSON value.
    let rest = trim_ascii_leading_ws(&trimmed[nl_pos + 1..]);
    matches!(
        rest.first(),
        Some(b'{' | b'[' | b'"' | b't' | b'f' | b'n' | b'-' | b'0'..=b'9')
    )
}

trait JsonByteStream: Read {
    fn json_bytes_read(&self) -> u64;
    fn json_was_cancelled(&self) -> bool;
    fn json_hit_byte_cap(&self) -> bool;
    fn json_take_error(&mut self) -> Option<ExtractError>;
}

impl<R: Read> JsonByteStream for InputReadAdapter<'_, '_, '_, R> {
    fn json_bytes_read(&self) -> u64 {
        self.bytes_read()
    }

    fn json_was_cancelled(&self) -> bool {
        self.was_cancelled()
    }

    fn json_hit_byte_cap(&self) -> bool {
        self.hit_byte_cap()
    }

    fn json_take_error(&mut self) -> Option<ExtractError> {
        self.take_io_error()
    }
}

impl JsonByteStream for TranscodingStreamRead<'_, '_, '_, '_> {
    fn json_bytes_read(&self) -> u64 {
        self.bytes_read()
    }

    fn json_was_cancelled(&self) -> bool {
        false
    }

    fn json_hit_byte_cap(&self) -> bool {
        self.hit_byte_cap()
    }

    fn json_take_error(&mut self) -> Option<ExtractError> {
        self.take_error()
    }
}

fn extract_json(
    input: &mut ExtractInput<'_>,
    head: Vec<u8>,
    encoding: TextEncoding,
    bom_len: usize,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let byte_cap = fast_scan_byte_cap(ctx.read_plan)?;
    let allow_truncated = byte_cap.is_some();
    if encoding.is_utf16() {
        let shared = TranscodingStreamShared::new(bom_len);
        let mut stream = TranscodingStreamRead::new(
            input,
            ctx,
            encoding,
            head,
            bom_len,
            byte_cap,
            Rc::clone(&shared),
        );
        emitter.mark_committed()?;
        let mut progress = ProgressTracker::new();
        stream_json_reader(
            &mut stream,
            ctx,
            emitter,
            &mut progress,
            None,
            allow_truncated,
            true,
            false,
        )?;
        let bytes_read = stream.bytes_read();
        let estimated = allow_truncated && stream.hit_byte_cap();
        progress.flush(bytes_read, None, emitter)?;
        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(encoding.name().to_owned()),
            detected_format: None,
        })
    } else {
        let mut chained = Cursor::new(head).chain(input);
        let mut adapter = InputReadAdapter::new(&mut chained, ctx, byte_cap, true);
        emitter.mark_committed()?;
        let mut progress = ProgressTracker::new();
        stream_json_reader(
            &mut adapter,
            ctx,
            emitter,
            &mut progress,
            None,
            allow_truncated,
            true,
            false,
        )?;
        progress.flush(adapter.bytes_read(), None, emitter)?;
        let estimated = allow_truncated && adapter.hit_byte_cap();
        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(String::from("UTF-8")),
            detected_format: None,
        })
    }
}

fn map_struson_err<S: JsonByteStream>(
    err: ReaderError,
    stream: &mut S,
    ctx: &ExtractContext<'_>,
    allow_truncated: bool,
) -> Result<(), ExtractError> {
    if stream.json_was_cancelled() || ctx.is_cancelled() {
        return Err(ExtractError::Cancelled);
    }
    if let Some(io_err) = stream.json_take_error() {
        return Err(io_err);
    }
    if allow_truncated && stream.json_hit_byte_cap() {
        return Ok(());
    }
    match err {
        ReaderError::IoError { error, .. } if error.kind() == io::ErrorKind::InvalidData => {
            Err(ExtractError::Corrupt(error.to_string()))
        }
        other => Err(ExtractError::Corrupt(other.to_string())),
    }
}

enum JsonVisitErr {
    Reader(ReaderError),
    StringIo(io::Error),
    Extract(ExtractError),
}

impl From<ReaderError> for JsonVisitErr {
    fn from(err: ReaderError) -> Self {
        Self::Reader(err)
    }
}

impl From<ExtractError> for JsonVisitErr {
    fn from(err: ExtractError) -> Self {
        Self::Extract(err)
    }
}

enum JsonFrame {
    Object {
        pushed_path: bool,
        fields: Vec<OwnedRecordField>,
        batch_bytes: usize,
    },
    Array {
        pushed_path: bool,
        parent_key: Option<String>,
        next_index: u64,
        fields: Vec<OwnedRecordField>,
        batch_bytes: usize,
    },
}

struct JsonVisitState<'a, 'b, 'c> {
    ctx: &'a ExtractContext<'c>,
    emitter: &'a mut AttemptEmitter<'b>,
    progress: &'a mut ProgressTracker,
    path: JsonPathBuilder,
    frames: Vec<JsonFrame>,
    total_buffered_bytes: usize,
    extra_locator: Option<LocatorSegment>,
    top_level_array_as_row: bool,
}

impl<'a, 'b, 'c> JsonVisitState<'a, 'b, 'c> {
    fn new(
        ctx: &'a ExtractContext<'c>,
        emitter: &'a mut AttemptEmitter<'b>,
        progress: &'a mut ProgressTracker,
        path: JsonPathBuilder,
        extra_locator: Option<LocatorSegment>,
        top_level_array_as_row: bool,
    ) -> Self {
        Self {
            ctx,
            emitter,
            progress,
            path,
            frames: Vec::with_capacity(16),
            total_buffered_bytes: 0,
            extra_locator,
            top_level_array_as_row,
        }
    }

    fn check_depth(&self) -> Result<(), ExtractError> {
        if self.frames.len() >= MAX_JSON_DEPTH {
            Err(ExtractError::Corrupt(String::from(
                "JSON nesting depth exceeds maximum limit",
            )))
        } else {
            Ok(())
        }
    }

    fn flush_top_batch(&mut self) -> Result<(), ExtractError> {
        let total_buffered = &mut self.total_buffered_bytes;
        let emitter = &mut *self.emitter;
        if let Some(
            JsonFrame::Object {
                fields,
                batch_bytes,
                ..
            }
            | JsonFrame::Array {
                fields,
                batch_bytes,
                ..
            },
        ) = self.frames.last_mut()
        {
            flush_record_batch(fields, batch_bytes, total_buffered, emitter)?;
        }
        Ok(())
    }

    fn maybe_flush_budget(&mut self) -> Result<(), ExtractError> {
        if self.total_buffered_bytes >= MAX_TOTAL_BUFFERED_BATCH_BYTES {
            self.flush_top_batch()?;
        }
        Ok(())
    }

    fn push_to_top_batch(
        &mut self,
        name: String,
        value: String,
        loc: Vec<LocatorSegment>,
    ) -> Result<(), ExtractError> {
        let total_buffered = &mut self.total_buffered_bytes;
        let emitter = &mut *self.emitter;
        if let Some(
            JsonFrame::Object {
                fields,
                batch_bytes,
                ..
            }
            | JsonFrame::Array {
                fields,
                batch_bytes,
                ..
            },
        ) = self.frames.last_mut()
        {
            push_record_field(
                fields,
                batch_bytes,
                total_buffered,
                name,
                value,
                loc,
                emitter,
            )?;
        }
        Ok(())
    }

    fn flush_and_pop_frame(&mut self, frame: JsonFrame) -> Result<(), ExtractError> {
        let (pushed_path, mut fields, mut batch_bytes) = match frame {
            JsonFrame::Object {
                pushed_path,
                fields,
                batch_bytes,
            }
            | JsonFrame::Array {
                pushed_path,
                fields,
                batch_bytes,
                ..
            } => (pushed_path, fields, batch_bytes),
        };
        flush_record_batch(
            &mut fields,
            &mut batch_bytes,
            &mut self.total_buffered_bytes,
            self.emitter,
        )?;
        if pushed_path {
            self.path.pop();
        }
        Ok(())
    }

    fn flush_all(&mut self) -> Result<(), ExtractError> {
        while let Some(frame) = self.frames.pop() {
            self.flush_and_pop_frame(frame)?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_json_reader<S: JsonByteStream>(
    stream: &mut S,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
    extra_locator: Option<LocatorSegment>,
    allow_truncated: bool,
    allow_multi: bool,
    top_level_array_as_row: bool,
) -> Result<(), ExtractError> {
    let settings = ReaderSettings {
        allow_multiple_top_level: allow_multi,
        track_path: false,
        ..Default::default()
    };
    let mut reader = JsonStreamReader::new_custom(stream, settings);
    let mut state = JsonVisitState::new(
        ctx,
        emitter,
        progress,
        JsonPathBuilder::new(),
        extra_locator,
        top_level_array_as_row,
    );

    let visit_res = visit_stream_values(&mut reader, &mut state, allow_multi);
    match visit_res {
        Ok(()) => {
            state.flush_all()?;
            if !allow_truncated && let Err(err) = reader.consume_trailing_whitespace() {
                if ctx.is_cancelled() {
                    return Err(ExtractError::Cancelled);
                }
                return Err(ExtractError::Corrupt(err.to_string()));
            }
            Ok(())
        }
        Err(JsonVisitErr::Extract(e)) => Err(e),
        Err(JsonVisitErr::Reader(err)) => {
            let stream_ref = reader.reader_mut();
            map_struson_err(err, *stream_ref, ctx, allow_truncated)?;
            state.flush_all()
        }
        Err(JsonVisitErr::StringIo(err)) => {
            let stream_ref = reader.reader_mut();
            if stream_ref.json_was_cancelled() || ctx.is_cancelled() {
                return Err(ExtractError::Cancelled);
            }
            if let Some(io_err) = stream_ref.json_take_error() {
                return Err(io_err);
            }
            if allow_truncated && stream_ref.json_hit_byte_cap() {
                state.flush_all()?;
                return Ok(());
            }
            Err(ExtractError::Corrupt(err.to_string()))
        }
    }
}

fn visit_stream_values<S: JsonByteStream>(
    reader: &mut JsonStreamReader<&mut S>,
    state: &mut JsonVisitState<'_, '_, '_>,
    allow_multi: bool,
) -> Result<(), JsonVisitErr> {
    match reader.peek() {
        Ok(_) => {}
        Err(ReaderError::UnexpectedStructure { .. }) => return Ok(()),
        Err(err) => return Err(err.into()),
    }

    visit_top_value(reader, state)?;

    if allow_multi {
        let mut record_idx = 1u64;
        while reader.has_next()? {
            state.ctx.check_cancelled()?;
            state.path.push_index(record_idx);
            let res = visit_top_value(reader, state);
            state.path.pop();
            res?;
            record_idx = record_idx.saturating_add(1);
        }
    }

    Ok(())
}

fn visit_top_value<S: JsonByteStream>(
    reader: &mut JsonStreamReader<&mut S>,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), JsonVisitErr> {
    state.ctx.check_cancelled()?;
    match reader.peek()? {
        ValueType::Object => {
            reader.begin_object()?;
            state.frames.push(JsonFrame::Object {
                pushed_path: false,
                fields: Vec::new(),
                batch_bytes: 0,
            });
        }
        ValueType::Array => {
            reader.begin_array()?;
            state.frames.push(JsonFrame::Array {
                pushed_path: false,
                parent_key: state.top_level_array_as_row.then(String::new),
                next_index: 0,
                fields: Vec::new(),
                batch_bytes: 0,
            });
        }
        ValueType::String => {
            let loc = build_locators(state.extra_locator.as_ref(), state.path.current());
            return emit_json_string(reader, None, loc, state);
        }
        ValueType::Number => {
            let val = reader.next_number_as_string()?;
            emit_root_scalar(val, state)?;
            return Ok(());
        }
        ValueType::Boolean => {
            let b = reader.next_bool()?;
            emit_root_scalar(if b { "true" } else { "false" }.to_owned(), state)?;
            return Ok(());
        }
        ValueType::Null => {
            reader.next_null()?;
            return Ok(());
        }
    }

    while !state.frames.is_empty() {
        state.ctx.check_cancelled()?;
        let bytes_read = reader.reader_mut().json_bytes_read();
        state.progress.maybe_emit(bytes_read, None, state.emitter)?;

        if !reader.has_next()? {
            let is_obj = matches!(state.frames.last(), Some(JsonFrame::Object { .. }));
            if is_obj {
                reader.end_object()?;
            } else {
                reader.end_array()?;
            }
            if let Some(frame) = state.frames.pop() {
                state.flush_and_pop_frame(frame)?;
            }
            continue;
        }

        let is_obj = matches!(state.frames.last(), Some(JsonFrame::Object { .. }));
        if is_obj {
            visit_object_member_step(reader, state)?;
        } else {
            visit_array_item_step(reader, state)?;
        }
    }

    Ok(())
}

fn visit_object_member_step<S: JsonByteStream>(
    reader: &mut JsonStreamReader<&mut S>,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), JsonVisitErr> {
    let key = reader.next_name_owned()?;
    match reader.peek()? {
        ValueType::Object => {
            state.check_depth()?;
            state.maybe_flush_budget()?;
            reader.begin_object()?;
            state.path.push_member(&key);
            state.frames.push(JsonFrame::Object {
                pushed_path: true,
                fields: Vec::new(),
                batch_bytes: 0,
            });
        }
        ValueType::Array => {
            state.check_depth()?;
            state.maybe_flush_budget()?;
            reader.begin_array()?;
            state.path.push_member(&key);
            state.frames.push(JsonFrame::Array {
                pushed_path: true,
                parent_key: Some(key),
                next_index: 0,
                fields: Vec::new(),
                batch_bytes: 0,
            });
        }
        ValueType::String => {
            let loc = build_locators(
                state.extra_locator.as_ref(),
                state.path.format_with_member(&key),
            );
            emit_json_string(reader, Some(&key), loc, state)?;
        }
        ValueType::Number => {
            let val = reader.next_number_as_string()?;
            let loc = build_locators(
                state.extra_locator.as_ref(),
                state.path.format_with_member(&key),
            );
            state.push_to_top_batch(key, val, loc)?;
        }
        ValueType::Boolean => {
            let b = reader.next_bool()?;
            let loc = build_locators(
                state.extra_locator.as_ref(),
                state.path.format_with_member(&key),
            );
            state.push_to_top_batch(
                key,
                if b {
                    String::from("true")
                } else {
                    String::from("false")
                },
                loc,
            )?;
        }
        ValueType::Null => {
            reader.next_null()?;
        }
    }
    Ok(())
}

fn visit_array_item_step<S: JsonByteStream>(
    reader: &mut JsonStreamReader<&mut S>,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), JsonVisitErr> {
    let (idx, parent_key) = match state.frames.last_mut() {
        Some(JsonFrame::Array {
            next_index,
            parent_key,
            ..
        }) => {
            let idx = *next_index;
            *next_index = next_index.saturating_add(1);
            (idx, parent_key.clone())
        }
        _ => return Ok(()),
    };

    match reader.peek()? {
        ValueType::Object => {
            state.check_depth()?;
            state.maybe_flush_budget()?;
            reader.begin_object()?;
            state.path.push_index(idx);
            state.frames.push(JsonFrame::Object {
                pushed_path: true,
                fields: Vec::new(),
                batch_bytes: 0,
            });
        }
        ValueType::Array => {
            state.check_depth()?;
            state.maybe_flush_budget()?;
            reader.begin_array()?;
            state.path.push_index(idx);
            state.frames.push(JsonFrame::Array {
                pushed_path: true,
                parent_key: Some(String::new()),
                next_index: 0,
                fields: Vec::new(),
                batch_bytes: 0,
            });
        }
        ValueType::String => {
            let loc = build_locators(
                state.extra_locator.as_ref(),
                state.path.format_with_index(idx),
            );
            emit_json_string(reader, parent_key.as_deref(), loc, state)?;
        }
        ValueType::Number | ValueType::Boolean => {
            let val = if reader.peek()? == ValueType::Number {
                reader.next_number_as_string()?
            } else if reader.next_bool()? {
                String::from("true")
            } else {
                String::from("false")
            };
            let loc = build_locators(
                state.extra_locator.as_ref(),
                state.path.format_with_index(idx),
            );
            if let Some(pkey) = parent_key {
                state.push_to_top_batch(pkey, val, loc)?;
            } else {
                state.emitter.emit(ExtractEvent::TextChunk {
                    text: Cow::Owned(val),
                    locator_segments: loc,
                    base_offset: None,
                    encoding: Some(String::from("UTF-8")),
                    offset_map: None,
                })?;
            }
        }
        ValueType::Null => {
            reader.next_null()?;
        }
    }
    Ok(())
}

fn emit_root_scalar(
    val: String,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), ExtractError> {
    if val.is_empty() {
        return Ok(());
    }
    let loc = build_locators(state.extra_locator.as_ref(), state.path.current());
    state.emitter.emit(ExtractEvent::TextChunk {
        text: Cow::Owned(val),
        locator_segments: loc,
        base_offset: None,
        encoding: Some(String::from("UTF-8")),
        offset_map: None,
    })
}

fn emit_json_string<S: JsonByteStream>(
    reader: &mut JsonStreamReader<&mut S>,
    field_name: Option<&str>,
    locator: Vec<LocatorSegment>,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), JsonVisitErr> {
    let mut str_reader = reader.next_string_reader()?;
    let mut buf = Vec::with_capacity(512);
    let mut chunk_scratch = [0u8; 8192];
    let mut streamed_giant = false;

    loop {
        match str_reader.read(&mut chunk_scratch) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk_scratch[..n]);
                if buf.len() > MAX_INLINE_SCALAR_BYTES {
                    if !streamed_giant {
                        streamed_giant = true;
                        if field_name.is_some() {
                            state.flush_top_batch()?;
                        }
                    }
                    let tail = incomplete_utf8_tail_len(&buf);
                    let valid_len = buf.len().saturating_sub(tail);
                    if valid_len > 0 {
                        let text = std::str::from_utf8(&buf[..valid_len])
                            .map_err(|e| ExtractError::Corrupt(e.to_string()))?;
                        state.emitter.emit(ExtractEvent::TextChunk {
                            text: Cow::Borrowed(text),
                            locator_segments: locator.clone(),
                            base_offset: None,
                            encoding: Some(String::from("UTF-8")),
                            offset_map: None,
                        })?;
                        buf.drain(..valid_len);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(JsonVisitErr::StringIo(err)),
        }
    }
    drop(str_reader);

    if streamed_giant {
        if !buf.is_empty() {
            let text =
                std::str::from_utf8(&buf).map_err(|e| ExtractError::Corrupt(e.to_string()))?;
            state.emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed(text),
                locator_segments: locator,
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
        }
        return Ok(());
    }

    let text = String::from_utf8(buf).map_err(|e| ExtractError::Corrupt(e.to_string()))?;

    if let Some(name) = field_name {
        state.push_to_top_batch(name.to_owned(), text, locator)?;
    } else if !text.is_empty() {
        state.emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Owned(text),
            locator_segments: locator,
            base_offset: None,
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })?;
    }

    Ok(())
}

fn build_locators(extra: Option<&LocatorSegment>, path: String) -> Vec<LocatorSegment> {
    match extra {
        Some(seg) => vec![seg.clone(), LocatorSegment::JsonPath { path }],
        None => vec![LocatorSegment::JsonPath { path }],
    }
}

fn extract_jsonl(
    input: &mut ExtractInput<'_>,
    head: &[u8],
    encoding: TextEncoding,
    bom_len: usize,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    if input.is_random_access() {
        let total_len = input.known_len().unwrap_or(0);
        let planned = ctx
            .read_plan
            .plan(total_len)
            .map_err(|e| ExtractError::Corrupt(e.to_string()))?;

        if planned.estimated {
            return extract_jsonl_random_access_fast_scan(
                input,
                &planned.windows,
                total_len,
                encoding,
                bom_len,
                ctx,
                emitter,
            );
        }
    }

    extract_jsonl_from_reader(input, head, encoding, bom_len, ctx, emitter)
}

#[inline]
const fn utf16_nl_unit(big_endian: bool) -> [u8; 2] {
    if big_endian {
        [0x00, b'\n']
    } else {
        [b'\n', 0x00]
    }
}

#[inline]
const fn utf16_cr_unit(big_endian: bool) -> [u8; 2] {
    if big_endian {
        [0x00, b'\r']
    } else {
        [b'\r', 0x00]
    }
}

fn find_utf16_unit_even(haystack: &[u8], unit: [u8; 2]) -> Option<usize> {
    let even_len = haystack.len() & !1;
    let mut i = 0usize;
    while i < even_len {
        if haystack[i] == unit[0] && haystack[i + 1] == unit[1] {
            return Some(i);
        }
        i += 2;
    }
    None
}

fn rfind_utf16_unit_even(haystack: &[u8], unit: [u8; 2]) -> Option<usize> {
    let mut i = haystack.len() & !1;
    while i >= 2 {
        i -= 2;
        if haystack[i] == unit[0] && haystack[i + 1] == unit[1] {
            return Some(i);
        }
    }
    None
}

fn align_window_start_to_newline(
    input: &ExtractInput<'_>,
    start: u64,
    end: u64,
    bom_len: u64,
    utf16_be: Option<bool>,
) -> Result<Option<u64>, ExtractError> {
    if let Some(big_endian) = utf16_be {
        let rel = start.saturating_sub(bom_len);
        let aligned_in = if rel % 2 == 1 {
            start.saturating_add(1)
        } else {
            start
        };
        if aligned_in >= end {
            return Ok(None);
        }
        if aligned_in <= bom_len {
            return Ok(Some(aligned_in));
        }
        let nl_unit = utf16_nl_unit(big_endian);
        let mut prev = [0u8; 2];
        input.read_exact_at(aligned_in - 2, &mut prev)?;
        if prev == nl_unit {
            return Ok(Some(aligned_in));
        }
        let mut probe_pos = aligned_in;
        let mut scratch = [0u8; 4096];
        while probe_pos < end {
            let rem = usize::try_from(end - probe_pos).unwrap_or(usize::MAX);
            let to_read = (rem & !1).min(scratch.len());
            if to_read < 2 {
                break;
            }
            let n = input.read_at(probe_pos, &mut scratch[..to_read])?;
            if n == 0 {
                break;
            }
            let even_n = n & !1;
            if let Some(nl) = find_utf16_unit_even(&scratch[..even_n], nl_unit) {
                let aligned = probe_pos + u64::try_from(nl).unwrap_or(0) + 2;
                return Ok((aligned < end).then_some(aligned));
            }
            if even_n == 0 {
                // Single odd byte returned on a 2-byte boundary; read 1 more byte to complete unit.
                let mut second = [0u8; 1];
                if input.read_at(probe_pos + 1, &mut second)? == 0 {
                    break;
                }
                if [scratch[0], second[0]] == nl_unit {
                    let aligned = probe_pos + 2;
                    return Ok((aligned < end).then_some(aligned));
                }
                probe_pos += 2;
            } else {
                probe_pos += u64::try_from(even_n).unwrap_or(0);
            }
        }
        return Ok(None);
    }

    if start <= bom_len {
        return Ok(Some(start));
    }
    let mut prev = [0u8; 1];
    input.read_exact_at(start - 1, &mut prev)?;
    if prev[0] == b'\n' {
        return Ok(Some(start));
    }
    let mut probe_pos = start;
    let mut scratch = [0u8; 4096];
    while probe_pos < end {
        let to_read = usize::try_from(end - probe_pos)
            .unwrap_or(usize::MAX)
            .min(scratch.len());
        let n = input.read_at(probe_pos, &mut scratch[..to_read])?;
        if n == 0 {
            break;
        }
        if let Some(nl) = memchr(b'\n', &scratch[..n]) {
            let aligned = probe_pos + u64::try_from(nl).unwrap_or(0) + 1;
            return Ok((aligned < end).then_some(aligned));
        }
        probe_pos += u64::try_from(n).unwrap_or(0);
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn parse_fast_scan_jsonl_window(
    window_buf: &[u8],
    start: u64,
    end: u64,
    total_len: u64,
    encoding: TextEncoding,
    utf16_be: Option<bool>,
    record_idx: &mut u64,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
) -> Result<u64, ExtractError> {
    if let Some(big_endian) = utf16_be {
        let nl_unit = utf16_nl_unit(big_endian);
        let cr_unit = utf16_cr_unit(big_endian);
        let parse_slice = if end < total_len && !window_buf.ends_with(&nl_unit) {
            let Some(last_nl) = rfind_utf16_unit_even(window_buf, nl_unit) else {
                return Ok(0);
            };
            &window_buf[..last_nl + 2]
        } else {
            window_buf
        };

        let mut offset = 0usize;
        while offset < parse_slice.len() {
            ctx.check_cancelled()?;
            let rel_end = find_utf16_unit_even(&parse_slice[offset..], nl_unit)
                .map_or(parse_slice.len(), |nl| offset + nl);
            let raw_line = &parse_slice[offset..rel_end];
            let trimmed_raw = raw_line.strip_suffix(&cr_unit).unwrap_or(raw_line);
            let utf8_line = decode_slice_with_map(trimmed_raw, 0, encoding).text;
            if !trim_ascii_leading_ws(utf8_line.as_bytes()).is_empty() {
                let abs_start = start + u64::try_from(offset).unwrap_or(0);
                let abs_end = start + u64::try_from(offset + trimmed_raw.len()).unwrap_or(0);
                parse_jsonl_line(
                    utf8_line.as_bytes(),
                    *record_idx,
                    Some((abs_start, abs_end)),
                    ctx,
                    emitter,
                    progress,
                )?;
                *record_idx = record_idx.saturating_add(1);
            }
            offset = if rel_end < parse_slice.len() {
                rel_end + 2
            } else {
                parse_slice.len()
            };
        }
        return Ok(u64::try_from(parse_slice.len()).unwrap_or(0));
    }

    let parse_slice = if end < total_len && !window_buf.ends_with(b"\n") {
        let Some(last_nl) = window_buf.iter().rposition(|&b| b == b'\n') else {
            return Ok(0);
        };
        &window_buf[..=last_nl]
    } else {
        window_buf
    };

    let mut offset = 0usize;
    while offset < parse_slice.len() {
        ctx.check_cancelled()?;
        let rel_end =
            memchr(b'\n', &parse_slice[offset..]).map_or(parse_slice.len(), |nl| offset + nl);
        let line = &parse_slice[offset..rel_end];
        let trimmed = trim_ascii_trailing_cr(line);
        if !trim_ascii_leading_ws(trimmed).is_empty() {
            let abs_start = start + u64::try_from(offset).unwrap_or(0);
            let abs_end = start + u64::try_from(offset + trimmed.len()).unwrap_or(0);
            parse_jsonl_line(
                trimmed,
                *record_idx,
                Some((abs_start, abs_end)),
                ctx,
                emitter,
                progress,
            )?;
            *record_idx = record_idx.saturating_add(1);
        }
        offset = if rel_end < parse_slice.len() {
            rel_end + 1
        } else {
            parse_slice.len()
        };
    }
    Ok(u64::try_from(parse_slice.len()).unwrap_or(0))
}

fn extract_jsonl_random_access_fast_scan(
    input: &mut ExtractInput<'_>,
    windows: &[ads_types::ByteWindow],
    total_len: u64,
    encoding: TextEncoding,
    bom_len_detected: usize,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    emitter.mark_committed()?;
    let mut progress = ProgressTracker::new();
    let utf16_be = match encoding {
        TextEncoding::Utf16Le => Some(false),
        TextEncoding::Utf16Be => Some(true),
        _ => None,
    };
    let bom_len = u64::try_from(bom_len_detected).unwrap_or(0);
    let mut bytes_scanned = bom_len;
    let mut record_idx = 0u64;

    for win in windows {
        ctx.check_cancelled()?;
        let raw_start = win.start.max(bom_len);
        let mut end = win.end.min(total_len);
        if utf16_be.is_some() {
            end -= end.saturating_sub(bom_len) % 2;
        }
        if raw_start >= end {
            continue;
        }
        let Some(start) = align_window_start_to_newline(input, raw_start, end, bom_len, utf16_be)?
        else {
            continue;
        };

        let len = usize::try_from(end - start).unwrap_or(usize::MAX);
        let mut window_buf = vec![0u8; len];
        input.read_exact_at(start, &mut window_buf)?;

        let delta = parse_fast_scan_jsonl_window(
            &window_buf,
            start,
            end,
            total_len,
            encoding,
            utf16_be,
            &mut record_idx,
            ctx,
            emitter,
            &mut progress,
        )?;
        bytes_scanned = bytes_scanned.saturating_add(delta);
        progress.maybe_emit(
            bytes_scanned,
            Some((StructuralUnit::Rows, record_idx, None)),
            emitter,
        )?;
    }

    progress.flush(
        bytes_scanned,
        Some((StructuralUnit::Rows, record_idx, None)),
        emitter,
    )?;

    Ok(ExtractOutcome::Completed {
        estimated: true,
        encoding: Some(encoding.name().to_owned()),
        detected_format: None,
    })
}

enum JsonlLineRead {
    Line { hit_eof: bool },
    Oversized { already_terminated: bool },
}

fn read_jsonl_line<R: BufRead>(
    buf_reader: &mut R,
    line_buf: &mut Vec<u8>,
    utf16_be: Option<bool>,
    ctx: &ExtractContext<'_>,
) -> Result<JsonlLineRead, ExtractError> {
    line_buf.clear();
    loop {
        ctx.check_cancelled()?;
        let avail = match buf_reader.fill_buf() {
            Ok(avail) => avail,
            Err(err) => {
                if ctx.is_cancelled() {
                    return Err(ExtractError::Cancelled);
                }
                return Err(ExtractError::from(err));
            }
        };
        if avail.is_empty() {
            return Ok(JsonlLineRead::Line { hit_eof: true });
        }
        if let Some(big_endian) = utf16_be {
            let nl_unit = utf16_nl_unit(big_endian);
            if line_buf.len() % 2 == 1 {
                let first = avail[0];
                let prev = line_buf[line_buf.len() - 1];
                buf_reader.consume(1);
                if [prev, first] == nl_unit {
                    line_buf.pop();
                    return Ok(JsonlLineRead::Line { hit_eof: false });
                }
                if line_buf.len().saturating_add(1) > MAX_JSONL_LINE_BYTES {
                    line_buf.push(first);
                    return Ok(JsonlLineRead::Oversized {
                        already_terminated: false,
                    });
                }
                line_buf.push(first);
                continue;
            }
            if let Some(nl) = find_utf16_unit_even(avail, nl_unit) {
                let take = &avail[..nl];
                let exceeded = line_buf.len().saturating_add(take.len()) > MAX_JSONL_LINE_BYTES;
                line_buf.extend_from_slice(take);
                buf_reader.consume(nl + 2);
                return Ok(if exceeded {
                    JsonlLineRead::Oversized {
                        already_terminated: true,
                    }
                } else {
                    JsonlLineRead::Line { hit_eof: false }
                });
            }
            let avail_len = avail.len();
            if line_buf.len().saturating_add(avail_len) > MAX_JSONL_LINE_BYTES {
                return Ok(JsonlLineRead::Oversized {
                    already_terminated: false,
                });
            }
            line_buf.extend_from_slice(avail);
            buf_reader.consume(avail_len);
        } else {
            if let Some(nl) = memchr(b'\n', avail) {
                let take = &avail[..nl];
                let exceeded = line_buf.len().saturating_add(take.len()) > MAX_JSONL_LINE_BYTES;
                line_buf.extend_from_slice(take);
                buf_reader.consume(nl + 1);
                return Ok(if exceeded {
                    JsonlLineRead::Oversized {
                        already_terminated: true,
                    }
                } else {
                    JsonlLineRead::Line { hit_eof: false }
                });
            }
            let avail_len = avail.len();
            if line_buf.len().saturating_add(avail_len) > MAX_JSONL_LINE_BYTES {
                return Ok(JsonlLineRead::Oversized {
                    already_terminated: false,
                });
            }
            line_buf.extend_from_slice(avail);
            buf_reader.consume(avail_len);
        }
    }
}

struct OversizedLineSpec {
    prefix: Vec<u8>,
    already_terminated: bool,
    file_offset: u64,
    record_idx: u64,
    allow_truncated: bool,
    encoding: TextEncoding,
}

fn stream_oversized_jsonl_line<R: Read>(
    spec: OversizedLineSpec,
    buf_reader: &mut BufReader<InputReadAdapter<'_, '_, '_, R>>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
) -> Result<(u64, bool), ExtractError> {
    let extra_locator = spec.already_terminated.then(|| {
        let len = u64::try_from(spec.prefix.len()).unwrap_or(0);
        LocatorSegment::FileByteRange {
            start: spec.file_offset,
            end: spec.file_offset.saturating_add(len),
        }
    });
    let utf16_be = match spec.encoding {
        TextEncoding::Utf16Le => Some(false),
        TextEncoding::Utf16Be => Some(true),
        _ => None,
    };
    let mut line_stream = OversizedLineReader::new(
        spec.prefix,
        buf_reader,
        ctx,
        spec.already_terminated,
        utf16_be,
    );

    let settings = ReaderSettings {
        allow_multiple_top_level: false,
        track_path: false,
        ..Default::default()
    };
    let mut path = JsonPathBuilder::new();
    path.push_index(spec.record_idx);
    let mut state = JsonVisitState::new(ctx, emitter, progress, path, extra_locator, true);

    let (outcome, adapter_cancelled, adapter_io_err, consumed) = if spec.encoding.is_utf16() {
        let mut transcoded_stream = Utf16SliceToUtf8Reader::new(&mut line_stream, spec.encoding);
        let mut utf16_adapter = InputReadAdapter::new(&mut transcoded_stream, ctx, None, false);
        let mut json_reader = JsonStreamReader::new_custom(&mut utf16_adapter, settings);
        let res = visit_top_value_optional(&mut json_reader, &mut state);
        let res = match res {
            Ok(()) => json_reader
                .consume_trailing_whitespace()
                .map_err(JsonVisitErr::from),
            Err(err) => Err(err),
        };
        let cancelled = utf16_adapter.json_was_cancelled();
        let io_err = utf16_adapter.json_take_error();
        (res, cancelled, io_err, line_stream.consumed_total)
    } else {
        let mut utf8_adapter = InputReadAdapter::new(&mut line_stream, ctx, None, false);
        let mut json_reader = JsonStreamReader::new_custom(&mut utf8_adapter, settings);
        let res = visit_top_value_optional(&mut json_reader, &mut state);
        let res = match res {
            Ok(()) => json_reader
                .consume_trailing_whitespace()
                .map_err(JsonVisitErr::from),
            Err(err) => Err(err),
        };
        let cancelled = utf8_adapter.json_was_cancelled();
        let io_err = utf8_adapter.json_take_error();
        (res, cancelled, io_err, line_stream.consumed_total)
    };
    let inner_hit_cap = buf_reader.get_ref().hit_byte_cap();
    let inner_cancelled = buf_reader.get_ref().was_cancelled();
    let inner_io_err = buf_reader.get_mut().take_io_error();

    match outcome {
        Ok(()) => {
            state.flush_all()?;
            Ok((consumed, inner_hit_cap))
        }
        Err(JsonVisitErr::Extract(e)) => Err(e),
        Err(err) => {
            if ctx.is_cancelled() || adapter_cancelled || inner_cancelled {
                return Err(ExtractError::Cancelled);
            }
            if let Some(io_err) = inner_io_err.or(adapter_io_err) {
                return Err(io_err);
            }
            if spec.allow_truncated && inner_hit_cap {
                state.flush_all()?;
                return Ok((consumed, true));
            }
            let msg = match err {
                JsonVisitErr::Reader(e) => e.to_string(),
                JsonVisitErr::StringIo(e) => e.to_string(),
                JsonVisitErr::Extract(e) => return Err(e),
            };
            Err(ExtractError::Corrupt(msg))
        }
    }
}

fn visit_top_value_optional<S: JsonByteStream>(
    reader: &mut JsonStreamReader<&mut S>,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), JsonVisitErr> {
    match reader.peek() {
        Ok(_) => visit_top_value(reader, state),
        Err(ReaderError::UnexpectedStructure { .. }) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_jsonl_line_buf(
    line_buf: &[u8],
    line_start: u64,
    encoding: TextEncoding,
    utf16_be: Option<bool>,
    record_idx: &mut u64,
    allow_truncated: bool,
    hit_eof: bool,
    hit_byte_cap: bool,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
) -> Result<(), ExtractError> {
    let (utf8_owned, raw_trimmed_len, line_slice): (String, usize, &[u8]) =
        if let Some(big_endian) = utf16_be {
            let cr_unit = utf16_cr_unit(big_endian);
            let trimmed_raw = line_buf.strip_suffix(&cr_unit).unwrap_or(line_buf);
            let decoded = decode_slice_with_map(trimmed_raw, 0, encoding).text;
            (decoded, trimmed_raw.len(), &[])
        } else {
            let trimmed = trim_ascii_trailing_cr(line_buf);
            (String::new(), trimmed.len(), trimmed)
        };
    let utf8_bytes = if utf16_be.is_some() {
        utf8_owned.as_bytes()
    } else {
        line_slice
    };

    if !trim_ascii_leading_ws(utf8_bytes).is_empty() {
        let line_end = line_start + u64::try_from(raw_trimmed_len).unwrap_or(0);
        let res = parse_jsonl_line(
            utf8_bytes,
            *record_idx,
            Some((line_start, line_end)),
            ctx,
            emitter,
            progress,
        );
        match res {
            Ok(()) => {}
            Err(ExtractError::Corrupt(_)) if allow_truncated && hit_eof && hit_byte_cap => {}
            Err(err) => return Err(err),
        }
        *record_idx = record_idx.saturating_add(1);
    }
    Ok(())
}

fn extract_jsonl_from_reader(
    input: &mut ExtractInput<'_>,
    head: &[u8],
    encoding: TextEncoding,
    bom_len: usize,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let byte_cap = fast_scan_byte_cap(ctx.read_plan)?;
    let allow_truncated = byte_cap.is_some();
    emitter.mark_committed()?;

    let utf16_be = match encoding {
        TextEncoding::Utf16Le => Some(false),
        TextEncoding::Utf16Be => Some(true),
        _ => None,
    };
    let (body_cap, initial_slice, skip_utf8_bom_in_adapter) = if utf16_be.is_some() {
        (
            byte_cap.map(|c| c.saturating_sub(u64::try_from(bom_len).unwrap_or(0))),
            &head[bom_len..],
            false,
        )
    } else {
        (byte_cap, head, true)
    };

    let mut chained = Cursor::new(initial_slice).chain(input);
    let adapter = InputReadAdapter::new(&mut chained, ctx, body_cap, skip_utf8_bom_in_adapter);
    let mut buf_reader = BufReader::with_capacity(64 * 1024, adapter);
    let mut progress = ProgressTracker::new();
    let (file_offset, record_idx) = drive_jsonl_reader_loop(
        &mut buf_reader,
        encoding,
        utf16_be,
        bom_len,
        allow_truncated,
        ctx,
        emitter,
        &mut progress,
    )?;

    if buf_reader.get_ref().was_cancelled() || ctx.is_cancelled() {
        return Err(ExtractError::Cancelled);
    }
    if let Some(io_err) = buf_reader.get_mut().take_io_error() {
        return Err(io_err);
    }

    progress.flush(
        file_offset,
        Some((StructuralUnit::Rows, record_idx, None)),
        emitter,
    )?;

    let estimated = allow_truncated && buf_reader.get_ref().hit_byte_cap();
    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(encoding.name().to_owned()),
        detected_format: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn drive_jsonl_reader_loop<R: Read>(
    buf_reader: &mut BufReader<InputReadAdapter<'_, '_, '_, R>>,
    encoding: TextEncoding,
    utf16_be: Option<bool>,
    bom_len: usize,
    allow_truncated: bool,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
) -> Result<(u64, u64), ExtractError> {
    let mut line_buf = Vec::with_capacity(1024);
    let mut file_offset = if utf16_be.is_some() {
        u64::try_from(bom_len).unwrap_or(0)
    } else {
        0u64
    };
    let mut bom_accounted = utf16_be.is_some();
    let mut record_idx = 0u64;

    loop {
        ctx.check_cancelled()?;
        let line_read = read_jsonl_line(buf_reader, &mut line_buf, utf16_be, ctx)?;
        if !bom_accounted {
            bom_accounted = true;
            file_offset = buf_reader.get_ref().bom_bytes_skipped();
        }

        let hit_eof = match line_read {
            JsonlLineRead::Oversized { already_terminated } => {
                let prefix = std::mem::take(&mut line_buf);
                let (consumed, hit_cap) = stream_oversized_jsonl_line(
                    OversizedLineSpec {
                        prefix,
                        already_terminated,
                        file_offset,
                        record_idx,
                        allow_truncated,
                        encoding,
                    },
                    buf_reader,
                    ctx,
                    emitter,
                    progress,
                )?;
                file_offset = file_offset.saturating_add(consumed);
                record_idx = record_idx.saturating_add(1);
                if hit_cap {
                    break;
                }
                continue;
            }
            JsonlLineRead::Line { hit_eof } => hit_eof,
        };

        if hit_eof && line_buf.is_empty() {
            break;
        }

        let nl_bytes = if hit_eof {
            0u64
        } else if utf16_be.is_some() {
            2u64
        } else {
            1u64
        };
        let line_len_with_nl = u64::try_from(line_buf.len()).unwrap_or(0) + nl_bytes;
        let line_start = file_offset;
        file_offset = file_offset.saturating_add(line_len_with_nl);

        let hit_cap = buf_reader.get_ref().hit_byte_cap();
        dispatch_jsonl_line_buf(
            &line_buf,
            line_start,
            encoding,
            utf16_be,
            &mut record_idx,
            allow_truncated,
            hit_eof,
            hit_cap,
            ctx,
            emitter,
            progress,
        )?;

        let structural = (record_idx % JSONL_PROGRESS_ROW_INTERVAL == 0).then_some((
            StructuralUnit::Rows,
            record_idx,
            None,
        ));
        progress.maybe_emit(file_offset, structural, emitter)?;

        if hit_eof {
            break;
        }
    }

    Ok((file_offset, record_idx))
}

fn parse_jsonl_line(
    line: &[u8],
    record_idx: u64,
    byte_range: Option<(u64, u64)>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
) -> Result<(), ExtractError> {
    let mut cursor = Cursor::new(line);
    let mut adapter = InputReadAdapter::new(&mut cursor, ctx, None, false);
    let extra_locator = byte_range.map(|(start, end)| LocatorSegment::FileByteRange { start, end });

    let settings = ReaderSettings {
        allow_multiple_top_level: false,
        track_path: false,
        ..Default::default()
    };
    let mut reader = JsonStreamReader::new_custom(&mut adapter, settings);
    let mut path = JsonPathBuilder::new();
    path.push_index(record_idx);
    let mut state = JsonVisitState::new(ctx, emitter, progress, path, extra_locator, true);

    match visit_top_value_optional(&mut reader, &mut state) {
        Ok(()) => {
            state.flush_all()?;
            if let Err(err) = reader.consume_trailing_whitespace() {
                if ctx.is_cancelled() {
                    return Err(ExtractError::Cancelled);
                }
                return Err(ExtractError::Corrupt(err.to_string()));
            }
            Ok(())
        }
        Err(JsonVisitErr::Extract(e)) => Err(e),
        Err(JsonVisitErr::Reader(err)) => {
            let adapter_ref = reader.reader_mut();
            map_struson_err(err, *adapter_ref, ctx, false)
        }
        Err(JsonVisitErr::StringIo(err)) => {
            if ctx.is_cancelled() {
                Err(ExtractError::Cancelled)
            } else {
                Err(ExtractError::Corrupt(err.to_string()))
            }
        }
    }
}

struct OversizedLineReader<'a, 'ctx, 'c, R: BufRead> {
    prefix: Vec<u8>,
    prefix_pos: usize,
    inner: &'a mut R,
    ctx: &'ctx ExtractContext<'c>,
    consumed_total: u64,
    done: bool,
    utf16_be: Option<bool>,
}

impl<'a, 'ctx, 'c, R: BufRead> OversizedLineReader<'a, 'ctx, 'c, R> {
    fn new(
        prefix: Vec<u8>,
        inner: &'a mut R,
        ctx: &'ctx ExtractContext<'c>,
        already_terminated: bool,
        utf16_be: Option<bool>,
    ) -> Self {
        let nl_len = u64::from(already_terminated) * if utf16_be.is_some() { 2 } else { 1 };
        let plen = u64::try_from(prefix.len()).unwrap_or(0);
        Self {
            prefix,
            prefix_pos: 0,
            inner,
            ctx,
            consumed_total: plen.saturating_add(nl_len),
            done: already_terminated,
            utf16_be,
        }
    }
}

impl<R: BufRead> OversizedLineReader<'_, '_, '_, R> {
    fn emit_pair_first_byte(&mut self, b0: u8, b1: u8, buf: &mut [u8]) -> usize {
        buf[0] = b0;
        self.prefix.clear();
        self.prefix.push(b1);
        self.prefix_pos = 0;
        self.consumed_total = self.consumed_total.saturating_add(2);
        1
    }

    fn read_utf16(&mut self, buf: &mut [u8], big_endian: bool) -> io::Result<usize> {
        let nl_unit = utf16_nl_unit(big_endian);
        let avail = self.inner.fill_buf()?;
        if avail.is_empty() {
            self.done = true;
            return Ok(0);
        }
        if let Some(nl) = find_utf16_unit_even(avail, nl_unit) {
            if nl == 0 {
                self.inner.consume(2);
                self.consumed_total = self.consumed_total.saturating_add(2);
                self.done = true;
                return Ok(0);
            }
            if buf.len() >= 2 {
                let n = nl.min(buf.len() & !1);
                buf[..n].copy_from_slice(&avail[..n]);
                self.inner.consume(n);
                self.consumed_total = self
                    .consumed_total
                    .saturating_add(u64::try_from(n).unwrap_or(0));
                if n == nl {
                    self.inner.consume(2);
                    self.consumed_total = self.consumed_total.saturating_add(2);
                    self.done = true;
                }
                return Ok(n);
            }
            let (b0, b1) = (avail[0], avail[1]);
            self.inner.consume(2);
            let out = self.emit_pair_first_byte(b0, b1, buf);
            if nl == 2 {
                self.inner.consume(2);
                self.consumed_total = self.consumed_total.saturating_add(2);
                self.done = true;
            }
            return Ok(out);
        }
        let even_avail = avail.len() & !1;
        if even_avail == 0 {
            let b0 = avail[0];
            self.inner.consume(1);
            let next = self.inner.fill_buf()?;
            if next.is_empty() {
                buf[0] = b0;
                self.consumed_total = self.consumed_total.saturating_add(1);
                self.done = true;
                return Ok(1);
            }
            let b1 = next[0];
            self.inner.consume(1);
            if [b0, b1] == nl_unit {
                self.consumed_total = self.consumed_total.saturating_add(2);
                self.done = true;
                return Ok(0);
            }
            if buf.len() >= 2 {
                buf[0] = b0;
                buf[1] = b1;
                self.consumed_total = self.consumed_total.saturating_add(2);
                return Ok(2);
            }
            return Ok(self.emit_pair_first_byte(b0, b1, buf));
        }
        if buf.len() >= 2 {
            let n = even_avail.min(buf.len() & !1);
            buf[..n].copy_from_slice(&avail[..n]);
            self.inner.consume(n);
            self.consumed_total = self
                .consumed_total
                .saturating_add(u64::try_from(n).unwrap_or(0));
            return Ok(n);
        }
        let (b0, b1) = (avail[0], avail[1]);
        self.inner.consume(2);
        Ok(self.emit_pair_first_byte(b0, b1, buf))
    }
}

impl<R: BufRead> Read for OversizedLineReader<'_, '_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ctx.is_cancelled() {
            return Err(io::Error::other("cancelled"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if self.prefix_pos < self.prefix.len() {
            let avail = &self.prefix[self.prefix_pos..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.prefix_pos += n;
            return Ok(n);
        }
        if self.done {
            return Ok(0);
        }
        if let Some(big_endian) = self.utf16_be {
            return self.read_utf16(buf, big_endian);
        }
        let avail = self.inner.fill_buf()?;
        if avail.is_empty() {
            self.done = true;
            return Ok(0);
        }
        if let Some(nl) = memchr(b'\n', avail) {
            let n = nl.min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.inner.consume(n);
            self.consumed_total = self
                .consumed_total
                .saturating_add(u64::try_from(n).unwrap_or(0));
            if n == nl {
                self.inner.consume(1);
                self.consumed_total = self.consumed_total.saturating_add(1);
                self.done = true;
            }
            return Ok(n);
        }
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.inner.consume(n);
        self.consumed_total = self
            .consumed_total
            .saturating_add(u64::try_from(n).unwrap_or(0));
        Ok(n)
    }
}

struct Utf16SliceToUtf8Reader<'a, R: Read> {
    inner: &'a mut R,
    decoder: encoding_rs::Decoder,
    raw_buf: Vec<u8>,
    utf8_buf: String,
    utf8_pos: usize,
    eof: bool,
    decoder_finished: bool,
}

impl<'a, R: Read> Utf16SliceToUtf8Reader<'a, R> {
    fn new(inner: &'a mut R, encoding: TextEncoding) -> Self {
        Self {
            inner,
            decoder: encoding.encoding_rs().new_decoder_without_bom_handling(),
            raw_buf: Vec::with_capacity(16 * 1024),
            utf8_buf: String::new(),
            utf8_pos: 0,
            eof: false,
            decoder_finished: false,
        }
    }
}

impl<R: Read> Read for Utf16SliceToUtf8Reader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.utf8_pos >= self.utf8_buf.len() {
            self.utf8_buf.clear();
            self.utf8_pos = 0;
            if !self.eof && self.raw_buf.len() < 16 * 1024 {
                let mut tmp = [0u8; 16 * 1024];
                match self.inner.read(&mut tmp) {
                    Ok(0) => self.eof = true,
                    Ok(n) => self.raw_buf.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            if self.raw_buf.is_empty() && self.eof {
                if !self.decoder_finished {
                    self.utf8_buf.reserve(16);
                    let _ = self
                        .decoder
                        .decode_to_string(&self.raw_buf, &mut self.utf8_buf, true);
                    self.decoder_finished = true;
                    if !self.utf8_buf.is_empty() {
                        break;
                    }
                }
                return Ok(0);
            }
            let cap = self
                .decoder
                .max_utf8_buffer_length(self.raw_buf.len())
                .unwrap_or(self.raw_buf.len().saturating_mul(4).saturating_add(16))
                .max(64);
            self.utf8_buf.reserve(cap);
            let (res, read, _) =
                self.decoder
                    .decode_to_string(&self.raw_buf, &mut self.utf8_buf, self.eof);
            if read > 0 {
                self.raw_buf.drain(..read);
            }
            if matches!(res, encoding_rs::CoderResult::InputEmpty) && self.eof {
                self.decoder_finished = true;
            }
        }
        let avail = &self.utf8_buf.as_bytes()[self.utf8_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.utf8_pos += n;
        Ok(n)
    }
}

#[inline]
fn trim_ascii_trailing_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ads_mem::{MemoryGovernor, MemoryProfile};

    use super::*;

    #[test]
    fn oversized_line_reader_handles_empty_and_odd_utf16_buffers() {
        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Quiet,
            512 * 1024,
            None,
            1,
        ));
        let ctx = ExtractContext::new(gov);

        for big_endian in [false, true] {
            let text = "abcd\nefg";
            let mut raw = Vec::new();
            for u in text.encode_utf16() {
                raw.extend_from_slice(&if big_endian {
                    u.to_be_bytes()
                } else {
                    u.to_le_bytes()
                });
            }

            // Capacity-1 BufReader exercises even_avail == 0 and odd buffer lengths (1 and 3 bytes).
            for chunk_size in [1usize, 3usize] {
                let mut cursor = Cursor::new(raw.as_slice());
                let adapter = InputReadAdapter::new(&mut cursor, &ctx, None, false);
                let mut buf_reader = BufReader::with_capacity(1, adapter);
                let mut line_reader = OversizedLineReader::new(
                    Vec::new(),
                    &mut buf_reader,
                    &ctx,
                    false,
                    Some(big_endian),
                );

                assert_eq!(line_reader.read(&mut []).unwrap(), 0);

                let mut out = Vec::new();
                let mut chunk = vec![0u8; chunk_size];
                loop {
                    assert_eq!(line_reader.read(&mut []).unwrap(), 0);
                    let n = line_reader.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&chunk[..n]);
                }

                let decoded = decode_slice_with_map(
                    &out,
                    0,
                    if big_endian {
                        TextEncoding::Utf16Be
                    } else {
                        TextEncoding::Utf16Le
                    },
                )
                .text;
                assert_eq!(decoded, "abcd", "be={big_endian} chunk_size={chunk_size}");

                let mut rest = Vec::new();
                buf_reader.read_to_end(&mut rest).unwrap();
                let decoded_rest = decode_slice_with_map(
                    &rest,
                    0,
                    if big_endian {
                        TextEncoding::Utf16Be
                    } else {
                        TextEncoding::Utf16Le
                    },
                )
                .text;
                assert_eq!(
                    decoded_rest, "efg",
                    "be={big_endian} chunk_size={chunk_size}"
                );
            }
        }
    }
}

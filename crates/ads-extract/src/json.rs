//! Zero-DOM streaming pull extractor for `JSON` (`struson`) and `JSONL`/`NDJSON`.

use std::borrow::Cow;
use std::io::{self, BufRead, BufReader, Cursor, Read};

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
use crate::source::{
    ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, fast_scan_byte_cap, read_chunk,
};
use crate::structured::{
    InputReadAdapter, JsonPathBuilder, MAX_INLINE_SCALAR_BYTES, ProgressTracker, ext_matches,
    flush_record_batch, mime_matches, probe_has_more, push_record_field, read_probe_head_at_zero,
    strip_utf8_bom, trim_ascii_leading_ws,
};
use crate::text::{incomplete_utf8_tail_len, is_binary_sample};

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

        let (_bom, body) = strip_utf8_bom(info.head);
        if is_binary_sample(body) {
            return ProbeMatch::None;
        }

        let trimmed = trim_ascii_leading_ws(body);
        if !trimmed.is_empty() {
            let has_more = probe_has_more(info.head.len(), info.total_len);
            if probe_json_prefix(trimmed, has_more) {
                return ProbeMatch::Magic;
            }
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

        // Read a small leading window to auto-detect JSON vs JSONL vs empty input without
        // loading the whole stream into memory.
        let mut head = Vec::new();
        let mut replay_prefix = Vec::new();
        let confirmed_eof;
        if input.is_random_access() {
            let total_len = input.known_len().unwrap_or(0);
            head = read_probe_head_at_zero(input, total_len)?;
            confirmed_eof = total_len <= u64::try_from(head.len()).unwrap_or(u64::MAX);
        } else {
            let mut buf = [0u8; PROBE_HEAD_MAX_BYTES];
            let mut saw_eof = false;
            while head.len() < PROBE_HEAD_MAX_BYTES {
                ctx.check_cancelled()?;
                let n = read_chunk(input, &mut buf[..PROBE_HEAD_MAX_BYTES - head.len()])?;
                if n == 0 {
                    saw_eof = true;
                    break;
                }
                head.extend_from_slice(&buf[..n]);
            }
            confirmed_eof = saw_eof;
            replay_prefix.clone_from(&head);
        }

        let (_bom_len, body) = strip_utf8_bom(&head);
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
                encoding: Some(String::from("UTF-8")),
            });
        }

        let is_jsonl = looks_like_jsonl(body);
        if input.is_random_access() {
            if is_jsonl {
                extract_jsonl(input, ctx, emitter)
            } else {
                extract_json_from_reader(input, ctx, emitter)
            }
        } else {
            let mut chained = Cursor::new(replay_prefix).chain(input);
            if is_jsonl {
                extract_jsonl_from_reader(&mut chained, ctx, emitter)
            } else {
                extract_json_from_reader(&mut chained, ctx, emitter)
            }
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

fn extract_json_from_reader<R: Read>(
    reader: &mut R,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let byte_cap = fast_scan_byte_cap(ctx.read_plan)?;
    let allow_truncated = byte_cap.is_some();
    let mut adapter = InputReadAdapter::new(reader, ctx, byte_cap, true);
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
    )?;
    progress.flush(adapter.bytes_read(), None, emitter)?;
    let estimated = allow_truncated && adapter.hit_byte_cap();
    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(String::from("UTF-8")),
    })
}

fn map_struson_err<R: Read>(
    err: ReaderError,
    adapter: &mut InputReadAdapter<'_, '_, '_, R>,
    ctx: &ExtractContext<'_>,
    allow_truncated: bool,
) -> Result<(), ExtractError> {
    if adapter.was_cancelled() || ctx.is_cancelled() {
        return Err(ExtractError::Cancelled);
    }
    if let Some(io_err) = adapter.take_io_error() {
        return Err(io_err);
    }
    if allow_truncated && adapter.hit_byte_cap() {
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
}

impl<'a, 'b, 'c> JsonVisitState<'a, 'b, 'c> {
    fn new(
        ctx: &'a ExtractContext<'c>,
        emitter: &'a mut AttemptEmitter<'b>,
        progress: &'a mut ProgressTracker,
        path: JsonPathBuilder,
        extra_locator: Option<LocatorSegment>,
    ) -> Self {
        Self {
            ctx,
            emitter,
            progress,
            path,
            frames: Vec::with_capacity(16),
            total_buffered_bytes: 0,
            extra_locator,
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

fn stream_json_reader<R: Read>(
    adapter: &mut InputReadAdapter<'_, '_, '_, R>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    progress: &mut ProgressTracker,
    extra_locator: Option<LocatorSegment>,
    allow_truncated: bool,
    allow_multi: bool,
) -> Result<(), ExtractError> {
    let settings = ReaderSettings {
        allow_multiple_top_level: allow_multi,
        track_path: false,
        ..Default::default()
    };
    let mut reader = JsonStreamReader::new_custom(adapter, settings);
    let mut state = JsonVisitState::new(
        ctx,
        emitter,
        progress,
        JsonPathBuilder::new(),
        extra_locator,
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
            let adapter_ref = reader.reader_mut();
            map_struson_err(err, adapter_ref, ctx, allow_truncated)?;
            state.flush_all()
        }
        Err(JsonVisitErr::StringIo(err)) => {
            let adapter_ref = reader.reader_mut();
            if adapter_ref.was_cancelled() || ctx.is_cancelled() {
                return Err(ExtractError::Cancelled);
            }
            if let Some(io_err) = adapter_ref.take_io_error() {
                return Err(io_err);
            }
            if allow_truncated && adapter_ref.hit_byte_cap() {
                state.flush_all()?;
                return Ok(());
            }
            Err(ExtractError::Corrupt(err.to_string()))
        }
    }
}

fn visit_stream_values<R: Read>(
    reader: &mut JsonStreamReader<&mut InputReadAdapter<'_, '_, '_, R>>,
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

fn visit_top_value<R: Read>(
    reader: &mut JsonStreamReader<&mut InputReadAdapter<'_, '_, '_, R>>,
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
                parent_key: None,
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
        let bytes_read = reader.reader_mut().bytes_read();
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

fn visit_object_member_step<R: Read>(
    reader: &mut JsonStreamReader<&mut InputReadAdapter<'_, '_, '_, R>>,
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

fn visit_array_item_step<R: Read>(
    reader: &mut JsonStreamReader<&mut InputReadAdapter<'_, '_, '_, R>>,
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
                parent_key,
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

fn emit_json_string<R: Read>(
    reader: &mut JsonStreamReader<&mut InputReadAdapter<'_, '_, '_, R>>,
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
                ctx,
                emitter,
                &planned.windows,
                total_len,
            );
        }
    }

    extract_jsonl_from_reader(input, ctx, emitter)
}

fn align_window_start_to_newline(
    input: &ExtractInput<'_>,
    start: u64,
    end: u64,
    bom_len: u64,
) -> Result<Option<u64>, ExtractError> {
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

fn extract_jsonl_random_access_fast_scan(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    windows: &[ads_types::ByteWindow],
    total_len: u64,
) -> Result<ExtractOutcome, ExtractError> {
    emitter.mark_committed()?;
    let mut progress = ProgressTracker::new();
    let mut bytes_scanned = 0u64;
    let mut record_idx = 0u64;
    let mut bom_len = 0u64;
    if total_len >= 3 {
        let mut bom = [0u8; 3];
        input.read_exact_at(0, &mut bom)?;
        if bom == [0xEF, 0xBB, 0xBF] {
            bom_len = 3;
            bytes_scanned = 3;
        }
    }

    for win in windows {
        ctx.check_cancelled()?;
        let raw_start = win.start.max(bom_len);
        let end = win.end.min(total_len);
        if raw_start >= end {
            continue;
        }
        let Some(start) = align_window_start_to_newline(input, raw_start, end, bom_len)? else {
            continue;
        };

        let len = usize::try_from(end - start).unwrap_or(usize::MAX);
        let mut window_buf = vec![0u8; len];
        input.read_exact_at(start, &mut window_buf)?;

        let parse_slice = if end < total_len && !window_buf.ends_with(b"\n") {
            if let Some(last_nl) = window_buf.iter().rposition(|&b| b == b'\n') {
                &window_buf[..=last_nl]
            } else {
                continue;
            }
        } else {
            &window_buf[..]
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
                    record_idx,
                    Some((abs_start, abs_end)),
                    ctx,
                    emitter,
                    &mut progress,
                )?;
                record_idx = record_idx.saturating_add(1);
            }
            offset = if rel_end < parse_slice.len() {
                rel_end + 1
            } else {
                parse_slice.len()
            };
        }

        bytes_scanned = bytes_scanned.saturating_add(u64::try_from(parse_slice.len()).unwrap_or(0));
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
        encoding: Some(String::from("UTF-8")),
    })
}

enum JsonlLineRead {
    Line { hit_eof: bool },
    Oversized { already_terminated: bool },
}

fn read_jsonl_line<R: BufRead>(
    buf_reader: &mut R,
    line_buf: &mut Vec<u8>,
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

struct OversizedLineSpec {
    prefix: Vec<u8>,
    already_terminated: bool,
    file_offset: u64,
    record_idx: u64,
    allow_truncated: bool,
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
    let mut line_stream =
        OversizedLineReader::new(spec.prefix, buf_reader, ctx, spec.already_terminated);
    let mut adapter = InputReadAdapter::new(&mut line_stream, ctx, None, false);
    let mut path = JsonPathBuilder::new();
    path.push_index(spec.record_idx);

    let settings = ReaderSettings {
        allow_multiple_top_level: false,
        track_path: false,
        ..Default::default()
    };
    let mut json_reader = JsonStreamReader::new_custom(&mut adapter, settings);
    let mut state = JsonVisitState::new(ctx, emitter, progress, path, extra_locator);

    let visit_res = visit_top_value_optional(&mut json_reader, &mut state);
    let outcome = match visit_res {
        Ok(()) => {
            if let Err(err) = json_reader.consume_trailing_whitespace() {
                if ctx.is_cancelled() {
                    return Err(ExtractError::Cancelled);
                }
                Err(err.to_string())
            } else {
                Ok(())
            }
        }
        Err(JsonVisitErr::Extract(e)) => return Err(e),
        Err(JsonVisitErr::Reader(err)) => {
            let adapter_ref = json_reader.reader_mut();
            if adapter_ref.was_cancelled() || ctx.is_cancelled() {
                return Err(ExtractError::Cancelled);
            }
            if let Some(io_err) = adapter_ref.take_io_error() {
                return Err(io_err);
            }
            Err(err.to_string())
        }
        Err(JsonVisitErr::StringIo(err)) => {
            let adapter_ref = json_reader.reader_mut();
            if adapter_ref.was_cancelled() || ctx.is_cancelled() {
                return Err(ExtractError::Cancelled);
            }
            if let Some(io_err) = adapter_ref.take_io_error() {
                return Err(io_err);
            }
            Err(err.to_string())
        }
    };
    let consumed = line_stream.consumed_total;
    let inner_hit_cap = buf_reader.get_ref().hit_byte_cap();

    match outcome {
        Ok(()) => {
            state.flush_all()?;
            Ok((consumed, inner_hit_cap))
        }
        Err(_) if spec.allow_truncated && inner_hit_cap => {
            state.flush_all()?;
            Ok((consumed, true))
        }
        Err(msg) => {
            if ctx.is_cancelled() {
                Err(ExtractError::Cancelled)
            } else {
                Err(ExtractError::Corrupt(msg))
            }
        }
    }
}

fn visit_top_value_optional<R: Read>(
    reader: &mut JsonStreamReader<&mut InputReadAdapter<'_, '_, '_, R>>,
    state: &mut JsonVisitState<'_, '_, '_>,
) -> Result<(), JsonVisitErr> {
    match reader.peek() {
        Ok(_) => visit_top_value(reader, state),
        Err(ReaderError::UnexpectedStructure { .. }) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn extract_jsonl_from_reader<R: Read>(
    reader: &mut R,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let byte_cap = fast_scan_byte_cap(ctx.read_plan)?;
    let allow_truncated = byte_cap.is_some();
    emitter.mark_committed()?;

    let adapter = InputReadAdapter::new(reader, ctx, byte_cap, true);
    let mut buf_reader = BufReader::with_capacity(64 * 1024, adapter);
    let mut progress = ProgressTracker::new();
    let mut line_buf = Vec::with_capacity(1024);
    let mut file_offset = 0u64;
    let mut bom_accounted = false;
    let mut record_idx = 0u64;

    loop {
        ctx.check_cancelled()?;

        let line_read = read_jsonl_line(&mut buf_reader, &mut line_buf, ctx)?;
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
                    },
                    &mut buf_reader,
                    ctx,
                    emitter,
                    &mut progress,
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

        let line_len_with_nl = u64::try_from(line_buf.len()).unwrap_or(0) + u64::from(!hit_eof);
        let line_start = file_offset;
        file_offset = file_offset.saturating_add(line_len_with_nl);

        let trimmed = trim_ascii_trailing_cr(&line_buf);
        if !trim_ascii_leading_ws(trimmed).is_empty() {
            let line_end = line_start + u64::try_from(trimmed.len()).unwrap_or(0);
            let res = parse_jsonl_line(
                trimmed,
                record_idx,
                Some((line_start, line_end)),
                ctx,
                emitter,
                &mut progress,
            );
            match res {
                Ok(()) => {}
                Err(ExtractError::Corrupt(_))
                    if allow_truncated && hit_eof && buf_reader.get_ref().hit_byte_cap() => {}
                Err(err) => return Err(err),
            }
            record_idx = record_idx.saturating_add(1);
        }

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
        encoding: Some(String::from("UTF-8")),
    })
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
    let mut state = JsonVisitState::new(ctx, emitter, progress, path, extra_locator);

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
            map_struson_err(err, adapter_ref, ctx, false)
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
}

impl<'a, 'ctx, 'c, R: BufRead> OversizedLineReader<'a, 'ctx, 'c, R> {
    fn new(
        prefix: Vec<u8>,
        inner: &'a mut R,
        ctx: &'ctx ExtractContext<'c>,
        already_terminated: bool,
    ) -> Self {
        let plen = u64::try_from(prefix.len()).unwrap_or(0);
        Self {
            prefix,
            prefix_pos: 0,
            inner,
            ctx,
            consumed_total: plen.saturating_add(u64::from(already_terminated)),
            done: already_terminated,
        }
    }
}

impl<R: BufRead> Read for OversizedLineReader<'_, '_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ctx.is_cancelled() {
            return Err(io::Error::other("cancelled"));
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

#[inline]
fn trim_ascii_trailing_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

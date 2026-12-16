//! Zero-DOM event-driven streaming `YAML` extractor (`saphyr-parser`) with anti-bomb limits.

use std::borrow::Cow;
use std::collections::HashMap;
use std::rc::Rc;

use ads_types::LocatorSegment;
use saphyr_parser::{BufferedInput, Event, Parser, ScanError};

use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, fast_scan_byte_cap};
use crate::structured::{
    JsonPathBuilder, MAX_INLINE_SCALAR_BYTES, ProgressTracker, TranscodingStreamRead,
    TranscodingStreamShared, decode_probe_text, ext_matches, flush_record_batch,
    is_non_structured_text_and_code_ext, mime_matches, probe_has_more, push_record_field,
    read_initial_head_and_encoding,
};
use crate::text::{DetectedSample, detect_text_encoding};

const YAML_EXTENSIONS: &[&str] = &["yaml", "yml"];
const YAML_MIMES: &[&str] = &[
    "application/yaml",
    "application/x-yaml",
    "text/yaml",
    "text/x-yaml",
];
const OTHER_STRUCTURED_EXTENSIONS: &[&str] = &[
    "json", "jsonl", "ndjson", "xml", "xsd", "wsdl", "svg", "html", "htm", "xhtml",
];

const MAX_YAML_DEPTH: usize = 128;
const MAX_ANCHORED_SCALARS: usize = 1024;
const MAX_ANCHORED_SCALAR_BYTES: usize = 4096;
const MAX_YAML_ALIASES: usize = 8192;
const MAX_TOTAL_BUFFERED_BATCH_BYTES: usize = 256 * 1024;

/// Pure-Rust zero-DOM event-driven streaming `YAML` extractor (`builtin.yaml`).
#[derive(Debug, Default, Clone, Copy)]
pub struct YamlExtractor;

impl YamlExtractor {
    /// Creates a new [`YamlExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for YamlExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.yaml", "yaml", ExtractorTier::BuiltinStandard)
            .with_priority(30)
            .with_fast_scan(true)
            .with_structured_records(true)
            .with_extensions(YAML_EXTENSIONS.iter().copied())
            .with_mime_types(YAML_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") || info.head.starts_with(b"PK\x03\x04") {
            return ProbeMatch::None;
        }

        let ext = info.effective_extension();
        if is_non_structured_text_and_code_ext(ext)
            || ext_matches(ext, OTHER_STRUCTURED_EXTENSIONS)
            || mime_matches(
                info.mime_hint,
                &[
                    "text/plain",
                    "text/markdown",
                    "application/json",
                    "text/csv",
                    "text/html",
                    "application/xml",
                    "text/xml",
                ],
            )
        {
            return ProbeMatch::None;
        }

        let ext_is_yaml = ext_matches(ext, YAML_EXTENSIONS);
        let mime_is_yaml = mime_matches(info.mime_hint, YAML_MIMES);

        let has_more = probe_has_more(info.head.len(), info.total_len);
        let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(info.head, has_more)
        else {
            return ProbeMatch::None;
        };

        let body = &info.head[bom_len..];
        if let Some(decoded) = decode_probe_text(body, encoding, has_more) {
            let trimmed = decoded.trim_start();
            if !trimmed.is_empty()
                && !trimmed.starts_with('{')
                && !trimmed.starts_with('[')
                && !trimmed.starts_with('<')
                && probe_yaml_magic(trimmed, has_more)
            {
                return ProbeMatch::Magic;
            }
        }

        if ext_is_yaml || mime_is_yaml {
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
                encoding: Some(encoding.name().to_string()),
                detected_format: None,
            });
        }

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
        let char_iter = TranscodedCharIter::new(stream, Rc::clone(&shared));

        let mut parser = Parser::new(BufferedInput::new(char_iter));
        let mut state = YamlVisitState::new(emitter);
        let mut progress = ProgressTracker::new();

        while let Some(ev_res) = parser.next_event() {
            ctx.check_cancelled()?;
            if let Some(err) = shared.borrow_mut().error.take() {
                return Err(err);
            }

            let bytes_read = shared.borrow().bytes_read;
            progress.maybe_emit(bytes_read, None, state.emitter)?;

            match ev_res {
                Ok((ev, _span)) => {
                    state.handle_event(ev)?;
                }
                Err(err) => {
                    if let Some(io_err) = shared.borrow_mut().error.take() {
                        return Err(io_err);
                    }
                    if ctx.is_cancelled() {
                        return Err(ExtractError::Cancelled);
                    }
                    if allow_truncated && shared.borrow().hit_byte_cap {
                        break;
                    }
                    return Err(map_yaml_scan_error(&err));
                }
            }
        }

        if let Some(err) = shared.borrow_mut().error.take() {
            return Err(err);
        }
        state.flush_all()?;
        let final_bytes = shared.borrow().bytes_read;
        let estimated = allow_truncated && shared.borrow().hit_byte_cap;
        progress.flush(final_bytes, None, state.emitter)?;

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(encoding.name().to_string()),
            detected_format: None,
        })
    }
}

fn map_yaml_scan_error(err: &ScanError) -> ExtractError {
    ExtractError::Corrupt(err.to_string())
}

fn probe_yaml_magic(text: &str, has_more: bool) -> bool {
    let mut lines = text.lines();
    let mut first_non_empty = None;
    for line in &mut lines {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            first_non_empty = Some(t);
            break;
        }
    }
    let Some(first) = first_non_empty else {
        return false;
    };

    let has_doc_marker = first == "---" || first.starts_with("--- ") || first.starts_with("%YAML ");

    let has_block_mapping_header =
        !has_doc_marker && looks_like_block_yaml_header(first, &mut lines);

    if !has_doc_marker && !has_block_mapping_header {
        return false;
    }

    let mut parser = Parser::new_from_str(text);
    let mut saw_mapping_or_seq = false;
    let mut saw_key_value = false;
    let mut scalar_count = 0usize;
    while let Some(res) = parser.next_event() {
        match res {
            Ok((Event::MappingStart(..) | Event::SequenceStart(..), _)) => {
                saw_mapping_or_seq = true;
            }
            Ok((Event::Scalar(..), _)) => {
                scalar_count += 1;
                if saw_mapping_or_seq && scalar_count >= 2 {
                    saw_key_value = true;
                    break;
                }
            }
            Ok((Event::StreamEnd, _)) => break,
            Ok(_) => {}
            Err(_) => {
                return has_more && saw_mapping_or_seq;
            }
        }
    }

    saw_mapping_or_seq && (saw_key_value || !has_more)
}

fn looks_like_block_yaml_header<'a>(
    first: &str,
    rest_lines: &mut impl Iterator<Item = &'a str>,
) -> bool {
    let Some(key_part) = first.strip_suffix(':') else {
        return false;
    };
    let key = key_part.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    for next in rest_lines {
        if next.trim().is_empty() || next.trim_start().starts_with('#') {
            continue;
        }
        let indented = next.starts_with("  ") || next.starts_with('\t');
        if !indented {
            return false;
        }
        let trimmed = next.trim_start();
        return trimmed.starts_with("- ") || has_yaml_mapping_separator(trimmed);
    }
    false
}

fn has_yaml_mapping_separator(line: &str) -> bool {
    if line.ends_with(':') {
        return line.len() > 1;
    }
    let Some(colon_pos) = line.find(':') else {
        return false;
    };
    if colon_pos == 0 {
        return false;
    }
    let after = &line[colon_pos + 1..];
    after.starts_with(' ') || after.starts_with('\t')
}

struct TranscodedCharIter<'a, 'input, 'ctx, 'c> {
    stream: TranscodingStreamRead<'a, 'input, 'ctx, 'c>,
    shared: Rc<std::cell::RefCell<TranscodingStreamShared>>,
    current: String,
    pos: usize,
}

impl<'a, 'input, 'ctx, 'c> TranscodedCharIter<'a, 'input, 'ctx, 'c> {
    fn new(
        stream: TranscodingStreamRead<'a, 'input, 'ctx, 'c>,
        shared: Rc<std::cell::RefCell<TranscodingStreamShared>>,
    ) -> Self {
        Self {
            stream,
            shared,
            current: String::new(),
            pos: 0,
        }
    }
}

impl Iterator for TranscodedCharIter<'_, '_, '_, '_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        if self.pos >= self.current.len() {
            self.current.clear();
            self.pos = 0;
            match self.stream.next_utf8_chunk() {
                Ok(Some(chunk)) => {
                    self.current.push_str(chunk);
                }
                Ok(None) => return None,
                Err(err) => {
                    self.shared.borrow_mut().error = Some(err);
                    return None;
                }
            }
        }
        let ch = self.current[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }
}

enum YamlFrame {
    Mapping {
        pushed_path: bool,
        pending_key: Option<String>,
        fields: Vec<OwnedRecordField>,
        batch_bytes: usize,
    },
    Sequence {
        pushed_path: bool,
        next_index: u64,
        parent_key: Option<String>,
        fields: Vec<OwnedRecordField>,
        batch_bytes: usize,
    },
    ComplexKey {
        depth: usize,
    },
}

struct YamlVisitState<'a, 'b> {
    emitter: &'a mut AttemptEmitter<'b>,
    stack: Vec<YamlFrame>,
    path: JsonPathBuilder,
    total_buffered_bytes: usize,
    anchored_scalars: HashMap<usize, String>,
    alias_expansions: usize,
}

impl<'a, 'b> YamlVisitState<'a, 'b> {
    fn new(emitter: &'a mut AttemptEmitter<'b>) -> Self {
        Self {
            emitter,
            stack: Vec::with_capacity(16),
            path: JsonPathBuilder::new(),
            total_buffered_bytes: 0,
            anchored_scalars: HashMap::new(),
            alias_expansions: 0,
        }
    }

    fn handle_event(&mut self, event: Event<'_>) -> Result<(), ExtractError> {
        match event {
            Event::StreamStart | Event::StreamEnd | Event::Nothing => Ok(()),
            Event::DocumentStart(_) | Event::DocumentEnd => {
                self.flush_all()?;
                self.anchored_scalars.clear();
                self.alias_expansions = 0;
                Ok(())
            }
            Event::MappingStart(..) => self.on_mapping_start(),
            Event::MappingEnd => self.on_mapping_end(),
            Event::SequenceStart(..) => self.on_sequence_start(),
            Event::SequenceEnd => self.on_sequence_end(),
            Event::Scalar(val, _style, anchor_id, _tag) => {
                let s = val.into_owned();
                if anchor_id != 0
                    && s.len() <= MAX_ANCHORED_SCALAR_BYTES
                    && self.anchored_scalars.len() < MAX_ANCHORED_SCALARS
                {
                    self.anchored_scalars.insert(anchor_id, s.clone());
                }
                self.on_scalar(s)
            }
            Event::Alias(anchor_id) => {
                self.alias_expansions = self.alias_expansions.saturating_add(1);
                if self.alias_expansions > MAX_YAML_ALIASES {
                    self.on_skipped_value();
                    return Ok(());
                }
                if let Some(resolved) = self.anchored_scalars.get(&anchor_id).cloned() {
                    self.on_scalar(resolved)
                } else {
                    self.on_skipped_value();
                    Ok(())
                }
            }
        }
    }

    fn check_depth(&self) -> Result<(), ExtractError> {
        if self.stack.len() >= MAX_YAML_DEPTH {
            Err(ExtractError::Corrupt(String::from(
                "YAML nesting depth exceeds maximum limit",
            )))
        } else {
            Ok(())
        }
    }

    fn maybe_flush_parent_budget(&mut self) -> Result<(), ExtractError> {
        if self.total_buffered_bytes < MAX_TOTAL_BUFFERED_BATCH_BYTES {
            return Ok(());
        }
        if let Some(
            YamlFrame::Mapping {
                fields,
                batch_bytes,
                ..
            }
            | YamlFrame::Sequence {
                fields,
                batch_bytes,
                ..
            },
        ) = self.stack.last_mut()
        {
            flush_record_batch(
                fields,
                batch_bytes,
                &mut self.total_buffered_bytes,
                self.emitter,
            )?;
        }
        Ok(())
    }

    fn on_mapping_start(&mut self) -> Result<(), ExtractError> {
        self.check_depth()?;
        if let Some(YamlFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth += 1;
            return Ok(());
        }
        self.maybe_flush_parent_budget()?;

        let pushed_path = match self.stack.last_mut() {
            None => false,
            Some(YamlFrame::Mapping { pending_key, .. }) => {
                if let Some(key) = pending_key.take() {
                    self.path.push_member(&key);
                    true
                } else {
                    self.stack.push(YamlFrame::ComplexKey { depth: 1 });
                    return Ok(());
                }
            }
            Some(YamlFrame::Sequence { next_index, .. }) => {
                let idx = *next_index;
                *next_index = next_index.saturating_add(1);
                self.path.push_index(idx);
                true
            }
            Some(YamlFrame::ComplexKey { .. }) => unreachable!(),
        };

        self.stack.push(YamlFrame::Mapping {
            pushed_path,
            pending_key: None,
            fields: Vec::new(),
            batch_bytes: 0,
        });
        Ok(())
    }

    fn on_mapping_end(&mut self) -> Result<(), ExtractError> {
        if let Some(YamlFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth -= 1;
            if *depth == 0 {
                self.stack.pop();
                if let Some(YamlFrame::Mapping { pending_key, .. }) = self.stack.last_mut() {
                    *pending_key = Some(String::from("_complex_key"));
                }
            }
            return Ok(());
        }

        if let Some(YamlFrame::Mapping {
            pushed_path,
            mut fields,
            mut batch_bytes,
            ..
        }) = self.stack.pop()
        {
            flush_record_batch(
                &mut fields,
                &mut batch_bytes,
                &mut self.total_buffered_bytes,
                self.emitter,
            )?;
            if pushed_path {
                self.path.pop();
            }
        }
        Ok(())
    }

    fn on_sequence_start(&mut self) -> Result<(), ExtractError> {
        self.check_depth()?;
        if let Some(YamlFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth += 1;
            return Ok(());
        }
        self.maybe_flush_parent_budget()?;

        let (pushed_path, parent_key) = match self.stack.last_mut() {
            None => (false, None),
            Some(YamlFrame::Mapping { pending_key, .. }) => {
                if let Some(key) = pending_key.take() {
                    self.path.push_member(&key);
                    (true, Some(key))
                } else {
                    self.stack.push(YamlFrame::ComplexKey { depth: 1 });
                    return Ok(());
                }
            }
            Some(YamlFrame::Sequence {
                next_index,
                parent_key,
                ..
            }) => {
                let idx = *next_index;
                *next_index = next_index.saturating_add(1);
                let pkey = parent_key.clone();
                self.path.push_index(idx);
                (true, pkey)
            }
            Some(YamlFrame::ComplexKey { .. }) => unreachable!(),
        };

        self.stack.push(YamlFrame::Sequence {
            pushed_path,
            next_index: 0,
            parent_key,
            fields: Vec::new(),
            batch_bytes: 0,
        });
        Ok(())
    }

    fn on_sequence_end(&mut self) -> Result<(), ExtractError> {
        if let Some(YamlFrame::ComplexKey { depth }) = self.stack.last_mut() {
            *depth -= 1;
            if *depth == 0 {
                self.stack.pop();
                if let Some(YamlFrame::Mapping { pending_key, .. }) = self.stack.last_mut() {
                    *pending_key = Some(String::from("_complex_key"));
                }
            }
            return Ok(());
        }

        if let Some(YamlFrame::Sequence {
            pushed_path,
            mut fields,
            mut batch_bytes,
            ..
        }) = self.stack.pop()
        {
            flush_record_batch(
                &mut fields,
                &mut batch_bytes,
                &mut self.total_buffered_bytes,
                self.emitter,
            )?;
            if pushed_path {
                self.path.pop();
            }
        }
        Ok(())
    }

    fn on_scalar(&mut self, val: String) -> Result<(), ExtractError> {
        match self.stack.last_mut() {
            Some(YamlFrame::ComplexKey { .. }) => Ok(()),
            None => {
                if !val.is_empty() {
                    let path = self.path.current();
                    emit_text_bounded(val, path, self.emitter)?;
                }
                Ok(())
            }
            Some(YamlFrame::Mapping {
                pending_key,
                fields,
                batch_bytes,
                ..
            }) => {
                let Some(key) = pending_key.take() else {
                    *pending_key = Some(val);
                    return Ok(());
                };
                if val.is_empty() {
                    return Ok(());
                }
                let path = self.path.format_with_member(&key);
                if val.len() > MAX_INLINE_SCALAR_BYTES {
                    flush_record_batch(
                        fields,
                        batch_bytes,
                        &mut self.total_buffered_bytes,
                        self.emitter,
                    )?;
                    emit_text_bounded(val, path, self.emitter)?;
                } else {
                    push_record_field(
                        fields,
                        batch_bytes,
                        &mut self.total_buffered_bytes,
                        key,
                        val,
                        vec![LocatorSegment::JsonPath { path }],
                        self.emitter,
                    )?;
                }
                Ok(())
            }
            Some(YamlFrame::Sequence {
                next_index,
                parent_key,
                fields,
                batch_bytes,
                ..
            }) => {
                let idx = *next_index;
                *next_index = next_index.saturating_add(1);
                if val.is_empty() {
                    return Ok(());
                }
                let path = self.path.format_with_index(idx);
                if let Some(pkey) = parent_key.as_deref()
                    && val.len() <= MAX_INLINE_SCALAR_BYTES
                {
                    push_record_field(
                        fields,
                        batch_bytes,
                        &mut self.total_buffered_bytes,
                        pkey.to_owned(),
                        val,
                        vec![LocatorSegment::JsonPath { path }],
                        self.emitter,
                    )?;
                } else {
                    emit_text_bounded(val, path, self.emitter)?;
                }
                Ok(())
            }
        }
    }

    fn on_skipped_value(&mut self) {
        match self.stack.last_mut() {
            Some(YamlFrame::Mapping { pending_key, .. }) => {
                if pending_key.is_none() {
                    *pending_key = Some(String::from("_alias"));
                } else {
                    *pending_key = None;
                }
            }
            Some(YamlFrame::Sequence { next_index, .. }) => {
                *next_index = next_index.saturating_add(1);
            }
            _ => {}
        }
    }

    fn flush_all(&mut self) -> Result<(), ExtractError> {
        while let Some(frame) = self.stack.pop() {
            match frame {
                YamlFrame::Mapping {
                    pushed_path,
                    mut fields,
                    mut batch_bytes,
                    ..
                }
                | YamlFrame::Sequence {
                    pushed_path,
                    mut fields,
                    mut batch_bytes,
                    ..
                } => {
                    flush_record_batch(
                        &mut fields,
                        &mut batch_bytes,
                        &mut self.total_buffered_bytes,
                        self.emitter,
                    )?;
                    if pushed_path {
                        self.path.pop();
                    }
                }
                YamlFrame::ComplexKey { .. } => {}
            }
        }
        Ok(())
    }
}

fn emit_text_bounded(
    val: String,
    path: String,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let loc = vec![LocatorSegment::JsonPath { path }];
    if val.len() <= MAX_INLINE_SCALAR_BYTES {
        return emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Owned(val),
            locator_segments: loc,
            base_offset: None,
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        });
    }
    let mut start = 0usize;
    while start < val.len() {
        let mut end = (start + MAX_INLINE_SCALAR_BYTES).min(val.len());
        while end > start && !val.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            end = val.len();
        }
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed(&val[start..end]),
            locator_segments: loc.clone(),
            base_offset: None,
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })?;
        start = end;
    }
    Ok(())
}

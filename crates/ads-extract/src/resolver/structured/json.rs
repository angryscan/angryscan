//! Read-only format-aware resolvers for `JSONL` and `JSON`.

use std::io::{self, Cursor, Read};

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta, SpanVerifyStatus,
};
use struson::reader::{JsonReader, JsonStreamReader, ReaderError, ReaderSettings, ValueType};
use zeroize::Zeroizing;

use crate::source::RandomAccessSource;
use crate::structured::JsonPathBuilder;
use crate::text::decode_slice_with_map;

use super::super::verify_util::{CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window};
use super::{
    BestCandidate, MAX_STRUCTURED_LINE_BYTES, SourceReader, SourceUtf8Transcoder,
    last_member_from_json_path, read_head_and_detect,
};

const MAX_JSON_DEPTH: usize = 256;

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

/// Resolves `JSONL` (`[FileByteRange { start, end }, JsonPath { path }]`) in O(1).
pub(crate) fn resolve_jsonl_from_source(
    source: &dyn RandomAccessSource,
    raw_range: std::ops::Range<u64>,
    json_path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let (raw_start, raw_end) = (raw_range.start, raw_range.end);
    let total_len = source.len();
    let meta = ResolvedContextMeta {
        format: Some(String::from("jsonl")),
        column_name: last_member_from_json_path(json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };

    if raw_start > raw_end || raw_end > total_len {
        let mut empty = BestCandidate::empty();
        if ads_reveal::is_external_analyzer_locator(req.finding_flags, req.locator) {
            empty.status = SpanVerifyStatus::Unverifiable;
        }
        return empty.into_outcome(meta);
    }
    let span_len = raw_end - raw_start;
    if span_len > MAX_STRUCTURED_LINE_BYTES {
        return ResolveOutcome::IoError(String::from("JSONL line exceeds maximum size limit"));
    }
    let Ok(len) = usize::try_from(span_len) else {
        return ResolveOutcome::IoError(String::from("JSONL line length overflow"));
    };
    let mut line_bytes = Zeroizing::new(vec![0u8; len]);
    if len > 0
        && let Err(e) = source.read_exact_at(raw_start, &mut line_bytes)
    {
        return ResolveOutcome::IoError(e.to_string());
    }

    let (encoding, _) = match read_head_and_detect(source, req.encoding.as_deref()) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let line_path = normalize_jsonl_line_path(json_path);
    let decoded_utf8: Zeroizing<String>;
    let line_str = if encoding.is_utf16() {
        decoded_utf8 = Zeroizing::new(decode_slice_with_map(&line_bytes, 0, encoding).text);
        decoded_utf8.as_str()
    } else {
        match std::str::from_utf8(&line_bytes) {
            Ok(s) => s,
            Err(e) => return ResolveOutcome::IoError(format!("invalid UTF-8 in JSONL line: {e}")),
        }
    };

    let settings = ReaderSettings {
        allow_multiple_top_level: false,
        track_path: false,
        ..Default::default()
    };
    let mut reader = JsonStreamReader::new_custom(Cursor::new(line_str.as_bytes()), settings);
    let mut best = BestCandidate::empty();
    if let Err(err) = find_json_path_values(&mut reader, &line_path, false, &mut |scalar| {
        best.update_from_text(scalar, true, req, rule, master_key)
    }) {
        return *err;
    }

    // If the verified match appears uniquely verbatim in the raw JSONL line, enrich context_window
    // with the surrounding JSONL line so neighboring fields are visible/maskable.
    if matches!(
        best.status,
        SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError
    ) && !best.matched_value.is_empty()
        && !req.restrict_context_to_leaf
        && !ads_reveal::is_external_analyzer_locator(req.finding_flags, req.locator)
    {
        let needle = best.matched_value.as_str();
        if let Some(first) = line_str.find(needle)
            && line_str[first + needle.len()..].find(needle).is_none()
        {
            let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
            let (win, range) =
                build_context_window(line_str, first..(first + needle.len()), radius);
            best.context_window = win;
            best.match_range_in_window = range;
        }
    }

    best.into_outcome(meta)
}

/// Resolves `JSON` (`[JsonPath { path }]`) using `struson` with `allow_multiple_top_level: true`.
pub(crate) fn resolve_json_from_source(
    source: &dyn RandomAccessSource,
    json_path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let (encoding, bom_len) = match read_head_and_detect(source, req.encoding.as_deref()) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let settings = ReaderSettings {
        allow_multiple_top_level: true,
        track_path: false,
        ..Default::default()
    };
    let mut best = BestCandidate::empty();
    let res = if encoding.is_utf8() {
        let bom_skip = u64::try_from(bom_len).unwrap_or(0);
        let mut reader =
            JsonStreamReader::new_custom(SourceReader::from_offset(source, bom_skip), settings);
        find_json_path_values(&mut reader, json_path, true, &mut |scalar| {
            best.update_from_text(scalar, true, req, rule, master_key)
        })
    } else {
        let transcoder = SourceUtf8Transcoder::new(source, encoding, bom_len);
        let mut reader = JsonStreamReader::new_custom(transcoder, settings);
        find_json_path_values(&mut reader, json_path, true, &mut |scalar| {
            best.update_from_text(scalar, true, req, rule, master_key)
        })
    };
    if let Err(err) = res {
        return *err;
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("json")),
        column_name: last_member_from_json_path(json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
}

fn find_json_path_values<R: Read, F>(
    reader: &mut JsonStreamReader<R>,
    target_path: &str,
    allow_multi: bool,
    on_value: &mut F,
) -> Result<(), Box<ResolveOutcome>>
where
    F: FnMut(&str) -> Result<bool, Box<ResolveOutcome>>,
{
    match reader.peek() {
        Ok(_) => {}
        Err(ReaderError::UnexpectedStructure { .. }) => return Ok(()),
        Err(e) => return Err(Box::new(ResolveOutcome::IoError(e.to_string()))),
    }

    let mut builder = JsonPathBuilder::new();
    if visit_json_node(reader, &mut builder, target_path, 0, on_value)? {
        return Ok(());
    }
    if allow_multi {
        let mut record_idx = 1u64;
        while reader
            .has_next()
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?
        {
            builder.push_index(record_idx);
            let done = visit_json_node(reader, &mut builder, target_path, 0, on_value)?;
            builder.pop();
            if done {
                return Ok(());
            }
            record_idx = record_idx.saturating_add(1);
        }
    }
    Ok(())
}

fn visit_json_object<R: Read, F>(
    reader: &mut JsonStreamReader<R>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    depth: usize,
    on_value: &mut F,
) -> Result<bool, Box<ResolveOutcome>>
where
    F: FnMut(&str) -> Result<bool, Box<ResolveOutcome>>,
{
    reader
        .begin_object()
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
    let mut found = false;
    while reader
        .has_next()
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?
    {
        let key = reader
            .next_name_owned()
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
        path.push_member(&key);
        let stop = visit_json_node(reader, path, target_path, depth + 1, on_value)?;
        path.pop();
        if stop {
            found = true;
            break;
        }
    }
    if !found {
        reader
            .end_object()
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
    }
    Ok(found)
}

fn visit_json_array<R: Read, F>(
    reader: &mut JsonStreamReader<R>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    depth: usize,
    on_value: &mut F,
) -> Result<bool, Box<ResolveOutcome>>
where
    F: FnMut(&str) -> Result<bool, Box<ResolveOutcome>>,
{
    reader
        .begin_array()
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
    let mut idx = 0u64;
    let mut found = false;
    while reader
        .has_next()
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?
    {
        path.push_index(idx);
        let stop = visit_json_node(reader, path, target_path, depth + 1, on_value)?;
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
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
    }
    Ok(found)
}

fn visit_json_node<R: Read, F>(
    reader: &mut JsonStreamReader<R>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    depth: usize,
    on_value: &mut F,
) -> Result<bool, Box<ResolveOutcome>>
where
    F: FnMut(&str) -> Result<bool, Box<ResolveOutcome>>,
{
    if depth >= MAX_JSON_DEPTH {
        return Err(Box::new(ResolveOutcome::IoError(String::from(
            "JSON nesting depth exceeds maximum limit",
        ))));
    }
    let current = path.current();
    let vtype = reader
        .peek()
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;

    if !json_path_could_match(&current, target_path) {
        reader
            .skip_value()
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
        return Ok(false);
    }

    match vtype {
        ValueType::Object => visit_json_object(reader, path, target_path, depth, on_value),
        ValueType::Array => visit_json_array(reader, path, target_path, depth, on_value),
        ValueType::String => {
            if current == target_path {
                let s = read_bounded_json_string(reader)?;
                on_value(&s)
            } else {
                reader
                    .skip_value()
                    .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
                Ok(false)
            }
        }
        ValueType::Number => {
            if current == target_path {
                let s = reader
                    .next_number_as_string()
                    .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
                on_value(&s)
            } else {
                reader
                    .skip_value()
                    .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
                Ok(false)
            }
        }
        ValueType::Boolean => {
            if current == target_path {
                let b = reader
                    .next_bool()
                    .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
                on_value(if b { "true" } else { "false" })
            } else {
                reader
                    .skip_value()
                    .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
                Ok(false)
            }
        }
        ValueType::Null => {
            reader
                .next_null()
                .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
            Ok(false)
        }
    }
}

fn read_bounded_json_string<R: Read>(
    reader: &mut JsonStreamReader<R>,
) -> Result<Zeroizing<String>, Box<ResolveOutcome>> {
    let mut str_reader = reader
        .next_string_reader()
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
    let mut buf = Zeroizing::new(Vec::new());
    let mut scratch = [0u8; 8192];
    let limit = usize::try_from(MAX_STRUCTURED_LINE_BYTES).unwrap_or(usize::MAX);
    loop {
        match str_reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > limit {
                    return Err(Box::new(ResolveOutcome::IoError(String::from(
                        "JSON string exceeds maximum size limit",
                    ))));
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Box::new(ResolveOutcome::IoError(e.to_string()))),
        }
    }
    String::from_utf8(std::mem::take(&mut *buf))
        .map(Zeroizing::new)
        .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))
}

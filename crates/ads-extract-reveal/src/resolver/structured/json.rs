//! Read-only format-aware resolvers for `JSONL` and `JSON`.

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta, SpanVerifyStatus,
};
use zeroize::Zeroizing;

use ads_extract::locate::{StructuredPathFormat, visit_structured_path};
use ads_extract::source::{PROBE_HEAD_MAX_BYTES, RandomAccessSource};
use ads_extract::text::{
    DetectedSample, TextEncoding, decode_slice_with_map, detect_text_encoding,
};

use super::super::verify_util::{CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window};
use super::{BestCandidate, MAX_STRUCTURED_LINE_BYTES, last_member_from_json_path};

fn detect_jsonl_encoding(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
) -> Result<TextEncoding, String> {
    if let Some(label) = explicit_encoding {
        return TextEncoding::from_label(label);
    }
    let total_len = source.len();
    let head_len =
        usize::try_from(total_len.min(PROBE_HEAD_MAX_BYTES as u64)).unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        source
            .read_exact_at(0, &mut head)
            .map_err(|e| e.to_string())?;
    }
    let has_more = total_len > head_len as u64;
    Ok(match detect_text_encoding(&head, has_more) {
        DetectedSample::Text { encoding, .. } => encoding,
        DetectedSample::Binary => TextEncoding::Utf8,
    })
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

    let encoding = match detect_jsonl_encoding(source, req.encoding.as_deref()) {
        Ok(enc) => enc,
        Err(msg) => return ResolveOutcome::IoError(msg),
    };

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

    let mut best = BestCandidate::empty();
    let mut abort_outcome: Option<Box<ResolveOutcome>> = None;
    if let Err(e) = visit_structured_path(
        source,
        req.encoding.as_deref(),
        StructuredPathFormat::JsonlLine(line_str),
        json_path,
        &mut |scalar, is_cell| match best.update_from_text(scalar, is_cell, req, rule, master_key) {
            Ok(stop) => stop,
            Err(outcome) => {
                abort_outcome = Some(outcome);
                true
            }
        },
    ) {
        return ResolveOutcome::IoError(e.to_string());
    }
    if let Some(outcome) = abort_outcome {
        return *outcome;
    }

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

/// Resolves `JSON` (`[JsonPath { path }]`).
pub(crate) fn resolve_json_from_source(
    source: &dyn RandomAccessSource,
    json_path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let mut best = BestCandidate::empty();
    let mut abort_outcome: Option<Box<ResolveOutcome>> = None;
    if let Err(e) = visit_structured_path(
        source,
        req.encoding.as_deref(),
        StructuredPathFormat::Json,
        json_path,
        &mut |scalar, is_cell| match best.update_from_text(scalar, is_cell, req, rule, master_key) {
            Ok(stop) => stop,
            Err(outcome) => {
                abort_outcome = Some(outcome);
                true
            }
        },
    ) {
        return ResolveOutcome::IoError(e.to_string());
    }
    if let Some(outcome) = abort_outcome {
        return *outcome;
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("json")),
        column_name: last_member_from_json_path(json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
}

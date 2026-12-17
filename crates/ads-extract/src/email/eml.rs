//! Pure-Rust streaming `EML` (RFC 5322 / MIME) container extractor (`builtin.eml`).

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::ops::Range;
use std::sync::Arc;

use ads_sink::StructuralUnit;
use ads_types::LocatorSegment;
use encoding_rs::Encoding;

use crate::archive::{
    CONTAINER_PROBE_PRIORITY, CompressedCountingReader, ContainerQuotaState, QuotaLimitedReader,
    acquire_root_admission_if_needed, materialize_child_stream, materialize_zip_source,
    sanitize_mime_attachment_name,
};
use crate::context::ExtractContext;
use crate::contracts::{
    ChildStreamData, ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities,
    ExtractorTier, FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, RandomAccessSource};
use crate::structured::{PLAIN_TEXT_AND_CODE_EXTENSIONS, ext_matches, mime_matches};

use super::mbox::is_mbox_magic;
use super::{
    Base64Reader, CharsetTranscodingReader, MAX_LINE_BYTES, QuotedPrintableReader,
    RangeSourceReader, decode_base64_bytes, hex_nibble, read_bounded_line, strip_crlf,
};

/// Maximum MIME multipart/message recursion depth.
pub const MAX_MIME_DEPTH: usize = 16;

/// Maximum number of MIME leaf parts emitted per EML message.
pub const MAX_MIME_PARTS: usize = 1024;

const EML_EXTENSIONS: &[&str] = &["eml"];
const EML_MIMES: &[&str] = &["message/rfc822"];

const STRUCTURED_NON_EML_EXTENSIONS: &[&str] = &[
    "yaml", "yml", "json", "jsonl", "ndjson", "xml", "xsd", "wsdl", "svg", "html", "htm", "xhtml",
    "csv", "tsv", "tab",
];

const NON_EML_MIMES: &[&str] = &[
    "text/plain",
    "text/html",
    "text/csv",
    "text/tab-separated-values",
    "application/yaml",
    "text/yaml",
    "application/x-yaml",
    "application/json",
    "application/x-ndjson",
    "application/xml",
    "text/xml",
    "application/mbox",
    "application/rtf",
    "text/rtf",
];

const MAX_HEADER_BLOCK_BYTES: usize = 256 * 1024;

const RECOGNIZED_RFC5322_HEADERS: &[&str] = &[
    "from",
    "to",
    "subject",
    "return-path",
    "received",
    "date",
    "mime-version",
    "message-id",
    "content-type",
    "delivered-to",
    "cc",
    "reply-to",
];

const STRONG_RFC5322_HEADERS: &[&str] = &[
    "return-path",
    "received",
    "mime-version",
    "message-id",
    "delivered-to",
];

fn is_excluded_from_eml_magic(ext: Option<&str>, mime_hint: Option<&str>) -> bool {
    if ext_matches(ext, EML_EXTENSIONS) || mime_matches(mime_hint, EML_MIMES) {
        return false;
    }
    if ext_matches(ext, PLAIN_TEXT_AND_CODE_EXTENSIONS)
        || ext_matches(ext, STRUCTURED_NON_EML_EXTENSIONS)
    {
        return true;
    }
    mime_matches(mime_hint, NON_EML_MIMES)
}

/// Returns `true` if `head` begins with valid RFC 5322 email headers (and NOT an MBOX `From ` line).
#[must_use]
pub(crate) fn is_eml_magic(head: &[u8]) -> bool {
    if head.is_empty() || is_mbox_magic(head) {
        return false;
    }
    let mut recognized = 0usize;
    let mut strong = 0usize;
    let mut seen_any_header = false;
    let mut line_count = 0usize;

    for raw_line in head.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        line_count += 1;
        if line_count > 128 {
            break;
        }
        if matches!(line[0], b' ' | b'\t') {
            if !seen_any_header {
                return false;
            }
            continue;
        }
        let Some(colon_pos) = line.iter().position(|&b| b == b':') else {
            if raw_line.as_ptr() as usize + raw_line.len() == head.as_ptr() as usize + head.len()
                && seen_any_header
            {
                break;
            }
            return false;
        };
        let name = &line[..colon_pos];
        if !is_valid_rfc5322_field_name(name) {
            return false;
        }
        seen_any_header = true;
        if let Ok(name_str) = std::str::from_utf8(name) {
            let lower = name_str.to_ascii_lowercase();
            if RECOGNIZED_RFC5322_HEADERS.contains(&lower.as_str()) {
                recognized += 1;
            }
            if STRONG_RFC5322_HEADERS.contains(&lower.as_str()) {
                strong += 1;
            }
        }
    }

    recognized >= 2 || strong >= 1
}

fn is_valid_rfc5322_field_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.iter().all(|&b| (33..=126).contains(&b) && b != b':')
}

/// Pure-Rust `EML` (RFC 5322 / MIME) container extractor (`builtin.eml`).
#[derive(Debug, Default, Clone, Copy)]
pub struct EmlExtractor;

impl EmlExtractor {
    /// Creates a new [`EmlExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for EmlExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.eml", "eml", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_structured_records(true)
            .with_extensions(EML_EXTENSIONS.iter().copied())
            .with_mime_types(EML_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if is_excluded_from_eml_magic(info.effective_extension(), info.mime_hint) {
            return ProbeMatch::None;
        }
        if is_eml_magic(info.head) {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), EML_EXTENSIONS)
            || mime_matches(info.mime_hint, EML_MIMES)
        {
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
        let _admission_permit = acquire_root_admission_if_needed(ctx)?;
        let quota = ContainerQuotaState::from_context(ctx)?;

        let source = materialize_zip_source(input, ctx)?;
        let raw_len = source.len();

        emitter.mark_committed()?;

        let (headers, body_start) = parse_header_block_from_source(&*source, 0, raw_len)?;
        emit_header_record_batch(&headers, emitter)?;

        let mut part_counter = 0usize;
        let mut on_part =
            |entry_path: String, child_data: ChildStreamData| -> Result<(), ExtractError> {
                let known_len = match &child_data {
                    ChildStreamData::Bytes(b) => Some(u64::try_from(b.len()).unwrap_or(u64::MAX)),
                    ChildStreamData::RandomAccess(ra) => Some(ra.len()),
                    ChildStreamData::Reader(_) => None,
                };
                emitter.emit(ExtractEvent::ChildStream {
                    entry_path: entry_path.clone(),
                    data: child_data,
                    known_len,
                    locator_segment: LocatorSegment::ArchiveEntry { path: entry_path },
                })
            };

        walk_mime_entity_streaming(
            &*source,
            &headers,
            body_start..raw_len,
            0,
            &mut part_counter,
            None,
            ctx,
            &quota,
            &mut on_part,
        )?;

        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: raw_len,
            structural: Some((
                StructuralUnit::Entries,
                u64::try_from(part_counter).unwrap_or(u64::MAX),
                Some(u64::try_from(part_counter).unwrap_or(u64::MAX)),
            )),
        })?;

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("UTF-8")),
            detected_format: None,
        })
    }
}

/// Extracts a single named MIME part (`part-NNN.*` or `att-NNN-*`) from an EML source for Reveal
/// without loading the entire EML or non-target attachments into RAM.
pub(crate) fn extract_eml_part_by_name(
    source: &dyn RandomAccessSource,
    target_entry: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    let total_len = source.len();
    let (headers, body_start) = parse_header_block_from_source(source, 0, total_len)?;

    let mut part_counter = 0usize;
    let mut found: Option<Arc<dyn RandomAccessSource>> = None;
    let mut on_part =
        |_entry_path: String, child_data: ChildStreamData| -> Result<(), ExtractError> {
            if found.is_none() {
                found = Some(match child_data {
                    ChildStreamData::RandomAccess(ra) => ra,
                    ChildStreamData::Bytes(b) => Arc::new(b),
                    ChildStreamData::Reader(_) => unreachable!(),
                });
            }
            Ok(())
        };

    walk_mime_entity_streaming(
        source,
        &headers,
        body_start..total_len,
        0,
        &mut part_counter,
        Some(target_entry),
        ctx,
        quota,
        &mut on_part,
    )?;

    found.ok_or_else(|| ExtractError::Corrupt(format!("EML MIME part not found: {target_entry}")))
}

/// Resolves a decoded RFC 5322 header value by column name from an EML source for Reveal,
/// reading at most `MAX_HEADER_BLOCK_BYTES` (`256 KiB`) from the start of `source`.
pub(crate) fn extract_eml_header_value(
    source: &dyn RandomAccessSource,
    column: &str,
    _quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Option<String>, ExtractError> {
    ctx.check_cancelled()?;
    let (headers, _) = parse_header_block_from_source(source, 0, source.len())?;
    let grouped = group_decoded_headers(&headers);
    for (name, val) in grouped {
        if name.eq_ignore_ascii_case(column) {
            return Ok(Some(val));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone)]
struct RawHeader {
    name: String,
    value: String,
}

/// Reads at most `MAX_HEADER_BLOCK_BYTES` starting at `start` (clamped to `end`) and returns
/// `(parsed_headers, body_start_offset_in_source)`.
fn parse_header_block_from_source(
    source: &dyn RandomAccessSource,
    start: u64,
    end: u64,
) -> Result<(Vec<RawHeader>, u64), ExtractError> {
    let avail = end.saturating_sub(start);
    let read_len =
        usize::try_from(avail.min(MAX_HEADER_BLOCK_BYTES as u64)).unwrap_or(MAX_HEADER_BLOCK_BYTES);
    let mut buf = vec![0u8; read_len];
    if read_len > 0 {
        source.read_exact_at(start, &mut buf)?;
    }

    let mut headers: Vec<RawHeader> = Vec::new();
    let mut pos = 0usize;

    while pos < buf.len() {
        let line_start = pos;
        let line_end = memchr::memchr(b'\n', &buf[pos..]).map_or(buf.len(), |rel| pos + rel + 1);
        pos = line_end;

        let line = strip_crlf(&buf[line_start..line_end]);
        if line.is_empty() {
            return Ok((
                headers,
                start.saturating_add(u64::try_from(pos).unwrap_or(u64::MAX)),
            ));
        }

        if matches!(line[0], b' ' | b'\t') {
            if let Some(last) = headers.last_mut() {
                let cont = String::from_utf8_lossy(line.trim_ascii_start());
                if !cont.is_empty() {
                    if !last.value.is_empty() {
                        last.value.push(' ');
                    }
                    last.value.push_str(&cont);
                }
            }
            continue;
        }

        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = String::from_utf8_lossy(&line[..colon]).trim().to_owned();
            let val = String::from_utf8_lossy(&line[colon + 1..])
                .trim()
                .to_owned();
            if !name.is_empty() {
                headers.push(RawHeader { name, value: val });
            }
        } else {
            return Ok((
                headers,
                start.saturating_add(u64::try_from(line_start).unwrap_or(u64::MAX)),
            ));
        }
    }

    Ok((
        headers,
        start.saturating_add(u64::try_from(pos).unwrap_or(u64::MAX)),
    ))
}

fn group_decoded_headers(headers: &[RawHeader]) -> Vec<(String, String)> {
    let mut order: Vec<String> = Vec::new();
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for h in headers {
        let key = h.name.to_ascii_lowercase();
        let decoded = decode_rfc2047(&h.value);
        if let Some((_, existing)) = map.get_mut(&key) {
            if !decoded.is_empty() {
                if !existing.is_empty() {
                    existing.push('\n');
                }
                existing.push_str(&decoded);
            }
        } else {
            order.push(key.clone());
            map.insert(key, (h.name.clone(), decoded));
        }
    }
    order.into_iter().filter_map(|k| map.remove(&k)).collect()
}

fn emit_header_record_batch(
    headers: &[RawHeader],
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let grouped = group_decoded_headers(headers);
    if grouped.is_empty() {
        return Ok(());
    }
    let mut fields = Vec::with_capacity(grouped.len());
    for (name, value) in grouped {
        let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
        fields.push(OwnedRecordField::new(
            name.clone(),
            value,
            vec![LocatorSegment::DbRecord {
                schema: Some(String::from("eml")),
                table: String::from("headers"),
                row_locator: String::from("0"),
                column: name,
                byte_range: Some((0, len)),
            }],
        ));
    }
    emitter.emit(ExtractEvent::RecordBatch { fields })
}

/// Decodes RFC 2047 encoded-words (`=?charset?Q|B?encoded?=`), collapsing linear whitespace
/// between adjacent encoded-words per RFC 2047 section 6.2.
pub(crate) fn decode_rfc2047(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut last_was_encoded = false;

    while let Some(start) = rest.find("=?") {
        let prefix = &rest[..start];
        let after_start = &rest[start + 2..];

        if let Some((decoded, consumed)) = parse_single_rfc2047_word(after_start) {
            if !(last_was_encoded && prefix.bytes().all(|b| matches!(b, b' ' | b'\t'))) {
                out.push_str(prefix);
            }
            out.push_str(&decoded);
            rest = &after_start[consumed..];
            last_was_encoded = true;
        } else {
            out.push_str(&rest[..start + 2]);
            rest = after_start;
            last_was_encoded = false;
        }
    }
    out.push_str(rest);
    out
}

fn parse_single_rfc2047_word(s: &str) -> Option<(String, usize)> {
    let q1 = s.find('?')?;
    let charset_raw = &s[..q1];
    let charset = charset_raw.split('*').next().unwrap_or(charset_raw);
    let after_q1 = &s[q1 + 1..];
    let q2 = after_q1.find('?')?;
    let encoding_tag = &after_q1[..q2];
    if encoding_tag.len() != 1 {
        return None;
    }
    let after_q2 = &after_q1[q2 + 1..];
    let end = after_q2.find("?=")?;
    let encoded_text = &after_q2[..end];

    let bytes = match encoding_tag.as_bytes()[0].to_ascii_uppercase() {
        b'B' => decode_base64_bytes(encoded_text.as_bytes()),
        b'Q' => decode_q_encoding(encoded_text.as_bytes()),
        _ => return None,
    };

    let enc = Encoding::for_label(charset.as_bytes()).unwrap_or(encoding_rs::UTF_8);
    let (decoded, _, _) = enc.decode(&bytes);
    let consumed = q1 + 1 + q2 + 1 + end + 2;
    Some((decoded.into_owned(), consumed))
}

fn decode_q_encoding(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        match input[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < input.len() => {
                if let (Some(h1), Some(h2)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2])) {
                    out.push((h1 << 4) | h2);
                    i += 3;
                } else {
                    out.push(b'=');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn find_header<'a>(headers: &'a [RawHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn parse_header_type_and_params(value: &str) -> (String, Vec<(String, String)>) {
    let mut parts = value.split(';');
    let main = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let mut params = Vec::new();
    for seg in parts {
        let seg = seg.trim();
        if let Some((k, v)) = seg.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_owned();
            params.push((key, val));
        }
    }
    (main, params)
}

fn get_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

#[allow(clippy::too_many_arguments)]
fn walk_mime_entity_streaming<F>(
    source: &dyn RandomAccessSource,
    headers: &[RawHeader],
    body_range: Range<u64>,
    mime_depth: usize,
    part_counter: &mut usize,
    only_entry: Option<&str>,
    ctx: &ExtractContext<'_>,
    quota: &ContainerQuotaState,
    emit_part: &mut F,
) -> Result<(), ExtractError>
where
    F: FnMut(String, ChildStreamData) -> Result<(), ExtractError>,
{
    ctx.check_cancelled()?;
    quota.tripwire.check()?;

    if mime_depth >= MAX_MIME_DEPTH {
        return Err(ExtractError::Corrupt(String::from(
            "MIME nesting depth exceeded",
        )));
    }

    let ct_raw = find_header(headers, "content-type").unwrap_or("text/plain; charset=utf-8");
    let (content_type, ct_params) = parse_header_type_and_params(ct_raw);

    if content_type.starts_with("multipart/")
        && let Some(boundary) = get_param(&ct_params, "boundary")
        && !boundary.is_empty()
    {
        let part_ranges = split_multipart_ranges(source, body_range, boundary.as_bytes(), ctx)?;
        for range in part_ranges {
            ctx.check_cancelled()?;
            let (part_headers, part_body_start) =
                parse_header_block_from_source(source, range.start, range.end)?;
            walk_mime_entity_streaming(
                source,
                &part_headers,
                part_body_start..range.end,
                mime_depth + 1,
                part_counter,
                only_entry,
                ctx,
                quota,
                emit_part,
            )?;
        }
        return Ok(());
    }

    if *part_counter >= MAX_MIME_PARTS {
        return Err(ExtractError::Corrupt(String::from(
            "MIME part count limit exceeded",
        )));
    }
    *part_counter += 1;
    let idx = *part_counter;

    let disp_raw = find_header(headers, "content-disposition").unwrap_or("");
    let (disposition, disp_params) = parse_header_type_and_params(disp_raw);
    let raw_filename = get_param(&disp_params, "filename")
        .or_else(|| get_param(&ct_params, "name"))
        .map(decode_rfc2047);

    let is_attachment = disposition == "attachment"
        || (raw_filename.is_some() && !matches!(content_type.as_str(), "text/plain" | "text/html"));

    let (entry_path, transcode_charset) = if is_attachment {
        (
            sanitize_mime_attachment_name(raw_filename.as_deref(), idx),
            None,
        )
    } else if content_type == "message/rfc822" {
        (format!("part-{idx:03}.eml"), None)
    } else if content_type == "text/plain" {
        (
            format!("part-{idx:03}.txt"),
            resolve_non_utf8_encoding(get_param(&ct_params, "charset")),
        )
    } else if content_type == "text/html" {
        (
            format!("part-{idx:03}.html"),
            resolve_non_utf8_encoding(get_param(&ct_params, "charset")),
        )
    } else {
        (
            sanitize_mime_attachment_name(raw_filename.as_deref(), idx),
            None,
        )
    };

    if let Some(target) = only_entry
        && entry_path != target
    {
        return Ok(());
    }

    let cte = find_header(headers, "content-transfer-encoding")
        .unwrap_or("7bit")
        .trim()
        .to_ascii_lowercase();

    let child_data = stream_decode_part(
        source,
        body_range,
        cte.as_str(),
        transcode_charset,
        quota,
        ctx,
    )?;

    emit_part(entry_path, child_data)
}

fn resolve_non_utf8_encoding(charset: Option<&str>) -> Option<&'static Encoding> {
    let cs = charset?.trim();
    let enc = Encoding::for_label(cs.as_bytes())?;
    (enc != encoding_rs::UTF_8).then_some(enc)
}

enum TransferDecoder<R: Read> {
    Passthrough(R),
    QuotedPrintable(QuotedPrintableReader<R>),
    Base64(Base64Reader<R>),
}

impl<R: Read> Read for TransferDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Passthrough(r) => r.read(buf),
            Self::QuotedPrintable(r) => r.read(buf),
            Self::Base64(r) => r.read(buf),
        }
    }
}

enum MaybeTranscode<R: Read> {
    Passthrough(R),
    Transcode(CharsetTranscodingReader<R>),
}

impl<R: Read> Read for MaybeTranscode<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Passthrough(r) => r.read(buf),
            Self::Transcode(r) => r.read(buf),
        }
    }
}

fn stream_decode_part(
    source: &dyn RandomAccessSource,
    body_range: Range<u64>,
    cte: &str,
    transcode_enc: Option<&'static Encoding>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<ChildStreamData, ExtractError> {
    let range_reader = RangeSourceReader::new(source, body_range.start, body_range.end);
    let counting =
        CompressedCountingReader::new(range_reader, Arc::clone(&quota.tripwire), ctx.cancel);
    let counter = counting.counter();
    let io_error = counting.io_error();

    let transfer = match cte {
        "quoted-printable" => {
            TransferDecoder::QuotedPrintable(QuotedPrintableReader::new(counting))
        }
        "base64" => TransferDecoder::Base64(Base64Reader::new(counting)),
        _ => TransferDecoder::Passthrough(counting),
    };

    let decoded = match transcode_enc {
        Some(enc) => MaybeTranscode::Transcode(CharsetTranscodingReader::new(transfer, enc)),
        None => MaybeTranscode::Passthrough(transfer),
    };

    let mut guarded = QuotaLimitedReader::new(
        decoded,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );
    materialize_child_stream(&mut guarded, None, ctx)
}

/// Scans `body_range` line-by-line (64 KiB buffer, zero attachment copying) and returns the
/// byte ranges of each child part delimited by `--<boundary>`.
fn split_multipart_ranges(
    source: &dyn RandomAccessSource,
    body_range: Range<u64>,
    boundary: &[u8],
    ctx: &ExtractContext<'_>,
) -> Result<Vec<Range<u64>>, ExtractError> {
    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary);

    let mut reader = BufReader::with_capacity(
        64 * 1024,
        RangeSourceReader::new(source, body_range.start, body_range.end),
    );
    let mut parts: Vec<Range<u64>> = Vec::new();
    let mut offset = body_range.start;
    let mut current_start: Option<u64> = None;
    let mut prev_line_ending_len: u64 = 0;
    let mut at_line_start = true;
    let mut closed = false;
    let mut line_buf = Vec::with_capacity(1024);

    loop {
        ctx.check_cancelled()?;
        line_buf.clear();
        let n = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        let line_start = offset;
        let line_end = offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        offset = line_end;

        let was_at_line_start = at_line_start;
        at_line_start = line_buf.ends_with(b"\n");

        if was_at_line_start {
            let line = strip_crlf(&line_buf);
            if let Some(after) = line.strip_prefix(delim.as_slice()) {
                let trimmed_after = after.trim_ascii_end();
                let is_end = trimmed_after == b"--";
                let is_sep = trimmed_after.is_empty();
                if is_sep || is_end {
                    if let Some(start) = current_start {
                        let end = line_start.saturating_sub(prev_line_ending_len);
                        if end >= start {
                            if parts.len() >= MAX_MIME_PARTS {
                                return Err(ExtractError::Corrupt(String::from(
                                    "MIME part count limit exceeded",
                                )));
                            }
                            parts.push(start..end);
                        }
                    }
                    if is_end {
                        closed = true;
                        break;
                    }
                    current_start = Some(line_end);
                    prev_line_ending_len = 0;
                    continue;
                }
            }
        }

        prev_line_ending_len = if line_buf.ends_with(b"\r\n") {
            2
        } else {
            u64::from(line_buf.ends_with(b"\n"))
        };
    }

    if !closed && let Some(start) = current_start {
        let end = offset.saturating_sub(prev_line_ending_len);
        if end >= start {
            if parts.len() >= MAX_MIME_PARTS {
                return Err(ExtractError::Corrupt(String::from(
                    "MIME part count limit exceeded",
                )));
            }
            parts.push(start..end);
        }
    }

    Ok(parts)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Read;
    use std::sync::Arc;

    use ads_mem::{MemoryGovernor, MemoryProfile};

    use super::*;
    use crate::archive::validate_safe_archive_entry_path;
    use crate::email::mbox::{MboxExtractor, extract_mbox_message_by_name};
    use crate::emitter::ExtractSink;
    use crate::registry::ExtractorRegistry;

    #[derive(Default)]
    struct CaptureEmailSink {
        records: Vec<Vec<OwnedRecordField>>,
        children: Vec<(String, Vec<u8>)>,
    }

    impl ExtractSink for CaptureEmailSink {
        fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
            match event {
                ExtractEvent::RecordBatch { fields } => self.records.push(fields),
                ExtractEvent::ChildStream {
                    entry_path, data, ..
                } => {
                    let bytes = match data {
                        ChildStreamData::Bytes(b) => b,
                        ChildStreamData::RandomAccess(ra) => {
                            let mut v = vec![0u8; usize::try_from(ra.len()).unwrap()];
                            ra.read_exact_at(0, &mut v).unwrap();
                            v
                        }
                        ChildStreamData::Reader(mut r) => {
                            let mut v = Vec::new();
                            r.read_to_end(&mut v).unwrap();
                            v
                        }
                    };
                    self.children.push((entry_path, bytes));
                }
                _ => {}
            }
            Ok(())
        }
    }

    fn gov() -> Arc<MemoryGovernor> {
        Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            32 * 1024 * 1024,
            None,
            1,
        ))
    }

    #[test]
    fn eml_rfc2047_headers_qp_soft_break_base64_and_duplicate_unsafe_attachments() {
        let eml = concat!(
            "From: alice@example.com\r\n",
            "To: bob@example.com\r\n",
            "Subject: =?UTF-8?B?0JrQsNGA0YLQsCA=?= =?UTF-8?Q?4111-1111?=\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B1\"\r\n",
            "\r\n",
            "--B1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n",
            "\r\n",
            "Card: 4111-1111-=\r\n1111-1111\r\n",
            "--B1\r\n",
            "Content-Type: text/csv; name=\"../a.csv\"\r\n",
            "Content-Disposition: attachment; filename=\"../a.csv\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "Y29sMSxjb2wyCmEsYg==\r\n",
            "--B1\r\n",
            "Content-Type: text/csv; name=\"../a.csv\"\r\n",
            "Content-Disposition: attachment; filename=\"../a.csv\"\r\n",
            "Content-Transfer-Encoding: 7bit\r\n",
            "\r\n",
            "x,y\n1,2\n",
            "--B1--\r\n"
        );

        let ext = EmlExtractor::new();
        assert_eq!(
            ext.probe(&ProbeInfo::new(eml.as_bytes())),
            ProbeMatch::Magic
        );

        let ctx = ExtractContext::new(gov());
        let mut sink = CaptureEmailSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(eml.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));

        assert_eq!(sink.records.len(), 1);
        let subj = sink.records[0]
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case("Subject"))
            .expect("Subject header");
        assert_eq!(subj.value, "Карта 4111-1111");
        assert!(matches!(
            &subj.locator_segments[0],
            LocatorSegment::DbRecord {
                schema: Some(s),
                table,
                row_locator,
                column,
                ..
            } if s == "eml" && table == "headers" && row_locator == "0" && column == "Subject"
        ));

        assert_eq!(sink.children.len(), 3);
        assert_eq!(sink.children[0].0, "part-001.txt");
        assert_eq!(
            String::from_utf8_lossy(&sink.children[0].1),
            "Card: 4111-1111-1111-1111"
        );
        assert_eq!(sink.children[1].0, "att-002-a.csv");
        assert_eq!(
            String::from_utf8_lossy(&sink.children[1].1),
            "col1,col2\na,b"
        );
        assert_eq!(sink.children[2].0, "att-003-a.csv");
        assert_ne!(sink.children[1].0, sink.children[2].0);
        for (name, _) in &sink.children {
            assert!(validate_safe_archive_entry_path(name).is_ok());
        }
    }

    #[test]
    fn eml_does_not_hijack_yaml_txt_or_forwarded_part_txt() {
        let reg = ExtractorRegistry::with_builtin_extractors();
        let yaml_alert =
            b"from: alerts@example.com\nto: ops@example.com\nsubject: Alert\ndate: 2024-01-01\n";
        assert_eq!(
            reg.route_candidates(&ProbeInfo::new(yaml_alert).with_file_name("alert.yaml"))[0]
                .capabilities
                .id,
            "builtin.yaml"
        );
        assert_eq!(
            reg.route_candidates(&ProbeInfo::new(yaml_alert).with_file_name("part-001.txt"))[0]
                .capabilities
                .id,
            "builtin.text"
        );
        assert_eq!(
            EmlExtractor::new().probe(&ProbeInfo::new(yaml_alert).with_mime_hint("text/plain")),
            ProbeMatch::None
        );
        // Extensionless RFC 5322 stream still matches EmlExtractor by Magic
        assert_eq!(
            EmlExtractor::new().probe(&ProbeInfo::new(yaml_alert)),
            ProbeMatch::Magic
        );
    }

    #[test]
    fn eml_enforces_max_mime_depth_and_parts() {
        let ext = EmlExtractor::new();
        let ctx = ExtractContext::new(gov());

        let mut nested = String::from("plain body");
        for d in (0..=MAX_MIME_DEPTH).rev() {
            let b = format!("B{d}");
            nested = format!(
                "Content-Type: multipart/mixed; boundary=\"{b}\"\r\n\r\n--{b}\r\n{nested}\r\n--{b}--\r\n"
            );
        }
        let mut sink = CaptureEmailSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(nested.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap_err();
        assert!(matches!(err, ExtractError::Corrupt(_)), "got: {err:?}");

        let mut many =
            String::from("From: a@b.c\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n");
        for i in 0..=MAX_MIME_PARTS {
            let _ = write!(many, "--M\r\nContent-Type: text/plain\r\n\r\np{i}\r\n");
        }
        many.push_str("--M--\r\n");
        let mut sink2 = CaptureEmailSink::default();
        let mut emitter2 = AttemptEmitter::new(&mut sink2, None);
        let err2 = ext
            .extract(
                &mut ExtractInput::from_slice(many.as_bytes()),
                &ctx,
                &mut emitter2,
            )
            .unwrap_err();
        assert!(matches!(err2, ExtractError::Corrupt(_)), "got: {err2:?}");
    }

    #[test]
    fn mbox_splits_strictly_unescapes_from_and_handles_empty_messages_consistently() {
        let mbox = concat!(
            "From - Mon Jan 1 00:00:00 2024\n",
            "From - Mon Jan 1 00:00:01 2024\n",
            "From: alice@example.com\n",
            "Subject: First\n",
            "\n",
            "Hello!\n",
            "From the desk of Alice: this prose must NOT split the message.\n",
            ">From escaped line\n",
            ">>From double escaped\n",
            "From MAILER-DAEMON Tue Jan 2 12:34:56 2024\n",
            "From: mailer@example.com\n",
            "Subject: Second\n",
            "\n",
            "Second body\n"
        );

        let ext = MboxExtractor::new();
        assert_eq!(
            ext.probe(&ProbeInfo::new(mbox.as_bytes())),
            ProbeMatch::Magic
        );
        assert_eq!(
            EmlExtractor::new().probe(&ProbeInfo::new(mbox.as_bytes())),
            ProbeMatch::None
        );

        let ctx = ExtractContext::new(gov());
        let mut sink = CaptureEmailSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(mbox.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.children.len(), 2);
        assert_eq!(sink.children[0].0, "msg-000001.eml");
        assert_eq!(sink.children[1].0, "msg-000002.eml");

        let msg1 = String::from_utf8_lossy(&sink.children[0].1);
        assert!(msg1.contains("From the desk of Alice"), "msg1: {msg1:?}");
        assert!(msg1.contains("\nFrom escaped line\n"), "msg1: {msg1:?}");
        assert!(msg1.contains("\n>From double escaped\n"), "msg1: {msg1:?}");

        // Reveal lookup must agree with extraction numbering even after consecutive empty From_ lines
        let quota = ContainerQuotaState::from_context(&ctx).unwrap();
        let src: Arc<dyn RandomAccessSource> = Arc::new(mbox.as_bytes().to_vec());
        let rev1 = extract_mbox_message_by_name(&*src, "msg-000001.eml", &quota, &ctx).unwrap();
        let mut rev1_bytes = vec![0u8; usize::try_from(rev1.len()).unwrap()];
        rev1.read_exact_at(0, &mut rev1_bytes).unwrap();
        assert_eq!(rev1_bytes, sink.children[0].1);

        let rev2 = extract_mbox_message_by_name(&*src, "msg-000002.eml", &quota, &ctx).unwrap();
        let mut rev2_bytes = vec![0u8; usize::try_from(rev2.len()).unwrap()];
        rev2.read_exact_at(0, &mut rev2_bytes).unwrap();
        assert_eq!(rev2_bytes, sink.children[1].1);
    }

    #[test]
    fn base64_invalid_padding_does_not_emit_spurious_nul() {
        assert_eq!(decode_base64_bytes(b"===="), Vec::<u8>::new());
        assert_eq!(decode_base64_bytes(b"A="), Vec::<u8>::new());
        assert_eq!(decode_base64_bytes(b"YQ=="), b"a");
        assert_eq!(decode_base64_bytes(b"YWI="), b"ab");
        assert_eq!(decode_base64_bytes(b"YWJj"), b"abc");

        let mut reader = Base64Reader::new(std::io::Cursor::new(b"====A="));
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, Vec::<u8>::new());
    }

    #[test]
    fn extract_eml_header_value_reads_bounded_prefix_only() {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct CountingHugeEml {
            header: Vec<u8>,
            virtual_len: u64,
            bytes_read: AtomicU64,
        }

        impl RandomAccessSource for CountingHugeEml {
            fn len(&self) -> u64 {
                self.virtual_len
            }

            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                if offset >= self.virtual_len || buf.is_empty() {
                    return Ok(0);
                }
                let avail = usize::try_from(self.virtual_len - offset)
                    .unwrap_or(usize::MAX)
                    .min(buf.len());
                for (i, dst) in buf[..avail].iter_mut().enumerate() {
                    let pos = offset + i as u64;
                    *dst = usize::try_from(pos)
                        .ok()
                        .and_then(|idx| self.header.get(idx).copied())
                        .unwrap_or(b'A');
                }
                self.bytes_read
                    .fetch_add(u64::try_from(avail).unwrap_or(u64::MAX), Ordering::Relaxed);
                Ok(avail)
            }
        }

        let src = CountingHugeEml {
            header: b"From: a@b.c\r\nSubject: TinyHeader\r\n\r\n".to_vec(),
            virtual_len: 1024 * 1024 * 1024, // 1 GiB virtual EML
            bytes_read: AtomicU64::new(0),
        };
        let ctx = ExtractContext::new(gov());
        let quota = ContainerQuotaState::from_context(&ctx).unwrap();
        let val = extract_eml_header_value(&src, "Subject", &quota, &ctx)
            .unwrap()
            .expect("Subject found");
        assert_eq!(val, "TinyHeader");
        assert!(
            src.bytes_read.load(Ordering::Relaxed) <= MAX_HEADER_BLOCK_BYTES as u64,
            "header reveal must read at most MAX_HEADER_BLOCK_BYTES"
        );
    }

    #[test]
    fn mbox_long_first_line_does_not_false_trigger_archive_bomb_under_strict_ratio() {
        use ads_mem::AntiBombLimits;

        let long_subject = "A".repeat(1024);
        let mbox = format!(
            "From - Mon Jan 1 00:00:00 2024\nSubject: {long_subject}\nFrom: alice@example.com\n\nBody\n"
        );
        let limits = AntiBombLimits {
            min_ratio_check_bytes: 512,
            max_expansion_ratio: 2,
            ..AntiBombLimits::default()
        };
        let ctx = ExtractContext::new(gov()).with_container_limits(limits);

        // 1. Extraction must succeed without false ArchiveBombSuspected
        let ext = MboxExtractor::new();
        let mut sink = CaptureEmailSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(mbox.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.children.len(), 1);
        assert_eq!(sink.children[0].0, "msg-000001.eml");

        // 2. Reveal lookup under the same strict limits must also succeed
        let quota = ContainerQuotaState::from_context(&ctx).unwrap();
        let src: Arc<dyn RandomAccessSource> = Arc::new(mbox.as_bytes().to_vec());
        let rev = extract_mbox_message_by_name(&*src, "msg-000001.eml", &quota, &ctx).unwrap();
        let mut rev_bytes = vec![0u8; usize::try_from(rev.len()).unwrap()];
        rev.read_exact_at(0, &mut rev_bytes).unwrap();
        assert_eq!(rev_bytes, sink.children[0].1);
    }

    #[test]
    fn split_multipart_ranges_aborts_immediately_above_max_mime_parts() {
        // Construct a source with 5000 empty boundary markers `--a\n` and verify
        // `split_multipart_ranges` stops at MAX_MIME_PARTS without scanning the entire source.
        let mut body = Vec::with_capacity(5000 * 4 + 8);
        for _ in 0..5000 {
            body.extend_from_slice(b"--a\n");
        }
        body.extend_from_slice(b"--a--\n");
        let len = body.len() as u64;
        let ctx = ExtractContext::new(gov());
        let err = split_multipart_ranges(&body, 0..len, b"a", &ctx).unwrap_err();
        assert!(
            matches!(err, ExtractError::Corrupt(ref msg) if msg.contains("MIME part count limit")),
            "expected MIME part count limit error, got: {err:?}"
        );
    }

    #[test]
    fn eml_truncated_multipart_without_closing_boundary_preserves_last_part() {
        let eml = concat!(
            "From: alice@example.com\r\n",
            "Subject: Truncated\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"TRUNC\"\r\n",
            "\r\n",
            "--TRUNC\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "First part\r\n",
            "--TRUNC\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Last part without closing boundary\r\n"
        );
        let ext = EmlExtractor::new();
        let ctx = ExtractContext::new(gov());
        let mut sink = CaptureEmailSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(eml.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.children.len(), 2);
        assert_eq!(sink.children[0].0, "part-001.txt");
        assert_eq!(String::from_utf8_lossy(&sink.children[0].1), "First part");
        assert_eq!(sink.children[1].0, "part-002.txt");
        assert_eq!(
            String::from_utf8_lossy(&sink.children[1].1),
            "Last part without closing boundary"
        );
    }

    #[test]
    fn long_lines_above_max_line_bytes_do_not_false_split_mbox_or_mime() {
        // 1. MBOX: a line > MAX_LINE_BYTES with `From - ...` and `>From ` mid-line must not split or unescape.
        let mut mbox = Vec::with_capacity(MAX_LINE_BYTES * 2 + 256);
        mbox.extend_from_slice(b"From - Mon Jan 1 00:00:00 2024\nSubject: Long\n\n");
        mbox.resize(mbox.len() + MAX_LINE_BYTES, b'A');
        mbox.extend_from_slice(b"From - Tue Jan 2 00:00:00 2024\n");
        mbox.resize(mbox.len() + MAX_LINE_BYTES, b'B');
        mbox.extend_from_slice(b">From mid-line\n");

        let ctx = ExtractContext::new(gov());
        let mut sink = CaptureEmailSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        MboxExtractor::new()
            .extract(&mut ExtractInput::from_slice(&mbox), &ctx, &mut emitter)
            .unwrap();
        assert_eq!(
            sink.children.len(),
            1,
            "mid-line `From - ...` after MAX_LINE_BYTES must not split MBOX message"
        );
        let msg = &sink.children[0].1;
        assert!(
            msg.ends_with(b">From mid-line\n"),
            "mid-line `>From ` after MAX_LINE_BYTES must not be unescaped"
        );

        // 2. EML: a line > MAX_LINE_BYTES with `--B1` mid-line must not split MIME part.
        let mut body = Vec::with_capacity(MAX_LINE_BYTES + 128);
        body.extend_from_slice(b"--B1\r\nContent-Type: text/plain\r\n\r\n");
        body.resize(body.len() + MAX_LINE_BYTES, b'X');
        body.extend_from_slice(b"--B1\r\n--B1--\r\n");
        let len = body.len() as u64;
        let parts = split_multipart_ranges(&body, 0..len, b"B1", &ctx).unwrap();
        assert_eq!(
            parts.len(),
            1,
            "mid-line `--B1` after MAX_LINE_BYTES must not split MIME part"
        );
    }
}

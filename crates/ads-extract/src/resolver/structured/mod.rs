//! Format-aware read-only resolvers for structured text formats (`JSONL`, `JSON`, `YAML`,
//! `XML`, and `HTML`).

mod html;
mod json;
mod xml;
mod yaml;

use std::cell::RefCell;
use std::io::{self, Read};
use std::rc::Rc;

use ads_reveal::{
    LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, SpanVerifyStatus,
};
use zeroize::Zeroizing;

use crate::source::{PROBE_HEAD_MAX_BYTES, RandomAccessSource};
use crate::structured::strip_utf8_bom;
use crate::text::{DetectedSample, TextEncoding, detect_text_encoding, incomplete_utf8_tail_len};

use super::verify_util::{
    CatalogRule, MAX_CONTEXT_RADIUS_CHARS, build_context_window, head_chars, parse_encoding_label,
    search_and_verify_in_text, verify_leaf_text_with_optional_range,
};

pub(crate) use html::{resolve_html_file_range_from_source, resolve_html_structured_from_source};
pub(crate) use json::{resolve_json_from_source, resolve_jsonl_from_source};
pub(crate) use xml::resolve_xml_from_source;
pub(crate) use yaml::resolve_yaml_from_source;

pub(super) const MAX_STRUCTURED_LINE_BYTES: u64 = 16 * 1024 * 1024;

/// Streaming `io::Read` adapter over a [`RandomAccessSource`].
pub(crate) struct SourceReader<'a> {
    source: &'a dyn RandomAccessSource,
    pos: u64,
    total_len: u64,
}

impl<'a> SourceReader<'a> {
    pub(crate) fn new(source: &'a dyn RandomAccessSource) -> Self {
        Self {
            source,
            pos: 0,
            total_len: source.len(),
        }
    }

    pub(crate) fn from_offset(source: &'a dyn RandomAccessSource, start: u64) -> Self {
        let total_len = source.len();
        Self {
            source,
            pos: start.min(total_len),
            total_len,
        }
    }
}

impl Read for SourceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_len {
            return Ok(0);
        }
        let rem = self.total_len - self.pos;
        let want = usize::try_from(rem).unwrap_or(usize::MAX).min(buf.len());
        let n = self.source.read_at(self.pos, &mut buf[..want])?;
        self.pos = self
            .pos
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

pub(super) struct SourceUtf8Transcoder<'a> {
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
    pub(super) fn new(
        source: &'a dyn RandomAccessSource,
        encoding: TextEncoding,
        bom_len: usize,
    ) -> Self {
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
                    // Treat premature source EOF as end-of-stream so buffered bytes flush
                    // cleanly instead of spinning in an infinite loop.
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

pub(super) struct TranscodedChars<'a> {
    reader: SourceUtf8Transcoder<'a>,
    buf: String,
    pos: usize,
    io_err: Rc<RefCell<Option<io::Error>>>,
}

impl<'a> TranscodedChars<'a> {
    pub(super) fn new(
        reader: SourceUtf8Transcoder<'a>,
        io_err: Rc<RefCell<Option<io::Error>>>,
    ) -> Self {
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

pub(super) fn read_head_and_detect(
    source: &dyn RandomAccessSource,
    explicit_encoding: Option<&str>,
) -> io::Result<(TextEncoding, usize)> {
    let total_len = source.len();
    let head_len =
        usize::try_from(total_len.min(PROBE_HEAD_MAX_BYTES as u64)).unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        source.read_exact_at(0, &mut head)?;
    }
    if let Some(label) = explicit_encoding {
        let enc = parse_encoding_label(label).map_err(io::Error::other)?;
        let bom = match enc {
            TextEncoding::Utf8 if head.starts_with(&[0xEF, 0xBB, 0xBF]) => 3,
            TextEncoding::Utf16Le if head.starts_with(&[0xFF, 0xFE]) => 2,
            TextEncoding::Utf16Be if head.starts_with(&[0xFE, 0xFF]) => 2,
            _ => 0,
        };
        return Ok((enc, bom));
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

pub(super) fn last_member_from_json_path(path: &str) -> Option<String> {
    if let Some(dot) = path.rfind('.') {
        let candidate = &path[dot + 1..];
        let name = candidate.split('[').next().unwrap_or(candidate);
        if !name.is_empty() {
            return Some(name.to_owned());
        }
    }
    None
}

pub(super) struct BestCandidate {
    pub(super) matched_value: Zeroizing<String>,
    pub(super) status: SpanVerifyStatus,
    pub(super) context_window: Zeroizing<String>,
    pub(super) match_range_in_window: std::ops::Range<usize>,
    pub(super) leaf_window_byte_offset: u64,
}

impl BestCandidate {
    pub(super) fn rank(status: SpanVerifyStatus) -> u8 {
        match status {
            SpanVerifyStatus::Verified => 5,
            SpanVerifyStatus::UnverifiedPluginError => 4,
            SpanVerifyStatus::Unverifiable => 3,
            SpanVerifyStatus::ValueChanged => 2,
            SpanVerifyStatus::BoundaryBroken => 1,
            SpanVerifyStatus::NotAMatch => 0,
        }
    }

    pub(super) fn update_from_text(
        &mut self,
        text: &str,
        is_cell: bool,
        req: &ResolveLocatorRequest<'_>,
        rule: CatalogRule<'_>,
        master_key: &LedgerMasterKey,
    ) -> Result<bool, Box<ResolveOutcome>> {
        let (_, utf8_span) = ads_reveal::strip_trailing_utf8_span(&req.locator.segments);
        if utf8_span.is_some()
            || ads_reveal::is_external_analyzer_locator(req.finding_flags, req.locator)
        {
            match verify_leaf_text_with_optional_range(
                text,
                utf8_span,
                is_cell,
                req,
                rule,
                master_key,
                ResolvedContextMeta::default(),
            ) {
                ResolveOutcome::Resolved(span) => {
                    if Self::rank(span.status) > Self::rank(self.status)
                        || (Self::rank(span.status) == Self::rank(self.status)
                            && self.context_window.is_empty()
                            && !span.context_window.is_empty())
                    {
                        self.matched_value = span.matched_value;
                        self.status = span.status;
                        self.context_window = span.context_window;
                        self.match_range_in_window = span.match_range_in_window;
                        self.leaf_window_byte_offset = span.leaf_window_byte_offset;
                    }
                    return Ok(matches!(
                        self.status,
                        SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError
                    ));
                }
                other => return Err(Box::new(other)),
            }
        }

        let (span, matched, status) = search_and_verify_in_text(
            text,
            is_cell,
            rule,
            req.custom_validator,
            master_key,
            req.expected_value_hmac,
        )?;
        let radius = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
        let (win, range, leaf_off) = if span.start < span.end || !matched.is_empty() {
            let (win, range) = build_context_window(text, span.clone(), radius);
            let off = u64::try_from(span.start.saturating_sub(range.start)).unwrap_or(0);
            (win, range, off)
        } else {
            let truncated = head_chars(text, radius.saturating_mul(2).max(128));
            (Zeroizing::new(String::from(truncated)), 0..0, 0)
        };
        if Self::rank(status) > Self::rank(self.status) || self.context_window.is_empty() {
            self.matched_value = matched;
            self.status = status;
            self.context_window = win;
            self.match_range_in_window = range;
            self.leaf_window_byte_offset = leaf_off;
        }
        Ok(matches!(
            status,
            SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError
        ))
    }

    pub(super) fn empty() -> Self {
        Self {
            matched_value: Zeroizing::new(String::new()),
            status: SpanVerifyStatus::NotAMatch,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
        }
    }

    pub(super) fn into_outcome(self, meta: ResolvedContextMeta) -> ResolveOutcome {
        ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: self.matched_value,
            status: self.status,
            context_window: self.context_window,
            match_range_in_window: self.match_range_in_window,
            leaf_window_byte_offset: self.leaf_window_byte_offset,
            leaf_coordinates_non_utf8: false,
            metadata: meta,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ads_mask::MaskConfig;
    use ads_reveal::{UserSigBoundary, UserSignatureSpec};
    use ads_types::{Hmac256, Locator};
    use encoding_rs::WINDOWS_1251;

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

        // Truncated multi-byte UTF-8 sequence at premature EOF must flush lossily without looping.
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
    fn f6_best_candidate_truncates_context_window_on_not_a_match() {
        let mut best = BestCandidate::empty();
        let loc = Locator::file_byte_range("file:///a.json", 0, 1);
        let master_key = LedgerMasterKey::from_bytes([0x11u8; 32]);
        let mut req = ResolveLocatorRequest::new(
            Path::new("a.json"),
            &loc,
            "user.sig.secret",
            *master_key.key_id(),
            Hmac256([0u8; 32]),
        );
        req.context_radius_chars = 64;
        let sig = UserSignatureSpec {
            key: String::from("user.sig.secret"),
            literal: String::from("NeverFoundLiteral"),
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        };
        let long_text = "а".repeat(2000);
        let matched = best
            .update_from_text(
                &long_text,
                true,
                &req,
                CatalogRule::UserSignature(&sig),
                &master_key,
            )
            .unwrap();
        assert!(!matched);
        assert_eq!(best.status, SpanVerifyStatus::NotAMatch);
        assert_eq!(best.match_range_in_window, 0..0);
        assert_eq!(best.context_window.chars().count(), 128);
    }

    #[test]
    fn best_candidate_rank_orders_unverifiable_between_plugin_error_and_value_changed() {
        assert!(
            BestCandidate::rank(SpanVerifyStatus::Verified)
                > BestCandidate::rank(SpanVerifyStatus::UnverifiedPluginError)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::UnverifiedPluginError)
                > BestCandidate::rank(SpanVerifyStatus::Unverifiable)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::Unverifiable)
                > BestCandidate::rank(SpanVerifyStatus::ValueChanged)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::ValueChanged)
                > BestCandidate::rank(SpanVerifyStatus::BoundaryBroken)
        );
        assert!(
            BestCandidate::rank(SpanVerifyStatus::BoundaryBroken)
                > BestCandidate::rank(SpanVerifyStatus::NotAMatch)
        );

        // Unverifiable (empty context_window) must not be overwritten by lower-ranked NotAMatch
        // even when the second node produces a non-empty context_window.
        let mut best = BestCandidate::empty();
        best.status = SpanVerifyStatus::Unverifiable;
        let loc = Locator::new(
            "file:///test.json",
            vec![
                ads_types::LocatorSegment::JsonPath {
                    path: String::from("$.items[*]"),
                },
                ads_types::LocatorSegment::Utf8Span { start: 0, end: 5 },
            ],
        );
        let master_key = LedgerMasterKey::from_bytes([0x11; 32]);
        let req = ResolveLocatorRequest::new(
            Path::new("test.json"),
            &loc,
            "user.sig.nonmatch",
            *master_key.key_id(),
            Hmac256([0u8; 32]),
        );
        let sig = UserSignatureSpec {
            key: String::from("user.sig.nonmatch"),
            literal: String::from("needle"),
            case_insensitive: false,
            boundary_mode: UserSigBoundary::WholeWord,
            mask_default: MaskConfig::redact('*'),
        };
        best.update_from_text(
            "unrelated text",
            true,
            &req,
            CatalogRule::UserSignature(&sig),
            &master_key,
        )
        .unwrap();
        assert_eq!(best.status, SpanVerifyStatus::Unverifiable);
    }
}

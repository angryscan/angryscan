//! Pure-Rust streaming RTF extractor (`builtin.rtf`) with group-scoped codepage/`\ucN`
//! state, `\fonttbl` charset mapping, `\'hh` run decoding, signed `\uN` + UTF-16
//! surrogate pairs, bounded `\binN` skipping, and anti-bomb expansion quotas.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{self, BufReader, Read};
use std::sync::PoisonError;

use ads_types::LocatorSegment;
use encoding_rs::{
    BIG5, EUC_KR, Encoding, GBK, IBM866, KOI8_R, KOI8_U, MACINTOSH, SHIFT_JIS, UTF_8, WINDOWS_874,
    WINDOWS_1250, WINDOWS_1251, WINDOWS_1252, WINDOWS_1253, WINDOWS_1254, WINDOWS_1255,
    WINDOWS_1256, WINDOWS_1257, WINDOWS_1258,
};

use crate::archive::{CONTAINER_PROBE_PRIORITY, ContainerQuotaState};
use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::office::{CanonicalTextSink, TEXT_CHUNK_TARGET_BYTES};
use crate::source::{ExtractInput, ProbeInfo};
use crate::structured::{
    ProgressTracker, ext_matches, mime_matches, strip_utf8_bom, trim_ascii_leading_ws,
};

/// Maximum allowed RTF `{` group nesting depth.
pub const MAX_RTF_DEPTH: usize = 256;

const RTF_EXTENSIONS: &[&str] = &["rtf"];
const RTF_MIMES: &[&str] = &["application/rtf", "text/rtf"];
const MAX_CONTROL_WORD_LEN: usize = 64;
const MAX_HEX_RUN_BYTES: usize = 4096;
const MAX_FONT_TABLE_ENTRIES: usize = 4096;
const BIN_SKIP_BUF_LEN: usize = 4096;

/// Returns `true` if `head` starts with the RTF magic `{\rtf` (after optional UTF-8 BOM
/// and leading ASCII whitespace).
#[must_use]
pub(crate) fn is_rtf_magic(head: &[u8]) -> bool {
    let (_, without_bom) = strip_utf8_bom(head);
    let trimmed = trim_ascii_leading_ws(without_bom);
    trimmed.starts_with(b"{\\rtf")
}

/// Pure-Rust streaming RTF extractor (`builtin.rtf`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RtfExtractor;

impl RtfExtractor {
    /// Creates a new [`RtfExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for RtfExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.rtf", "rtf", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_extensions(RTF_EXTENSIONS.iter().copied())
            .with_mime_types(RTF_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if is_rtf_magic(info.head) {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), RTF_EXTENSIONS)
            || mime_matches(info.mime_hint, RTF_MIMES)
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
        let quota = ContainerQuotaState::from_context(ctx)?;
        emitter.mark_committed()?;

        let mut progress = ProgressTracker::new();
        let mut sink = RtfEmitterSink { emitter };
        let raw_read = decode_rtf_stream(input, ctx, &quota, &mut sink)?;
        progress.flush(raw_read, None, emitter)?;

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("UTF-8")),
            detected_format: None,
        })
    }
}

struct RtfEmitterSink<'a, 'b> {
    emitter: &'a mut AttemptEmitter<'b>,
}

impl CanonicalTextSink for RtfEmitterSink<'_, '_> {
    fn on_text_chunk(
        &mut self,
        _part_path: &str,
        text: String,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        self.emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Owned(text),
            locator_segments: vec![LocatorSegment::FileByteRange { start, end }],
            base_offset: Some(start),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct GroupState {
    uc: usize,
    encoding: &'static Encoding,
    skip: bool,
    in_fonttbl: bool,
    font_entry_depth: Option<usize>,
    pending_font_id: Option<i32>,
}

impl Default for GroupState {
    fn default() -> Self {
        Self {
            uc: 1,
            encoding: WINDOWS_1252,
            skip: false,
            in_fonttbl: false,
            font_entry_depth: None,
            pending_font_id: None,
        }
    }
}

struct ByteCursor<R: Read> {
    reader: BufReader<R>,
    peeked: [u8; 2],
    peek_len: usize,
    bytes_read: u64,
}

impl<R: Read> ByteCursor<R> {
    fn new(inner: R) -> Self {
        Self {
            reader: BufReader::with_capacity(16 * 1024, inner),
            peeked: [0; 2],
            peek_len: 0,
            bytes_read: 0,
        }
    }

    fn next_byte(&mut self, ctx: &ExtractContext<'_>) -> Result<Option<u8>, ExtractError> {
        if self.peek_len > 0 {
            self.peek_len -= 1;
            return Ok(Some(self.peeked[self.peek_len]));
        }
        if self.bytes_read % 4096 == 0 {
            ctx.check_cancelled()?;
        }
        let mut buf = [0u8; 1];
        loop {
            match self.reader.read(&mut buf) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    self.bytes_read = self.bytes_read.saturating_add(1);
                    return Ok(Some(buf[0]));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    ctx.check_cancelled()?;
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    fn unread(&mut self, b: u8) {
        debug_assert!(self.peek_len < self.peeked.len());
        self.peeked[self.peek_len] = b;
        self.peek_len += 1;
    }

    fn skip_exact_bytes(
        &mut self,
        mut remaining: u64,
        ctx: &ExtractContext<'_>,
    ) -> Result<(), ExtractError> {
        if remaining == 0 {
            return Ok(());
        }
        while remaining > 0 && self.peek_len > 0 {
            self.peek_len -= 1;
            remaining -= 1;
        }
        let mut buf = [0u8; BIN_SKIP_BUF_LEN];
        while remaining > 0 {
            ctx.check_cancelled()?;
            let to_read = usize::try_from(remaining)
                .unwrap_or(BIN_SKIP_BUF_LEN)
                .min(BIN_SKIP_BUF_LEN);
            match self.reader.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => {
                    let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                    self.bytes_read = self.bytes_read.saturating_add(n_u64);
                    remaining = remaining.saturating_sub(n_u64);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }
}

struct RtfParser<'a, S: CanonicalTextSink + ?Sized> {
    ctx: &'a ExtractContext<'a>,
    quota: &'a ContainerQuotaState,
    sink: &'a mut S,
    stack: Vec<GroupState>,
    state: GroupState,
    default_encoding: &'static Encoding,
    font_table: HashMap<i32, &'static Encoding>,
    hex_buf: Vec<u8>,
    pending_high_surrogate: Option<u16>,
    skip_chars: usize,
    out_buf: String,
    logical_offset: u64,
    last_reported_raw: u64,
}

impl<'a, S: CanonicalTextSink + ?Sized> RtfParser<'a, S> {
    fn new(ctx: &'a ExtractContext<'a>, quota: &'a ContainerQuotaState, sink: &'a mut S) -> Self {
        Self {
            ctx,
            quota,
            sink,
            stack: Vec::with_capacity(16),
            state: GroupState::default(),
            default_encoding: WINDOWS_1252,
            font_table: HashMap::new(),
            hex_buf: Vec::with_capacity(128),
            pending_high_surrogate: None,
            skip_chars: 0,
            out_buf: String::with_capacity(4096),
            logical_offset: 0,
            last_reported_raw: 0,
        }
    }

    fn flush_hex_buf(&mut self, raw_bytes_read: u64) -> Result<(), ExtractError> {
        if self.hex_buf.is_empty() {
            return Ok(());
        }
        let enc = self.state.encoding;
        let (decoded, _, _) = enc.decode(&self.hex_buf);
        let text = decoded.into_owned();
        self.hex_buf.clear();
        if !self.state.skip {
            self.push_text_str(&text, raw_bytes_read)?;
        }
        Ok(())
    }

    fn flush_pending_surrogate(&mut self, raw_bytes_read: u64) -> Result<(), ExtractError> {
        if self.pending_high_surrogate.take().is_some() && !self.state.skip {
            self.push_text_char('\u{FFFD}', raw_bytes_read)?;
        }
        Ok(())
    }

    fn push_text_char(&mut self, ch: char, raw_bytes_read: u64) -> Result<(), ExtractError> {
        if self.state.skip {
            return Ok(());
        }
        self.out_buf.push(ch);
        if self.out_buf.len() >= TEXT_CHUNK_TARGET_BYTES {
            self.flush_output(raw_bytes_read)?;
        }
        Ok(())
    }

    fn push_text_str(&mut self, s: &str, raw_bytes_read: u64) -> Result<(), ExtractError> {
        if self.state.skip || s.is_empty() {
            return Ok(());
        }
        self.out_buf.push_str(s);
        if self.out_buf.len() >= TEXT_CHUNK_TARGET_BYTES {
            self.flush_output(raw_bytes_read)?;
        }
        Ok(())
    }

    fn record_quota(
        &mut self,
        raw_bytes_read: u64,
        expanded_delta: u64,
    ) -> Result<(), ExtractError> {
        let raw_delta = raw_bytes_read.saturating_sub(self.last_reported_raw);
        self.last_reported_raw = raw_bytes_read;
        if raw_delta == 0 && expanded_delta == 0 {
            return Ok(());
        }
        let shared_raw_delta = if let Some(local) = self.quota.local_session() {
            let mut local_guard = local.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(err) =
                local_guard.record_expansion(self.ctx.depth, raw_delta, expanded_delta)
            {
                drop(local_guard);
                self.quota.tripwire.trip(err);
                return Err(ExtractError::Quota(err));
            }
            0
        } else {
            raw_delta
        };
        let mut guard = self
            .quota
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = guard.record_expansion(self.ctx.depth, shared_raw_delta, expanded_delta) {
            drop(guard);
            self.quota.tripwire.trip(err);
            return Err(ExtractError::Quota(err));
        }
        Ok(())
    }

    fn flush_output(&mut self, raw_bytes_read: u64) -> Result<(), ExtractError> {
        if self.out_buf.is_empty() {
            return Ok(());
        }
        let text = std::mem::take(&mut self.out_buf);
        let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
        self.record_quota(raw_bytes_read, len)?;
        let start = self.logical_offset;
        let end = start.saturating_add(len);
        self.logical_offset = end;
        self.sink.on_text_chunk("", text, start, end)
    }

    fn handle_group_open(&mut self, raw_bytes_read: u64) -> Result<(), ExtractError> {
        self.flush_hex_buf(raw_bytes_read)?;
        self.flush_pending_surrogate(raw_bytes_read)?;
        self.skip_chars = 0;
        if self.stack.len() >= MAX_RTF_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "RTF group nesting depth exceeded",
            )));
        }
        self.stack.push(self.state);
        if self.state.in_fonttbl && self.state.font_entry_depth.is_none() {
            self.state.font_entry_depth = Some(self.stack.len());
            self.state.pending_font_id = None;
        }
        Ok(())
    }

    fn handle_group_close(&mut self, raw_bytes_read: u64) -> Result<(), ExtractError> {
        self.flush_hex_buf(raw_bytes_read)?;
        self.flush_pending_surrogate(raw_bytes_read)?;
        self.skip_chars = 0;
        if let Some(prev) = self.stack.pop() {
            self.state = prev;
        }
        Ok(())
    }

    fn handle_unicode_escape(
        &mut self,
        param: i32,
        raw_bytes_read: u64,
    ) -> Result<(), ExtractError> {
        self.flush_hex_buf(raw_bytes_read)?;
        let unit = if param < 0 {
            u16::try_from(param.saturating_add(65_536)).unwrap_or(0xFFFD)
        } else {
            u16::try_from(param).unwrap_or(0xFFFD)
        };

        if (0xD800..=0xDBFF).contains(&unit) {
            self.flush_pending_surrogate(raw_bytes_read)?;
            self.pending_high_surrogate = Some(unit);
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            if let Some(hi) = self.pending_high_surrogate.take() {
                let cp = 0x10000u32 + ((u32::from(hi - 0xD800)) << 10) + u32::from(unit - 0xDC00);
                let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                self.push_text_char(ch, raw_bytes_read)?;
            } else {
                self.push_text_char('\u{FFFD}', raw_bytes_read)?;
            }
        } else {
            self.flush_pending_surrogate(raw_bytes_read)?;
            let ch = char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}');
            self.push_text_char(ch, raw_bytes_read)?;
        }

        self.skip_chars = self.state.uc;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn handle_control_word(
        &mut self,
        word: &str,
        param: Option<i32>,
        raw_bytes_read: u64,
    ) -> Result<(), ExtractError> {
        // Control words inside fonttbl track font ID -> charset mapping.
        if self.state.in_fonttbl {
            match word {
                "f" => {
                    if let Some(id) = param {
                        self.state.pending_font_id = Some(id);
                    }
                }
                "fcharset" => {
                    if let (Some(id), Some(cs)) = (self.state.pending_font_id, param)
                        && self.font_table.len() < MAX_FONT_TABLE_ENTRIES
                        && let Some(enc) = fcharset_to_encoding(cs)
                    {
                        self.font_table.insert(id, enc);
                    }
                }
                _ => {}
            }
            return Ok(());
        }

        match word {
            "fonttbl" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.state.skip = true;
                self.state.in_fonttbl = true;
            }
            "colortbl" | "stylesheet" | "pict" | "object" | "fldinst" | "info" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.state.skip = true;
            }
            "uc" => {
                let n = param.unwrap_or(1).clamp(0, 64);
                self.state.uc = usize::try_from(n).unwrap_or(1);
            }
            "ansicpg" => {
                self.flush_hex_buf(raw_bytes_read)?;
                if let Some(cpg) = param
                    && let Some(enc) = codepage_to_encoding(cpg)
                {
                    self.default_encoding = enc;
                    self.state.encoding = enc;
                }
            }
            "mac" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.default_encoding = MACINTOSH;
                self.state.encoding = MACINTOSH;
            }
            "pc" | "pca" | "ansi" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.default_encoding = WINDOWS_1252;
                self.state.encoding = WINDOWS_1252;
            }
            "f" => {
                self.flush_hex_buf(raw_bytes_read)?;
                if let Some(id) = param {
                    self.state.encoding = self
                        .font_table
                        .get(&id)
                        .copied()
                        .unwrap_or(self.default_encoding);
                }
            }
            "u" => {
                if let Some(val) = param {
                    self.handle_unicode_escape(val, raw_bytes_read)?;
                }
            }
            "par" | "line" | "row" | "nestrow" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.skip_chars = 0;
                self.push_text_char('\n', raw_bytes_read)?;
            }
            "tab" | "cell" | "nestcell" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.skip_chars = 0;
                self.push_text_char('\t', raw_bytes_read)?;
            }
            "emdash" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{2014}', raw_bytes_read)?;
            }
            "endash" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{2013}', raw_bytes_read)?;
            }
            "lquote" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{2018}', raw_bytes_read)?;
            }
            "rquote" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{2019}', raw_bytes_read)?;
            }
            "ldblquote" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{201C}', raw_bytes_read)?;
            }
            "rdblquote" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{201D}', raw_bytes_read)?;
            }
            "bullet" => {
                self.flush_hex_buf(raw_bytes_read)?;
                self.flush_pending_surrogate(raw_bytes_read)?;
                self.push_text_char('\u{2022}', raw_bytes_read)?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Decodes an RTF byte stream into logical UTF-8 chunks sent to `sink`.
/// Shared between `RtfExtractor` and `FormatLocatorResolver`.
#[allow(clippy::too_many_lines)]
pub(crate) fn decode_rtf_stream<R: Read, S: CanonicalTextSink + ?Sized>(
    reader: R,
    ctx: &ExtractContext<'_>,
    quota: &ContainerQuotaState,
    sink: &mut S,
) -> Result<u64, ExtractError> {
    let mut cursor = ByteCursor::new(reader);
    let mut parser = RtfParser::new(ctx, quota, sink);

    while let Some(b) = cursor.next_byte(ctx)? {
        match b {
            b'{' => parser.handle_group_open(cursor.bytes_read)?,
            b'}' => parser.handle_group_close(cursor.bytes_read)?,
            b'\r' | b'\n' => {
                // Unescaped CR/LF in RTF is ignored formatting whitespace.
            }
            b'\\' => {
                let Some(next) = cursor.next_byte(ctx)? else {
                    break;
                };
                match next {
                    b'*' => {
                        parser.flush_hex_buf(cursor.bytes_read)?;
                        parser.flush_pending_surrogate(cursor.bytes_read)?;
                        parser.state.skip = true;
                    }
                    b'\'' => {
                        let Some(h1) = cursor.next_byte(ctx)? else {
                            break;
                        };
                        let Some(h2) = cursor.next_byte(ctx)? else {
                            break;
                        };
                        if let (Some(d1), Some(d2)) = (hex_nibble(h1), hex_nibble(h2)) {
                            let byte = (d1 << 4) | d2;
                            if parser.skip_chars > 0 {
                                parser.skip_chars -= 1;
                            } else if !parser.state.skip {
                                parser.flush_pending_surrogate(cursor.bytes_read)?;
                                parser.hex_buf.push(byte);
                                if parser.hex_buf.len() >= MAX_HEX_RUN_BYTES {
                                    parser.flush_hex_buf(cursor.bytes_read)?;
                                }
                            }
                        }
                    }
                    b'\\' | b'{' | b'}' => {
                        if parser.skip_chars > 0 {
                            parser.skip_chars -= 1;
                        } else {
                            parser.flush_hex_buf(cursor.bytes_read)?;
                            parser.flush_pending_surrogate(cursor.bytes_read)?;
                            parser.push_text_char(char::from(next), cursor.bytes_read)?;
                        }
                    }
                    b'~' => {
                        if parser.skip_chars > 0 {
                            parser.skip_chars -= 1;
                        } else {
                            parser.flush_hex_buf(cursor.bytes_read)?;
                            parser.flush_pending_surrogate(cursor.bytes_read)?;
                            parser.push_text_char('\u{00A0}', cursor.bytes_read)?;
                        }
                    }
                    b'_' => {
                        if parser.skip_chars > 0 {
                            parser.skip_chars -= 1;
                        } else {
                            parser.flush_hex_buf(cursor.bytes_read)?;
                            parser.flush_pending_surrogate(cursor.bytes_read)?;
                            parser.push_text_char('-', cursor.bytes_read)?;
                        }
                    }
                    b'-' => {
                        // Optional hyphen; ignored.
                    }
                    b'\r' | b'\n' => {
                        parser.flush_hex_buf(cursor.bytes_read)?;
                        parser.flush_pending_surrogate(cursor.bytes_read)?;
                        parser.skip_chars = 0;
                        parser.push_text_char('\n', cursor.bytes_read)?;
                    }
                    c if c.is_ascii_alphabetic() => {
                        let mut word = [0u8; MAX_CONTROL_WORD_LEN];
                        let mut wlen = 1usize;
                        word[0] = c;
                        while let Some(ch) = cursor.next_byte(ctx)? {
                            if ch.is_ascii_alphabetic() {
                                if wlen < MAX_CONTROL_WORD_LEN {
                                    word[wlen] = ch;
                                    wlen += 1;
                                }
                            } else {
                                cursor.unread(ch);
                                break;
                            }
                        }

                        // Parse optional signed numeric parameter.
                        let mut param: Option<i32> = None;
                        let mut hyphen_pushed_back = false;
                        if let Some(ch) = cursor.next_byte(ctx)? {
                            if ch == b'-' || ch.is_ascii_digit() {
                                let negative = ch == b'-';
                                let mut acc: i64 = if negative { 0 } else { i64::from(ch - b'0') };
                                let mut has_digits = !negative;
                                while let Some(d) = cursor.next_byte(ctx)? {
                                    if d.is_ascii_digit() {
                                        has_digits = true;
                                        acc = acc
                                            .saturating_mul(10)
                                            .saturating_add(i64::from(d - b'0'));
                                    } else {
                                        cursor.unread(d);
                                        break;
                                    }
                                }
                                if has_digits {
                                    let signed = if negative { -acc } else { acc };
                                    param = Some(i32::try_from(signed).unwrap_or(if negative {
                                        i32::MIN
                                    } else {
                                        i32::MAX
                                    }));
                                } else if negative {
                                    // `'-'` was not followed by a digit (e.g. `\plain-text`):
                                    // restore `'-'` so it is emitted as literal text.
                                    cursor.unread(b'-');
                                    hyphen_pushed_back = true;
                                }
                            } else {
                                cursor.unread(ch);
                            }
                        }

                        // A single space delimiter after a control word is consumed.
                        if !hyphen_pushed_back
                            && let Some(delim) = cursor.next_byte(ctx)?
                            && delim != b' '
                        {
                            cursor.unread(delim);
                        }

                        let word_str = std::str::from_utf8(&word[..wlen]).unwrap_or("");
                        if word_str == "bin" {
                            parser.flush_hex_buf(cursor.bytes_read)?;
                            parser.flush_pending_surrogate(cursor.bytes_read)?;
                            let count = param.unwrap_or(0).max(0);
                            cursor.skip_exact_bytes(u64::try_from(count).unwrap_or(0), ctx)?;
                        } else {
                            parser.handle_control_word(word_str, param, cursor.bytes_read)?;
                        }
                    }
                    _ => {
                        // Other control symbols (e.g. \|, \:) are ignored.
                    }
                }
            }
            other => {
                if parser.skip_chars > 0 {
                    parser.skip_chars -= 1;
                } else if !parser.state.skip {
                    parser.flush_pending_surrogate(cursor.bytes_read)?;
                    if other < 0x80 {
                        parser.flush_hex_buf(cursor.bytes_read)?;
                        parser.push_text_char(char::from(other), cursor.bytes_read)?;
                    } else {
                        parser.hex_buf.push(other);
                        if parser.hex_buf.len() >= MAX_HEX_RUN_BYTES {
                            parser.flush_hex_buf(cursor.bytes_read)?;
                        }
                    }
                }
            }
        }
    }

    parser.flush_hex_buf(cursor.bytes_read)?;
    parser.flush_pending_surrogate(cursor.bytes_read)?;
    parser.flush_output(cursor.bytes_read)?;
    Ok(cursor.bytes_read)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn codepage_to_encoding(cpg: i32) -> Option<&'static Encoding> {
    match cpg {
        866 => Some(IBM866),
        874 => Some(WINDOWS_874),
        932 => Some(SHIFT_JIS),
        936 => Some(GBK),
        949 => Some(EUC_KR),
        950 => Some(BIG5),
        1250 => Some(WINDOWS_1250),
        1251 => Some(WINDOWS_1251),
        1252 => Some(WINDOWS_1252),
        1253 => Some(WINDOWS_1253),
        1254 => Some(WINDOWS_1254),
        1255 => Some(WINDOWS_1255),
        1256 => Some(WINDOWS_1256),
        1257 => Some(WINDOWS_1257),
        1258 => Some(WINDOWS_1258),
        10000 => Some(MACINTOSH),
        20866 => Some(KOI8_R),
        21866 => Some(KOI8_U),
        65001 => Some(UTF_8),
        _ => None,
    }
}

fn fcharset_to_encoding(charset: i32) -> Option<&'static Encoding> {
    match charset {
        0 => Some(WINDOWS_1252),
        77 => Some(MACINTOSH),
        128 => Some(SHIFT_JIS),
        129 => Some(EUC_KR),
        134 => Some(GBK),
        136 => Some(BIG5),
        161 => Some(WINDOWS_1253),
        162 => Some(WINDOWS_1254),
        163 => Some(WINDOWS_1258),
        177 => Some(WINDOWS_1255),
        178 => Some(WINDOWS_1256),
        186 => Some(WINDOWS_1257),
        204 => Some(WINDOWS_1251),
        222 => Some(WINDOWS_874),
        238 => Some(WINDOWS_1250),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryProfile};

    use super::*;
    use crate::emitter::ExtractSink;

    #[derive(Default)]
    struct CollectSink {
        text: String,
    }

    impl ExtractSink for CollectSink {
        fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
            if let ExtractEvent::TextChunk { text, .. } = event {
                self.text.push_str(&text);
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
    fn rtf_cp1251_negative_unicode_surrogates_bin_and_skip_groups() {
        // CP1251 "Привет" = CF F0 E8 E2 E5 F2
        // Negative \u-20000 -> (-20000 + 65536) = 45536 = 0xB1E0 (Korean Hangul syllable 뇠)
        // UTF-16 surrogate pair for U+1F600 (😀): 0xD83D (-10179), 0xDE00 (-8704) with \uc2 fallback
        // \bin4ABCD skips 4 raw bytes ("ABCD") without emitting them
        // Skips {\fonttbl...}, {\pict...}, {\*\generator...}
        let rtf = concat!(
            r"{\rtf1\ansi\ansicpg1251",
            r"{\fonttbl{\f0\fcharset204 Arial;}}",
            r"{\*\generator SecretGenerator 4111-1111-1111-1111;}",
            r"{\pict\pngblip 89504E47}",
            r"\f0 \'cf\'f0\'e8\'e2\'e5\'f2 ",
            r"\u-20000? ",
            r"{\uc2 \u-10179\'3f\'3f\u-8704ab}",
            r" \bin4ABCD",
            r"Tail\par Next\tab Line}"
        );

        let ext = RtfExtractor::new();
        let probe = ProbeInfo::new(rtf.as_bytes()).with_file_name("doc.rtf");
        assert_eq!(ext.probe(&probe), ProbeMatch::Magic);

        let ctx = ExtractContext::new(gov());
        let mut sink = CollectSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(rtf.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert!(sink.text.contains("Привет"), "got: {:?}", sink.text);
        assert!(sink.text.contains('\u{B1E0}'), "got: {:?}", sink.text);
        assert!(sink.text.contains('😀'), "got: {:?}", sink.text);
        assert!(
            !sink.text.contains("SecretGenerator"),
            "got: {:?}",
            sink.text
        );
        assert!(!sink.text.contains("89504E47"), "got: {:?}", sink.text);
        assert!(!sink.text.contains("ABCD"), "got: {:?}", sink.text);
        assert!(
            sink.text.contains("Tail\nNext\tLine"),
            "got: {:?}",
            sink.text
        );
    }

    #[test]
    fn rtf_preserves_hyphen_after_control_word() {
        let rtf = br"{\rtf1\plain-text and \b-bold}";
        let ext = RtfExtractor::new();
        let ctx = ExtractContext::new(gov());
        let mut sink = CollectSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(&mut ExtractInput::from_slice(rtf), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.text, "-text and -bold");
    }

    #[test]
    fn rtf_depth_limit_and_expansion_bomb_rejected() {
        let ext = RtfExtractor::new();

        // Depth > MAX_RTF_DEPTH
        let mut deep = String::from(r"{\rtf1 ");
        for _ in 0..=MAX_RTF_DEPTH {
            deep.push('{');
        }
        deep.push('x');
        for _ in 0..=MAX_RTF_DEPTH {
            deep.push('}');
        }
        deep.push('}');

        let ctx = ExtractContext::new(gov());
        let mut sink = CollectSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(deep.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap_err();
        assert!(matches!(err, ExtractError::Corrupt(_)), "got: {err:?}");

        // Output expansion quota exceeded (max_total_expanded_bytes = 128)
        let mut big = String::from(r"{\rtf1 ");
        for _ in 0..1000 {
            big.push_str(r"\u1040?");
        }
        big.push('}');
        let limits = AntiBombLimits {
            max_expanded_bytes: 128,
            ..AntiBombLimits::default()
        };
        let ctx_bomb = ExtractContext::new(gov()).with_container_limits(limits);
        let mut sink_bomb = CollectSink::default();
        let mut emitter_bomb = AttemptEmitter::new(&mut sink_bomb, None);
        let err_bomb = ext
            .extract(
                &mut ExtractInput::from_slice(big.as_bytes()),
                &ctx_bomb,
                &mut emitter_bomb,
            )
            .unwrap_err();
        assert!(
            matches!(err_bomb, ExtractError::Quota(_)),
            "expected quota error, got: {err_bomb:?}"
        );
    }

    #[test]
    fn rtf_table_cell_and_row_delimiters_separate_cells() {
        let rtf = concat!(
            r"{\rtf1\ansi",
            r"\intbl 4276-3800-1234-5679\cell alice@example.com\cell\row",
            r"\intbl nested1\nestcell nested2\nestcell\nestrow}"
        );
        let ext = RtfExtractor::new();
        let ctx = ExtractContext::new(gov());
        let mut sink = CollectSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(rtf.as_bytes()),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(
            sink.text,
            "4276-3800-1234-5679\talice@example.com\t\nnested1\tnested2\t\n"
        );
    }
}

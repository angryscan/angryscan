//! Pure-Rust streaming `EML` (`builtin.eml`) and `MBOX` (`builtin.mbox`) container extractors
//! with RFC 5322 header decoding (RFC 2047), streaming MIME `quoted-printable`/`base64`/charset
//! decoding, deterministic sanitized `ArchiveEntry` naming, and `MemoryGovernor`-leased spill.

mod eml;
mod mbox;

use std::io::{self, BufRead, Read};

use encoding_rs::Encoding;

use crate::source::RandomAccessSource;

pub use eml::{EmlExtractor, MAX_MIME_DEPTH, MAX_MIME_PARTS};
pub(crate) use eml::{
    extract_eml_header_value, extract_eml_part_by_name, is_eml_magic,
};
pub use mbox::MboxExtractor;
pub(crate) use mbox::{extract_mbox_message_by_name, is_mbox_magic};

pub(crate) const MAX_LINE_BYTES: usize = 1024 * 1024;
const STREAM_BUF_BYTES: usize = 16 * 1024;

#[inline]
pub(crate) fn strip_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let take_limit = max_len.saturating_sub(total);
        if take_limit == 0 {
            return Ok(total);
        }
        if let Some(pos) = memchr::memchr(b'\n', available) {
            let chunk_len = (pos + 1).min(take_limit);
            buf.extend_from_slice(&available[..chunk_len]);
            reader.consume(chunk_len);
            total += chunk_len;
            return Ok(total);
        }
        let chunk_len = available.len().min(take_limit);
        buf.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        total += chunk_len;
    }
}

#[inline]
pub(crate) const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub(crate) const fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes a Base64 byte slice, ignoring ASCII whitespace and rejecting invalid padding
/// (such as `"===="` or `"A="`) without emitting spurious NUL bytes.
pub(crate) fn decode_base64_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;

    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            quad[qlen] = 0;
            qlen += 1;
        } else if let Some(v) = base64_val(b) {
            if pad > 0 {
                // Non-padding symbol after padding resets malformed block.
                qlen = 0;
                pad = 0;
            }
            quad[qlen] = v;
            qlen += 1;
        } else {
            continue;
        }
        if qlen == 4 {
            if pad < 3 {
                out.push((quad[0] << 2) | (quad[1] >> 4));
            }
            if pad < 2 {
                out.push((quad[1] << 4) | (quad[2] >> 2));
            }
            if pad < 1 {
                out.push((quad[2] << 6) | quad[3]);
            }
            qlen = 0;
            pad = 0;
        }
    }
    if pad == 0 && qlen >= 2 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
        if qlen >= 3 {
            out.push((quad[1] << 4) | (quad[2] >> 2));
        }
    }
    out
}

/// Streaming [`Read`] adapter over a byte range `[pos, end)` of a [`RandomAccessSource`].
pub(crate) struct RangeSourceReader<'a> {
    source: &'a dyn RandomAccessSource,
    pos: u64,
    end: u64,
}

impl<'a> RangeSourceReader<'a> {
    pub(crate) fn new(source: &'a dyn RandomAccessSource, start: u64, end: u64) -> Self {
        let clamped_end = end.min(source.len());
        let clamped_start = start.min(clamped_end);
        Self {
            source,
            pos: clamped_start,
            end: clamped_end,
        }
    }
}

impl Read for RangeSourceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.end {
            return Ok(0);
        }
        let rem = self.end - self.pos;
        let to_read = usize::try_from(rem).unwrap_or(usize::MAX).min(buf.len());
        let n = self.source.read_at(self.pos, &mut buf[..to_read])?;
        self.pos = self
            .pos
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

/// Streaming `quoted-printable` [`Read`] decoder that unfolds `=\r\n` / `=\n` soft breaks
/// and decodes `=HH` sequences in constant memory.
pub(crate) struct QuotedPrintableReader<R: Read> {
    inner: R,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_eof: bool,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: Read> QuotedPrintableReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            in_buf: Vec::with_capacity(STREAM_BUF_BYTES),
            in_pos: 0,
            in_eof: false,
            out_buf: Vec::with_capacity(STREAM_BUF_BYTES),
            out_pos: 0,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        self.out_buf.clear();
        self.out_pos = 0;

        while self.out_buf.is_empty() {
            if self.in_pos > 0 {
                self.in_buf.drain(..self.in_pos);
                self.in_pos = 0;
            }
            if !self.in_eof && self.in_buf.len() < 4 {
                let mut tmp = [0u8; STREAM_BUF_BYTES];
                let n = self.inner.read(&mut tmp)?;
                if n == 0 {
                    self.in_eof = true;
                } else {
                    self.in_buf.extend_from_slice(&tmp[..n]);
                }
            }
            if self.in_buf.is_empty() {
                break;
            }

            while self.in_pos < self.in_buf.len() {
                let b = self.in_buf[self.in_pos];
                if b == b'=' {
                    let rem = self.in_buf.len() - self.in_pos;
                    if rem < 3 && !self.in_eof {
                        break;
                    }
                    if rem >= 3
                        && self.in_buf[self.in_pos + 1] == b'\r'
                        && self.in_buf[self.in_pos + 2] == b'\n'
                    {
                        self.in_pos += 3;
                        continue;
                    }
                    if rem >= 2 && self.in_buf[self.in_pos + 1] == b'\n' {
                        self.in_pos += 2;
                        continue;
                    }
                    if rem >= 3
                        && let (Some(h1), Some(h2)) = (
                            hex_nibble(self.in_buf[self.in_pos + 1]),
                            hex_nibble(self.in_buf[self.in_pos + 2]),
                        )
                    {
                        self.out_buf.push((h1 << 4) | h2);
                        self.in_pos += 3;
                        continue;
                    }
                }
                self.out_buf.push(b);
                self.in_pos += 1;
            }

            if self.in_eof && self.in_pos >= self.in_buf.len() {
                break;
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for QuotedPrintableReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.out_pos >= self.out_buf.len() {
            self.refill()?;
        }
        if self.out_pos >= self.out_buf.len() {
            return Ok(0);
        }
        let avail = &self.out_buf[self.out_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.out_pos += n;
        Ok(n)
    }
}

/// Streaming Base64 [`Read`] decoder in constant memory, rejecting invalid padding.
pub(crate) struct Base64Reader<R: Read> {
    inner: R,
    in_eof: bool,
    quad: [u8; 4],
    qlen: usize,
    pad: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<R: Read> Base64Reader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            in_eof: false,
            quad: [0; 4],
            qlen: 0,
            pad: 0,
            out_buf: Vec::with_capacity(STREAM_BUF_BYTES),
            out_pos: 0,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        self.out_buf.clear();
        self.out_pos = 0;

        let mut tmp = [0u8; STREAM_BUF_BYTES];
        while self.out_buf.is_empty() && !self.in_eof {
            let n = self.inner.read(&mut tmp)?;
            if n == 0 {
                self.in_eof = true;
                if self.pad == 0 && self.qlen >= 2 {
                    self.out_buf.push((self.quad[0] << 2) | (self.quad[1] >> 4));
                    if self.qlen >= 3 {
                        self.out_buf.push((self.quad[1] << 4) | (self.quad[2] >> 2));
                    }
                }
                self.qlen = 0;
                self.pad = 0;
                break;
            }
            for &b in &tmp[..n] {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if b == b'=' {
                    self.pad += 1;
                    self.quad[self.qlen] = 0;
                    self.qlen += 1;
                } else if let Some(v) = base64_val(b) {
                    if self.pad > 0 {
                        self.qlen = 0;
                        self.pad = 0;
                    }
                    self.quad[self.qlen] = v;
                    self.qlen += 1;
                } else {
                    continue;
                }
                if self.qlen == 4 {
                    if self.pad < 3 {
                        self.out_buf.push((self.quad[0] << 2) | (self.quad[1] >> 4));
                    }
                    if self.pad < 2 {
                        self.out_buf.push((self.quad[1] << 4) | (self.quad[2] >> 2));
                    }
                    if self.pad < 1 {
                        self.out_buf.push((self.quad[2] << 6) | self.quad[3]);
                    }
                    self.qlen = 0;
                    self.pad = 0;
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for Base64Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.out_pos >= self.out_buf.len() {
            self.refill()?;
        }
        if self.out_pos >= self.out_buf.len() {
            return Ok(0);
        }
        let avail = &self.out_buf[self.out_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.out_pos += n;
        Ok(n)
    }
}

/// Streaming charset-to-UTF-8 [`Read`] adapter backed by `encoding_rs::Decoder`.
pub(crate) struct CharsetTranscodingReader<R: Read> {
    inner: R,
    decoder: encoding_rs::Decoder,
    in_buf: Vec<u8>,
    in_eof: bool,
    decoder_done: bool,
    out_buf: String,
    out_pos: usize,
}

impl<R: Read> CharsetTranscodingReader<R> {
    pub(crate) fn new(inner: R, encoding: &'static Encoding) -> Self {
        Self {
            inner,
            decoder: encoding.new_decoder(),
            in_buf: Vec::with_capacity(STREAM_BUF_BYTES),
            in_eof: false,
            decoder_done: false,
            out_buf: String::with_capacity(STREAM_BUF_BYTES),
            out_pos: 0,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        self.out_buf.clear();
        self.out_pos = 0;

        while self.out_buf.is_empty() && !self.decoder_done {
            if self.in_buf.is_empty() && !self.in_eof {
                let mut tmp = [0u8; STREAM_BUF_BYTES];
                let n = self.inner.read(&mut tmp)?;
                if n == 0 {
                    self.in_eof = true;
                } else {
                    self.in_buf.extend_from_slice(&tmp[..n]);
                }
            }
            let min_cap = self
                .decoder
                .max_utf8_buffer_length(self.in_buf.len())
                .unwrap_or(self.in_buf.len().saturating_mul(4).saturating_add(16))
                .max(64);
            if self.out_buf.capacity() - self.out_buf.len() < min_cap {
                self.out_buf.reserve(min_cap);
            }
            let (res, read, _) = self
                .decoder
                .decode_to_string(&self.in_buf, &mut self.out_buf, self.in_eof);
            if read > 0 {
                self.in_buf.drain(..read);
            }
            match res {
                encoding_rs::CoderResult::InputEmpty => {
                    if self.in_eof {
                        self.decoder_done = true;
                    }
                }
                encoding_rs::CoderResult::OutputFull => {
                    self.out_buf.reserve(self.out_buf.capacity().max(1024));
                }
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for CharsetTranscodingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.out_pos >= self.out_buf.len() {
            self.refill()?;
        }
        if self.out_pos >= self.out_buf.len() {
            return Ok(0);
        }
        let avail = &self.out_buf.as_bytes()[self.out_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.out_pos += n;
        Ok(n)
    }
}

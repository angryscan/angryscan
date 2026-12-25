//! Unified RFC-4180 field scanner (`&[u8]` and 64 KiB chunked streaming cursor).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use ads_reveal::MaskOutcome;
use memchr::{memchr, memchr2, memchr3};
use zeroize::Zeroizing;

use ads_extract::csv::MAX_QUOTED_FIELD_BYTES;
use ads_extract::text::TextEncoding;

use super::super::{RewriteResult, abort_rewrite};

pub(super) const CSV_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub(super) struct CsvFieldSpan {
    pub(super) raw_start: u64,
    pub(super) raw_end: u64,
    pub(super) content_start: u64,
    pub(super) content_end: u64,
    pub(super) is_quoted: bool,
}

pub(super) fn io_err_box(err: impl std::fmt::Display) -> Box<MaskOutcome> {
    Box::new(MaskOutcome::IoError(err.to_string()))
}

pub(super) fn read_head_up_to(
    file: &mut File,
    max_bytes: usize,
) -> RewriteResult<Zeroizing<Vec<u8>>> {
    file.seek(SeekFrom::Start(0)).map_err(io_err_box)?;
    let mut out = Zeroizing::new(Vec::with_capacity(max_bytes.min(CSV_STREAM_CHUNK_BYTES)));
    let mut chunk = [0u8; 8192];
    while out.len() < max_bytes {
        let want = (max_bytes - out.len()).min(chunk.len());
        match file.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_err_box(e)),
        }
    }
    Ok(out)
}

pub(super) fn read_file_range_into(
    file: &mut File,
    start: u64,
    end: u64,
    out: &mut Zeroizing<Vec<u8>>,
) -> RewriteResult<()> {
    out.clear();
    if start >= end {
        return Ok(());
    }
    let len =
        usize::try_from(end - start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
    out.resize(len, 0);
    file.seek(SeekFrom::Start(start)).map_err(io_err_box)?;
    file.read_exact(out.as_mut_slice()).map_err(io_err_box)?;
    Ok(())
}

pub(super) fn copy_file_range(
    src: &mut File,
    dst: &mut File,
    start: u64,
    end: u64,
    buf: &mut [u8],
) -> RewriteResult<()> {
    if start >= end {
        return Ok(());
    }
    src.seek(SeekFrom::Start(start)).map_err(io_err_box)?;
    let mut remaining = end - start;
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        match src.read(&mut buf[..want]) {
            Ok(0) => return abort_rewrite(MaskOutcome::AbortedSourceModified),
            Ok(n) => {
                dst.write_all(&buf[..n]).map_err(io_err_box)?;
                remaining -= n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_err_box(e)),
        }
    }
    Ok(())
}

pub(super) trait CsvByteSource {
    fn total_len(&self) -> u64;
    fn slice_at(&mut self, abs_pos: u64) -> RewriteResult<&[u8]>;
    fn byte_at(&mut self, abs_pos: u64) -> RewriteResult<Option<u8>>;
    fn u16_at(&mut self, abs_pos: u64, big_endian: bool) -> RewriteResult<Option<u16>>;
}

pub(super) struct SliceCsvSource<'a>(pub(super) &'a [u8]);

impl CsvByteSource for SliceCsvSource<'_> {
    fn total_len(&self) -> u64 {
        self.0.len() as u64
    }

    fn slice_at(&mut self, abs_pos: u64) -> RewriteResult<&[u8]> {
        let idx = usize::try_from(abs_pos).unwrap_or(self.0.len());
        Ok(self.0.get(idx..).unwrap_or(&[]))
    }

    fn byte_at(&mut self, abs_pos: u64) -> RewriteResult<Option<u8>> {
        let Ok(idx) = usize::try_from(abs_pos) else {
            return Ok(None);
        };
        Ok(self.0.get(idx).copied())
    }

    fn u16_at(&mut self, abs_pos: u64, big_endian: bool) -> RewriteResult<Option<u16>> {
        let Ok(idx) = usize::try_from(abs_pos) else {
            return Ok(None);
        };
        let Some(pair) = self.0.get(idx..idx.saturating_add(2)) else {
            return Ok(None);
        };
        let bytes = [pair[0], pair[1]];
        Ok(Some(if big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        }))
    }
}

pub(super) struct ChunkedCsvCursor {
    file: File,
    file_len: u64,
    chunk: Zeroizing<Vec<u8>>,
    chunk_start: u64,
    chunk_len: usize,
}

impl ChunkedCsvCursor {
    pub(super) fn new(file: File, file_len: u64) -> Self {
        Self {
            file,
            file_len,
            chunk: Zeroizing::new(vec![0u8; CSV_STREAM_CHUNK_BYTES]),
            chunk_start: 0,
            chunk_len: 0,
        }
    }

    fn load_chunk_at(&mut self, abs_pos: u64) -> RewriteResult<()> {
        self.file
            .seek(SeekFrom::Start(abs_pos))
            .map_err(io_err_box)?;
        let mut total = 0usize;
        while total < self.chunk.len() {
            match self.file.read(&mut self.chunk[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_err_box(e)),
            }
        }
        self.chunk_start = abs_pos;
        self.chunk_len = total;
        Ok(())
    }

    /// Reads `[start..end)` from the in-memory chunk when resident (zero syscalls),
    /// falling back to `fallback_src` only when the range crosses a chunk boundary.
    pub(super) fn read_range_into(
        &self,
        fallback_src: &mut File,
        start: u64,
        end: u64,
        out: &mut Zeroizing<Vec<u8>>,
    ) -> RewriteResult<()> {
        out.clear();
        if start >= end {
            return Ok(());
        }
        let chunk_end = self.chunk_start.saturating_add(self.chunk_len as u64);
        if start >= self.chunk_start && end <= chunk_end {
            let rel_s = usize::try_from(start - self.chunk_start)
                .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
            let rel_e = usize::try_from(end - self.chunk_start)
                .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
            out.extend_from_slice(&self.chunk[rel_s..rel_e]);
            return Ok(());
        }
        read_file_range_into(fallback_src, start, end, out)
    }
}

impl CsvByteSource for ChunkedCsvCursor {
    fn total_len(&self) -> u64 {
        self.file_len
    }

    fn slice_at(&mut self, abs_pos: u64) -> RewriteResult<&[u8]> {
        if abs_pos >= self.file_len {
            return Ok(&[]);
        }
        let chunk_end = self.chunk_start.saturating_add(self.chunk_len as u64);
        if abs_pos < self.chunk_start || abs_pos >= chunk_end {
            self.load_chunk_at(abs_pos)?;
        }
        let rel = usize::try_from(abs_pos - self.chunk_start)
            .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        Ok(&self.chunk[rel..self.chunk_len])
    }

    fn byte_at(&mut self, abs_pos: u64) -> RewriteResult<Option<u8>> {
        if abs_pos >= self.file_len {
            return Ok(None);
        }
        let slice = self.slice_at(abs_pos)?;
        Ok(slice.first().copied())
    }

    fn u16_at(&mut self, abs_pos: u64, big_endian: bool) -> RewriteResult<Option<u16>> {
        if abs_pos.saturating_add(2) > self.file_len {
            return Ok(None);
        }
        let slice = self.slice_at(abs_pos)?;
        let bytes = if slice.len() >= 2 {
            [slice[0], slice[1]]
        } else {
            self.load_chunk_at(abs_pos)?;
            if self.chunk_len < 2 {
                return Ok(None);
            }
            [self.chunk[0], self.chunk[1]]
        };
        Ok(Some(if big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        }))
    }
}

pub(super) fn scan_csv_field_spans(
    raw: &[u8],
    bom_len: usize,
    delimiter: u8,
    encoding: TextEncoding,
) -> RewriteResult<Vec<CsvFieldSpan>> {
    let mut src = SliceCsvSource(raw);
    let end_limit = if encoding.is_utf16() {
        (raw.len() & !1) as u64
    } else {
        raw.len() as u64
    };
    let mut pos = (bom_len as u64).min(end_limit);
    let mut fields = Vec::new();
    while let Some((span, next_pos)) = scan_next_csv_field(&mut src, pos, delimiter, encoding)? {
        fields.push(span);
        pos = next_pos;
    }
    Ok(fields)
}

pub(super) fn scan_next_csv_field<S: CsvByteSource>(
    src: &mut S,
    pos: u64,
    delimiter: u8,
    encoding: TextEncoding,
) -> RewriteResult<Option<(CsvFieldSpan, u64)>> {
    if encoding.is_utf16() {
        next_field_utf16(src, pos, delimiter, encoding == TextEncoding::Utf16Be)
    } else {
        next_field_byte(src, pos, delimiter)
    }
}

fn next_field_byte<S: CsvByteSource>(
    src: &mut S,
    pos: u64,
    delimiter: u8,
) -> RewriteResult<Option<(CsvFieldSpan, u64)>> {
    if pos >= src.total_len() {
        return Ok(None);
    }
    if src.byte_at(pos)? == Some(b'"')
        && let Some((span, next_pos)) = try_scan_quoted_byte(src, pos, delimiter)?
    {
        return Ok(Some((span, next_pos)));
    }
    Ok(Some(scan_unquoted_byte(src, pos, delimiter)?))
}

fn try_scan_quoted_byte<S: CsvByteSource>(
    src: &mut S,
    quote_open: u64,
    delimiter: u8,
) -> RewriteResult<Option<(CsvFieldSpan, u64)>> {
    let total_len = src.total_len();
    let limit = quote_open
        .saturating_add(1)
        .saturating_add(MAX_QUOTED_FIELD_BYTES as u64)
        .saturating_add(2)
        .min(total_len);
    let mut scan = quote_open + 1;
    let mut close_idx = None;

    while scan < limit {
        let slice = src.slice_at(scan)?;
        let avail = slice
            .len()
            .min(usize::try_from(limit - scan).unwrap_or(usize::MAX));
        if avail == 0 {
            break;
        }
        let Some(q_rel) = memchr(b'"', &slice[..avail]) else {
            scan += avail as u64;
            continue;
        };
        let q = scan + q_rel as u64;
        if src.byte_at(q + 1)? == Some(b'"') {
            scan = q + 2;
            continue;
        }
        close_idx = Some(q);
        break;
    }

    let Some(c_idx) = close_idx else {
        return Ok(None);
    };
    let after = c_idx + 1;
    let mut scan_after = after;
    let mut found_term = None;
    while scan_after < total_len {
        let slice = src.slice_at(scan_after)?;
        if slice.is_empty() {
            break;
        }
        if let Some(rel) = memchr2(delimiter, b'\n', slice) {
            found_term = Some((scan_after + rel as u64, slice[rel]));
            break;
        }
        scan_after += slice.len() as u64;
    }

    let (next_pos, term_pos) = match found_term {
        Some((t, b)) if b == delimiter => (t + 1, t),
        Some((t, _)) => {
            let end = if t > after && src.byte_at(t - 1)? == Some(b'\r') {
                t - 1
            } else {
                t
            };
            (t + 1, end)
        }
        None => (total_len, total_len),
    };

    Ok(Some((
        CsvFieldSpan {
            raw_start: quote_open,
            raw_end: term_pos,
            content_start: quote_open + 1,
            content_end: c_idx,
            is_quoted: true,
        },
        next_pos,
    )))
}

fn scan_unquoted_byte<S: CsvByteSource>(
    src: &mut S,
    field_start: u64,
    delimiter: u8,
) -> RewriteResult<(CsvFieldSpan, u64)> {
    let total_len = src.total_len();
    let mut scan = field_start;
    while scan < total_len {
        let slice = src.slice_at(scan)?;
        if slice.is_empty() {
            break;
        }
        let Some(rel) = memchr3(delimiter, b'"', b'\n', slice) else {
            scan += slice.len() as u64;
            continue;
        };
        let hit = scan + rel as u64;
        let b = slice[rel];
        if b == b'"' {
            scan = hit + 1;
            continue;
        }
        if b == b'\n' {
            let raw_end = if hit > field_start && src.byte_at(hit - 1)? == Some(b'\r') {
                hit - 1
            } else {
                hit
            };
            return Ok((
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end,
                    content_start: field_start,
                    content_end: raw_end,
                    is_quoted: false,
                },
                hit + 1,
            ));
        }
        return Ok((
            CsvFieldSpan {
                raw_start: field_start,
                raw_end: hit,
                content_start: field_start,
                content_end: hit,
                is_quoted: false,
            },
            hit + 1,
        ));
    }

    Ok((
        CsvFieldSpan {
            raw_start: field_start,
            raw_end: total_len,
            content_start: field_start,
            content_end: total_len,
            is_quoted: false,
        },
        total_len,
    ))
}

fn next_field_utf16<S: CsvByteSource>(
    src: &mut S,
    pos: u64,
    delimiter: u8,
    big_endian: bool,
) -> RewriteResult<Option<(CsvFieldSpan, u64)>> {
    let end_even = src.total_len() & !1;
    if pos + 2 > end_even {
        return Ok(None);
    }
    let quote_u16 = u16::from(b'"');
    if src.u16_at(pos, big_endian)? == Some(quote_u16)
        && let Some((span, next_pos)) =
            try_scan_quoted_utf16(src, pos, end_even, delimiter, big_endian)?
    {
        return Ok(Some((span, next_pos)));
    }
    Ok(Some(scan_unquoted_utf16(
        src, pos, end_even, delimiter, big_endian,
    )?))
}

fn try_scan_quoted_utf16<S: CsvByteSource>(
    src: &mut S,
    quote_open: u64,
    end_even: u64,
    delimiter: u8,
    big_endian: bool,
) -> RewriteResult<Option<(CsvFieldSpan, u64)>> {
    let quote_u16 = u16::from(b'"');
    let delim_u16 = u16::from(delimiter);
    let nl_u16 = u16::from(b'\n');
    let cr_u16 = u16::from(b'\r');

    let limit = quote_open
        .saturating_add(2)
        .saturating_add((MAX_QUOTED_FIELD_BYTES as u64).saturating_mul(2))
        .saturating_add(4)
        .min(end_even);
    let mut scan = quote_open + 2;
    let mut close_idx = None;
    while scan + 2 <= limit {
        if src.u16_at(scan, big_endian)? == Some(quote_u16) {
            if scan + 4 <= end_even && src.u16_at(scan + 2, big_endian)? == Some(quote_u16) {
                scan += 4;
                continue;
            }
            close_idx = Some(scan);
            break;
        }
        scan += 2;
    }
    let Some(c_idx) = close_idx else {
        return Ok(None);
    };
    let mut cur = c_idx + 2;
    let mut term_pos = end_even;
    let mut next_pos = end_even;
    while cur + 2 <= end_even {
        let Some(u) = src.u16_at(cur, big_endian)? else {
            break;
        };
        if u == delim_u16 {
            term_pos = cur;
            next_pos = cur + 2;
            break;
        }
        if u == nl_u16 {
            term_pos = if cur > c_idx + 2 && src.u16_at(cur - 2, big_endian)? == Some(cr_u16) {
                cur - 2
            } else {
                cur
            };
            next_pos = cur + 2;
            break;
        }
        cur += 2;
    }
    Ok(Some((
        CsvFieldSpan {
            raw_start: quote_open,
            raw_end: term_pos,
            content_start: quote_open + 2,
            content_end: c_idx,
            is_quoted: true,
        },
        next_pos,
    )))
}

fn scan_unquoted_utf16<S: CsvByteSource>(
    src: &mut S,
    field_start: u64,
    end_even: u64,
    delimiter: u8,
    big_endian: bool,
) -> RewriteResult<(CsvFieldSpan, u64)> {
    let delim_u16 = u16::from(delimiter);
    let nl_u16 = u16::from(b'\n');
    let cr_u16 = u16::from(b'\r');
    let mut cur = field_start;
    while cur + 2 <= end_even {
        let Some(u) = src.u16_at(cur, big_endian)? else {
            break;
        };
        if u == delim_u16 {
            return Ok((
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end: cur,
                    content_start: field_start,
                    content_end: cur,
                    is_quoted: false,
                },
                cur + 2,
            ));
        }
        if u == nl_u16 {
            let raw_end = if cur > field_start && src.u16_at(cur - 2, big_endian)? == Some(cr_u16) {
                cur - 2
            } else {
                cur
            };
            return Ok((
                CsvFieldSpan {
                    raw_start: field_start,
                    raw_end,
                    content_start: field_start,
                    content_end: raw_end,
                    is_quoted: false,
                },
                cur + 2,
            ));
        }
        cur += 2;
    }
    Ok((
        CsvFieldSpan {
            raw_start: field_start,
            raw_end: end_even,
            content_start: field_start,
            content_end: end_even,
            is_quoted: false,
        },
        end_even,
    ))
}

//! Shared streaming helpers, bounded batching, and `JSONPath` builders for zero-DOM extractors.

use std::borrow::Cow;
use std::cell::RefCell;
use std::fmt::Write as _;
use std::io::{self, Read};
use std::rc::Rc;

use ads_sink::StructuralUnit;
use ads_types::LocatorSegment;

use crate::context::ExtractContext;
use crate::contracts::{ExtractError, ExtractEvent, OwnedRecordField};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, PROBE_HEAD_MAX_BYTES, read_chunk};
use crate::text::{
    DetectedSample, TextEncoding, decode_chunk_with_map, decode_slice_with_map,
    detect_text_encoding, incomplete_utf8_tail_len,
};

/// Maximum number of scalar fields buffered in a single `RecordBatch` before flushing.
pub(crate) const MAX_RECORD_BATCH_FIELDS: usize = 256;

/// Maximum approximate byte payload buffered in a single `RecordBatch` before flushing.
pub(crate) const MAX_RECORD_BATCH_BYTES: usize = 128 * 1024;

/// Maximum scalar value length buffered inside a `RecordBatch` field before streaming chunks.
pub(crate) const MAX_INLINE_SCALAR_BYTES: usize = 64 * 1024;

/// Minimum byte delta between incremental `ExtractEvent::Progress` updates.
pub(crate) const PROGRESS_BYTE_INTERVAL: u64 = 64 * 1024;

/// Shared extension list for non-structured text/code files that structured `Magic` probes
/// (XML, YAML) must not hijack.
pub(crate) const NON_STRUCTURED_TEXT_AND_CODE_EXTENSIONS: &[&str] = &[
    "txt", "log", "md", "markdown", "text", "conf", "cfg", "ini", "env", "sql", "rst", "adoc",
    "rs", "c", "h", "cc", "cpp", "hpp", "java", "js", "jsx", "ts", "tsx", "py", "go", "rb",
    "php", "cs", "kt", "swift", "sh", "bash", "zsh", "toml", "css", "scss", "csv", "tsv",
];

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const TRANSCODE_CHUNK_BYTES: usize = 16 * 1024;

#[inline]
pub(crate) fn strip_utf8_bom(bytes: &[u8]) -> (usize, &[u8]) {
    if bytes.starts_with(&UTF8_BOM) {
        (UTF8_BOM.len(), &bytes[UTF8_BOM.len()..])
    } else {
        (0, bytes)
    }
}

#[inline]
pub(crate) fn trim_ascii_leading_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
pub(crate) fn ext_matches(ext: Option<&str>, candidates: &[&str]) -> bool {
    ext.is_some_and(|e| candidates.iter().any(|c| e.eq_ignore_ascii_case(c)))
}

#[inline]
pub(crate) fn mime_matches(mime_hint: Option<&str>, candidates: &[&str]) -> bool {
    mime_hint.is_some_and(|mime| {
        let base = mime.split(';').next().unwrap_or(mime).trim();
        candidates.iter().any(|c| base.eq_ignore_ascii_case(c))
    })
}

/// Checks whether a probe head buffer has trailing bytes in the underlying object.
#[inline]
pub(crate) fn probe_has_more(head_len: usize, total_len: Option<u64>) -> bool {
    total_len.is_some_and(|len| len > u64::try_from(head_len).unwrap_or(u64::MAX))
}

/// Decodes a probe head slice (after stripping BOM) into UTF-8 text, trimming any incomplete
/// trailing multi-byte UTF-8 sequence when `has_more` is `true`.
pub(crate) fn decode_probe_text(
    body: &[u8],
    encoding: TextEncoding,
    has_more: bool,
) -> Option<Cow<'_, str>> {
    if encoding == TextEncoding::Utf8 {
        let slice = if has_more {
            let trim = incomplete_utf8_tail_len(body);
            &body[..body.len().saturating_sub(trim)]
        } else {
            body
        };
        std::str::from_utf8(slice).ok().map(Cow::Borrowed)
    } else {
        let chunk = decode_slice_with_map(body, 0, encoding);
        Some(Cow::Owned(chunk.text))
    }
}

/// Reads up to `PROBE_HEAD_MAX_BYTES` from a random-access input without moving its sequential cursor.
pub(crate) fn read_probe_head_at_zero(
    input: &ExtractInput<'_>,
    total_len: u64,
) -> Result<Vec<u8>, ExtractError> {
    let cap = usize::try_from(
        total_len.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)),
    )
    .unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut buf = vec![0u8; cap];
    if cap > 0 {
        input.read_exact_at(0, &mut buf)?;
    }
    Ok(buf)
}

/// Reads the initial `<= PROBE_HEAD_MAX_BYTES` from `input` and detects encoding + BOM length.
pub(crate) fn read_initial_head_and_encoding(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
) -> Result<(Vec<u8>, TextEncoding, usize), ExtractError> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while head.len() < PROBE_HEAD_MAX_BYTES {
        ctx.check_cancelled()?;
        let to_read = (PROBE_HEAD_MAX_BYTES - head.len()).min(buf.len());
        let n = read_chunk(input, &mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let has_more = input.known_len().map_or(
        head.len() >= PROBE_HEAD_MAX_BYTES,
        |total| total > u64::try_from(head.len()).unwrap_or(u64::MAX),
    );
    let (encoding, bom_len) = match detect_text_encoding(&head, has_more) {
        DetectedSample::Text { encoding, bom_len } => (encoding, bom_len),
        DetectedSample::Binary => {
            let (b_len, _) = strip_utf8_bom(&head);
            (TextEncoding::Utf8, b_len)
        }
    };
    Ok((head, encoding, bom_len))
}

/// Incremental `JSONPath` builder using length checkpoints to avoid per-node heap allocations.
#[derive(Debug, Clone)]
pub(crate) struct JsonPathBuilder {
    buf: String,
    checkpoints: Vec<usize>,
}

impl Default for JsonPathBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonPathBuilder {
    pub(crate) fn new() -> Self {
        Self {
            buf: String::from("$"),
            checkpoints: Vec::with_capacity(16),
        }
    }

    pub(crate) fn push_member(&mut self, name: &str) {
        self.checkpoints.push(self.buf.len());
        append_member_segment(&mut self.buf, name);
    }

    pub(crate) fn push_index(&mut self, index: u64) {
        self.checkpoints.push(self.buf.len());
        let _ = write!(self.buf, "[{index}]");
    }

    pub(crate) fn pop(&mut self) {
        if let Some(len) = self.checkpoints.pop() {
            self.buf.truncate(len);
        }
    }

    pub(crate) fn current(&self) -> String {
        self.buf.clone()
    }

    pub(crate) fn format_with_member(&self, name: &str) -> String {
        let mut out = String::with_capacity(self.buf.len() + name.len() + 4);
        out.push_str(&self.buf);
        append_member_segment(&mut out, name);
        out
    }

    pub(crate) fn format_with_index(&self, index: u64) -> String {
        let mut out = String::with_capacity(self.buf.len() + 12);
        out.push_str(&self.buf);
        let _ = write!(out, "[{index}]");
        out
    }
}

fn append_member_segment(out: &mut String, name: &str) {
    if is_simple_json_path_ident(name) {
        out.push('.');
        out.push_str(name);
    } else {
        out.push_str("[\"");
        for ch in name.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c => out.push(c),
            }
        }
        out.push_str("\"]");
    }
}

fn is_simple_json_path_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Emits incremental byte and optional structural progress deltas without flooding the sink.
#[derive(Debug, Default)]
pub(crate) struct ProgressTracker {
    reported_bytes: u64,
}

impl ProgressTracker {
    pub(crate) const fn new() -> Self {
        Self { reported_bytes: 0 }
    }

    pub(crate) fn maybe_emit(
        &mut self,
        total_bytes_read: u64,
        structural: Option<(StructuralUnit, u64, Option<u64>)>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<(), ExtractError> {
        let delta = total_bytes_read.saturating_sub(self.reported_bytes);
        if delta >= PROGRESS_BYTE_INTERVAL {
            self.reported_bytes = total_bytes_read;
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: delta,
                structural,
            })?;
        }
        Ok(())
    }

    pub(crate) fn flush(
        &mut self,
        total_bytes_read: u64,
        structural: Option<(StructuralUnit, u64, Option<u64>)>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<(), ExtractError> {
        let delta = total_bytes_read.saturating_sub(self.reported_bytes);
        if delta > 0 || structural.is_some() {
            self.reported_bytes = total_bytes_read;
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: delta,
                structural,
            })?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BomState {
    CheckUtf8,
    Done,
}

/// Unified streaming `io::Read` adapter over any `R: Read`, tracking bytes read,
/// cooperative cancellation, underlying I/O error kind, optional UTF-8 BOM skipping,
/// and optional `FastScan` byte cap.
pub(crate) struct InputReadAdapter<'a, 'ctx, 'c, R: Read> {
    inner: &'a mut R,
    ctx: &'ctx ExtractContext<'c>,
    bytes_read: u64,
    byte_cap: Option<u64>,
    bom_state: BomState,
    cancelled: bool,
    hit_byte_cap: bool,
    last_io_error: Option<(io::ErrorKind, String)>,
    pending: [u8; 3],
    pending_start: usize,
    pending_end: usize,
}

impl<'a, 'ctx, 'c, R: Read> InputReadAdapter<'a, 'ctx, 'c, R> {
    pub(crate) fn new(
        inner: &'a mut R,
        ctx: &'ctx ExtractContext<'c>,
        byte_cap: Option<u64>,
        skip_bom: bool,
    ) -> Self {
        Self {
            inner,
            ctx,
            bytes_read: 0,
            byte_cap,
            bom_state: if skip_bom {
                BomState::CheckUtf8
            } else {
                BomState::Done
            },
            cancelled: false,
            hit_byte_cap: false,
            last_io_error: None,
            pending: [0; 3],
            pending_start: 0,
            pending_end: 0,
        }
    }

    pub(crate) const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub(crate) const fn was_cancelled(&self) -> bool {
        self.cancelled
    }

    pub(crate) const fn hit_byte_cap(&self) -> bool {
        self.hit_byte_cap
    }

    pub(crate) fn take_io_error(&mut self) -> Option<ExtractError> {
        self.last_io_error.take().map(|(kind, msg)| {
            if kind == io::ErrorKind::PermissionDenied {
                ExtractError::Aborted(ads_sink::ErrorKind::PermissionDenied)
            } else {
                ExtractError::Io(msg)
            }
        })
    }

    fn check_bom(&mut self) -> io::Result<()> {
        self.bom_state = BomState::Done;
        let mut filled = 0usize;
        while filled < UTF8_BOM.len() {
            match self.inner.read(&mut self.pending[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    if self.ctx.is_cancelled() {
                        self.cancelled = true;
                        return Err(io::Error::other("extraction cancelled"));
                    }
                }
                Err(err) => {
                    self.last_io_error = Some((err.kind(), err.to_string()));
                    return Err(err);
                }
            }
        }
        if filled == 0 {
            return Ok(());
        }
        if filled == UTF8_BOM.len() && self.pending == UTF8_BOM {
            self.bytes_read = self.bytes_read.saturating_add(3);
            return Ok(());
        }
        self.pending_start = 0;
        self.pending_end = filled;
        Ok(())
    }
}

impl<R: Read> Read for InputReadAdapter<'_, '_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.ctx.is_cancelled() {
            self.cancelled = true;
            return Err(io::Error::other("extraction cancelled"));
        }
        if self.bom_state == BomState::CheckUtf8 {
            self.check_bom()?;
        }

        if let Some(cap) = self.byte_cap
            && self.bytes_read >= cap
        {
            self.hit_byte_cap = true;
            return Ok(0);
        }

        let max_allowed = if let Some(cap) = self.byte_cap {
            let rem = cap.saturating_sub(self.bytes_read);
            usize::try_from(rem).unwrap_or(usize::MAX).min(buf.len())
        } else {
            buf.len()
        };
        if max_allowed == 0 {
            self.hit_byte_cap = true;
            return Ok(0);
        }

        if self.pending_start < self.pending_end {
            let avail = &self.pending[self.pending_start..self.pending_end];
            let n = avail.len().min(max_allowed);
            buf[..n].copy_from_slice(&avail[..n]);
            self.pending_start += n;
            self.bytes_read = self
                .bytes_read
                .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            return Ok(n);
        }

        loop {
            match self.inner.read(&mut buf[..max_allowed]) {
                Ok(n) => {
                    self.bytes_read = self
                        .bytes_read
                        .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                    return Ok(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    if self.ctx.is_cancelled() {
                        self.cancelled = true;
                        return Err(io::Error::other("extraction cancelled"));
                    }
                }
                Err(err) => {
                    self.last_io_error = Some((err.kind(), err.to_string()));
                    return Err(err);
                }
            }
        }
    }
}

/// Shared progress/error state for [`TranscodingStreamRead`].
pub(crate) struct TranscodingStreamShared {
    pub(crate) bytes_read: u64,
    pub(crate) error: Option<ExtractError>,
    pub(crate) hit_byte_cap: bool,
}

impl TranscodingStreamShared {
    pub(crate) fn new(bom_len: usize) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            bytes_read: u64::try_from(bom_len).unwrap_or(0),
            error: None,
            hit_byte_cap: false,
        }))
    }
}

/// Streaming UTF-8 transcoding reader over [`ExtractInput`] that honors `byte_cap` strictly
/// across both already-buffered `initial_head` and subsequent reads.
pub(crate) struct TranscodingStreamRead<'a, 'input, 'ctx, 'c> {
    input: &'a mut ExtractInput<'input>,
    ctx: &'ctx ExtractContext<'c>,
    encoding: TextEncoding,
    raw_buf: Vec<u8>,
    utf8_buf: String,
    utf8_pos: usize,
    eof: bool,
    byte_cap: Option<u64>,
    shared: Rc<RefCell<TranscodingStreamShared>>,
}

impl<'a, 'input, 'ctx, 'c> TranscodingStreamRead<'a, 'input, 'ctx, 'c> {
    pub(crate) fn new(
        input: &'a mut ExtractInput<'input>,
        ctx: &'ctx ExtractContext<'c>,
        encoding: TextEncoding,
        initial_head: Vec<u8>,
        bom_len: usize,
        byte_cap: Option<u64>,
        shared: Rc<RefCell<TranscodingStreamShared>>,
    ) -> Self {
        let mut raw_buf = initial_head;
        if bom_len > 0 && bom_len <= raw_buf.len() {
            raw_buf.drain(..bom_len);
        }
        let mut eof = false;
        if let Some(cap) = byte_cap {
            let bom_u64 = u64::try_from(bom_len).unwrap_or(0);
            let allowed_after_bom = usize::try_from(cap.saturating_sub(bom_u64)).unwrap_or(usize::MAX);
            if raw_buf.len() >= allowed_after_bom {
                raw_buf.truncate(allowed_after_bom);
                shared.borrow_mut().hit_byte_cap = true;
                eof = true;
            }
        }
        Self {
            input,
            ctx,
            encoding,
            raw_buf,
            utf8_buf: String::new(),
            utf8_pos: 0,
            eof,
            byte_cap,
            shared,
        }
    }

    fn refill(&mut self) -> io::Result<bool> {
        self.utf8_buf.clear();
        self.utf8_pos = 0;

        while self.utf8_buf.is_empty() {
            if self.ctx.is_cancelled() {
                self.shared.borrow_mut().error = Some(ExtractError::Cancelled);
                return Err(io::Error::other("extraction cancelled"));
            }

            if !self.eof {
                let accounted = self
                    .shared
                    .borrow()
                    .bytes_read
                    .saturating_add(u64::try_from(self.raw_buf.len()).unwrap_or(u64::MAX));
                if let Some(cap) = self.byte_cap
                    && accounted >= cap
                {
                    self.shared.borrow_mut().hit_byte_cap = true;
                    self.eof = true;
                } else if self.raw_buf.len() < TRANSCODE_CHUNK_BYTES {
                    let mut tmp = [0u8; TRANSCODE_CHUNK_BYTES];
                    let allowed = if let Some(cap) = self.byte_cap {
                        let rem = cap.saturating_sub(accounted);
                        usize::try_from(rem).unwrap_or(usize::MAX).min(tmp.len())
                    } else {
                        tmp.len()
                    };
                    if allowed == 0 {
                        self.shared.borrow_mut().hit_byte_cap = true;
                        self.eof = true;
                    } else {
                        match read_chunk(self.input, &mut tmp[..allowed]) {
                            Ok(0) => self.eof = true,
                            Ok(n) => self.raw_buf.extend_from_slice(&tmp[..n]),
                            Err(err) => {
                                let msg = err.to_string();
                                self.shared.borrow_mut().error = Some(err);
                                return Err(io::Error::other(msg));
                            }
                        }
                    }
                }
            }

            if self.raw_buf.is_empty() && self.eof {
                return Ok(false);
            }

            let raw_offset = self.shared.borrow().bytes_read;
            let (chunk, consumed) =
                decode_chunk_with_map(&self.raw_buf, raw_offset, self.encoding, self.eof);
            if consumed == 0 && !self.eof {
                continue;
            }
            let drain_len = if consumed == 0 && self.eof {
                self.raw_buf.len()
            } else {
                consumed
            };
            self.raw_buf.drain(..drain_len);
            self.shared.borrow_mut().bytes_read = raw_offset
                .saturating_add(u64::try_from(drain_len).unwrap_or(u64::MAX));
            self.utf8_buf = chunk.text;
        }

        Ok(true)
    }

    pub(crate) fn next_utf8_chunk(&mut self) -> Result<Option<&str>, ExtractError> {
        if self.utf8_pos >= self.utf8_buf.len() && !self.refill().map_err(|_| {
            self.shared
                .borrow_mut()
                .error
                .take()
                .unwrap_or_else(|| ExtractError::Io(String::from("stream decode failed")))
        })? {
            return Ok(None);
        }
        let s = &self.utf8_buf[self.utf8_pos..];
        self.utf8_pos = self.utf8_buf.len();
        Ok(Some(s))
    }
}

impl Read for TranscodingStreamRead<'_, '_, '_, '_> {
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

/// Emits a non-empty `RecordBatch` and resets the byte counter.
pub(crate) fn flush_record_batch(
    fields: &mut Vec<OwnedRecordField>,
    batch_bytes: &mut usize,
    total_buffered_bytes: &mut usize,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    if fields.is_empty() {
        return Ok(());
    }
    *total_buffered_bytes = total_buffered_bytes.saturating_sub(*batch_bytes);
    *batch_bytes = 0;
    let drained = std::mem::take(fields);
    emitter.emit(ExtractEvent::RecordBatch { fields: drained })
}

/// Appends a field into `fields`, flushing immediately if batch thresholds are reached.
pub(crate) fn push_record_field(
    fields: &mut Vec<OwnedRecordField>,
    batch_bytes: &mut usize,
    total_buffered_bytes: &mut usize,
    name: String,
    value: String,
    locator_segments: Vec<LocatorSegment>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let approx = name.len().saturating_add(value.len()).saturating_add(64);
    *batch_bytes = batch_bytes.saturating_add(approx);
    *total_buffered_bytes = total_buffered_bytes.saturating_add(approx);
    fields.push(OwnedRecordField::new(name, value, locator_segments));

    if fields.len() >= MAX_RECORD_BATCH_FIELDS || *batch_bytes >= MAX_RECORD_BATCH_BYTES {
        flush_record_batch(fields, batch_bytes, total_buffered_bytes, emitter)?;
    }
    Ok(())
}

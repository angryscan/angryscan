//! Input stream abstractions and format-probing metadata for `ads-extract`.

use std::fmt;
use std::io;
use std::sync::Arc;

use ads_types::ReadPlan;

use crate::context::ExtractContext;
use crate::contracts::ExtractError;

/// Maximum number of leading bytes inspected during format magic probing (`8 KiB`).
pub const PROBE_HEAD_MAX_BYTES: usize = 8 * 1024;

/// Default maximum prefix bytes buffered for rewinding a sequential stream upon pre-commit escalation (`256 KiB`).
pub const DEFAULT_SEQUENTIAL_REPLAY_CAP: usize = 256 * 1024;

/// Thread-safe random-access byte source (`&self` `pread` / `seek_read` contract).
pub trait RandomAccessSource: Send + Sync {
    /// Total byte length of the source.
    fn len(&self) -> u64;

    /// Returns `true` if the source contains zero bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads up to `buf.len()` bytes starting at `offset` without mutating any shared cursor.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Reads the exact number of bytes required to fill `buf` starting at `offset`.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        read_exact_at_with(offset, buf, |off, slice| self.read_at(off, slice))
    }
}

fn read_exact_at_with<F>(mut offset: u64, mut buf: &mut [u8], mut read_fn: F) -> io::Result<()>
where
    F: FnMut(u64, &mut [u8]) -> io::Result<usize>,
{
    while !buf.is_empty() {
        let n = match read_fn(offset, buf) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during random-access read_exact_at",
            ));
        }
        if n > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "read_at returned more bytes than requested buffer length",
            ));
        }
        buf = &mut buf[n..];
        if !buf.is_empty() {
            let n_u64 = u64::try_from(n)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "read length overflow"))?;
            offset = offset
                .checked_add(n_u64)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        }
    }
    Ok(())
}

impl RandomAccessSource for [u8] {
    fn len(&self) -> u64 {
        u64::try_from(self.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        Ok(read_slice_at(self, offset, buf))
    }
}

impl RandomAccessSource for Vec<u8> {
    fn len(&self) -> u64 {
        u64::try_from(self.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        Ok(read_slice_at(self.as_slice(), offset, buf))
    }
}

impl RandomAccessSource for Box<[u8]> {
    fn len(&self) -> u64 {
        u64::try_from((**self).len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        Ok(read_slice_at(self, offset, buf))
    }
}

impl<T: RandomAccessSource + ?Sized> RandomAccessSource for Arc<T> {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }
}

/// Sequential [`io::Read`] cursor adapter over a [`RandomAccessSource`].
pub struct RandomAccessReader<'a> {
    source: &'a dyn RandomAccessSource,
    pos: u64,
    total_len: u64,
}

impl<'a> RandomAccessReader<'a> {
    /// Creates a [`RandomAccessReader`] positioned at byte offset `0` of `source`.
    #[must_use]
    pub fn new(source: &'a dyn RandomAccessSource) -> Self {
        Self {
            source,
            pos: 0,
            total_len: source.len(),
        }
    }

    /// Creates a [`RandomAccessReader`] positioned at `start` (clamped to `source.len()`).
    #[must_use]
    pub fn from_offset(source: &'a dyn RandomAccessSource, start: u64) -> Self {
        let total_len = source.len();
        Self {
            source,
            pos: start.min(total_len),
            total_len,
        }
    }
}

impl io::Read for RandomAccessReader<'_> {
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

impl fmt::Debug for RandomAccessReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RandomAccessReader")
            .field("pos", &self.pos)
            .field("total_len", &self.total_len)
            .finish()
    }
}

fn read_slice_at(slice: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let Ok(start) = usize::try_from(offset) else {
        return 0;
    };
    if start >= slice.len() {
        return 0;
    }
    let available = &slice[start..];
    let count = available.len().min(buf.len());
    buf[..count].copy_from_slice(&available[..count]);
    count
}

enum InputInner<'a> {
    Slice {
        data: &'a [u8],
        cursor: u64,
    },
    RandomAccess {
        source: Arc<dyn RandomAccessSource>,
        cursor: u64,
    },
    Sequential {
        reader: &'a mut dyn io::Read,
        known_len: Option<u64>,
        replay_buf: Vec<u8>,
        replay_pos: usize,
        replay_cap: usize,
        replay_enabled: bool,
        replay_overflowed: bool,
        bytes_read: u64,
    },
}

/// Unified input passed to [`crate::FormatExtractor::extract`], supporting both
/// random-access (`pread`) sources and sequential forward-only streams.
pub struct ExtractInput<'a> {
    inner: InputInner<'a>,
}

impl<'a> ExtractInput<'a> {
    /// Creates an [`ExtractInput`] backed by an in-memory byte slice.
    #[must_use]
    pub const fn from_slice(data: &'a [u8]) -> Self {
        Self {
            inner: InputInner::Slice { data, cursor: 0 },
        }
    }

    /// Creates an [`ExtractInput`] backed by a thread-safe [`RandomAccessSource`].
    #[must_use]
    pub fn from_random_access(source: Arc<dyn RandomAccessSource>) -> Self {
        Self {
            inner: InputInner::RandomAccess { source, cursor: 0 },
        }
    }

    /// Creates an [`ExtractInput`] backed by a sequential [`io::Read`] stream and optional known length.
    #[must_use]
    pub fn from_sequential(reader: &'a mut dyn io::Read, known_len: Option<u64>) -> Self {
        Self {
            inner: InputInner::Sequential {
                reader,
                known_len,
                replay_buf: Vec::new(),
                replay_pos: 0,
                replay_cap: DEFAULT_SEQUENTIAL_REPLAY_CAP,
                replay_enabled: true,
                replay_overflowed: false,
                bytes_read: 0,
            },
        }
    }

    /// Overrides the maximum prefix replay buffer size for [`ExtractInput::from_sequential`].
    #[must_use]
    pub fn with_sequential_replay_cap(mut self, cap_bytes: usize) -> Self {
        if let InputInner::Sequential { replay_cap, .. } = &mut self.inner {
            *replay_cap = cap_bytes;
        }
        self
    }

    /// Returns the configured replay buffer cap for sequential inputs, or `None` for random-access inputs.
    #[must_use]
    pub(crate) const fn sequential_replay_cap(&self) -> Option<usize> {
        match self.inner {
            InputInner::Sequential { replay_cap, .. } => Some(replay_cap),
            InputInner::Slice { .. } | InputInner::RandomAccess { .. } => None,
        }
    }

    /// Promotes a sequential input to a random-access source after bounded stream materialization
    /// so subsequent tier escalations can rewind cleanly beyond `DEFAULT_SEQUENTIAL_REPLAY_CAP`.
    pub(crate) fn promote_to_random_access(&mut self, source: Arc<dyn RandomAccessSource>) {
        self.inner = InputInner::RandomAccess { source, cursor: 0 };
    }

    /// Returns `true` if this input supports lock-free random-access `read_at`.
    #[must_use]
    pub const fn is_random_access(&self) -> bool {
        matches!(
            self.inner,
            InputInner::Slice { .. } | InputInner::RandomAccess { .. }
        )
    }

    /// Returns the total byte length if known (`Some` for random-access sources).
    #[must_use]
    pub fn known_len(&self) -> Option<u64> {
        match &self.inner {
            InputInner::Slice { data, .. } => Some(u64::try_from(data.len()).unwrap_or(u64::MAX)),
            InputInner::RandomAccess { source, .. } => Some(source.len()),
            InputInner::Sequential { known_len, .. } => *known_len,
        }
    }

    /// Returns the underlying byte slice when constructed via [`ExtractInput::from_slice`].
    #[must_use]
    pub const fn as_slice(&self) -> Option<&'a [u8]> {
        match self.inner {
            InputInner::Slice { data, .. } => Some(data),
            InputInner::RandomAccess { .. } | InputInner::Sequential { .. } => None,
        }
    }

    /// Returns the underlying [`RandomAccessSource`] handle when constructed via [`ExtractInput::from_random_access`].
    #[must_use]
    pub const fn as_random_access(&self) -> Option<&Arc<dyn RandomAccessSource>> {
        match &self.inner {
            InputInner::RandomAccess { source, .. } => Some(source),
            InputInner::Slice { .. } | InputInner::Sequential { .. } => None,
        }
    }

    /// Returns the current sequential read cursor offset in bytes.
    #[must_use]
    pub const fn position(&self) -> u64 {
        match &self.inner {
            InputInner::Slice { cursor, .. } | InputInner::RandomAccess { cursor, .. } => *cursor,
            InputInner::Sequential { bytes_read, .. } => *bytes_read,
        }
    }

    /// Reads up to `buf.len()` bytes starting at `offset` without moving the sequential cursor.
    ///
    /// Returns [`io::ErrorKind::Unsupported`] for sequential streams.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        match &self.inner {
            InputInner::Slice { data, .. } => Ok(read_slice_at(data, offset, buf)),
            InputInner::RandomAccess { source, .. } => source.read_at(offset, buf),
            InputInner::Sequential { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sequential input does not support random-access read_at",
            )),
        }
    }

    /// Reads the exact number of bytes required to fill `buf` starting at `offset`.
    ///
    /// Returns [`io::ErrorKind::Unsupported`] for sequential streams.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match &self.inner {
            InputInner::Slice { data, .. } => read_exact_at_with(offset, buf, |off, slice| {
                Ok(read_slice_at(data, off, slice))
            }),
            InputInner::RandomAccess { source, .. } => source.read_exact_at(offset, buf),
            InputInner::Sequential { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sequential input does not support random-access read_at",
            )),
        }
    }

    /// Rewinds the sequential cursor back to byte `0` for retrying on a higher extractor tier.
    pub fn rewind(&mut self) -> io::Result<()> {
        match &mut self.inner {
            InputInner::Slice { cursor, .. } | InputInner::RandomAccess { cursor, .. } => {
                *cursor = 0;
                Ok(())
            }
            InputInner::Sequential {
                replay_pos,
                replay_overflowed,
                replay_enabled,
                bytes_read,
                ..
            } => {
                if *bytes_read == 0 {
                    return Ok(());
                }
                if *replay_overflowed || !*replay_enabled {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "sequential input exceeded replay buffer and cannot rewind for escalation",
                    ));
                }
                *replay_pos = 0;
                *bytes_read = 0;
                Ok(())
            }
        }
    }

    /// Releases pre-commit sequential replay buffering once an attempt commits.
    pub fn commit_stream(&mut self) {
        if let InputInner::Sequential {
            replay_buf,
            replay_pos,
            replay_enabled,
            ..
        } = &mut self.inner
        {
            *replay_enabled = false;
            if *replay_pos >= replay_buf.len() {
                replay_buf.clear();
                replay_buf.shrink_to_fit();
                *replay_pos = 0;
            }
        }
    }
}

impl io::Read for ExtractInput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.inner {
            InputInner::Slice { data, cursor } => {
                let n = read_slice_at(data, *cursor, buf);
                let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                *cursor = cursor.saturating_add(n_u64);
                Ok(n)
            }
            InputInner::RandomAccess { source, cursor } => {
                let n = source.read_at(*cursor, buf)?;
                let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                *cursor = cursor.saturating_add(n_u64);
                Ok(n)
            }
            InputInner::Sequential {
                reader,
                replay_buf,
                replay_pos,
                replay_cap,
                replay_enabled,
                replay_overflowed,
                bytes_read,
                ..
            } => {
                if *replay_pos < replay_buf.len() {
                    let remaining = &replay_buf[*replay_pos..];
                    let count = remaining.len().min(buf.len());
                    buf[..count].copy_from_slice(&remaining[..count]);
                    *replay_pos += count;
                    if !*replay_enabled && *replay_pos >= replay_buf.len() {
                        replay_buf.clear();
                        *replay_pos = 0;
                    }
                    let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
                    *bytes_read = bytes_read.saturating_add(count_u64);
                    return Ok(count);
                }

                let n = reader.read(buf)?;
                if n > 0 {
                    if *replay_enabled {
                        if replay_buf.len().saturating_add(n) <= *replay_cap {
                            replay_buf.extend_from_slice(&buf[..n]);
                            *replay_pos = replay_buf.len();
                        } else {
                            *replay_overflowed = true;
                            *replay_enabled = false;
                            replay_buf.clear();
                            *replay_pos = 0;
                        }
                    }
                    let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                    *bytes_read = bytes_read.saturating_add(n_u64);
                }
                Ok(n)
            }
        }
    }
}

impl fmt::Debug for ExtractInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            InputInner::Slice { data, cursor } => f
                .debug_struct("ExtractInput::Slice")
                .field("len", &data.len())
                .field("cursor", cursor)
                .finish(),
            InputInner::RandomAccess { source, cursor } => f
                .debug_struct("ExtractInput::RandomAccess")
                .field("len", &source.len())
                .field("cursor", cursor)
                .finish(),
            InputInner::Sequential {
                known_len,
                bytes_read,
                replay_enabled,
                replay_overflowed,
                ..
            } => f
                .debug_struct("ExtractInput::Sequential")
                .field("known_len", known_len)
                .field("bytes_read", bytes_read)
                .field("replay_enabled", replay_enabled)
                .field("replay_overflowed", replay_overflowed)
                .finish(),
        }
    }
}

/// Format detection metadata supplied to [`crate::FormatExtractor::probe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeInfo<'a> {
    /// Leading bytes of the object (`<= PROBE_HEAD_MAX_BYTES` / `8 KiB`).
    pub head: &'a [u8],
    /// Optional trailing bytes for footer-based formats (e.g. ZIP EOCD, PDF `%%EOF`).
    pub tail: Option<&'a [u8]>,
    /// Optional filename or relative entry name.
    pub file_name: Option<&'a str>,
    /// Optional normalized file extension without leading dot (e.g. `"pdf"`).
    pub extension: Option<&'a str>,
    /// Optional MIME type hint from an upstream connector or OS metadata.
    pub mime_hint: Option<&'a str>,
    /// Optional total byte length of the object.
    pub total_len: Option<u64>,
}

impl<'a> ProbeInfo<'a> {
    /// Creates a [`ProbeInfo`] from leading header bytes.
    #[must_use]
    pub const fn new(head: &'a [u8]) -> Self {
        Self {
            head,
            tail: None,
            file_name: None,
            extension: None,
            mime_hint: None,
            total_len: None,
        }
    }

    /// Attaches optional trailing bytes for footer probing.
    #[must_use]
    pub const fn with_tail(mut self, tail: &'a [u8]) -> Self {
        self.tail = Some(tail);
        self
    }

    /// Attaches an optional file or entry name.
    #[must_use]
    pub const fn with_file_name(mut self, file_name: &'a str) -> Self {
        self.file_name = Some(file_name);
        self
    }

    /// Attaches an explicit extension hint (without leading dot).
    #[must_use]
    pub const fn with_extension(mut self, extension: &'a str) -> Self {
        self.extension = Some(extension);
        self
    }

    /// Attaches an optional MIME hint.
    #[must_use]
    pub const fn with_mime_hint(mut self, mime_hint: &'a str) -> Self {
        self.mime_hint = Some(mime_hint);
        self
    }

    /// Attaches the known total byte length of the object.
    #[must_use]
    pub const fn with_total_len(mut self, total_len: u64) -> Self {
        self.total_len = Some(total_len);
        self
    }

    /// Returns the explicit `extension` or derives one from `file_name` if present.
    #[must_use]
    pub fn effective_extension(&self) -> Option<&'a str> {
        if let Some(ext) = self.extension {
            let trimmed = ext.trim_start_matches('.');
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        let name = self.file_name?;
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        let (stem, ext) = base.rsplit_once('.')?;
        (!stem.is_empty() && !ext.is_empty()).then_some(ext)
    }
}

pub(crate) fn fast_scan_byte_cap(read_plan: ReadPlan) -> Result<Option<u64>, ExtractError> {
    match read_plan {
        ReadPlan::Full => Ok(None),
        ReadPlan::FastScan {
            num_windows,
            window_size,
            ..
        } => {
            if num_windows == 0 || window_size == 0 {
                return Err(ExtractError::Corrupt(String::from(
                    "FastScan requires both num_windows > 0 and window_size > 0",
                )));
            }
            Ok(Some(
                u64::try_from(num_windows)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(window_size),
            ))
        }
    }
}

pub(crate) fn read_up_to(
    reader: &mut dyn io::Read,
    limit: usize,
    out: &mut Vec<u8>,
    ctx: &ExtractContext<'_>,
) -> Result<bool, ExtractError> {
    let mut buf = [0u8; 4096];
    while out.len() < limit {
        ctx.check_cancelled()?;
        let to_read = (limit - out.len()).min(buf.len());
        match reader.read(&mut buf[..to_read]) {
            Ok(0) => return Ok(true),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

pub(crate) fn read_chunk(reader: &mut dyn io::Read, buf: &mut [u8]) -> Result<usize, ExtractError> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
}

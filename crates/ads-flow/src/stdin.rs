//! Single-use [`StdinDataSource`], `<= 8 KiB` replay probe wrapper, and prefix-limited `FastScan` reader.

use std::fmt;
use std::io::{self, Read};
use std::sync::Mutex;

use ads_extract::PROBE_HEAD_MAX_BYTES;
use ads_types::ReadPlan;

use crate::source::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject, SequentialReader,
};

/// Logical source identifier for [`StdinDataSource`].
pub const STDIN_SOURCE_ID: &str = "stdin";

/// Canonical URI for standard input streams.
pub const STDIN_SOURCE_URI: &str = "stdin://-";

/// Single-use sequential [`DataSource`] reading from standard input or any boxed [`io::Read`].
pub struct StdinDataSource {
    reader: Mutex<Option<Box<dyn Read + Send>>>,
}

impl StdinDataSource {
    /// Creates a [`StdinDataSource`] backed by the process's standard input (`std::io::stdin()`).
    #[must_use]
    pub fn from_stdin() -> Self {
        Self::from_boxed_reader(Box::new(io::stdin()))
    }

    /// Creates a [`StdinDataSource`] from an arbitrary [`io::Read + Send`] reader (for deterministic tests).
    #[must_use]
    pub fn from_reader<R: Read + Send + 'static>(reader: R) -> Self {
        Self::from_boxed_reader(Box::new(reader))
    }

    /// Creates a [`StdinDataSource`] from a boxed [`io::Read + Send`] reader.
    #[must_use]
    pub fn from_boxed_reader(reader: Box<dyn Read + Send>) -> Self {
        Self {
            reader: Mutex::new(Some(reader)),
        }
    }
}

impl fmt::Debug for StdinDataSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let available = self
            .reader
            .lock()
            .is_ok_and(|guard| guard.is_some());
        f.debug_struct("StdinDataSource")
            .field("available", &available)
            .finish()
    }
}

impl DataSource for StdinDataSource {
    fn source_id(&self) -> &str {
        STDIN_SOURCE_ID
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }
        let object = DiscoveredObject {
            uri: String::from(STDIN_SOURCE_URI),
            source_id: String::from(STDIN_SOURCE_ID),
            file_name: None,
            extension: None,
            mime_hint: None,
            total_bytes: 0,
            source_fingerprint: None,
            opaque_key: String::from(STDIN_SOURCE_URI),
        };
        let _ = emit(DiscoveryEvent::Object(object));
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        if object.uri != STDIN_SOURCE_URI || object.opaque_key != STDIN_SOURCE_URI {
            return Err(DataSourceError::Io(format!(
                "invalid object for StdinDataSource: {}",
                object.uri
            )));
        }
        let mut guard = self
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(reader) = guard.take() else {
            return Err(DataSourceError::Io(String::from(
                "stdin stream is single-use and has already been opened",
            )));
        };
        Ok(OpenedObject::Sequential(Box::new(StdinSequentialReader {
            inner: reader,
        })))
    }
}

/// [`SequentialReader`] wrapper returned by [`StdinDataSource::open`].
pub struct StdinSequentialReader {
    inner: Box<dyn Read + Send>,
}

impl Read for StdinSequentialReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl SequentialReader for StdinSequentialReader {
    fn known_len(&self) -> Option<u64> {
        None
    }
}

impl fmt::Debug for StdinSequentialReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StdinSequentialReader(..)")
    }
}

/// Captures a `<= 8 KiB` (`PROBE_HEAD_MAX_BYTES`) leading header from a [`SequentialReader`]
/// for format detection (`ProbeInfo`) and replays those bytes cleanly on subsequent reads without `seek`.
pub struct ReplaySequentialReader {
    inner: Box<dyn SequentialReader>,
    replay_buf: Vec<u8>,
    replay_pos: usize,
}

impl ReplaySequentialReader {
    /// Reads up to `max_head_bytes.min(PROBE_HEAD_MAX_BYTES)` bytes into an internal replay buffer.
    pub fn probe(mut inner: Box<dyn SequentialReader>, max_head_bytes: usize) -> io::Result<Self> {
        let cap = max_head_bytes.min(PROBE_HEAD_MAX_BYTES);
        let mut replay_buf = Vec::with_capacity(cap.min(4096));
        let mut chunk = [0u8; 4096];

        while replay_buf.len() < cap {
            let want = (cap - replay_buf.len()).min(chunk.len());
            match inner.read(&mut chunk[..want]) {
                Ok(0) => break,
                Ok(n) => replay_buf.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }

        Ok(Self {
            inner,
            replay_buf,
            replay_pos: 0,
        })
    }

    /// Returns the leading bytes buffered for [`ads_extract::ProbeInfo`].
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.replay_buf
    }
}

impl Read for ReplaySequentialReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.replay_pos < self.replay_buf.len() {
            let remaining = &self.replay_buf[self.replay_pos..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.replay_pos += count;
            if self.replay_pos >= self.replay_buf.len() {
                self.replay_buf.clear();
                self.replay_buf.shrink_to_fit();
                self.replay_pos = 0;
            }
            return Ok(count);
        }
        self.inner.read(buf)
    }
}

impl SequentialReader for ReplaySequentialReader {
    fn known_len(&self) -> Option<u64> {
        self.inner.known_len()
    }
}

impl fmt::Debug for ReplaySequentialReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplaySequentialReader")
            .field("replay_len", &self.replay_buf.len())
            .field("replay_pos", &self.replay_pos)
            .finish_non_exhaustive()
    }
}

/// Prefix-capped sequential stream adapter supporting [`ReadPlan::FastScan`] without `seek`.
///
/// When `max_bytes` is reached, probes whether additional bytes exist in the underlying stream
/// so [`PrefixLimitedReader::estimated`] accurately reports `true` only when data was truncated.
pub struct PrefixLimitedReader<R> {
    inner: R,
    max_bytes: Option<u64>,
    bytes_read: u64,
    inner_eof: bool,
    truncated: bool,
}

impl<R> PrefixLimitedReader<R> {
    /// Wraps `inner` with an optional byte cap `max_bytes`.
    #[must_use]
    pub const fn new(inner: R, max_bytes: Option<u64>) -> Self {
        Self {
            inner,
            max_bytes,
            bytes_read: 0,
            inner_eof: false,
            truncated: false,
        }
    }

    /// Creates a [`PrefixLimitedReader`] from a [`ReadPlan`] (`Full` = uncapped, `FastScan` = `num_windows * window_size`).
    pub fn from_read_plan(inner: R, read_plan: ReadPlan) -> Result<Self, DataSourceError> {
        let cap = match read_plan {
            ReadPlan::Full => None,
            ReadPlan::FastScan {
                num_windows,
                window_size,
                ..
            } => {
                if num_windows == 0 || window_size == 0 {
                    return Err(DataSourceError::CorruptFormat(String::from(
                        "FastScan requires both num_windows > 0 and window_size > 0",
                    )));
                }
                Some(
                    u64::try_from(num_windows)
                        .unwrap_or(u64::MAX)
                        .saturating_mul(window_size),
                )
            }
        };
        Ok(Self::new(inner, cap))
    }

    /// Returns total bytes read from the underlying stream (excluding probe check).
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Returns whether truncation has already been observed.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Returns a reference to the inner reader.
    #[must_use]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }
}

impl<R: Read> PrefixLimitedReader<R> {
    /// Returns `true` if a `FastScan` byte cap truncated the stream before EOF.
    ///
    /// If `bytes_read` exactly equals the configured limit and EOF has not yet been checked,
    /// performs a 1-byte probe read on `inner` to determine whether the stream is strictly longer.
    pub fn estimated(&mut self) -> io::Result<bool> {
        if self.truncated {
            return Ok(true);
        }
        let Some(cap) = self.max_bytes else {
            return Ok(false);
        };
        if self.inner_eof || self.bytes_read < cap {
            return Ok(false);
        }
        self.probe_beyond_cap()?;
        Ok(self.truncated)
    }

    fn probe_beyond_cap(&mut self) -> io::Result<()> {
        let mut probe = [0u8; 1];
        loop {
            match self.inner.read(&mut probe) {
                Ok(0) => {
                    self.inner_eof = true;
                    return Ok(());
                }
                Ok(_) => {
                    self.truncated = true;
                    return Ok(());
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
    }
}

impl<R: Read> Read for PrefixLimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.inner_eof || self.truncated {
            return Ok(0);
        }

        let max_allowed = if let Some(cap) = self.max_bytes {
            let remaining = cap.saturating_sub(self.bytes_read);
            if remaining == 0 {
                self.probe_beyond_cap()?;
                return Ok(0);
            }
            usize::try_from(remaining).unwrap_or(usize::MAX).min(buf.len())
        } else {
            buf.len()
        };

        let n = self.inner.read(&mut buf[..max_allowed])?;
        if n == 0 {
            self.inner_eof = true;
        } else {
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            self.bytes_read = self.bytes_read.saturating_add(n_u64);
        }
        Ok(n)
    }
}

impl<R: SequentialReader> SequentialReader for PrefixLimitedReader<R> {
    fn known_len(&self) -> Option<u64> {
        self.inner.known_len().map(|len| {
            self.max_bytes.map_or(len, |cap| len.min(cap))
        })
    }
}

impl<R: fmt::Debug> fmt::Debug for PrefixLimitedReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixLimitedReader")
            .field("inner", &self.inner)
            .field("max_bytes", &self.max_bytes)
            .field("bytes_read", &self.bytes_read)
            .field("inner_eof", &self.inner_eof)
            .field("truncated", &self.truncated)
            .finish()
    }
}

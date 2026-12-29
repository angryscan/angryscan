//! Pure-Rust streaming container extractors (`ZIP`, `TAR`, `GZIP`, `ZSTD`, `BZIP2`)
//! under `ContainerAdmissionGate` (`depth == 0`), `ChildBudget` (`SpillToDisk`),
//! and `ArchiveQuotaSession` anti-bomb protection.

use std::fmt;
use std::fs::File;
use std::io::{self, BufWriter, Cursor, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{
    AdmissionError, AntiBombLimits, ArchiveQuotaSession, BufferLease, ContainerAdmissionPermit,
    ContainerQuotaGuard, LeaseOutcome, PoolError, QuotaError,
};
use ads_sink::{ErrorKind, SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, ObjectFlags};
use bzip2_rs::DecoderReader as Bzip2DecoderReader;
use flate2::read::MultiGzDecoder;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder as ZstdStreamingDecoder};
use tempfile::NamedTempFile;

use crate::context::{CancelToken, ExtractContext};
use crate::contracts::{
    ChildStreamData, ExtractError, ExtractEvent, ExtractOutcome, ExtractRouteOutcome,
    ExtractorCapabilities, ExtractorTier, FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::{AttemptEmitter, ExtractSink};
use crate::registry::{AttemptObserver, CandidateMatch, ExtractorRegistry, NoopAttemptObserver};
use crate::source::{
    ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, RandomAccessSource, read_up_to,
};
use crate::structured::{ext_matches, mime_matches};
use crate::zip::{ZIP_METHOD_DEFLATE, ZIP_METHOD_STORE, ZipArchive};

pub(crate) const CONTAINER_PROBE_PRIORITY: u16 = 20;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const INITIAL_CHILD_LEASE_BYTES: u64 = 64 * 1024;
/// Maximum in-memory child stream size (`4 MiB`) before spilling to [`SpilledTempFileSource`].
pub const MAX_IN_MEMORY_CHILD_BYTES: u64 = 4 * 1024 * 1024;

const ZIP_EXTENSIONS: &[&str] = &["zip"];
const ZIP_MIMES: &[&str] = &["application/zip", "application/x-zip-compressed"];

const TAR_EXTENSIONS: &[&str] = &["tar"];
const TAR_MIMES: &[&str] = &["application/x-tar"];

const GZIP_EXTENSIONS: &[&str] = &["gz", "tgz"];
const GZIP_MIMES: &[&str] = &["application/gzip", "application/x-gzip"];

const ZSTD_EXTENSIONS: &[&str] = &["zst", "zstd", "tzst"];
const ZSTD_MIMES: &[&str] = &["application/zstd", "application/x-zstd"];

const BZIP2_EXTENSIONS: &[&str] = &["bz2", "tbz2"];
const BZIP2_MIMES: &[&str] = &["application/x-bzip2", "application/bzip2"];

/// Validates that an archive entry path is safe (non-empty, no NUL, no leading `/` or `\`,
/// no Windows drive prefix, and no `..` traversal components).
pub fn validate_safe_archive_entry_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.contains('\0') {
        return Err(String::from("invalid empty or NUL archive entry path"));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(format!(
            "unsafe absolute archive entry path rejected: {path}"
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "unsafe drive-prefixed archive entry path rejected: {path}"
        ));
    }
    for part in path.split(['/', '\\']) {
        if part == ".." {
            return Err(format!(
                "unsafe path traversal archive entry rejected: {path}"
            ));
        }
    }
    Ok(())
}

/// Deterministically sanitizes an untrusted MIME attachment filename into a unique,
/// `validate_safe_archive_entry_path`-compatible entry name (`att-NNN-<safe_name>`).
#[must_use]
pub fn sanitize_mime_attachment_name(raw_name: Option<&str>, index: usize) -> String {
    let base = raw_name
        .unwrap_or("")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let mut safe = String::with_capacity(base.len().min(96));
    for ch in base.chars() {
        if safe.len() >= 96 {
            break;
        }
        if ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '-' | '_')
            || (ch.is_alphanumeric() && !ch.is_control())
        {
            safe.push(ch);
        } else {
            safe.push('_');
        }
    }
    let trimmed = safe.trim_matches(|c| c == '.' || c == '_');
    let safe_name = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "attachment.bin"
    } else {
        trimmed
    };
    let name = format!("att-{index:03}-{safe_name}");
    debug_assert!(validate_safe_archive_entry_path(&name).is_ok());
    name
}

/// Shared tripwire flag and first recorded [`QuotaError`] across parallel container readers.
#[derive(Debug, Default)]
pub struct QuotaTripwire {
    triggered: AtomicBool,
    error: Mutex<Option<QuotaError>>,
}

impl QuotaTripwire {
    /// Creates a new untripped [`QuotaTripwire`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            error: Mutex::new(None),
        }
    }

    /// Returns `true` if a quota violation has been recorded by any worker.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    /// Returns the first recorded [`QuotaError`], if triggered.
    #[must_use]
    pub fn error(&self) -> Option<QuotaError> {
        *self.error.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `err` (preserving the first error) and raises the tripwire flag.
    pub fn trip(&self, err: QuotaError) {
        let mut guard = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(err);
        }
        drop(guard);
        self.triggered.store(true, Ordering::Release);
    }

    /// Returns `Err(ExtractError::Quota(...))` if the tripwire has been triggered.
    pub fn check(&self) -> Result<(), ExtractError> {
        if self.is_triggered() {
            let err = self.error().unwrap_or(QuotaError::ArchiveBombSuspected {
                expanded_bytes: 0,
                compressed_bytes: 0,
                max_expansion_ratio: 0,
            });
            return Err(ExtractError::Quota(err));
        }
        Ok(())
    }
}

/// Shared anti-bomb quota state for a container extraction level.
pub struct ContainerQuotaState {
    /// Active anti-bomb limits.
    pub limits: AntiBombLimits,
    /// Shared root [`ArchiveQuotaSession`] across container nesting depths.
    pub session: Arc<Mutex<ArchiveQuotaSession>>,
    local_session: Option<Arc<Mutex<ArchiveQuotaSession>>>,
    /// Shared tripwire flag capturing the first [`QuotaError`].
    pub tripwire: Arc<QuotaTripwire>,
}

impl fmt::Debug for ContainerQuotaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerQuotaState")
            .field("limits", &self.limits)
            .field("has_local_session", &self.local_session.is_some())
            .field("tripped", &self.tripwire.is_triggered())
            .finish_non_exhaustive()
    }
}

impl ContainerQuotaState {
    /// Builds (or joins) the [`ContainerQuotaState`] for `ctx` and enforces `max_depth`.
    pub fn from_context(ctx: &ExtractContext<'_>) -> Result<Self, ExtractError> {
        let limits = effective_limits(ctx);
        let (session, local_session) = if let Some(existing) = &ctx.quota_session {
            let local = (ctx.depth > 0)
                .then(|| Arc::new(Mutex::new(ContainerQuotaGuard::new(limits).session())));
            (Arc::clone(existing), local)
        } else {
            (
                Arc::new(Mutex::new(ContainerQuotaGuard::new(limits).session())),
                None,
            )
        };

        // Enforce `max_depth` on container entry before reading or decompressing.
        {
            let mut guard = session.lock().unwrap_or_else(PoisonError::into_inner);
            guard.record_expansion(ctx.depth, 0, 0)?;
        }

        Ok(Self {
            limits,
            session,
            local_session,
            tripwire: Arc::new(QuotaTripwire::new()),
        })
    }

    /// Returns the optional per-level local quota session (non-`None` when `depth > 0`).
    #[must_use]
    pub fn local_session(&self) -> Option<Arc<Mutex<ArchiveQuotaSession>>> {
        self.local_session.as_ref().map(Arc::clone)
    }

    /// Records `(compressed_delta, expanded_delta)` into the active quota sessions and trips
    /// `self.tripwire` on violation.
    pub fn record_expansion(
        &self,
        depth: u32,
        compressed_delta: u64,
        expanded_delta: u64,
    ) -> Result<(), ExtractError> {
        self.tripwire.check()?;
        if compressed_delta == 0 && expanded_delta == 0 {
            return Ok(());
        }
        let shared_compressed_delta = if let Some(local) = &self.local_session {
            let mut local_guard = local.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(err) = local_guard.record_expansion(depth, compressed_delta, expanded_delta)
            {
                drop(local_guard);
                self.tripwire.trip(err);
                return Err(ExtractError::Quota(err));
            }
            0
        } else {
            compressed_delta
        };

        let mut guard = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = guard.record_expansion(depth, shared_compressed_delta, expanded_delta) {
            drop(guard);
            self.tripwire.trip(err);
            return Err(ExtractError::Quota(err));
        }
        Ok(())
    }

    pub(crate) fn snapshot_isolated(&self) -> Self {
        let session_copy = *self.session.lock().unwrap_or_else(PoisonError::into_inner);
        let local_copy = self.local_session.as_ref().map(|local| {
            let inner = *local.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::new(Mutex::new(inner))
        });
        Self {
            limits: self.limits,
            session: Arc::new(Mutex::new(session_copy)),
            local_session: local_copy,
            tripwire: Arc::new(QuotaTripwire::new()),
        }
    }
}

fn effective_limits(ctx: &ExtractContext<'_>) -> AntiBombLimits {
    if ctx.container_limits == AntiBombLimits::default() {
        ctx.governor.quota_guard().limits()
    } else {
        ctx.container_limits
    }
}

/// Wrapper around an underlying compressed input stream that counts compressed bytes read,
/// aborts promptly on [`CancelToken`] or [`QuotaTripwire`], and preserves underlying I/O errors.
pub(crate) struct CompressedCountingReader<'a, R> {
    inner: R,
    counter: Arc<AtomicU64>,
    tripwire: Arc<QuotaTripwire>,
    cancel: Option<CancelToken<'a>>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
}

impl<'a, R> CompressedCountingReader<'a, R> {
    pub(crate) fn new(
        inner: R,
        tripwire: Arc<QuotaTripwire>,
        cancel: Option<CancelToken<'a>>,
    ) -> Self {
        Self {
            inner,
            counter: Arc::new(AtomicU64::new(0)),
            tripwire,
            cancel,
            io_error: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.counter)
    }

    pub(crate) fn io_error(&self) -> Arc<Mutex<Option<ExtractError>>> {
        Arc::clone(&self.io_error)
    }
}

impl<R: Read> Read for CompressedCountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(io::Error::other("extraction cancelled"));
        }
        if self.tripwire.is_triggered() {
            return Err(io::Error::other("archive quota exceeded"));
        }
        match self.inner.read(buf) {
            Ok(n) => {
                if n > 0 {
                    self.counter
                        .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
                }
                Ok(n)
            }
            Err(err) => {
                if err.kind() != io::ErrorKind::Interrupted {
                    let mut guard = self.io_error.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(ExtractError::from(io::Error::new(
                            err.kind(),
                            err.to_string(),
                        )));
                    }
                }
                Err(err)
            }
        }
    }
}

/// Decompressing [`io::Read`] wrapper enforcing [`ArchiveQuotaSession`], [`QuotaTripwire`],
/// and [`CancelToken`] on every output chunk.
pub struct QuotaLimitedReader<'a, R> {
    inner: R,
    compressed_counter: Arc<AtomicU64>,
    last_reported_compressed: u64,
    depth: u32,
    shared_session: Arc<Mutex<ArchiveQuotaSession>>,
    local_session: Option<Arc<Mutex<ArchiveQuotaSession>>>,
    tripwire: Arc<QuotaTripwire>,
    cancel: Option<CancelToken<'a>>,
    io_error: Option<Arc<Mutex<Option<ExtractError>>>>,
}

impl<'a, R> QuotaLimitedReader<'a, R> {
    /// Creates a new [`QuotaLimitedReader`] around a decompressor `inner`.
    ///
    /// When `local_session` is `Some`, `(compressed_delta, expanded_delta)` is recorded in
    /// `local_session` while `shared_session` receives `(0, expanded_delta)` so nested
    /// intermediate container bytes cannot dilute the root container's expansion ratio.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        inner: R,
        compressed_counter: Arc<AtomicU64>,
        initial_reported_compressed: u64,
        depth: u32,
        shared_session: Arc<Mutex<ArchiveQuotaSession>>,
        local_session: Option<Arc<Mutex<ArchiveQuotaSession>>>,
        tripwire: Arc<QuotaTripwire>,
        cancel: Option<CancelToken<'a>>,
        io_error: Option<Arc<Mutex<Option<ExtractError>>>>,
    ) -> Self {
        Self {
            inner,
            compressed_counter,
            last_reported_compressed: initial_reported_compressed,
            depth,
            shared_session,
            local_session,
            tripwire,
            cancel,
            io_error,
        }
    }

    /// Returns the number of compressed bytes read so far from the underlying source.
    #[must_use]
    pub fn compressed_bytes_read(&self) -> u64 {
        self.compressed_counter.load(Ordering::Relaxed)
    }

    /// Maps an `io::Error` from `read` back into the precise [`ExtractError`] cause
    /// (`Cancelled`, `Quota`, underlying `Io`/`PermissionDenied`, or `Corrupt`).
    pub fn classify_error(&self, err: &io::Error) -> ExtractError {
        if self.cancel.is_some_and(CancelToken::is_cancelled) {
            return ExtractError::Cancelled;
        }
        if let Err(quota_err) = self.tripwire.check() {
            return quota_err;
        }
        if let Some(io_err_holder) = &self.io_error
            && let Some(recorded) = io_err_holder
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        {
            return recorded;
        }
        ExtractError::Corrupt(err.to_string())
    }
}

impl<R: Read> Read for QuotaLimitedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(io::Error::other("extraction cancelled"));
        }
        if self.tripwire.is_triggered() {
            return Err(io::Error::other("archive quota exceeded"));
        }

        let n = self.inner.read(buf)?;

        let current_compressed = self.compressed_counter.load(Ordering::Relaxed);
        let compressed_delta = current_compressed.saturating_sub(self.last_reported_compressed);
        self.last_reported_compressed = current_compressed;
        let expanded_delta = u64::try_from(n).unwrap_or(u64::MAX);

        if compressed_delta > 0 || expanded_delta > 0 {
            let shared_compressed_delta = if let Some(local) = &self.local_session {
                let mut local_guard = local.lock().unwrap_or_else(PoisonError::into_inner);
                if let Err(err) =
                    local_guard.record_expansion(self.depth, compressed_delta, expanded_delta)
                {
                    drop(local_guard);
                    self.tripwire.trip(err);
                    return Err(io::Error::other(err));
                }
                0
            } else {
                compressed_delta
            };

            let mut guard = self
                .shared_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Err(err) =
                guard.record_expansion(self.depth, shared_compressed_delta, expanded_delta)
            {
                drop(guard);
                self.tripwire.trip(err);
                return Err(io::Error::other(err));
            }
        }

        Ok(n)
    }
}

impl<R> fmt::Debug for QuotaLimitedReader<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotaLimitedReader")
            .field("depth", &self.depth)
            .field("last_reported_compressed", &self.last_reported_compressed)
            .field("tripped", &self.tripwire.is_triggered())
            .finish_non_exhaustive()
    }
}

/// Thread-safe `pread`-backed temporary file source for `SpillToDisk` child streams.
pub struct SpilledTempFileSource {
    _temp: NamedTempFile,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
    len: u64,
}

impl SpilledTempFileSource {
    /// Wraps an already-populated [`NamedTempFile`] of `len` bytes as a [`RandomAccessSource`].
    pub fn from_temp(temp: NamedTempFile, len: u64) -> Result<Self, ExtractError> {
        let file = temp.reopen()?;
        Ok(Self {
            _temp: temp,
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
            len,
        })
    }
}

impl RandomAccessSource for SpilledTempFileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || offset >= self.len {
            return Ok(0);
        }
        let remaining = self.len - offset;
        let max_len = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_at(&mut buf[..max_len], offset)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut guard = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            guard.seek(SeekFrom::Start(offset))?;
            guard.read(&mut buf[..max_len])
        }
    }
}

impl fmt::Debug for SpilledTempFileSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpilledTempFileSource")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// In-memory `RandomAccessSource` backed by a `PoolKind::ContainerState` [`BufferLease`].
struct LeasedBytesSource {
    data: Vec<u8>,
    _lease: BufferLease,
}

impl RandomAccessSource for LeasedBytesSource {
    fn len(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.data.read_at(offset, buf)
    }
}

impl fmt::Debug for LeasedBytesSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeasedBytesSource")
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Push-based bounded child stream writer that buffers up to [`MAX_IN_MEMORY_CHILD_BYTES`]
/// (`4 MiB`) under `MemoryGovernor::try_acquire_child_budget` and spills seamlessly to a
/// [`SpilledTempFileSource`] on disk once the threshold or pool capacity is exceeded.
pub struct BoundedChildSpillWriter {
    governor: Arc<ads_mem::MemoryGovernor>,
    depth: u32,
    state: ChildSpillWriterState,
}

enum ChildSpillWriterState {
    InMemory {
        buf: Vec<u8>,
        lease: Option<BufferLease>,
    },
    Spilled {
        temp: NamedTempFile,
        writer: BufWriter<File>,
        written: u64,
    },
}

impl fmt::Debug for BoundedChildSpillWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (spilled, len) = match &self.state {
            ChildSpillWriterState::InMemory { buf, .. } => (false, buf.len() as u64),
            ChildSpillWriterState::Spilled { written, .. } => (true, *written),
        };
        f.debug_struct("BoundedChildSpillWriter")
            .field("depth", &self.depth)
            .field("spilled", &spilled)
            .field("written_bytes", &len)
            .finish_non_exhaustive()
    }
}

impl BoundedChildSpillWriter {
    /// Creates a new [`BoundedChildSpillWriter`] using `governor` and `depth`.
    ///
    /// If `known_len` exceeds [`MAX_IN_MEMORY_CHILD_BYTES`] (`4 MiB`) or the child memory budget
    /// requests `SpillToDisk`, writes go straight to a temporary file.
    pub fn new(
        governor: Arc<ads_mem::MemoryGovernor>,
        depth: u32,
        known_len: Option<u64>,
    ) -> Result<Self, ExtractError> {
        if let Some(len) = known_len
            && len > MAX_IN_MEMORY_CHILD_BYTES
        {
            let temp = NamedTempFile::new()?;
            let writer = BufWriter::new(temp.reopen()?);
            return Ok(Self {
                governor,
                depth,
                state: ChildSpillWriterState::Spilled {
                    temp,
                    writer,
                    written: 0,
                },
            });
        }

        let initial_request = known_len
            .unwrap_or(INITIAL_CHILD_LEASE_BYTES)
            .clamp(1, MAX_IN_MEMORY_CHILD_BYTES);
        match governor
            .try_acquire_child_budget(depth, initial_request)?
            .into_outcome()
        {
            LeaseOutcome::InMemory(lease) => Ok(Self {
                governor,
                depth,
                state: ChildSpillWriterState::InMemory {
                    buf: Vec::new(),
                    lease: Some(lease),
                },
            }),
            LeaseOutcome::SpillToDisk => {
                let temp = NamedTempFile::new()?;
                let writer = BufWriter::new(temp.reopen()?);
                Ok(Self {
                    governor,
                    depth,
                    state: ChildSpillWriterState::Spilled {
                        temp,
                        writer,
                        written: 0,
                    },
                })
            }
        }
    }

    /// Returns `true` if this writer has spilled to a temporary file on disk.
    #[must_use]
    pub const fn is_spilled(&self) -> bool {
        matches!(self.state, ChildSpillWriterState::Spilled { .. })
    }

    /// Returns total bytes written so far.
    #[must_use]
    pub fn written_bytes(&self) -> u64 {
        match &self.state {
            ChildSpillWriterState::InMemory { buf, .. } => {
                u64::try_from(buf.len()).unwrap_or(u64::MAX)
            }
            ChildSpillWriterState::Spilled { written, .. } => *written,
        }
    }

    /// Appends `data` to the child stream, spilling to disk if the `4 MiB` cap or pool budget is exceeded.
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<(), ExtractError> {
        if data.is_empty() {
            return Ok(());
        }
        let need_spill = match &mut self.state {
            ChildSpillWriterState::Spilled {
                writer, written, ..
            } => {
                writer.write_all(data)?;
                *written = written.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                return Ok(());
            }
            ChildSpillWriterState::InMemory { buf, lease } => {
                let next_len =
                    u64::try_from(buf.len().saturating_add(data.len())).unwrap_or(u64::MAX);
                let current_lease_bytes = lease.as_ref().map_or(0, BufferLease::bytes);
                if next_len <= current_lease_bytes {
                    buf.extend_from_slice(data);
                    return Ok(());
                }
                drop(lease.take());
                if next_len > MAX_IN_MEMORY_CHILD_BYTES {
                    true
                } else {
                    let target_lease = next_len
                        .saturating_mul(2)
                        .clamp(next_len, MAX_IN_MEMORY_CHILD_BYTES);
                    match self
                        .governor
                        .try_acquire_child_budget(self.depth, target_lease)?
                        .into_outcome()
                    {
                        LeaseOutcome::InMemory(new_lease) => {
                            *lease = Some(new_lease);
                            buf.extend_from_slice(data);
                            return Ok(());
                        }
                        LeaseOutcome::SpillToDisk => true,
                    }
                }
            }
        };

        if need_spill {
            let prefix = match &mut self.state {
                ChildSpillWriterState::InMemory { buf, lease } => {
                    drop(lease.take());
                    std::mem::take(buf)
                }
                ChildSpillWriterState::Spilled { .. } => Vec::new(),
            };
            let temp = NamedTempFile::new()?;
            let mut writer = BufWriter::new(temp.reopen()?);
            let mut written = 0u64;
            if !prefix.is_empty() {
                writer.write_all(&prefix)?;
                written = written.saturating_add(u64::try_from(prefix.len()).unwrap_or(u64::MAX));
            }
            drop(prefix);
            writer.write_all(data)?;
            written = written.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            self.state = ChildSpillWriterState::Spilled {
                temp,
                writer,
                written,
            };
        }
        Ok(())
    }

    /// Finalizes the stream into a [`ChildStreamData`] (in-memory leased source or spilled temp file).
    pub fn finish_to_child_data(self) -> Result<ChildStreamData, ExtractError> {
        match self.state {
            ChildSpillWriterState::InMemory { buf, lease } => {
                if buf.is_empty() {
                    drop(lease);
                    return Ok(ChildStreamData::Bytes(buf));
                }
                if let Some(lease) = lease {
                    Ok(ChildStreamData::RandomAccess(Arc::new(LeasedBytesSource {
                        data: buf,
                        _lease: lease,
                    })))
                } else {
                    Ok(ChildStreamData::Bytes(buf))
                }
            }
            ChildSpillWriterState::Spilled {
                temp,
                mut writer,
                written,
            } => {
                writer.flush()?;
                drop(writer);
                Ok(ChildStreamData::RandomAccess(Arc::new(
                    SpilledTempFileSource::from_temp(temp, written)?,
                )))
            }
        }
    }

    /// Finalizes the stream into an [`Arc<dyn RandomAccessSource>`].
    pub fn finish_to_random_access(self) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
        match self.finish_to_child_data()? {
            ChildStreamData::RandomAccess(ra) => Ok(ra),
            ChildStreamData::Bytes(bytes) => Ok(Arc::new(bytes)),
            ChildStreamData::Reader(_) => {
                unreachable!("BoundedChildSpillWriter never emits Reader")
            }
        }
    }
}

/// Acquires a [`ContainerAdmissionPermit`] strictly on `depth == 0`.
///
/// Nested containers (`depth >= 1`) NEVER wait on `ContainerAdmissionGate`, preventing deadlock.
pub fn acquire_root_admission_if_needed(
    ctx: &ExtractContext<'_>,
) -> Result<Option<ContainerAdmissionPermit>, ExtractError> {
    if ctx.depth > 0 {
        return Ok(None);
    }
    match ctx.governor.admit_root_container() {
        Ok(permit) => Ok(Some(permit)),
        Err(AdmissionError::Closed) => Err(ExtractError::Pool(PoolError::Closed)),
        Err(AdmissionError::Exhausted { .. }) => {
            Err(ExtractError::Aborted(ErrorKind::QuotaExceeded))
        }
    }
}

fn spill_stream_to_temp<R: Read, F>(
    prefix: Vec<u8>,
    tail_chunk: &[u8],
    reader: &mut R,
    ctx: &ExtractContext<'_>,
    map_err: &F,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError>
where
    F: Fn(&R, &io::Error) -> ExtractError,
{
    let temp = NamedTempFile::new()?;
    let file = temp.reopen()?;
    let mut writer = BufWriter::new(file);
    let mut total_written = 0u64;

    if !prefix.is_empty() {
        writer.write_all(&prefix)?;
        total_written =
            total_written.saturating_add(u64::try_from(prefix.len()).unwrap_or(u64::MAX));
    }
    drop(prefix);

    if !tail_chunk.is_empty() {
        writer.write_all(tail_chunk)?;
        total_written =
            total_written.saturating_add(u64::try_from(tail_chunk.len()).unwrap_or(u64::MAX));
    }

    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        ctx.check_cancelled()?;
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                writer.write_all(&chunk[..n])?;
                total_written = total_written.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(map_err(reader, &err)),
        }
    }
    writer.flush()?;
    drop(writer);

    Ok(Arc::new(SpilledTempFileSource::from_temp(
        temp,
        total_written,
    )?))
}

/// Materializes a bounded forward-only [`io::Read`] stream into either a leased in-memory
/// [`RandomAccessSource`] (`<= 4 MiB`) or a disk-backed [`SpilledTempFileSource`] (`> 4 MiB` or
/// on `LeaseOutcome::SpillToDisk`).
pub fn materialize_bounded_stream<R: Read, F>(
    reader: &mut R,
    known_len: Option<u64>,
    ctx: &ExtractContext<'_>,
    map_err: F,
) -> Result<ChildStreamData, ExtractError>
where
    F: Fn(&R, &io::Error) -> ExtractError,
{
    if let Some(len) = known_len
        && len > MAX_IN_MEMORY_CHILD_BYTES
    {
        return Ok(ChildStreamData::RandomAccess(spill_stream_to_temp(
            Vec::new(),
            &[],
            reader,
            ctx,
            &map_err,
        )?));
    }

    let initial_request = known_len
        .unwrap_or(INITIAL_CHILD_LEASE_BYTES)
        .clamp(1, MAX_IN_MEMORY_CHILD_BYTES);
    let budget = ctx
        .governor
        .try_acquire_child_budget(ctx.depth, initial_request)?;
    let mut lease = match budget.into_outcome() {
        LeaseOutcome::InMemory(lease) => Some(lease),
        LeaseOutcome::SpillToDisk => {
            return Ok(ChildStreamData::RandomAccess(spill_stream_to_temp(
                Vec::new(),
                &[],
                reader,
                ctx,
                &map_err,
            )?));
        }
    };

    let mut buf = Vec::new();
    let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];

    loop {
        ctx.check_cancelled()?;
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(map_err(reader, &err)),
        };

        let next_len = u64::try_from(buf.len().saturating_add(n)).unwrap_or(u64::MAX);
        let current_lease_bytes = lease.as_ref().map_or(0, BufferLease::bytes);
        if next_len > current_lease_bytes {
            // Release current lease before requesting a larger one (or spilling to disk).
            drop(lease.take());
            if next_len > MAX_IN_MEMORY_CHILD_BYTES {
                return Ok(ChildStreamData::RandomAccess(spill_stream_to_temp(
                    buf,
                    &chunk[..n],
                    reader,
                    ctx,
                    &map_err,
                )?));
            }
            let target_lease = next_len
                .saturating_mul(2)
                .clamp(next_len, MAX_IN_MEMORY_CHILD_BYTES);
            match ctx
                .governor
                .try_acquire_child_budget(ctx.depth, target_lease)?
                .into_outcome()
            {
                LeaseOutcome::InMemory(new_lease) => {
                    lease = Some(new_lease);
                }
                LeaseOutcome::SpillToDisk => {
                    return Ok(ChildStreamData::RandomAccess(spill_stream_to_temp(
                        buf,
                        &chunk[..n],
                        reader,
                        ctx,
                        &map_err,
                    )?));
                }
            }
        }

        buf.extend_from_slice(&chunk[..n]);
    }

    if buf.is_empty() {
        drop(lease);
        return Ok(ChildStreamData::Bytes(buf));
    }

    if let Some(lease) = lease {
        Ok(ChildStreamData::RandomAccess(Arc::new(LeasedBytesSource {
            data: buf,
            _lease: lease,
        })))
    } else {
        Ok(ChildStreamData::Bytes(buf))
    }
}

pub(crate) fn materialize_child_stream<R: Read>(
    reader: &mut QuotaLimitedReader<'_, R>,
    known_len: Option<u64>,
    ctx: &ExtractContext<'_>,
) -> Result<ChildStreamData, ExtractError> {
    materialize_bounded_stream(reader, known_len, ctx, QuotaLimitedReader::classify_error)
}

pub(crate) fn materialize_child_stream_with_prefix<R: Read>(
    prefix: &[u8],
    reader: &mut QuotaLimitedReader<'_, R>,
    known_len: Option<u64>,
    ctx: &ExtractContext<'_>,
) -> Result<ChildStreamData, ExtractError> {
    let mut chained = Cursor::new(prefix).chain(reader);
    materialize_bounded_stream(&mut chained, known_len, ctx, |chained_reader, err| {
        chained_reader.get_ref().1.classify_error(err)
    })
}

/// Materializes a `Sequential` [`ExtractInput`] into a bounded [`RandomAccessSource`]
/// (spilling to [`SpilledTempFileSource`] beyond `4 MiB` or on pool pressure) while enforcing
/// [`AntiBombLimits`] and [`ContainerQuotaState`].
pub fn materialize_sequential_for_random_access(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    if let Some(ra) = input.as_random_access() {
        return Ok(Arc::clone(ra));
    }
    if input.as_slice().is_some() {
        return materialize_zip_source(input, ctx);
    }

    // Always isolate 1:1 spill copying in a local `ArchiveQuotaSession` (bounded by
    // `limits.max_expanded_bytes`) so `ctx.quota_session` does not double-count `compressed`
    // bytes or pre-inflate `expanded` by `+C` before the actual extractor runs (at any depth).
    // When `ctx.quota_session` is present, enforce only `max_depth` on it.
    let limits = effective_limits(ctx);
    if let Some(root) = &ctx.quota_session {
        let mut guard = root.lock().unwrap_or_else(PoisonError::into_inner);
        guard.record_expansion(ctx.depth, 0, 0)?;
    }
    let session = Arc::new(Mutex::new(ContainerQuotaGuard::new(limits).session()));
    {
        let mut guard = session.lock().unwrap_or_else(PoisonError::into_inner);
        guard.record_expansion(ctx.depth, 0, 0)?;
    }
    let tripwire = Arc::new(QuotaTripwire::new());
    let known = input.known_len();
    let counting = CompressedCountingReader::new(input, Arc::clone(&tripwire), ctx.cancel);
    let counter = counting.counter();
    let io_error = counting.io_error();
    let mut guarded = QuotaLimitedReader::new(
        counting,
        counter,
        0,
        ctx.depth,
        session,
        None,
        tripwire,
        ctx.cancel,
        Some(io_error),
    );
    match materialize_child_stream(&mut guarded, known, ctx)? {
        ChildStreamData::RandomAccess(ra) => Ok(ra),
        ChildStreamData::Bytes(bytes) => Ok(Arc::new(bytes)),
        ChildStreamData::Reader(_) => unreachable!("materialize_bounded_stream never emits Reader"),
    }
}

pub(crate) fn materialize_zip_source(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    if let Some(ra) = input.as_random_access() {
        return Ok(Arc::clone(ra));
    }
    if let Some(slice) = input.as_slice() {
        let req = u64::try_from(slice.len()).unwrap_or(u64::MAX).max(1);
        if req <= MAX_IN_MEMORY_CHILD_BYTES
            && let LeaseOutcome::InMemory(lease) = ctx
                .governor
                .try_acquire_child_budget(ctx.depth, req)?
                .into_outcome()
        {
            return Ok(Arc::new(LeasedBytesSource {
                data: slice.to_vec(),
                _lease: lease,
            }));
        }
        let mut temp = NamedTempFile::new()?;
        temp.write_all(slice)?;
        temp.flush()?;
        let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
        return Ok(Arc::new(SpilledTempFileSource::from_temp(temp, len)?));
    }

    let known = input.known_len();
    match materialize_bounded_stream(input, known, ctx, |_, err| {
        ExtractError::from(io::Error::new(err.kind(), err.to_string()))
    })? {
        ChildStreamData::RandomAccess(ra) => Ok(ra),
        ChildStreamData::Bytes(bytes) => Ok(Arc::new(bytes)),
        ChildStreamData::Reader(_) => unreachable!("materialize_bounded_stream never emits Reader"),
    }
}

/// Pure-Rust streaming `ZIP` container extractor (`builtin.zip`) backed by [`ZipArchive`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ZipExtractor;

impl ZipExtractor {
    /// Creates a new [`ZipExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for ZipExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.zip", "zip", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_extensions(ZIP_EXTENSIONS.iter().copied())
            .with_mime_types(ZIP_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"PK\x03\x04")
            || info.head.starts_with(b"PK\x05\x06")
            || info.head.starts_with(b"PK\x07\x08")
        {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), ZIP_EXTENSIONS)
            || mime_matches(info.mime_hint, ZIP_MIMES)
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
        let archive = ZipArchive::open_with_cancel(source, quota.limits, ctx.cancel)?;

        let non_dir_entries: Vec<_> = archive
            .entries()
            .iter()
            .filter(|entry| !entry.is_dir)
            .collect();

        if !non_dir_entries.is_empty() && non_dir_entries.iter().all(|e| e.is_encrypted) {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }

        emitter.mark_committed()?;
        let total = u64::try_from(non_dir_entries.len()).unwrap_or(u64::MAX);
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 0,
            structural: Some((StructuralUnit::Entries, 0, Some(total))),
        })?;

        for (idx, entry) in non_dir_entries.iter().enumerate() {
            ctx.check_cancelled()?;
            quota.tripwire.check()?;

            if entry.is_encrypted
                || (entry.compression_method != ZIP_METHOD_STORE
                    && entry.compression_method != ZIP_METHOD_DEFLATE)
            {
                emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: entry.compressed_size,
                    structural: Some((
                        StructuralUnit::Entries,
                        u64::try_from(idx + 1).unwrap_or(u64::MAX),
                        Some(total),
                    )),
                })?;
                continue;
            }

            let entry_reader = archive.open_entry_reader(entry)?;
            let counter = entry_reader.compressed_counter();
            let io_error = entry_reader.io_error();
            let mut guarded = QuotaLimitedReader::new(
                entry_reader,
                counter,
                0,
                ctx.depth,
                Arc::clone(&quota.session),
                quota.local_session(),
                Arc::clone(&quota.tripwire),
                ctx.cancel,
                Some(io_error),
            );
            let child_data =
                materialize_child_stream(&mut guarded, Some(entry.uncompressed_size), ctx)?;

            emitter.emit(ExtractEvent::ChildStream {
                entry_path: entry.name.clone(),
                data: child_data,
                known_len: Some(entry.uncompressed_size),
                locator_segment: LocatorSegment::ArchiveEntry {
                    path: entry.name.clone(),
                },
            })?;
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: entry.compressed_size,
                structural: Some((
                    StructuralUnit::Entries,
                    u64::try_from(idx + 1).unwrap_or(u64::MAX),
                    Some(total),
                )),
            })?;
        }

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

/// Pure-Rust streaming `TAR` container extractor (`builtin.tar`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TarExtractor;

impl TarExtractor {
    /// Creates a new [`TarExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for TarExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.tar", "tar", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_extensions(TAR_EXTENSIONS.iter().copied())
            .with_mime_types(TAR_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.len() >= 262 && &info.head[257..262] == b"ustar" {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), TAR_EXTENSIONS)
            || mime_matches(info.mime_hint, TAR_MIMES)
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

        let counting =
            CompressedCountingReader::new(input, Arc::clone(&quota.tripwire), ctx.cancel);
        let counter = counting.counter();
        let io_error = counting.io_error();
        let mut last_reported_raw = 0u64;

        let mut archive = tar::Archive::new(counting);
        let entries_iter = archive
            .entries()
            .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;

        emitter.mark_committed()?;
        let mut count = 0u64;
        for entry_res in entries_iter {
            ctx.check_cancelled()?;
            quota.tripwire.check()?;

            let entry = entry_res.map_err(|err| {
                classify_container_io_error(&err, ctx, &quota.tripwire, &io_error)
            })?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let entry_size = entry.header().size().map_err(|err| {
                classify_container_io_error(&err, ctx, &quota.tripwire, &io_error)
            })?;
            let entry_path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .map_err(|err| {
                    classify_container_io_error(&err, ctx, &quota.tripwire, &io_error)
                })?;

            let initial_compressed = counter.load(Ordering::Relaxed);
            let mut guarded = QuotaLimitedReader::new(
                entry,
                Arc::clone(&counter),
                initial_compressed,
                ctx.depth,
                Arc::clone(&quota.session),
                quota.local_session(),
                Arc::clone(&quota.tripwire),
                ctx.cancel,
                Some(Arc::clone(&io_error)),
            );
            let child_data = materialize_child_stream(&mut guarded, Some(entry_size), ctx)?;

            count = count.saturating_add(1);
            let cur_raw = counter.load(Ordering::Relaxed);
            let raw_delta = cur_raw.saturating_sub(last_reported_raw);
            last_reported_raw = cur_raw;

            emitter.emit(ExtractEvent::ChildStream {
                entry_path: entry_path.clone(),
                data: child_data,
                known_len: Some(entry_size),
                locator_segment: LocatorSegment::ArchiveEntry { path: entry_path },
            })?;
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: raw_delta,
                structural: Some((StructuralUnit::Entries, count, None)),
            })?;
        }

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

fn extract_single_stream_container<R: Read>(
    entry_name: String,
    decoder: R,
    counter: Arc<AtomicU64>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let mut guarded = QuotaLimitedReader::new(
        decoder,
        counter,
        0,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
        Some(io_error),
    );

    emitter.mark_committed()?;
    let child_data = materialize_child_stream(&mut guarded, None, ctx)?;
    let compressed_read = guarded.compressed_bytes_read();

    emitter.emit(ExtractEvent::ChildStream {
        entry_path: entry_name.clone(),
        data: child_data,
        known_len: None,
        locator_segment: LocatorSegment::ArchiveEntry { path: entry_name },
    })?;
    emitter.emit(ExtractEvent::Progress {
        scanned_bytes_delta: compressed_read,
        structural: Some((StructuralUnit::Entries, 1, Some(1))),
    })?;

    Ok(ExtractOutcome::Completed {
        estimated: false,
        encoding: None,
        detected_format: None,
    })
}

/// Pure-Rust streaming `GZIP` container extractor (`builtin.gzip`, `flate2` `zlib-rs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GzipExtractor;

impl GzipExtractor {
    /// Creates a new [`GzipExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for GzipExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.gzip", "gzip", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_extensions(GZIP_EXTENSIONS.iter().copied())
            .with_mime_types(GZIP_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(&[0x1F, 0x8B]) {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), GZIP_EXTENSIONS)
            || mime_matches(info.mime_hint, GZIP_MIMES)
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

        let counting =
            CompressedCountingReader::new(input, Arc::clone(&quota.tripwire), ctx.cancel);
        let counter = counting.counter();
        let io_error = counting.io_error();
        let decoder = MultiGzDecoder::new(counting);
        let entry_name = decoder
            .header()
            .and_then(|h| h.filename())
            .filter(|name| !name.is_empty())
            .map_or_else(
                || String::from("gzip"),
                |name| String::from_utf8_lossy(name).into_owned(),
            );

        extract_single_stream_container(
            entry_name, decoder, counter, io_error, &quota, ctx, emitter,
        )
    }
}

/// Pure-Rust streaming `ZSTD` container extractor (`builtin.zstd`, `ruzstd`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZstdExtractor;

impl ZstdExtractor {
    /// Creates a new [`ZstdExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for ZstdExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.zstd", "zstd", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_extensions(ZSTD_EXTENSIONS.iter().copied())
            .with_mime_types(ZSTD_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), ZSTD_EXTENSIONS)
            || mime_matches(info.mime_hint, ZSTD_MIMES)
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

        let counting =
            CompressedCountingReader::new(input, Arc::clone(&quota.tripwire), ctx.cancel);
        let counter = counting.counter();
        let io_error = counting.io_error();
        let decoder = MultiFrameZstdReader::new(counting)
            .map_err(|err| classify_container_io_error(&err, ctx, &quota.tripwire, &io_error))?;

        extract_single_stream_container(
            String::from("zstd"),
            decoder,
            counter,
            io_error,
            &quota,
            ctx,
            emitter,
        )
    }
}

/// Pure-Rust streaming `BZIP2` container extractor (`builtin.bzip2`, `bzip2-rs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Bzip2Extractor;

impl Bzip2Extractor {
    /// Creates a new [`Bzip2Extractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for Bzip2Extractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.bzip2", "bzip2", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_extensions(BZIP2_EXTENSIONS.iter().copied())
            .with_mime_types(BZIP2_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.len() >= 4
            && &info.head[..3] == b"BZh"
            && (b'1'..=b'9').contains(&info.head[3])
        {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), BZIP2_EXTENSIONS)
            || mime_matches(info.mime_hint, BZIP2_MIMES)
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

        let counting =
            CompressedCountingReader::new(input, Arc::clone(&quota.tripwire), ctx.cancel);
        let counter = counting.counter();
        let io_error = counting.io_error();
        let decoder = Bzip2DecoderReader::new(counting);

        extract_single_stream_container(
            String::from("bzip2"),
            decoder,
            counter,
            io_error,
            &quota,
            ctx,
            emitter,
        )
    }
}

struct PeekByteReader<R> {
    inner: R,
    peeked: Option<u8>,
}

impl<R: Read> PeekByteReader<R> {
    const fn new(inner: R) -> Self {
        Self {
            inner,
            peeked: None,
        }
    }

    fn has_more(&mut self) -> io::Result<bool> {
        if self.peeked.is_some() {
            return Ok(true);
        }
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte) {
                Ok(0) => return Ok(false),
                Ok(_) => {
                    self.peeked = Some(byte[0]);
                    return Ok(true);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
    }
}

impl<R: Read> Read for PeekByteReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(b) = self.peeked.take() {
            buf[0] = b;
            return Ok(1);
        }
        self.inner.read(buf)
    }
}

pub(crate) struct MultiFrameZstdReader<R: Read> {
    decoder: Option<ZstdStreamingDecoder<PeekByteReader<R>, FrameDecoder>>,
}

impl<R: Read> MultiFrameZstdReader<R> {
    pub(crate) fn new(reader: R) -> io::Result<Self> {
        let peek = PeekByteReader::new(reader);
        let dec = ZstdStreamingDecoder::new(peek).map_err(io::Error::other)?;
        Ok(Self { decoder: Some(dec) })
    }
}

impl<R: Read> Read for MultiFrameZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let Some(dec) = self.decoder.as_mut() else {
                return Ok(0);
            };
            let n = dec.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let Some(finished_dec) = self.decoder.take() else {
                return Ok(0);
            };
            let mut reader = finished_dec.into_inner();
            if !reader.has_more()? {
                return Ok(0);
            }
            self.decoder = Some(ZstdStreamingDecoder::new(reader).map_err(io::Error::other)?);
        }
    }
}

pub(crate) fn classify_container_io_error(
    err: &io::Error,
    ctx: &ExtractContext<'_>,
    tripwire: &QuotaTripwire,
    io_error: &Mutex<Option<ExtractError>>,
) -> ExtractError {
    if ctx.is_cancelled() {
        return ExtractError::Cancelled;
    }
    if let Err(quota_err) = tripwire.check() {
        return quota_err;
    }
    if let Some(recorded) = io_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        return recorded;
    }
    ExtractError::Corrupt(err.to_string())
}

/// Recursively routes and extracts `input`, handling nested [`ExtractEvent::ChildStream`]
/// entries at `depth + 1`, preserving [`LocatorSegment::ArchiveEntry`] prefix chains, and
/// sharing [`ArchiveQuotaSession`] across the entire container tree.
pub fn extract_recursive(
    registry: &ExtractorRegistry,
    info: &ProbeInfo<'_>,
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    sink: &mut dyn ExtractSink,
) -> Result<ExtractRouteOutcome, ExtractError> {
    extract_recursive_with_observer(registry, info, input, ctx, sink, &NoopAttemptObserver)
}

/// Recursively routes and extracts `input` with an [`AttemptObserver`] forwarded across all
/// container levels (`depth >= 0`), isolating post-commit rollbacks at `depth > 0`.
pub fn extract_recursive_with_observer(
    registry: &ExtractorRegistry,
    info: &ProbeInfo<'_>,
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    sink: &mut dyn ExtractSink,
    observer: &dyn AttemptObserver,
) -> Result<ExtractRouteOutcome, ExtractError> {
    extract_recursive_root(registry, info, None, input, ctx, sink, observer)
}

/// Recursively routes and extracts `input` using a precomputed top-level `chain` (`depth == 0`)
/// while probing nested child entries normally (`depth > 0`).
pub fn extract_recursive_with_chain(
    registry: &ExtractorRegistry,
    info: &ProbeInfo<'_>,
    chain: &[CandidateMatch],
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    sink: &mut dyn ExtractSink,
    observer: &dyn AttemptObserver,
) -> Result<ExtractRouteOutcome, ExtractError> {
    extract_recursive_root(registry, info, Some(chain), input, ctx, sink, observer)
}

fn extract_recursive_root(
    registry: &ExtractorRegistry,
    info: &ProbeInfo<'_>,
    precomputed_chain: Option<&[CandidateMatch]>,
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    sink: &mut dyn ExtractSink,
    observer: &dyn AttemptObserver,
) -> Result<ExtractRouteOutcome, ExtractError> {
    ctx.check_cancelled()?;
    let limits = effective_limits(ctx);
    let mut root_ctx = ctx.clone();
    if root_ctx.quota_session.is_none() {
        root_ctx.container_limits = limits;
        root_ctx.quota_session = Some(Arc::new(Mutex::new(
            ContainerQuotaGuard::new(limits).session(),
        )));
    }
    extract_recursive_with_prefix(
        registry,
        info,
        precomputed_chain,
        input,
        &root_ctx,
        &[],
        sink,
        observer,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_recursive_with_prefix(
    registry: &ExtractorRegistry,
    info: &ProbeInfo<'_>,
    precomputed_chain: Option<&[CandidateMatch]>,
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    prefix: &[LocatorSegment],
    outer_sink: &mut dyn ExtractSink,
    observer: &dyn AttemptObserver,
) -> Result<ExtractRouteOutcome, ExtractError> {
    if ctx.depth > 0 {
        outer_sink.begin_child_attempt();
    }
    let mut recursive_sink = RecursiveSink {
        registry,
        ctx,
        prefix,
        outer_sink,
        observer,
    };
    let result = if let Some(chain) = precomputed_chain {
        registry.extract_with_escalation_chain_observed(
            info,
            chain,
            input,
            ctx,
            &mut recursive_sink,
            observer,
        )
    } else {
        registry.extract_with_escalation_observed(info, input, ctx, &mut recursive_sink, observer)
    };
    if ctx.depth > 0 {
        match &result {
            Ok(ExtractRouteOutcome::Completed { .. }) => outer_sink.commit_child_attempt(),
            Ok(ExtractRouteOutcome::Skipped(_)) | Err(_) => outer_sink.rollback_child_attempt(),
        }
    }
    result
}

struct RecursiveSink<'a, 'b> {
    registry: &'a ExtractorRegistry,
    ctx: &'a ExtractContext<'b>,
    prefix: &'a [LocatorSegment],
    outer_sink: &'a mut dyn ExtractSink,
    observer: &'a dyn AttemptObserver,
}

impl ExtractSink for RecursiveSink<'_, '_> {
    fn on_record_batch_slice(&mut self, fields: &[OwnedRecordField]) -> Result<(), ExtractError> {
        if self.prefix.is_empty() {
            return self.outer_sink.on_record_batch_slice(fields);
        }
        let mut prefixed = fields.to_vec();
        for field in &mut prefixed {
            let existing = std::mem::take(&mut field.locator_segments);
            field.locator_segments = prepend_prefix(self.prefix, existing);
        }
        self.outer_sink.on_record_batch_slice(&prefixed)
    }

    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                encoding,
                offset_map,
            } => {
                let prefixed = prepend_prefix(self.prefix, locator_segments);
                self.outer_sink.on_event(ExtractEvent::TextChunk {
                    text,
                    locator_segments: prefixed,
                    base_offset,
                    encoding,
                    offset_map,
                })
            }
            ExtractEvent::RecordBatch { mut fields } => {
                if !self.prefix.is_empty() {
                    for field in &mut fields {
                        let existing = std::mem::take(&mut field.locator_segments);
                        field.locator_segments = prepend_prefix(self.prefix, existing);
                    }
                }
                self.outer_sink
                    .on_event(ExtractEvent::RecordBatch { fields })
            }
            ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            } => {
                if self.ctx.depth == 0 {
                    self.outer_sink.on_event(ExtractEvent::Progress {
                        scanned_bytes_delta,
                        structural,
                    })?;
                }
                Ok(())
            }
            ExtractEvent::ChildStream {
                entry_path,
                data,
                known_len,
                locator_segment,
            } => {
                let mut child_prefix = Vec::with_capacity(self.prefix.len() + 1);
                child_prefix.extend_from_slice(self.prefix);
                child_prefix.push(locator_segment);
                let child_ctx = self.ctx.child_context(self.ctx.depth.saturating_add(1));
                route_child_stream(
                    self.registry,
                    &entry_path,
                    data,
                    known_len,
                    &child_ctx,
                    &child_prefix,
                    self.outer_sink,
                    self.observer,
                )
            }
        }
    }

    fn on_object_flags(&mut self, flags: ObjectFlags) -> Result<(), ExtractError> {
        if self.ctx.depth == 0 {
            self.outer_sink.on_object_flags(flags)
        } else {
            Ok(())
        }
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        if self.ctx.depth == 0 {
            self.outer_sink.on_discard_committed()
        } else {
            self.outer_sink.rollback_child_attempt();
            self.outer_sink.begin_child_attempt();
            Ok(())
        }
    }
}

fn prepend_prefix(prefix: &[LocatorSegment], segments: Vec<LocatorSegment>) -> Vec<LocatorSegment> {
    if prefix.is_empty() {
        return segments;
    }
    let mut out = Vec::with_capacity(prefix.len() + segments.len());
    out.extend_from_slice(prefix);
    out.extend(segments);
    out
}

#[allow(clippy::too_many_arguments)]
fn route_child_stream(
    registry: &ExtractorRegistry,
    entry_path: &str,
    data: ChildStreamData,
    known_len: Option<u64>,
    child_ctx: &ExtractContext<'_>,
    child_prefix: &[LocatorSegment],
    outer_sink: &mut dyn ExtractSink,
    observer: &dyn AttemptObserver,
) -> Result<(), ExtractError> {
    child_ctx.check_cancelled()?;
    match data {
        ChildStreamData::Bytes(bytes) => {
            let head = &bytes[..bytes.len().min(PROBE_HEAD_MAX_BYTES)];
            let total_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let mut info = ProbeInfo::new(head)
                .with_file_name(entry_path)
                .with_total_len(total_len);
            let tail_buf;
            if bytes.len() > PROBE_HEAD_MAX_BYTES {
                let tail_start = bytes.len().saturating_sub(PROBE_HEAD_MAX_BYTES);
                tail_buf = &bytes[tail_start..];
                info = info.with_tail(tail_buf);
            }
            let mut input = ExtractInput::from_slice(&bytes);
            let _ = extract_recursive_with_prefix(
                registry,
                &info,
                None,
                &mut input,
                child_ctx,
                child_prefix,
                outer_sink,
                observer,
            )?;
            Ok(())
        }
        ChildStreamData::RandomAccess(source) => {
            let total_len = source.len();
            let head_len = usize::try_from(
                total_len.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)),
            )
            .unwrap_or(PROBE_HEAD_MAX_BYTES);
            let mut head_buf = vec![0u8; head_len];
            if head_len > 0 {
                source.read_exact_at(0, &mut head_buf)?;
            }
            let mut tail_buf = Vec::new();
            let mut info = ProbeInfo::new(&head_buf)
                .with_file_name(entry_path)
                .with_total_len(total_len);
            if total_len > u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX) {
                let tail_start = total_len
                    .saturating_sub(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX));
                let tail_len =
                    usize::try_from(total_len - tail_start).unwrap_or(PROBE_HEAD_MAX_BYTES);
                tail_buf.resize(tail_len, 0);
                source.read_exact_at(tail_start, &mut tail_buf)?;
                info = info.with_tail(&tail_buf);
            }
            let mut input = ExtractInput::from_random_access(source);
            let _ = extract_recursive_with_prefix(
                registry,
                &info,
                None,
                &mut input,
                child_ctx,
                child_prefix,
                outer_sink,
                observer,
            )?;
            Ok(())
        }
        ChildStreamData::Reader(mut reader) => {
            let mut head_buf = Vec::new();
            let _ = read_up_to(&mut *reader, PROBE_HEAD_MAX_BYTES, &mut head_buf, child_ctx)?;
            let mut info = ProbeInfo::new(&head_buf).with_file_name(entry_path);
            if let Some(len) = known_len {
                info = info.with_total_len(len);
            }
            let mut chained = Cursor::new(&head_buf).chain(reader);
            let mut input = ExtractInput::from_sequential(&mut chained, known_len);
            let _ = extract_recursive_with_prefix(
                registry,
                &info,
                None,
                &mut input,
                child_ctx,
                child_prefix,
                outer_sink,
                observer,
            )?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read};

    use super::MultiFrameZstdReader;

    #[test]
    fn multi_frame_zstd_reader_empty_buf_does_not_corrupt_stream() {
        let mut compressed = ruzstd::encoding::compress_to_vec(
            &b"frame-one "[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        compressed.extend_from_slice(&ruzstd::encoding::compress_to_vec(
            &b"frame-two"[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        ));
        let mut reader = MultiFrameZstdReader::new(Cursor::new(compressed)).unwrap();
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"frame-one frame-two");
    }
}

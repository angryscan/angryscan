//! Extensible data source contracts, discovered object metadata, and stream reader traits.

use std::fmt;
use std::io;
use std::sync::Arc;

use ads_extract::{OwnedRecordField, ProbeInfo};
use ads_sink::{ErrorKind, SkipReason};
use ads_types::{ReadPlan, SourceFingerprint};

pub use ads_extract::RandomAccessSource;
/// Alias for [`ads_extract::RandomAccessSource`] (`&self` `pread`/`seek_read` contract).
pub use ads_extract::RandomAccessSource as RandomAccessReader;

/// Forward-only sequential byte stream returned by [`DataSource::open`].
pub trait SequentialReader: io::Read + Send {
    /// Returns the total byte length if known upfront, or `None` for unbounded streams like `stdin`.
    fn known_len(&self) -> Option<u64> {
        None
    }
}

impl SequentialReader for Box<dyn SequentialReader> {
    fn known_len(&self) -> Option<u64> {
        (**self).known_len()
    }
}

/// Streaming structured record reader for database/NoSQL connectors (M3+).
pub trait RecordBatchReader: Send {
    /// Pulls the next batch of owned record fields, returning `Ok(None)` at end-of-stream.
    fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError>;

    /// Pulls the next multi-row batch of structured records, returning `Ok(None)` at end-of-stream.
    ///
    /// Default implementation wraps [`Self::next_batch`] as a single-row batch for 1-row connectors.
    fn next_row_batch(&mut self) -> Result<Option<Vec<Vec<OwnedRecordField>>>, DataSourceError> {
        self.next_batch().map(|opt| opt.map(|row| vec![row]))
    }

    /// Returns the most recent opaque checkpoint cursor emitted by this stream, if any.
    ///
    /// # Batch-Boundary Semantics
    ///
    /// A cursor returned by an underlying multi-row batch represents the position *after* all rows
    /// in that batch have been yielded. When consuming row-by-row via [`Self::next_batch`],
    /// implementations that buffer multi-row batches MUST NOT advance `checkpoint_cursor()` to the
    /// batch's cursor until the last row of that buffered batch has been returned, so resuming from
    /// the checkpoint never skips unconsumed rows. When consuming whole batches via
    /// [`Self::next_row_batch`], the cursor advances as soon as the batch is returned.
    fn checkpoint_cursor(&self) -> Option<String> {
        None
    }
}

/// Options passed to [`DataSource::open_with_options`].
pub struct OpenObjectOptions {
    /// Optional opaque resume cursor captured from an earlier checkpointed scan.
    pub resume_cursor: Option<String>,
    /// Active read plan (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Optional cooperative cancellation predicate.
    pub cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl Default for OpenObjectOptions {
    fn default() -> Self {
        Self {
            resume_cursor: None,
            read_plan: ReadPlan::Full,
            cancel: None,
        }
    }
}

impl fmt::Debug for OpenObjectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenObjectOptions")
            .field("resume_cursor", &self.resume_cursor)
            .field("read_plan", &self.read_plan)
            .field("has_cancel", &self.cancel.is_some())
            .finish()
    }
}

/// Opened object stream variant returned by [`DataSource::open`].
pub enum OpenedObject {
    /// Thread-safe random-access source supporting concurrent `&self` `read_at`.
    RandomAccess(Arc<dyn RandomAccessSource>),
    /// Forward-only sequential byte reader.
    Sequential(Box<dyn SequentialReader>),
    /// Structured record batch stream.
    RecordStream(Box<dyn RecordBatchReader>),
}

impl fmt::Debug for OpenedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomAccess(source) => f
                .debug_struct("OpenedObject::RandomAccess")
                .field("len", &source.len())
                .finish(),
            Self::Sequential(reader) => f
                .debug_struct("OpenedObject::Sequential")
                .field("known_len", &reader.known_len())
                .finish(),
            Self::RecordStream(_) => f.write_str("OpenedObject::RecordStream(..)"),
        }
    }
}

/// Metadata describing an object discovered by a [`DataSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredObject {
    /// Canonical URI or path identifying the object (e.g. `file:///...` or `stdin://-`).
    pub uri: String,
    /// Logical data source identifier (e.g. `"fs"`, `"stdin"`).
    pub source_id: String,
    /// Optional base filename or entry name.
    pub file_name: Option<String>,
    /// Optional normalized lowercase extension without leading dot.
    pub extension: Option<String>,
    /// Optional MIME type hint from OS or upstream metadata.
    pub mime_hint: Option<String>,
    /// Total byte length (`0` when unknown, such as `stdin://-`).
    pub total_bytes: u64,
    /// Optional snapshot fingerprint captured at discovery time.
    pub source_fingerprint: Option<SourceFingerprint>,
    /// Internal opaque key passed back to [`DataSource::open`].
    pub opaque_key: String,
}

impl DiscoveredObject {
    /// Builds a [`ProbeInfo`] borrowing metadata from this object alongside `head` and optional `tail` bytes.
    #[must_use]
    pub fn probe_info<'a>(&'a self, head: &'a [u8], tail: Option<&'a [u8]>) -> ProbeInfo<'a> {
        let mut info = ProbeInfo::new(head);
        if let Some(tail_bytes) = tail {
            info = info.with_tail(tail_bytes);
        }
        if let Some(name) = self.file_name.as_deref() {
            info = info.with_file_name(name);
        }
        if let Some(ext) = self.extension.as_deref() {
            info = info.with_extension(ext);
        }
        if let Some(mime) = self.mime_hint.as_deref() {
            info = info.with_mime_hint(mime);
        }
        if self.total_bytes > 0 {
            info = info.with_total_len(self.total_bytes);
        }
        info
    }
}

/// Incremental discovery event emitted by [`DataSource::discover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    /// An object selected for scanning.
    Object(DiscoveredObject),
    /// An object or excluded subtree filtered out prior to scanning (`DiscoveryStats::skipped_pre_scan`).
    SkippedPreScan {
        /// Byte size attributed to the skipped item (`0` for directories or special files).
        bytes: u64,
        /// Canonical pre-scan skip reason.
        reason: SkipReason,
    },
    /// Non-fatal per-path discovery error (e.g. `PermissionDenied` on a directory).
    Error {
        /// Canonical URI or path of the failing item.
        uri: String,
        /// Logical data source identifier.
        source_id: String,
        /// Known byte size (`0` if unavailable).
        bytes: u64,
        /// Canonical [`ErrorKind`] classification.
        error_kind: ErrorKind,
        /// Human-readable error detail.
        message: String,
    },
}

/// Error returned by [`DataSource`] and [`RecordBatchReader`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataSourceError {
    /// OS permission or access control failure.
    PermissionDenied(String),
    /// General I/O or Windows sharing-violation failure.
    Io(String),
    /// Invalid configuration or malformed source structure.
    CorruptFormat(String),
    /// Stored resume cursor is no longer valid and must be reset.
    CursorInvalid(String),
    /// Cooperative cancellation was triggered.
    Cancelled,
}

impl DataSourceError {
    /// Maps this error to a canonical [`ErrorKind`], returning `None` for cancellation.
    #[must_use]
    pub const fn to_error_kind(&self) -> Option<ErrorKind> {
        match self {
            Self::PermissionDenied(_) => Some(ErrorKind::PermissionDenied),
            Self::Io(_) | Self::CursorInvalid(_) => Some(ErrorKind::Io),
            Self::CorruptFormat(_) => Some(ErrorKind::CorruptFormat),
            Self::Cancelled => None,
        }
    }
}

impl fmt::Display for DataSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::Io(msg) => write!(f, "data source I/O error: {msg}"),
            Self::CorruptFormat(msg) => write!(f, "corrupt format/config: {msg}"),
            Self::CursorInvalid(msg) => write!(f, "cursor invalid: {msg}"),
            Self::Cancelled => f.write_str("data source operation cancelled"),
        }
    }
}

impl std::error::Error for DataSourceError {}

/// Classifies an [`io::Error`] into [`ErrorKind::PermissionDenied`] or [`ErrorKind::Io`],
/// treating Windows sharing violations (`ERROR_SHARING_VIOLATION = 32`, `ERROR_LOCK_VIOLATION = 33`)
/// as [`ErrorKind::Io`].
#[must_use]
pub fn classify_io_error_kind(err: &io::Error) -> ErrorKind {
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(32 | 33)) {
        return ErrorKind::Io;
    }
    if err.kind() == io::ErrorKind::PermissionDenied {
        return ErrorKind::PermissionDenied;
    }
    ErrorKind::Io
}

impl From<io::Error> for DataSourceError {
    fn from(err: io::Error) -> Self {
        match classify_io_error_kind(&err) {
            ErrorKind::PermissionDenied => Self::PermissionDenied(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

/// Extensible source of scannable objects (`FsDataSource`, `StdinDataSource`, M3 connectors).
pub trait DataSource: Send + Sync {
    /// Stable identifier of this source (e.g. `"fs"`, `"stdin"`).
    fn source_id(&self) -> &str;

    /// Enumerates objects incrementally, stopping on `cancel()` or when `emit` returns `false`.
    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError>;

    /// Opens a previously discovered object for reading.
    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError>;

    /// Opens a previously discovered object with optional resume cursor, read plan, and cancel hook.
    fn open_with_options(
        &self,
        object: &DiscoveredObject,
        _opts: &OpenObjectOptions,
    ) -> Result<OpenedObject, DataSourceError> {
        self.open(object)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyBatchReader;

    impl RecordBatchReader for DummyBatchReader {
        fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
            Ok(None)
        }
    }

    struct DummySource;

    impl DataSource for DummySource {
        #[allow(clippy::unnecessary_literal_bound)]
        fn source_id(&self) -> &str {
            "dummy"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            Ok(())
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RecordStream(Box::new(DummyBatchReader)))
        }
    }

    #[test]
    fn cursor_invalid_maps_to_io_and_displays_prefix() {
        let err = DataSourceError::CursorInvalid(String::from("expired token"));
        assert_eq!(err.to_error_kind(), Some(ErrorKind::Io));
        assert_eq!(err.to_string(), "cursor invalid: expired token");
    }

    #[test]
    fn open_object_options_default_and_debug() {
        let opts = OpenObjectOptions::default();
        assert!(opts.resume_cursor.is_none());
        assert!(matches!(opts.read_plan, ReadPlan::Full));
        assert!(opts.cancel.is_none());
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("OpenObjectOptions"));
        assert!(dbg.contains("has_cancel: false"));
    }

    #[test]
    fn default_open_with_options_and_checkpoint_cursor() {
        let src = DummySource;
        let obj = DiscoveredObject {
            uri: String::from("dummy://1"),
            source_id: String::from("dummy"),
            file_name: None,
            extension: None,
            mime_hint: None,
            total_bytes: 0,
            source_fingerprint: None,
            opaque_key: String::from("1"),
        };
        let opened = src
            .open_with_options(&obj, &OpenObjectOptions::default())
            .expect("default open_with_options delegates to open");
        let OpenedObject::RecordStream(reader) = opened else {
            panic!("expected RecordStream");
        };
        assert_eq!(reader.checkpoint_cursor(), None);
    }
}

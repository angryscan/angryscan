//! `PluginConnectorAdapter` and `RemoteObjectWriteBackend`: host adapters bridging v1.4
//! connector plugins (`NativeConnectorInstance` or mock [`ConnectorRuntimeBackend`]) into
//! `ads_flow::DataSource`, `ads_reveal::SourceLocatorProvider`, and write-back masking.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;

use ads_extract::{OwnedRecordField, RandomAccessSource};
use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenObjectOptions, OpenedObject,
    RecordBatchReader, SequentialReader,
};
use ads_plugin::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_CURSOR_RESUME,
    ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN, ADS_CONNECTOR_CAP_RANDOM_ACCESS,
    ADS_CONNECTOR_CAP_RECORD_STREAM, ADS_CONNECTOR_CAP_TEST_CONNECTION,
    ADS_CONNECTOR_CAP_WRITE_BACK, ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ,
    ADS_CONNECTOR_OPEN_RECORD_STREAM, ADS_ERR_ABI_VERSION, ADS_ERR_ALREADY_EXISTS,
    ADS_ERR_AUTH_FAILED, ADS_ERR_CANCELLED, ADS_ERR_CURSOR_INVALID, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_LOCKED, ADS_ERR_NOT_FOUND, ADS_ERR_PERMISSION_DENIED,
    ADS_ERR_PRECONDITION_FAILED, ADS_ERR_RESOURCE_LIMIT, ADS_ERR_UNSUPPORTED,
};
use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};
use ads_types::{Locator, LocatorSegment, ReadPlan};

// ---------------------------------------------------------------------------
// Typed Connector DTOs & Error
// ---------------------------------------------------------------------------

/// Static capabilities advertised by a v1.4 connector plugin (`ads_connector_capabilities_v1_4_t`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorCapabilities {
    /// Bitmask of `ADS_CONNECTOR_CAP_*` flags.
    pub cap_flags: u32,
    /// Maximum recommended concurrent open handles (`0` means unspecified).
    pub max_concurrent_opens: u32,
    /// Normalized lowercase URI schemes handled by this connector (e.g. `["s3", "s3a"]`).
    pub uri_schemes: Vec<String>,
}

impl ConnectorCapabilities {
    /// Returns `true` when `ADS_CONNECTOR_CAP_RECORD_STREAM` is advertised.
    #[must_use]
    pub const fn supports_record_stream(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_RECORD_STREAM) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_BYTE_READ` is advertised.
    #[must_use]
    pub const fn supports_byte_read(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_BYTE_READ) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_RANDOM_ACCESS` is advertised.
    #[must_use]
    pub const fn supports_random_access(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_RANDOM_ACCESS) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_WRITE_BACK` is advertised.
    #[must_use]
    pub const fn supports_write_back(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_WRITE_BACK) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_CURSOR_RESUME` is advertised.
    #[must_use]
    pub const fn supports_cursor_resume(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_CURSOR_RESUME) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_TEST_CONNECTION` is advertised.
    #[must_use]
    pub const fn supports_test_connection(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_TEST_CONNECTION) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN` is advertised.
    #[must_use]
    pub const fn supports_fast_scan_pushdown(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN) != 0
    }

    /// Returns `true` if `uri` has a scheme matching one of `self.uri_schemes` (ASCII case-insensitive).
    #[must_use]
    pub fn matches_uri_scheme(&self, uri: &str) -> bool {
        let Some((scheme, _)) = uri.split_once("://") else {
            return false;
        };
        self.uri_schemes
            .iter()
            .any(|s| s.eq_ignore_ascii_case(scheme))
    }
}

/// Discovery pushdown context passed to `discover_v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorDiscoverContext {
    /// Active read plan (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Maximum object size in bytes (`0` means unlimited).
    pub max_file_size_bytes: u64,
    /// Optional include glob patterns.
    pub include_globs: Vec<String>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Vec<String>,
}

impl Default for ConnectorDiscoverContext {
    fn default() -> Self {
        Self {
            read_plan: ReadPlan::Full,
            max_file_size_bytes: 0,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
        }
    }
}

/// Open mode for `open_object_v2` matching `ADS_CONNECTOR_OPEN_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ConnectorOpenMode {
    /// Forward-only sequential byte read (`ADS_CONNECTOR_OPEN_READ = 1`).
    #[default]
    Read = ADS_CONNECTOR_OPEN_READ,
    /// Structured record batch stream (`ADS_CONNECTOR_OPEN_RECORD_STREAM = 2`).
    RecordStream = ADS_CONNECTOR_OPEN_RECORD_STREAM,
    /// Thread-safe random-access byte read (`ADS_CONNECTOR_OPEN_RANDOM_ACCESS = 3`).
    RandomAccess = ADS_CONNECTOR_OPEN_RANDOM_ACCESS,
}

/// Options passed to [`ConnectorRuntimeBackend::open_object`].
pub struct ConnectorOpenOptions {
    /// Open mode (`Read`, `RecordStream`, `RandomAccess`).
    pub mode: ConnectorOpenMode,
    /// Active read plan (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Maximum rows to read under `FastScan` pushdown (`0` = unlimited).
    pub fast_scan_max_rows: u64,
    /// Maximum bytes to read under `FastScan` pushdown (`0` = unlimited).
    pub fast_scan_max_bytes: u64,
    /// Optional opaque resume cursor.
    pub resume_cursor: Option<String>,
    /// Optional cooperative cancellation predicate (pinned on heap for handle lifetime).
    pub cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl Default for ConnectorOpenOptions {
    fn default() -> Self {
        Self {
            mode: ConnectorOpenMode::Read,
            read_plan: ReadPlan::Full,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor: None,
            cancel: None,
        }
    }
}

impl fmt::Debug for ConnectorOpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorOpenOptions")
            .field("mode", &self.mode)
            .field("read_plan", &self.read_plan)
            .field("fast_scan_max_rows", &self.fast_scan_max_rows)
            .field("fast_scan_max_bytes", &self.fast_scan_max_bytes)
            .field("resume_cursor", &self.resume_cursor)
            .field("has_cancel", &self.cancel.is_some())
            .finish()
    }
}

/// Atomic object metadata captured from an open connector handle (`ads_connector_object_meta_v1_4_t`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorObjectMeta {
    /// Total byte length if known.
    pub total_len: Option<u64>,
    /// Modification timestamp in nanoseconds since Unix epoch if known.
    pub mtime_ns: Option<i64>,
    /// Whether `read_bytes_at` is supported on this handle.
    pub supports_random_access: bool,
    /// Optional `ETag` or inode identifier.
    pub etag_or_inode: Option<String>,
    /// Optional MIME content type.
    pub content_type: Option<String>,
}

/// Multi-row record batch and optional checkpoint cursor returned by `next_row_batch_v2`.
#[derive(Debug, Clone)]
pub struct ConnectorRecordBatch {
    /// Owned rows of structured record fields.
    pub rows: Vec<Vec<OwnedRecordField>>,
    /// Optional opaque resume cursor copied from the plugin.
    pub cursor: Option<String>,
}

/// Write-back request passed to `write_object` (`ads_connector_write_req_v1_4_t`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorWriteRequest {
    /// Target connector opaque key.
    pub opaque_key: String,
    /// Total byte size of the new masked payload.
    pub total_bytes: u64,
    /// Expected original `ETag` precondition.
    pub expected_etag: Option<String>,
    /// Expected original mtime in nanoseconds since Unix epoch.
    pub expected_mtime_ns: Option<i64>,
    /// Expected original object size in bytes.
    pub expected_size_bytes: Option<u64>,
    /// Optional SHA-256 digest of the new payload.
    pub content_sha256: Option<[u8; 32]>,
    /// Optional MIME content type.
    pub content_type: Option<String>,
    /// Whether to create a remote backup copy before overwriting.
    pub create_backup_copy: bool,
    /// Optional backup extension (e.g. `".bak"`).
    pub backup_ext: Option<String>,
}

/// Write-back result returned by `write_object` (`ads_connector_write_result_v1_4_t`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorWriteResult {
    /// Size of the newly written object in bytes.
    pub new_size_bytes: u64,
    /// Optional new `ETag` returned by the remote store.
    pub new_etag: Option<String>,
    /// `true` when `new_etag` exceeded the host buffer and was truncated.
    pub new_etag_truncated: bool,
    /// Optional new modification timestamp in nanoseconds since Unix epoch.
    pub new_mtime_ns: Option<i64>,
    /// Optional SHA-256 digest of the newly written object.
    pub new_sha256: Option<[u8; 32]>,
    /// Optional URI of the backup copy created prior to overwrite.
    pub backup_uri: Option<String>,
}

/// Typed connector operation error mapping C-ABI v1.4 status codes (`16..=23` and core codes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorOpError {
    /// `ADS_ERR_PRECONDITION_FAILED` (`16`) — remote ETag/mtime/size changed (TOCTOU conflict).
    PreconditionFailed(String),
    /// `ADS_ERR_PERMISSION_DENIED` (`17`) — access denied.
    PermissionDenied(String),
    /// `ADS_ERR_CANCELLED` (`18`) — cooperative cancellation triggered.
    Cancelled,
    /// `ADS_ERR_NOT_FOUND` (`19`) — target object or URI does not exist.
    NotFound(String),
    /// `ADS_ERR_AUTH_FAILED` (`20`) — credentials/authentication failure.
    AuthFailed(String),
    /// `ADS_ERR_LOCKED` (`21`) — remote object is locked or sharing violation.
    Locked(String),
    /// `ADS_ERR_ALREADY_EXISTS` (`22`) — target or backup already exists.
    AlreadyExists(String),
    /// `ADS_ERR_CURSOR_INVALID` (`23`) — resume cursor is invalid/expired.
    CursorInvalid(String),
    /// `ADS_ERR_UNSUPPORTED` (`15`) — operation not supported by this connector.
    Unsupported(String),
    /// `ADS_ERR_INVALID_ARGUMENT` (`1`) / `ADS_ERR_INVALID_STRUCT_SIZE` (`14`) / `ADS_ERR_ABI_VERSION` (`13`).
    InvalidArgument(String),
    /// `ADS_ERR_RESOURCE_LIMIT` (`12`) or buffer cap exceeded.
    ResourceLimit(String),
    /// Any other I/O or internal plugin error.
    Io(String),
}

impl ConnectorOpError {
    /// Maps a numeric `ads_status_t` code to [`ConnectorOpError`].
    #[must_use]
    pub fn from_status(status: i32, context: &str) -> Self {
        match status {
            ADS_ERR_PRECONDITION_FAILED => Self::PreconditionFailed(format!(
                "{context}: precondition failed (status {status})"
            )),
            ADS_ERR_PERMISSION_DENIED => {
                Self::PermissionDenied(format!("{context}: permission denied (status {status})"))
            }
            ADS_ERR_CANCELLED => Self::Cancelled,
            ADS_ERR_NOT_FOUND => Self::NotFound(format!("{context}: not found (status {status})")),
            ADS_ERR_AUTH_FAILED => Self::AuthFailed(format!(
                "{context}: authentication failed (status {status})"
            )),
            ADS_ERR_LOCKED => Self::Locked(format!("{context}: resource locked (status {status})")),
            ADS_ERR_ALREADY_EXISTS => {
                Self::AlreadyExists(format!("{context}: already exists (status {status})"))
            }
            ADS_ERR_CURSOR_INVALID => {
                Self::CursorInvalid(format!("{context}: cursor invalid (status {status})"))
            }
            ADS_ERR_UNSUPPORTED => {
                Self::Unsupported(format!("{context}: unsupported (status {status})"))
            }
            ADS_ERR_INVALID_ARGUMENT | ADS_ERR_INVALID_STRUCT_SIZE | ADS_ERR_ABI_VERSION => {
                Self::InvalidArgument(format!("{context}: invalid argument (status {status})"))
            }
            ADS_ERR_RESOURCE_LIMIT => {
                Self::ResourceLimit(format!("{context}: resource limit (status {status})"))
            }
            other => Self::Io(format!("{context}: plugin failed with status {other}")),
        }
    }

    /// Converts this connector error into [`DataSourceError`].
    #[must_use]
    pub fn into_data_source_error(self) -> DataSourceError {
        match self {
            Self::Cancelled => DataSourceError::Cancelled,
            Self::CursorInvalid(msg) => DataSourceError::CursorInvalid(msg),
            Self::PermissionDenied(msg) | Self::AuthFailed(msg) => {
                DataSourceError::PermissionDenied(msg)
            }
            Self::InvalidArgument(msg) | Self::Unsupported(msg) => {
                DataSourceError::CorruptFormat(msg)
            }
            Self::PreconditionFailed(msg)
            | Self::NotFound(msg)
            | Self::Locked(msg)
            | Self::AlreadyExists(msg)
            | Self::ResourceLimit(msg)
            | Self::Io(msg) => DataSourceError::Io(msg),
        }
    }

    /// Converts this connector error into [`io::Error`].
    #[must_use]
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Cancelled => io::Error::new(io::ErrorKind::Interrupted, "connector cancelled"),
            Self::PermissionDenied(msg) | Self::AuthFailed(msg) => {
                io::Error::new(io::ErrorKind::PermissionDenied, msg)
            }
            Self::NotFound(msg) => io::Error::new(io::ErrorKind::NotFound, msg),
            Self::AlreadyExists(msg) => io::Error::new(io::ErrorKind::AlreadyExists, msg),
            Self::Unsupported(msg) => io::Error::new(io::ErrorKind::Unsupported, msg),
            Self::InvalidArgument(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
            other => io::Error::other(other.to_string()),
        }
    }
}

impl fmt::Display for ConnectorOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreconditionFailed(msg) => write!(f, "precondition failed: {msg}"),
            Self::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            Self::Cancelled => f.write_str("connector operation cancelled"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            Self::Locked(msg) => write!(f, "resource locked: {msg}"),
            Self::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            Self::CursorInvalid(msg) => write!(f, "cursor invalid: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::ResourceLimit(msg) => write!(f, "resource limit: {msg}"),
            Self::Io(msg) => write!(f, "connector I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ConnectorOpError {}

// ---------------------------------------------------------------------------
// Abstract Connector Runtime Backend & Handle
// ---------------------------------------------------------------------------

/// Open object handle returned by [`ConnectorRuntimeBackend::open_object`].
pub trait ConnectorRuntimeHandle: Send + Sync {
    /// Captures atomic object metadata from this open handle without a separate HEAD call.
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError>;

    /// Sequential byte read (`Ok(0)` at EOF).
    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError>;

    /// Thread-safe (`&self`) random-access byte read at `offset`.
    fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError>;

    /// Pulls the next multi-row batch of structured records and optional resume cursor.
    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError>;
}

/// Abstract connector runtime backend implemented by [`crate::NativeConnectorInstance`]
/// (and mock backends in unit/integration tests or `WorkspaceOpenOptions::connector_factories`).
pub trait ConnectorRuntimeBackend: Send + Sync {
    /// Returns static connector capabilities and supported URI schemes.
    fn capabilities(&self) -> &ConnectorCapabilities;

    /// Returns `true` if `fetch_locator_slice` is implemented by this backend.
    fn supports_fetch_locator_slice(&self) -> bool {
        false
    }

    /// Tests connectivity to the external source.
    fn test_connection(
        &self,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError>;

    /// Enumerates scannable objects incrementally (`discover_v2`).
    fn discover(
        &self,
        ctx: &ConnectorDiscoverContext,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError>;

    /// Opens an object by `opaque_key` (`open_object_v2`).
    fn open_object(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError>;

    /// Fetches a raw byte/UTF-8 slice for a locator (`fetch_locator_slice`), returning `Ok(None)`
    /// if the connector does not implement locator slicing.
    fn fetch_locator_slice(
        &self,
        uri: &str,
        segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError>;

    /// Atomically writes masked bytes back to the external source (`write_object`).
    fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError>;

    /// Resolves a canonical URI back to this connector's `opaque_key` (`resolve_uri_to_key`).
    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError>;
}

/// Typed write-back interface for remote connector masking (`MaskService`).
pub trait RemoteObjectWriteBackend: Send + Sync {
    /// Returns `true` when this backend handles `uri` and advertises `WRITE_BACK`.
    fn supports_write_uri(&self, uri: &str) -> bool;

    /// Resolves a canonical URI back to this connector's `opaque_key`.
    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError>;

    /// Atomically opens `opaque_key` in `READ` mode, captures `get_object_meta` from the same
    /// handle, and returns `(meta, sequential_reader)` to avoid TOCTOU drift between HEAD and GET.
    fn open_for_meta_and_read(
        &self,
        opaque_key: &str,
        cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<(ConnectorObjectMeta, Box<dyn SequentialReader>), ConnectorOpError>;

    /// Atomically writes masked bytes back to the external source with TOCTOU preconditions.
    fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError>;
}

// ---------------------------------------------------------------------------
// PluginConnectorAdapter
// ---------------------------------------------------------------------------

/// Host adapter bridging a v1.4 connector backend into [`DataSource`], [`SourceLocatorProvider`],
/// and [`RemoteObjectWriteBackend`].
pub struct PluginConnectorAdapter {
    source_id: String,
    discover_ctx: ConnectorDiscoverContext,
    backend: Arc<dyn ConnectorRuntimeBackend>,
}

impl fmt::Debug for PluginConnectorAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginConnectorAdapter")
            .field("source_id", &self.source_id)
            .field("capabilities", self.backend.capabilities())
            .finish_non_exhaustive()
    }
}

impl PluginConnectorAdapter {
    /// Creates a [`PluginConnectorAdapter`] wrapping `backend`.
    #[must_use]
    pub fn new(source_id: impl Into<String>, backend: Arc<dyn ConnectorRuntimeBackend>) -> Self {
        Self {
            source_id: source_id.into(),
            discover_ctx: ConnectorDiscoverContext::default(),
            backend,
        }
    }

    /// Configures discovery pushdown context (`ReadPlan`, `max_file_size_bytes`, globs).
    #[must_use]
    pub fn with_discover_context(mut self, discover_ctx: ConnectorDiscoverContext) -> Self {
        self.discover_ctx = discover_ctx;
        self
    }

    /// Returns static connector capabilities advertised by the backend.
    #[must_use]
    pub fn capabilities(&self) -> &ConnectorCapabilities {
        self.backend.capabilities()
    }

    /// Tests connectivity to the external source.
    pub fn test_connection(
        &self,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError> {
        self.backend.test_connection(cancel)
    }

    /// Resolves a canonical URI back to this connector's `opaque_key`.
    pub fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        self.backend.resolve_uri_to_key(uri)
    }

    /// Atomically opens `opaque_key` in `READ` mode and captures `get_object_meta` from the same
    /// handle before returning `(meta, sequential_reader)`.
    pub fn open_for_meta_and_read(
        &self,
        opaque_key: &str,
        cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<(ConnectorObjectMeta, Box<dyn SequentialReader>), ConnectorOpError> {
        if !self.backend.capabilities().supports_byte_read() {
            return Err(ConnectorOpError::Unsupported(String::from(
                "connector does not advertise BYTE_READ capability",
            )));
        }
        let opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::Read,
            read_plan: ReadPlan::Full,
            fast_scan_max_rows: 0,
            fast_scan_max_bytes: 0,
            resume_cursor: None,
            cancel,
        };
        let mut handle = self.backend.open_object(opaque_key, &opts)?;
        let meta = handle.get_object_meta()?;
        let known_len = meta.total_len;
        Ok((
            meta,
            Box::new(ConnectorSequentialReader { handle, known_len }),
        ))
    }

    /// Writes masked bytes back to the external source with TOCTOU preconditions.
    pub fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        self.backend.write_object(req, reader, cancel)
    }
}

impl RemoteObjectWriteBackend for PluginConnectorAdapter {
    fn supports_write_uri(&self, uri: &str) -> bool {
        let caps = self.backend.capabilities();
        caps.supports_write_back() && caps.matches_uri_scheme(uri)
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        Self::resolve_uri_to_key(self, uri)
    }

    fn open_for_meta_and_read(
        &self,
        opaque_key: &str,
        cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Result<(ConnectorObjectMeta, Box<dyn SequentialReader>), ConnectorOpError> {
        Self::open_for_meta_and_read(self, opaque_key, cancel)
    }

    fn write_object(
        &self,
        req: &ConnectorWriteRequest,
        reader: &mut (dyn Read + Send),
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        Self::write_object(self, req, reader, cancel)
    }
}

impl DataSource for PluginConnectorAdapter {
    fn source_id(&self) -> &str {
        &self.source_id
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let mut wrapped_emit = |mut event: DiscoveryEvent| {
            match &mut event {
                DiscoveryEvent::Error { source_id, .. } if source_id.is_empty() => {
                    source_id.clone_from(&self.source_id);
                }
                DiscoveryEvent::Object(obj) if obj.source_id.is_empty() => {
                    obj.source_id.clone_from(&self.source_id);
                }
                _ => {}
            }
            emit(event)
        };
        self.backend
            .discover(&self.discover_ctx, cancel, &mut wrapped_emit)
            .map_err(ConnectorOpError::into_data_source_error)
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        self.open_with_options(object, &OpenObjectOptions::default())
    }

    fn open_with_options(
        &self,
        object: &DiscoveredObject,
        opts: &OpenObjectOptions,
    ) -> Result<OpenedObject, DataSourceError> {
        let caps = self.backend.capabilities();
        let fast_scan_max_bytes = match opts.read_plan {
            ReadPlan::Full => 0,
            ReadPlan::FastScan {
                num_windows,
                window_size,
                ..
            } => u64::try_from(num_windows)
                .unwrap_or(u64::MAX)
                .saturating_mul(window_size),
        };
        if caps.supports_record_stream() {
            let open_opts = ConnectorOpenOptions {
                mode: ConnectorOpenMode::RecordStream,
                read_plan: opts.read_plan,
                fast_scan_max_rows: 0,
                fast_scan_max_bytes,
                resume_cursor: opts.resume_cursor.clone(),
                cancel: opts.cancel.clone(),
            };
            let handle = self
                .backend
                .open_object(&object.opaque_key, &open_opts)
                .map_err(ConnectorOpError::into_data_source_error)?;
            return Ok(OpenedObject::RecordStream(Box::new(
                ConnectorRecordBatchReader {
                    handle,
                    last_cursor: None,
                    pending_cursor: None,
                    buffered_rows: VecDeque::new(),
                },
            )));
        }

        if caps.supports_random_access() {
            let open_opts = ConnectorOpenOptions {
                mode: ConnectorOpenMode::RandomAccess,
                read_plan: opts.read_plan,
                fast_scan_max_rows: 0,
                fast_scan_max_bytes,
                resume_cursor: None,
                cancel: opts.cancel.clone(),
            };
            match self.backend.open_object(&object.opaque_key, &open_opts) {
                Ok(mut handle) => {
                    let meta = handle
                        .get_object_meta()
                        .map_err(ConnectorOpError::into_data_source_error)?;
                    if meta.supports_random_access
                        && let Some(total_len) = meta.total_len
                    {
                        return Ok(OpenedObject::RandomAccess(Arc::new(
                            ConnectorRandomAccessSource { handle, total_len },
                        )));
                    }
                    drop(handle);
                    // Fall through to sequential BYTE_READ if supported.
                }
                Err(ConnectorOpError::Unsupported(_)) if caps.supports_byte_read() => {
                    // Fall through to sequential BYTE_READ when RandomAccess is unsupported.
                }
                Err(err) => return Err(err.into_data_source_error()),
            }
        }

        if caps.supports_byte_read() {
            let open_opts = ConnectorOpenOptions {
                mode: ConnectorOpenMode::Read,
                read_plan: opts.read_plan,
                fast_scan_max_rows: 0,
                fast_scan_max_bytes,
                resume_cursor: None,
                cancel: opts.cancel.clone(),
            };
            let mut handle = self
                .backend
                .open_object(&object.opaque_key, &open_opts)
                .map_err(ConnectorOpError::into_data_source_error)?;
            let meta = handle
                .get_object_meta()
                .map_err(ConnectorOpError::into_data_source_error)?;
            return Ok(OpenedObject::Sequential(Box::new(
                ConnectorSequentialReader {
                    handle,
                    known_len: meta.total_len,
                },
            )));
        }

        Err(DataSourceError::CorruptFormat(format!(
            "connector '{}' advertises no readable capability",
            self.source_id
        )))
    }
}

const MAX_CONNECTOR_SLICE_CONTEXT_BYTES: usize = 65_536 * 4 + 16;
const MAX_CONNECTOR_SLICE_SPAN_BYTES: u64 = 1024 * 1024;

fn extract_flat_file_range(locator: &Locator) -> Option<(u64, u64)> {
    match locator.segments.as_slice() {
        [LocatorSegment::FileByteRange { start, end }] => Some((*start, *end)),
        _ => None,
    }
}

fn contains_db_segment(locator: &Locator) -> bool {
    locator.segments.iter().any(|seg| {
        matches!(
            seg,
            LocatorSegment::DbRecord { .. } | LocatorSegment::DbCell { .. }
        )
    })
}

fn read_exact_at_loop(
    handle: &dyn ConnectorRuntimeHandle,
    offset: u64,
    len: usize,
) -> Result<Option<Vec<u8>>, SourceProviderError> {
    let mut buf = vec![0u8; len];
    let mut total = 0usize;
    while total < len {
        let Some(cur_offset) = offset.checked_add(total as u64) else {
            return Err(SourceProviderError::Io(String::from(
                "read_bytes_at offset overflow",
            )));
        };
        let remaining = len - total;
        let n = match handle.read_bytes_at(cur_offset, &mut buf[total..]) {
            Ok(0) => break,
            Ok(n) if n > remaining => {
                return Err(SourceProviderError::Io(format!(
                    "read_bytes_at returned {n} > remaining {remaining}"
                )));
            }
            Ok(n) => n,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        total += n;
    }
    buf.truncate(total);
    Ok(Some(buf))
}

impl PluginConnectorAdapter {
    fn read_file_byte_range_via_random_access(
        &self,
        uri: &str,
        raw_start: u64,
        raw_end: u64,
        context_bytes: usize,
    ) -> Result<SourceSlice, SourceProviderError> {
        let key = match self.backend.resolve_uri_to_key(uri) {
            Ok(k) => k,
            Err(ConnectorOpError::Unsupported(_)) => {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        let opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::RandomAccess,
            ..ConnectorOpenOptions::default()
        };
        let mut handle = match self.backend.open_object(&key, &opts) {
            Ok(h) => h,
            Err(ConnectorOpError::Unsupported(_)) => {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        let meta = match handle.get_object_meta() {
            Ok(m) => m,
            Err(ConnectorOpError::Unsupported(_)) => {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        if !meta.supports_random_access {
            return Err(SourceProviderError::UnsupportedLocator);
        }

        if raw_start > raw_end
            || (raw_end - raw_start) > MAX_CONNECTOR_SLICE_SPAN_BYTES
            || meta.total_len.is_some_and(|total| raw_start > total)
        {
            let slice = SourceSlice::from_bytes(Vec::new());
            return Ok(match meta.total_len {
                Some(total_len) => slice.with_total_len(total_len),
                None => slice,
            });
        }

        let bounded_ctx = context_bytes.min(MAX_CONNECTOR_SLICE_CONTEXT_BYTES);
        let pad = u64::try_from(bounded_ctx).unwrap_or(MAX_CONNECTOR_SLICE_CONTEXT_BYTES as u64);
        let (win_start, win_end) = match meta.total_len {
            Some(total_len) => (
                raw_start.saturating_sub(pad).min(total_len),
                raw_end.saturating_add(pad).min(total_len),
            ),
            None => (raw_start.saturating_sub(pad), raw_end.saturating_add(pad)),
        };
        let read_len = usize::try_from(win_end.saturating_sub(win_start)).unwrap_or(0);
        let Some(bytes) = read_exact_at_loop(handle.as_ref(), win_start, read_len)? else {
            return Err(SourceProviderError::UnsupportedLocator);
        };
        let slice = SourceSlice::from_bytes(bytes).with_base_offset(win_start);
        Ok(match meta.total_len {
            Some(total_len) => slice.with_total_len(total_len),
            None => slice,
        })
    }
}

impl SourceLocatorProvider for PluginConnectorAdapter {
    fn provider_name(&self) -> &str {
        &self.source_id
    }

    fn supports(&self, uri: &str, locator: &Locator) -> bool {
        let caps = self.backend.capabilities();
        if !caps.matches_uri_scheme(uri) {
            return false;
        }
        if contains_db_segment(locator) {
            return caps.supports_record_stream() && self.backend.supports_fetch_locator_slice();
        }
        if extract_flat_file_range(locator).is_some() {
            return caps.supports_random_access() || self.backend.supports_fetch_locator_slice();
        }
        self.backend.supports_fetch_locator_slice()
    }

    fn read_locator_slice(
        &self,
        uri: &str,
        locator: &Locator,
        context_bytes: usize,
    ) -> Result<SourceSlice, SourceProviderError> {
        let caps = self.backend.capabilities();
        if !caps.matches_uri_scheme(uri) {
            return Err(SourceProviderError::UnsupportedLocator);
        }
        if contains_db_segment(locator) && !caps.supports_record_stream() {
            return Err(SourceProviderError::UnsupportedLocator);
        }
        if let Some((start, end)) = extract_flat_file_range(locator)
            && caps.supports_random_access()
        {
            match self.read_file_byte_range_via_random_access(uri, start, end, context_bytes) {
                Ok(slice) => return Ok(slice),
                Err(SourceProviderError::UnsupportedLocator) => {}
                Err(err) => return Err(err),
            }
        }
        if self.backend.supports_fetch_locator_slice() {
            let segments_json = serde_json::to_vec(&locator.segments)
                .map_err(|e| SourceProviderError::Io(e.to_string()))?;
            match self.backend.fetch_locator_slice(uri, &segments_json) {
                Ok(Some(bytes)) => return Ok(SourceSlice::from_bytes(bytes)),
                Ok(None) | Err(ConnectorOpError::Unsupported(_)) => {}
                Err(err) => return Err(SourceProviderError::Io(err.to_string())),
            }
        }
        Err(SourceProviderError::UnsupportedLocator)
    }

    fn read_at(
        &self,
        uri: &str,
        offset: u64,
        len: usize,
    ) -> Result<Option<Vec<u8>>, SourceProviderError> {
        let caps = self.backend.capabilities();
        if !caps.matches_uri_scheme(uri) || !caps.supports_random_access() {
            return Ok(None);
        }
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let key = match self.backend.resolve_uri_to_key(uri) {
            Ok(k) => k,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        let opts = ConnectorOpenOptions {
            mode: ConnectorOpenMode::RandomAccess,
            ..ConnectorOpenOptions::default()
        };
        let handle = match self.backend.open_object(&key, &opts) {
            Ok(h) => h,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        read_exact_at_loop(handle.as_ref(), offset, len)
    }

    fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
        let caps = self.backend.capabilities();
        if !caps.matches_uri_scheme(uri) {
            return Ok(None);
        }
        let mode = if caps.supports_random_access() {
            ConnectorOpenMode::RandomAccess
        } else if caps.supports_byte_read() {
            ConnectorOpenMode::Read
        } else {
            return Ok(None);
        };
        let key = match self.backend.resolve_uri_to_key(uri) {
            Ok(k) => k,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        let opts = ConnectorOpenOptions {
            mode,
            ..ConnectorOpenOptions::default()
        };
        let mut handle = match self.backend.open_object(&key, &opts) {
            Ok(h) => h,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        let meta = match handle.get_object_meta() {
            Ok(m) => m,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        Ok(meta.total_len)
    }

    fn open_sequential(
        &self,
        uri: &str,
    ) -> Result<Option<Box<dyn Read + Send>>, SourceProviderError> {
        let caps = self.backend.capabilities();
        if !caps.matches_uri_scheme(uri) || !caps.supports_byte_read() {
            return Ok(None);
        }
        let key = match self.backend.resolve_uri_to_key(uri) {
            Ok(k) => k,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        let (_, reader) = match self.open_for_meta_and_read(&key, None) {
            Ok(pair) => pair,
            Err(ConnectorOpError::Unsupported(_)) => return Ok(None),
            Err(err) => return Err(SourceProviderError::Io(err.to_string())),
        };
        Ok(Some(Box::new(reader)))
    }
}

// ---------------------------------------------------------------------------
// Stream reader wrappers
// ---------------------------------------------------------------------------

struct ConnectorRecordBatchReader {
    handle: Box<dyn ConnectorRuntimeHandle>,
    last_cursor: Option<String>,
    pending_cursor: Option<String>,
    buffered_rows: VecDeque<Vec<OwnedRecordField>>,
}

impl RecordBatchReader for ConnectorRecordBatchReader {
    fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
        loop {
            if let Some(row) = self.buffered_rows.pop_front() {
                if self.buffered_rows.is_empty()
                    && let Some(cursor) = self.pending_cursor.take()
                {
                    self.last_cursor = Some(cursor);
                }
                return Ok(Some(row));
            }
            let Some(batch) = self
                .handle
                .next_row_batch()
                .map_err(ConnectorOpError::into_data_source_error)?
            else {
                return Ok(None);
            };
            if batch.rows.is_empty() {
                if let Some(cursor) = batch.cursor {
                    self.last_cursor = Some(cursor);
                }
                continue;
            }
            self.buffered_rows.extend(batch.rows);
            self.pending_cursor = batch.cursor;
        }
    }

    fn next_row_batch(&mut self) -> Result<Option<Vec<Vec<OwnedRecordField>>>, DataSourceError> {
        if !self.buffered_rows.is_empty() {
            if let Some(cursor) = self.pending_cursor.take() {
                self.last_cursor = Some(cursor);
            }
            return Ok(Some(self.buffered_rows.drain(..).collect()));
        }
        let Some(batch) = self
            .handle
            .next_row_batch()
            .map_err(ConnectorOpError::into_data_source_error)?
        else {
            return Ok(None);
        };
        if let Some(cursor) = batch.cursor {
            self.last_cursor = Some(cursor);
        }
        Ok(Some(batch.rows))
    }

    fn checkpoint_cursor(&self) -> Option<String> {
        self.last_cursor.clone()
    }
}

struct ConnectorRandomAccessSource {
    handle: Box<dyn ConnectorRuntimeHandle>,
    total_len: u64,
}

impl RandomAccessSource for ConnectorRandomAccessSource {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.handle
            .read_bytes_at(offset, buf)
            .map_err(ConnectorOpError::into_io_error)
    }
}

struct ConnectorSequentialReader {
    handle: Box<dyn ConnectorRuntimeHandle>,
    known_len: Option<u64>,
}

impl Read for ConnectorSequentialReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.handle
            .read_bytes(buf)
            .map_err(ConnectorOpError::into_io_error)
    }
}

impl SequentialReader for ConnectorSequentialReader {
    fn known_len(&self) -> Option<u64> {
        self.known_len
    }
}

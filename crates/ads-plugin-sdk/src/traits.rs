//! Safe Rust plugin traits and data-transfer types for all 6 `ADS_ABI_V1` (v1.1) roles.

use std::ffi::CStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;

use ads_plugin::native_abi::{
    ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ, ADS_CONNECTOR_OPEN_RECORD_STREAM,
    ADS_PROBE_MATCH_CONTAINER_SPECIALIZED, ADS_PROBE_MATCH_EXTENSION_ONLY, ADS_PROBE_MATCH_MAGIC,
    ADS_PROBE_MATCH_NONE,
};
use ads_types::Severity;
use ads_validate::Verdict;

use crate::error::{SdkError, SdkResult};
use crate::host::HostContext;

/// Common lifecycle trait implemented by all native `ADS_ABI_V1` plugins.
///
/// Teardown (`shutdown` in `ads_plugin_descriptor_v1_t`) is automatically mapped to Rust [`Drop`]
/// when the plugin instance is destroyed by the host.
pub trait NativePlugin: Send + Sync + Sized + 'static {
    /// Initializes a new plugin instance from host callbacks and JSON configuration bytes.
    fn init(host: &HostContext<'_>, cfg_json: &[u8]) -> SdkResult<Self>;
}

// ---------------------------------------------------------------------------
// 1. Validator
// ---------------------------------------------------------------------------

/// Custom candidate validator plugin (`ADS_PLUGIN_KIND_VALIDATOR`).
pub trait ValidatorPlugin: NativePlugin {
    /// Validates a batch of candidate byte slices for `detector_key`, writing one [`Verdict`]
    /// per element into `out_verdicts` (`out_verdicts.len() == items.len()`).
    fn validate_batch(
        &self,
        detector_key: &str,
        items: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) -> SdkResult<()>;
}

// ---------------------------------------------------------------------------
// 2. Analyzer
// ---------------------------------------------------------------------------

/// Input text or field chunk passed to [`AnalyzerPlugin::analyze_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInput<'a> {
    /// Monotonic chunk identifier echoed in emitted [`SpanFinding`] records.
    pub chunk_id: u64,
    /// Borrowed chunk bytes.
    pub data: &'a [u8],
    /// Optional structured record field/column name.
    pub field_name: Option<&'a str>,
}

/// Finding span emitted by [`AnalyzerPlugin::analyze_batch`].
#[derive(Debug, Clone, PartialEq)]
pub struct SpanFinding {
    /// Chunk identifier matching the input [`ChunkInput`].
    pub chunk_id: u64,
    /// Canonical detector key (must match an active detector in the detection plan).
    pub detector_key: String,
    /// Inclusive UTF-8 byte start offset within the chunk.
    pub start: u32,
    /// Exclusive UTF-8 byte end offset within the chunk.
    pub end: u32,
    /// Confidence score in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Optional external log-likelihood ratio contribution (`ads_span_finding_v1_t.external_llr`).
    pub external_llr: Option<f64>,
}

/// Batched span/chunk analyzer plugin (`ADS_PLUGIN_KIND_ANALYZER`).
pub trait AnalyzerPlugin: NativePlugin {
    /// Analyzes a batch of chunks and returns detected span findings.
    fn analyze_batch(&self, chunks: &[ChunkInput<'_>]) -> SdkResult<Vec<SpanFinding>>;
}

// ---------------------------------------------------------------------------
// 3. Engine
// ---------------------------------------------------------------------------

/// Single match span emitted by [`EnginePlugin::scan_window`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineMatch {
    /// Zero-based index of the matched rule in the compiled rule array.
    pub rule_index: u32,
    /// Inclusive byte start offset within the scanned window.
    pub start: usize,
    /// Exclusive byte end offset within the scanned window.
    pub end: usize,
}

/// Native linear scan engine plugin (`ADS_PLUGIN_KIND_ENGINE`).
pub trait EnginePlugin: NativePlugin {
    /// Compiled immutable rule program shared across worker threads.
    type Program: Send + Sync + 'static;
    /// Per-thread mutable scratch state bound to a [`Self::Program`].
    type Scratch: Send + 'static;

    /// Compiles JSON-encoded rules into an immutable [`Self::Program`].
    fn compile_rules(&self, host: &HostContext<'_>, rules_json: &[u8]) -> SdkResult<Self::Program>;

    /// Allocates per-thread scratch state for `program`.
    fn new_scratch(&self, program: &Self::Program) -> SdkResult<Self::Scratch>;

    /// Scans `data` using `program` and `scratch`, appending matches to `out_matches`.
    ///
    /// If the host's C output buffer is smaller than `out_matches.len()`, the FFI trampoline
    /// reports the required count and returns `ADS_ERR_BUFFER_TOO_SMALL`.
    fn scan_window(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        data: &[u8],
        out_matches: &mut Vec<EngineMatch>,
    ) -> SdkResult<()>;
}

// ---------------------------------------------------------------------------
// 4. Extractor
// ---------------------------------------------------------------------------

/// Format detection metadata supplied to [`ExtractorPlugin::probe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeInfo<'a> {
    /// Leading object bytes.
    pub head: &'a [u8],
    /// Optional trailing object bytes.
    pub tail: Option<&'a [u8]>,
    /// Optional filename.
    pub file_name: Option<&'a str>,
    /// Optional lowercase extension without leading dot.
    pub extension: Option<&'a str>,
    /// Optional MIME hint.
    pub mime_hint: Option<&'a str>,
    /// Optional known total byte length.
    pub total_len: Option<u64>,
}

/// Strength of format probe match aligned with `ADS_PROBE_MATCH_*` in `spec/c/ads_plugin.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum ProbeMatch {
    /// Format did not match (`ADS_PROBE_MATCH_NONE = 0`).
    #[default]
    None = ADS_PROBE_MATCH_NONE,
    /// Matched solely via filename extension or MIME hint (`ADS_PROBE_MATCH_EXTENSION_ONLY = 1`).
    ExtensionOnly = ADS_PROBE_MATCH_EXTENSION_ONLY,
    /// Matched via magic bytes (`ADS_PROBE_MATCH_MAGIC = 2`).
    Magic = ADS_PROBE_MATCH_MAGIC,
    /// Specialized container match (`ADS_PROBE_MATCH_CONTAINER_SPECIALIZED = 3`).
    ContainerSpecialized = ADS_PROBE_MATCH_CONTAINER_SPECIALIZED,
}

impl ProbeMatch {
    /// Returns the numeric `ADS_PROBE_MATCH_*` value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Probe score returned by [`ExtractorPlugin::probe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractorTierScore {
    /// Whether this extractor supports the probed object.
    pub supported: bool,
    /// Strength of the match.
    pub probe_match: ProbeMatch,
    /// Confidence in `0..=100`.
    pub confidence: u8,
    /// Extractor tier rank (default `150` for `PluginNative`).
    pub tier: u8,
    /// Tie-breaker priority within the same `(probe_match, tier)` (smaller runs first).
    pub priority: u16,
}

impl ExtractorTierScore {
    /// Default native plugin extractor tier (`ExtractorTier::PluginNative = 150`).
    pub const PLUGIN_NATIVE_TIER: u8 = 150;

    /// Returns a score indicating that the format is not supported.
    #[must_use]
    pub const fn unsupported() -> Self {
        Self {
            supported: false,
            probe_match: ProbeMatch::None,
            confidence: 0,
            tier: Self::PLUGIN_NATIVE_TIER,
            priority: 100,
        }
    }

    /// Returns a supported score with `PluginNative` tier (`150`) and default priority (`100`).
    #[must_use]
    pub const fn supported(probe_match: ProbeMatch, confidence: u8) -> Self {
        Self {
            supported: true,
            probe_match,
            confidence,
            tier: Self::PLUGIN_NATIVE_TIER,
            priority: 100,
        }
    }
}

/// Borrowed locator segment matching `ads_locator_segment_v1_t` (`ADS_LOCATOR_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocatorSegment<'a> {
    /// Byte interval `[start, end)` (`ADS_LOCATOR_FILE_BYTE_RANGE = 1`).
    FileByteRange { start: u64, end: u64 },
    /// Archive container entry path (`ADS_LOCATOR_ARCHIVE_ENTRY = 2`).
    ArchiveEntry { path: &'a str },
    /// 1-based page index inside a paginated document (`ADS_LOCATOR_DOCUMENT_PAGE = 3`).
    DocumentPage { page: u32 },
    /// Spreadsheet worksheet cell (`ADS_LOCATOR_SPREADSHEET_CELL = 4`).
    SpreadsheetCell { sheet: &'a str, row: u32, col: u32 },
    /// Database cell identified by table, primary-key hash, and column (`ADS_LOCATOR_DB_CELL = 5`).
    DbCell {
        table: &'a str,
        pk_hash: [u8; 16],
        column: &'a str,
    },
    /// `JSONPath` expression (`ADS_LOCATOR_JSON_PATH = 6`).
    JsonPath { path: &'a str },
    /// Structured database/NoSQL record cell (`ADS_LOCATOR_DB_RECORD = 7`).
    DbRecord {
        schema: Option<&'a str>,
        table: &'a str,
        row_locator: &'a str,
        column: &'a str,
        byte_range: Option<(u64, u64)>,
    },
}

impl<'a> From<&'a ads_types::LocatorSegment> for LocatorSegment<'a> {
    fn from(seg: &'a ads_types::LocatorSegment) -> Self {
        match seg {
            ads_types::LocatorSegment::FileByteRange { start, end } => Self::FileByteRange {
                start: *start,
                end: *end,
            },
            ads_types::LocatorSegment::ArchiveEntry { path } => Self::ArchiveEntry { path },
            ads_types::LocatorSegment::DocumentPage { page } => Self::DocumentPage { page: *page },
            ads_types::LocatorSegment::SpreadsheetCell { sheet, row, col } => {
                Self::SpreadsheetCell {
                    sheet,
                    row: *row,
                    col: *col,
                }
            }
            ads_types::LocatorSegment::DbCell {
                table,
                pk_hash,
                column,
            } => Self::DbCell {
                table,
                pk_hash: *pk_hash,
                column,
            },
            ads_types::LocatorSegment::JsonPath { path } => Self::JsonPath { path },
            ads_types::LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                byte_range,
            } => Self::DbRecord {
                schema: schema.as_deref(),
                table,
                row_locator,
                column,
                byte_range: *byte_range,
            },
        }
    }
}

/// Borrowed record field emitted via [`ExtractorSink::emit_record_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordField<'a> {
    /// Column or field name.
    pub name: &'a str,
    /// UTF-8 field text.
    pub value: &'a str,
    /// Relative locator segments for this field.
    pub locator_segments: &'a [LocatorSegment<'a>],
}

#[doc(hidden)]
pub trait ExtractorSourceOps {
    fn total_len(&self) -> Option<u64>;
    fn is_random_access(&self) -> bool;
    fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize>;
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> SdkResult<usize>;
}

/// Safe wrapper over `ads_extractor_source_v1_t` supporting sequential and random-access reads.
pub struct ExtractorSource<'a> {
    ops: &'a mut dyn ExtractorSourceOps,
}

impl fmt::Debug for ExtractorSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractorSource")
            .field("total_len", &self.total_len())
            .field("is_random_access", &self.is_random_access())
            .finish()
    }
}

impl<'a> ExtractorSource<'a> {
    #[doc(hidden)]
    pub fn new(ops: &'a mut dyn ExtractorSourceOps) -> Self {
        Self { ops }
    }

    /// Returns the total byte length if known by the host.
    #[must_use]
    pub fn total_len(&self) -> Option<u64> {
        self.ops.total_len()
    }

    /// Returns `true` when [`Self::read_at`] is supported.
    #[must_use]
    pub fn is_random_access(&self) -> bool {
        self.ops.is_random_access()
    }

    /// Reads up to `buf.len()` bytes sequentially. Returns `0` at EOF.
    pub fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        self.ops.read(buf)
    }

    /// Reads up to `buf.len()` bytes starting at `offset`. Returns `0` at EOF.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> SdkResult<usize> {
        self.ops.read_at(offset, buf)
    }
}

impl Read for ExtractorSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ops
            .read(buf)
            .map_err(|err| io::Error::other(err.to_string()))
    }
}

#[doc(hidden)]
pub trait ChildStreamOps {
    fn write(&mut self, data: &[u8]) -> SdkResult<()>;
    fn finish(&mut self) -> SdkResult<()>;
    fn abort(&mut self);
}

/// RAII child stream handle opened via [`ExtractorSink::open_child_stream`].
///
/// Automatically aborts the child stream on [`Drop`] if [`Self::finish`] was not called.
pub struct ChildStream<'a> {
    ops: Box<dyn ChildStreamOps + 'a>,
    completed: bool,
}

impl fmt::Debug for ChildStream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStream")
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl<'a> ChildStream<'a> {
    #[doc(hidden)]
    #[must_use]
    pub fn new(ops: Box<dyn ChildStreamOps + 'a>) -> Self {
        Self {
            ops,
            completed: false,
        }
    }

    /// Writes `data` into the child stream.
    pub fn write(&mut self, data: &[u8]) -> SdkResult<()> {
        self.ops.write(data)
    }

    /// Finalizes and commits the child stream for recursive scanning.
    pub fn finish(mut self) -> SdkResult<()> {
        self.completed = true;
        self.ops.finish()
    }

    /// Explicitly aborts and discards the child stream.
    pub fn abort(mut self) {
        self.completed = true;
        self.ops.abort();
    }
}

impl Write for ChildStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ops
            .write(buf)
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for ChildStream<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.ops.abort();
        }
    }
}

#[doc(hidden)]
pub trait ExtractorSinkOps {
    fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
    ) -> SdkResult<()>;
    fn push_locator(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()>;
    fn pop_locator(&mut self);
    fn open_child_stream<'b>(
        &'b mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
    ) -> SdkResult<ChildStream<'b>>;
    fn emit_record_batch(&mut self, fields: &[RecordField<'_>]) -> SdkResult<()>;
    fn escalate(&mut self, reason_code: u32, detail: &str) -> SdkResult<()>;
    fn is_cancelled(&self) -> bool;
}

/// Safe wrapper over `ads_extractor_sink_v1_t`.
pub struct ExtractorSink<'a> {
    ops: &'a mut dyn ExtractorSinkOps,
}

impl fmt::Debug for ExtractorSink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractorSink")
            .field("is_cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl<'a> ExtractorSink<'a> {
    #[doc(hidden)]
    pub fn new(ops: &'a mut dyn ExtractorSinkOps) -> Self {
        Self { ops }
    }

    /// Emits an extracted UTF-8 text chunk.
    pub fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
    ) -> SdkResult<()> {
        self.ops.emit_chunk(text, base_offset, encoding)
    }

    /// Pushes a locator segment onto the active locator stack.
    pub fn push_locator(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        self.ops.push_locator(segment)
    }

    /// Pops the top locator segment from the active locator stack.
    pub fn pop_locator(&mut self) {
        self.ops.pop_locator();
    }

    /// Opens a streaming child entry inside a container.
    pub fn open_child_stream(
        &mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
    ) -> SdkResult<ChildStream<'_>> {
        self.ops.open_child_stream(entry_path, known_len, locator)
    }

    /// Emits a structured record batch of named fields.
    pub fn emit_record_batch(&mut self, fields: &[RecordField<'_>]) -> SdkResult<()> {
        self.ops.emit_record_batch(fields)
    }

    /// Signals cooperative escalation to a higher-tier extractor.
    pub fn escalate(&mut self, reason_code: u32, detail: &str) -> SdkResult<()> {
        self.ops.escalate(reason_code, detail)
    }

    /// Returns `true` if extraction was cooperatively cancelled by the host.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.ops.is_cancelled()
    }
}

/// Streaming container/format extractor plugin (`ADS_PLUGIN_KIND_EXTRACTOR`).
pub trait ExtractorPlugin: NativePlugin {
    /// Probes format compatibility and returns a tier score.
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore>;

    /// Extracts UTF-8 chunks, structured record batches, or child streams from `source` into
    /// `sink`.
    fn extract_stream(
        &self,
        host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()>;
}

// ---------------------------------------------------------------------------
// 5. Connector
// ---------------------------------------------------------------------------

/// Object open mode passed to [`ConnectorPlugin::open_object`] (`ADS_CONNECTOR_OPEN_*` in
/// `spec/c/ads_plugin.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ConnectorOpenMode {
    /// Sequential raw byte read (`ADS_CONNECTOR_OPEN_READ = 1`).
    ///
    /// **ABI v1.1 status (`spec/c/ads_plugin.h`):** `ads_connector_ops_v1_t` in `ADS_ABI_V1` v1.1
    /// defines `next_row_batch` for structured record handles and does **not** yet expose a byte-stream
    /// `read(handle, ...)` method. Connectors that only implement structured record streams should
    /// return `SdkError::unsupported_dialect(...)` (or `SdkError::invalid_argument(...)`) when
    /// `open_object` is called with [`ConnectorOpenMode::Read`].
    Read = ADS_CONNECTOR_OPEN_READ,
    /// Structured multi-row record stream (`ADS_CONNECTOR_OPEN_RECORD_STREAM = 2`).
    ///
    /// Opened handles are drained via repeated calls to [`ConnectorPlugin::next_row_batch`] until
    /// `Ok(None)` is returned, then closed automatically via `close_object` (`Drop`).
    RecordStream = ADS_CONNECTOR_OPEN_RECORD_STREAM,
    /// Random-access byte read (`ADS_CONNECTOR_OPEN_RANDOM_ACCESS = 3`).
    ///
    /// **ABI v1.1 status (`spec/c/ads_plugin.h`):** `ads_connector_ops_v1_t` in `ADS_ABI_V1` v1.1
    /// does **not** yet expose a `read_at(handle, ...)` method on opened object handles; targeted
    /// byte/text retrieval for reveal and masking is instead served via
    /// [`ConnectorPlugin::fetch_locator_slice`]. Connectors that do not support handle-based
    /// random access should return `SdkError::unsupported_dialect(...)`.
    RandomAccess = ADS_CONNECTOR_OPEN_RANDOM_ACCESS,
}

impl ConnectorOpenMode {
    /// Converts a raw `ADS_CONNECTOR_OPEN_*` `u32` into [`ConnectorOpenMode`].
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            ADS_CONNECTOR_OPEN_READ => Some(Self::Read),
            ADS_CONNECTOR_OPEN_RECORD_STREAM => Some(Self::RecordStream),
            ADS_CONNECTOR_OPEN_RANDOM_ACCESS => Some(Self::RandomAccess),
            _ => None,
        }
    }
}

/// Discovered object metadata emitted via [`DiscoverCallbacks::emit_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredObject<'a> {
    /// Canonical URI (`s3://...`, `postgres://...`, etc.).
    pub uri: &'a str,
    /// Logical source ID.
    pub source_id: &'a str,
    /// Total byte length (`0` when unknown).
    pub total_bytes: u64,
    /// Modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Optional base object/file name.
    pub file_name: Option<&'a str>,
    /// Optional lowercase extension without leading dot.
    pub extension: Option<&'a str>,
    /// Optional MIME hint.
    pub mime_hint: Option<&'a str>,
    /// Opaque key passed back to [`ConnectorPlugin::open_object`].
    pub opaque_key: &'a str,
    /// Optional `ETag` or inode identifier.
    pub etag_or_inode: Option<&'a str>,
    /// Optional SHA-256 content digest.
    pub content_sha256: Option<[u8; 32]>,
}

#[doc(hidden)]
pub trait DiscoverCallbacksOps {
    fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()>;
    fn emit_skipped(&mut self, bytes: u64, skip_reason_code: u32) -> SdkResult<()>;
    fn emit_error(&mut self, uri: &str, error_kind_code: u32, message: &str) -> SdkResult<()>;
    fn is_cancelled(&self) -> bool;
}

/// Safe wrapper over `ads_discover_callbacks_v1_t`.
pub struct DiscoverCallbacks<'a> {
    ops: &'a mut dyn DiscoverCallbacksOps,
}

impl fmt::Debug for DiscoverCallbacks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoverCallbacks")
            .field("is_cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl<'a> DiscoverCallbacks<'a> {
    #[doc(hidden)]
    pub fn new(ops: &'a mut dyn DiscoverCallbacksOps) -> Self {
        Self { ops }
    }

    /// Emits a discovered object selected for scanning.
    pub fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
        self.ops.emit_object(obj)
    }

    /// Emits a pre-scan skipped item with its byte count and reason code.
    pub fn emit_skipped(&mut self, bytes: u64, skip_reason_code: u32) -> SdkResult<()> {
        self.ops.emit_skipped(bytes, skip_reason_code)
    }

    /// Emits a non-fatal discovery error for `uri`.
    pub fn emit_error(&mut self, uri: &str, error_kind_code: u32, message: &str) -> SdkResult<()> {
        self.ops.emit_error(uri, error_kind_code, message)
    }

    /// Returns `true` if discovery was cancelled by the host.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.ops.is_cancelled()
    }
}

/// Owned locator segment returned inside [`OwnedRecordField`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedLocatorSegment {
    /// Byte interval `[start, end)` (`ADS_LOCATOR_FILE_BYTE_RANGE = 1`).
    FileByteRange { start: u64, end: u64 },
    /// Archive container entry path (`ADS_LOCATOR_ARCHIVE_ENTRY = 2`).
    ArchiveEntry { path: String },
    /// 1-based page index (`ADS_LOCATOR_DOCUMENT_PAGE = 3`).
    DocumentPage { page: u32 },
    /// Spreadsheet worksheet cell (`ADS_LOCATOR_SPREADSHEET_CELL = 4`).
    SpreadsheetCell { sheet: String, row: u32, col: u32 },
    /// Database cell (`ADS_LOCATOR_DB_CELL = 5`).
    DbCell {
        table: String,
        pk_hash: [u8; 16],
        column: String,
    },
    /// `JSONPath` expression (`ADS_LOCATOR_JSON_PATH = 6`).
    JsonPath { path: String },
    /// Structured database/NoSQL record cell (`ADS_LOCATOR_DB_RECORD = 7`).
    DbRecord {
        schema: Option<String>,
        table: String,
        row_locator: String,
        column: String,
        byte_range: Option<(u64, u64)>,
    },
}

/// Owned record field returned by [`ConnectorPlugin::next_row_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRecordField {
    /// UTF-8 field/column name.
    pub name: String,
    /// UTF-8 field value text.
    pub value: String,
    /// Optional relative locator segments for this field.
    pub locator_segments: Vec<OwnedLocatorSegment>,
}

/// Single row of record fields returned by [`ConnectorPlugin::next_row_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRecordRow {
    /// Ordered fields belonging to this row.
    pub fields: Vec<OwnedRecordField>,
}

/// Host-owned mutable destination buffer passed to [`ConnectorPlugin::fetch_locator_slice`].
///
/// Mirrors `ads_mutable_slice_v1_t` (`spec/c/ads_plugin.h`): when the destination buffer is smaller
/// than the required slice length, [`Self::write_bytes`] records the required length and returns
/// `ADS_ERR_BUFFER_TOO_SMALL` so the host can resize and retry.
pub struct MutableSlice<'a> {
    buf: &'a mut [MaybeUninit<u8>],
    written: usize,
    required_len: Option<usize>,
}

impl fmt::Debug for MutableSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MutableSlice")
            .field("capacity", &self.buf.len())
            .field("written", &self.written)
            .field("required_len", &self.required_len)
            .finish()
    }
}

impl<'a> MutableSlice<'a> {
    #[doc(hidden)]
    pub fn new(buf: &'a mut [MaybeUninit<u8>]) -> Self {
        Self {
            buf,
            written: 0,
            required_len: None,
        }
    }

    /// Returns the total capacity of the host-provided destination buffer in bytes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Copies `data` into the destination buffer.
    ///
    /// If `data.len() > self.capacity()`, records `data.len()` as the required length and returns
    /// `ADS_ERR_BUFFER_TOO_SMALL`.
    pub fn write_bytes(&mut self, data: &[u8]) -> SdkResult<()> {
        if data.len() > self.buf.len() {
            self.written = 0;
            self.required_len = Some(data.len());
            return Err(SdkError::buffer_too_small(format!(
                "locator slice requires {} bytes, capacity is {}",
                data.len(),
                self.buf.len()
            )));
        }
        for (dst, &src) in self.buf[..data.len()].iter_mut().zip(data) {
            dst.write(src);
        }
        self.written = data.len();
        self.required_len = None;
        Ok(())
    }

    /// Appends `data` after previously written bytes in the destination buffer.
    ///
    /// If `written + data.len() > self.capacity()`, records the total required length and returns
    /// `ADS_ERR_BUFFER_TOO_SMALL` without advancing `written`.
    pub fn append_bytes(&mut self, data: &[u8]) -> SdkResult<()> {
        let Some(required) = self.written.checked_add(data.len()) else {
            self.written = 0;
            self.required_len = Some(usize::MAX);
            return Err(SdkError::buffer_too_small(format!(
                "locator slice length overflow, capacity is {}",
                self.buf.len()
            )));
        };
        if required > self.buf.len() {
            self.written = 0;
            self.required_len = Some(required);
            return Err(SdkError::buffer_too_small(format!(
                "locator slice requires {required} bytes, capacity is {}",
                self.buf.len()
            )));
        }
        for (dst, &src) in self.buf[self.written..required].iter_mut().zip(data) {
            dst.write(src);
        }
        self.written = required;
        self.required_len = None;
        Ok(())
    }

    /// Explicitly marks the required byte length when the buffer is too small, returning
    /// `ADS_ERR_BUFFER_TOO_SMALL`.
    #[must_use]
    pub fn report_required_len(&mut self, required_len: usize) -> SdkError {
        self.written = 0;
        self.required_len = Some(required_len);
        SdkError::buffer_too_small(format!(
            "locator slice requires {required_len} bytes, capacity is {}",
            self.buf.len()
        ))
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn output_len(&self) -> usize {
        match self.required_len {
            Some(req) => req,
            None => self.written,
        }
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn has_required_len(&self) -> bool {
        self.required_len.is_some()
    }
}

/// External data source connector plugin (`ADS_PLUGIN_KIND_CONNECTOR`).
///
/// # C-ABI Contract (`ads_connector_ops_v1_t` in `spec/c/ads_plugin.h`)
///
/// - `discover`: Enumerates objects/tables/collections and reports them via
///   [`DiscoverCallbacks`], returning when complete or cancelled.
/// - `open_object`: Opens an object previously emitted during `discover` by its `opaque_key` in
///   the requested [`ConnectorOpenMode`], returning an owned `Self::ObjectHandle`.
///   - [`ConnectorOpenMode::RecordStream`] (`ADS_CONNECTOR_OPEN_RECORD_STREAM`) is the primary
///     streaming mode supported by `ads_connector_ops_v1_t` v1.1 via [`Self::next_row_batch`].
///   - [`ConnectorOpenMode::Read`] (`ADS_CONNECTOR_OPEN_READ`) and
///     [`ConnectorOpenMode::RandomAccess`] (`ADS_CONNECTOR_OPEN_RANDOM_ACCESS`) are reserved in
///     `ads_plugin.h` for byte-oriented sources, as `ads_connector_ops_v1_t` v1.1 does not yet
///     expose `read`/`read_at` methods on opened handles. Structured connectors should reject them
///     with `SdkError::unsupported_dialect(...)`.
/// - `next_row_batch`: Pulls the next batch of structured rows from `handle`. Returning `Ok(None)`
///   (or an empty `Vec`) signals EOF (`*out_row_count = 0`). The SDK retains ownership of the
///   emitted row buffers inside the handle wrapper until the next `next_row_batch` call or
///   `close_object` (`Drop`).
/// - `close_object`: Invoked automatically when the host closes the handle by dropping
///   `Self::ObjectHandle`.
/// - `fetch_locator_slice`: Fetches raw bytes addressed by `(uri, segments_json)` into the
///   host-owned [`MutableSlice`], setting `out_buf.len` to the required size and returning
///   `ADS_ERR_BUFFER_TOO_SMALL` if `out_buf.capacity()` is insufficient.
pub trait ConnectorPlugin: NativePlugin {
    /// Per-object cursor/session handle created by [`Self::open_object`] and released on `Drop`.
    type ObjectHandle: Send + 'static;

    /// Discovers scannable objects/tables/collections in the configured external source.
    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()>;

    /// Opens an object by its `opaque_key` (from [`DiscoveredObject::opaque_key`]) in `mode`.
    fn open_object(
        &self,
        opaque_key: &str,
        mode: ConnectorOpenMode,
    ) -> SdkResult<Self::ObjectHandle>;

    /// Pulls the next batch of structured rows from `handle`, or `Ok(None)` at EOF.
    fn next_row_batch(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>>;

    /// Fetches raw bytes for a locator (`uri` + JSON-encoded `segments`) into `out_buf`.
    fn fetch_locator_slice(
        &self,
        uri: &str,
        segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()>;
}

// ---------------------------------------------------------------------------
// 6. Exporter
// ---------------------------------------------------------------------------

#[doc(hidden)]
pub trait ExportSinkOps {
    fn write(&mut self, bytes: &[u8]) -> SdkResult<()>;
    fn flush(&mut self) -> SdkResult<()>;
}

/// Safe wrapper over `ads_export_sink_v1_t`.
pub struct ExportSink<'a> {
    ops: &'a mut dyn ExportSinkOps,
}

impl fmt::Debug for ExportSink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportSink").finish_non_exhaustive()
    }
}

impl<'a> ExportSink<'a> {
    #[doc(hidden)]
    pub fn new(ops: &'a mut dyn ExportSinkOps) -> Self {
        Self { ops }
    }

    /// Writes encoded export bytes to the host output stream.
    pub fn write_all(&mut self, bytes: &[u8]) -> SdkResult<()> {
        self.ops.write(bytes)
    }

    /// Flushes buffered output on the host stream.
    pub fn flush(&mut self) -> SdkResult<()> {
        self.ops.flush()
    }
}

impl Write for ExportSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ops
            .write(buf)
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.ops
            .flush()
            .map_err(|err| io::Error::other(err.to_string()))
    }
}

/// Scanned object summary passed to [`ExporterPlugin::write_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportObject<'a> {
    /// Dense object ID.
    pub object_id: u64,
    /// Canonical source URI.
    pub source_uri: &'a str,
    /// Optional detected format.
    pub format: Option<&'a str>,
    /// Total object bytes scanned.
    pub total_bytes: u64,
    /// Total findings emitted for this object.
    pub finding_count: u64,
}

/// Finding record DTO passed to [`ExporterPlugin::write_finding`] (structurally excludes
/// `value_hmac`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportFinding<'a> {
    /// Finding severity (`ADS_SEVERITY_*`).
    pub severity: Severity,
    /// Confidence in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Dense object ID.
    pub object_id: u64,
    /// Source URI.
    pub source_uri: &'a str,
    /// Optional detected format.
    pub format: Option<&'a str>,
    /// Canonical detector key.
    pub detector_key: &'a str,
    /// Localized detector display name.
    pub detector_name: &'a str,
    /// Detector category.
    pub category: &'a str,
    /// Optional jurisdiction.
    pub jurisdiction: Option<&'a str>,
    /// Masked preview string.
    pub masked_preview: &'a str,
    /// Human-readable locator string.
    pub locator: &'a str,
    /// Optional sanitized surrounding context.
    pub sanitized_context: Option<&'a str>,
    /// Optional raw matched value (`None` when redacted).
    pub raw_value: Option<&'a str>,
    /// Reveal status code.
    pub reveal_status: u32,
}

/// Distinct-value summary DTO passed to [`ExporterPlugin::write_distinct`] (structurally excludes
/// `value_hmac`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportDistinct<'a> {
    /// Highest observed severity (`ADS_SEVERITY_*`).
    pub severity: Severity,
    /// Total occurrences across the scan.
    pub total_count: u64,
    /// Number of affected objects containing this value.
    pub affected_object_count: u64,
    /// Canonical detector key.
    pub detector_key: &'a str,
    /// Localized detector display name.
    pub detector_name: &'a str,
    /// Detector category.
    pub category: &'a str,
    /// Masked preview string.
    pub masked_preview: &'a str,
    /// Optional raw matched value (`None` when redacted).
    pub raw_value: Option<&'a str>,
    /// Reveal status code.
    pub reveal_status: u32,
}

/// External post-scan exporter plugin (`ADS_PLUGIN_KIND_EXPORTER`).
pub trait ExporterPlugin: NativePlugin {
    /// Per-export session state created by [`Self::begin_export`] and finalized by
    /// [`Self::finish_export`].
    type ExportSession: Send + 'static;

    /// NUL-terminated format identifier exposed in `ads_exporter_ops_v1_t.format_id_utf8`
    /// (for example `c"parquet"`).
    const FORMAT_ID: &'static CStr;

    /// Whether the exporter streams directly into `sink` without buffering the whole export.
    const SUPPORTS_STREAMING: bool = true;

    /// Starts a new export session from JSON scan metadata and a host output `sink`.
    fn begin_export(
        &self,
        meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession>;

    /// Writes a scanned object summary record into `session`.
    fn write_object(
        &self,
        session: &mut Self::ExportSession,
        object: &ExportObject<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()>;

    /// Writes an occurrence finding DTO into `session`.
    fn write_finding(
        &self,
        session: &mut Self::ExportSession,
        finding: &ExportFinding<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()>;

    /// Writes a distinct-value summary DTO into `session`.
    fn write_distinct(
        &self,
        session: &mut Self::ExportSession,
        distinct: &ExportDistinct<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()>;

    /// Finalizes `session` and flushes any remaining output to `sink`.
    fn finish_export(
        &self,
        session: Self::ExportSession,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()>;
}

//! Safe Rust plugin traits and data-transfer types for all 6 `ADS_ABI_V1` (v1.1) roles.

use std::ffi::CStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;

use ads_plugin::native_abi::{
    ADS_CONNECTOR_CAP_LIST_CHILDREN, ADS_CONNECTOR_CAP_MULTI_ROOT, ADS_CONNECTOR_CHILD_KIND_BUCKET,
    ADS_CONNECTOR_CHILD_KIND_COLLECTION, ADS_CONNECTOR_CHILD_KIND_DATABASE,
    ADS_CONNECTOR_CHILD_KIND_DIR, ADS_CONNECTOR_CHILD_KIND_FILE, ADS_CONNECTOR_CHILD_KIND_PREFIX,
    ADS_CONNECTOR_CHILD_KIND_SCHEMA, ADS_CONNECTOR_CHILD_KIND_TABLE,
    ADS_CONNECTOR_HAS_CHILDREN_FALSE, ADS_CONNECTOR_HAS_CHILDREN_TRUE,
    ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN, ADS_CONNECTOR_OPEN_RANDOM_ACCESS, ADS_CONNECTOR_OPEN_READ,
    ADS_CONNECTOR_OPEN_RECORD_STREAM, ADS_ENGINE_MATCH_END_ONLY, ADS_ENGINE_RULE_STATUS_END_ONLY,
    ADS_ENGINE_RULE_STATUS_REJECTED, ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST,
    ADS_EXPORT_OBJECT_STATUS_AFFECTED, ADS_EXPORT_OBJECT_STATUS_CLEAN,
    ADS_EXPORT_OBJECT_STATUS_ERRORED, ADS_EXPORT_OBJECT_STATUS_SKIPPED,
    ADS_PROBE_MATCH_CONTAINER_SPECIALIZED, ADS_PROBE_MATCH_EXTENSION_ONLY, ADS_PROBE_MATCH_MAGIC,
    ADS_PROBE_MATCH_NONE, ADS_SPAN_SIGNAL_BOOST_ONLY,
};
use ads_types::Severity;
use ads_validate::Verdict;

use crate::error::{SdkError, SdkResult};
use crate::ffi::connector::{ConnectorCallCancel, ConnectorCancelToken};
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
    /// Bitflags controlling how the host interprets this span signal (`ADS_SPAN_SIGNAL_*`).
    pub signal_flags: u8,
}

impl SpanFinding {
    /// Returns `true` when `ADS_SPAN_SIGNAL_BOOST_ONLY` is set.
    #[must_use]
    pub const fn is_boost_only(&self) -> bool {
        (self.signal_flags & ADS_SPAN_SIGNAL_BOOST_ONLY) != 0
    }

    /// Sets or clears `ADS_SPAN_SIGNAL_BOOST_ONLY` on this finding.
    #[must_use]
    pub const fn with_boost_only(mut self, boost_only: bool) -> Self {
        if boost_only {
            self.signal_flags |= ADS_SPAN_SIGNAL_BOOST_ONLY;
        } else {
            self.signal_flags &= !ADS_SPAN_SIGNAL_BOOST_ONLY;
        }
        self
    }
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
    /// Match bitflags (`ADS_ENGINE_MATCH_END_ONLY`).
    pub match_flags: u8,
    /// Inclusive byte start offset within the scanned window (ignored when end-only).
    pub start: usize,
    /// Exclusive byte end offset within the scanned window.
    pub end: usize,
}

impl EngineMatch {
    /// Marks this match with `ADS_ENGINE_MATCH_END_ONLY`.
    #[must_use]
    pub const fn with_end_only(mut self) -> Self {
        self.match_flags |= ADS_ENGINE_MATCH_END_ONLY;
        self
    }

    /// Returns `true` when `ADS_ENGINE_MATCH_END_ONLY` is set.
    #[must_use]
    pub const fn is_end_only(&self) -> bool {
        (self.match_flags & ADS_ENGINE_MATCH_END_ONLY) != 0
    }
}

/// Per-rule compilation status reported by [`EnginePlugin::program_info`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineRuleStatus {
    /// Rule was rejected during compilation (`ADS_ENGINE_RULE_STATUS_REJECTED = 0`).
    Rejected = ADS_ENGINE_RULE_STATUS_REJECTED,
    /// Rule compiled in end-only mode without start-of-match (`ADS_ENGINE_RULE_STATUS_END_ONLY = 1`).
    EndOnly = ADS_ENGINE_RULE_STATUS_END_ONLY,
    /// Rule compiled with `SOM_LEFTMOST` support (`ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST = 2`).
    SomLeftmost = ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST,
}

/// Compiled engine program metadata and per-rule statuses returned by [`EnginePlugin::program_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineProgramInfo {
    /// Compiled database memory footprint in bytes.
    pub database_bytes: u64,
    /// Per-thread scratch memory footprint in bytes.
    pub scratch_bytes: u64,
    /// Per-rule compilation status indexed by rule index.
    pub rule_statuses: Vec<EngineRuleStatus>,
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

    /// Probes whether the current CPU/platform supports this engine.
    fn probe_platform(&self) -> SdkResult<()> {
        Ok(())
    }

    /// Returns compiled program metadata and per-rule compilation statuses, or `Ok(None)` if
    /// unsupported (mapped to `ADS_ERR_UNSUPPORTED` across FFI).
    fn program_info(&self, _prog: &Self::Program) -> SdkResult<Option<EngineProgramInfo>> {
        Ok(None)
    }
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
            ads_types::LocatorSegment::FileByteRange { start, end }
            | ads_types::LocatorSegment::Utf8Span { start, end } => Self::FileByteRange {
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

/// Borrowed v1.2 record field emitted via [`ExtractorSink::emit_record_batch_v2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFieldV2<'a> {
    /// Column or field name.
    pub name: &'a str,
    /// UTF-8 field text.
    pub value: &'a str,
    /// Relative locator segments for this field.
    pub locator_segments: &'a [LocatorSegment<'a>],
    /// Optional reverse UTF-8-to-raw offset map for `value`.
    pub offset_map: Option<&'a OffsetMap>,
}

impl<'a> RecordFieldV2<'a> {
    /// Projects this v1.2 DTO to the v1.1 [`RecordField`] view.
    #[must_use]
    pub const fn as_v1(&self) -> RecordField<'a> {
        RecordField {
            name: self.name,
            value: self.value,
            locator_segments: self.locator_segments,
        }
    }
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
    fn emit_chunk_v2(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&OffsetMap>,
    ) -> SdkResult<()>;
    fn push_locator(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()>;
    fn push_locator_v2(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()>;
    fn pop_locator(&mut self);
    fn open_child_stream<'b>(
        &'b mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
    ) -> SdkResult<ChildStream<'b>>;
    fn open_child_stream_v2<'b>(
        &'b mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
        mime_hint: Option<&str>,
    ) -> SdkResult<ChildStream<'b>>;
    fn emit_record_batch(&mut self, fields: &[RecordField<'_>]) -> SdkResult<()>;
    fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()>;
    fn emit_progress(
        &mut self,
        scanned_bytes_delta: u64,
        structural_unit: Option<&str>,
        current: u64,
        total: Option<u64>,
    ) -> SdkResult<()>;
    fn skip(&mut self, reason_code: u32) -> SdkResult<()>;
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

    /// v1.2: Emits an extracted UTF-8 text chunk with an optional reverse [`OffsetMap`].
    pub fn emit_chunk_v2(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&OffsetMap>,
    ) -> SdkResult<()> {
        self.ops
            .emit_chunk_v2(text, base_offset, encoding, offset_map)
    }

    /// Pushes a locator segment onto the active locator stack.
    pub fn push_locator(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        self.ops.push_locator(segment)
    }

    /// v1.2: Pushes a 64-bit locator segment onto the active locator stack.
    pub fn push_locator_v2(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        self.ops.push_locator_v2(segment)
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

    /// v1.2: Opens a streaming child entry with 64-bit locator and optional MIME hint.
    pub fn open_child_stream_v2(
        &mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
        mime_hint: Option<&str>,
    ) -> SdkResult<ChildStream<'_>> {
        self.ops
            .open_child_stream_v2(entry_path, known_len, locator, mime_hint)
    }

    /// Emits a structured record batch of named fields.
    pub fn emit_record_batch(&mut self, fields: &[RecordField<'_>]) -> SdkResult<()> {
        self.ops.emit_record_batch(fields)
    }

    /// v1.2: Emits a structured record batch using 64-bit locator segments and optional offset maps.
    pub fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
        self.ops.emit_record_batch_v2(fields)
    }

    /// v1.2: Emits incremental byte and structural progress.
    pub fn emit_progress(
        &mut self,
        scanned_bytes_delta: u64,
        structural_unit: Option<&str>,
        current: u64,
        total: Option<u64>,
    ) -> SdkResult<()> {
        self.ops
            .emit_progress(scanned_bytes_delta, structural_unit, current, total)
    }

    /// v1.2: Signals intentional object skip (`ADS_SKIP_REASON_*`).
    pub fn skip(&mut self, reason_code: u32) -> SdkResult<()> {
        self.ops.skip(reason_code)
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

/// Static capability descriptor advertised by an `ADS_ABI_V1` v1.2 [`ExtractorPlugin`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExtractorCapabilities {
    /// Primary canonical format name (e.g. `"pdf"`, `"sqlite"`, `"rar"`).
    pub format_name: String,
    /// Full list of supported format names (for multi-format extractors like `libarchive`).
    pub supported_formats: Vec<String>,
    /// Whether this extractor emits nested child streams.
    pub is_container: bool,
    /// Whether `ReadPlan::FastScan` sampling is supported.
    pub supports_fast_scan: bool,
    /// Whether structured record batches are emitted.
    pub supports_structured_records: bool,
    /// Whether random-access byte striping is supported.
    pub supports_random_access_striping: bool,
    /// Whether sequential inputs must be materialized to random-access first.
    pub requires_random_access: bool,
    /// Whether on-demand Reveal (`resolve_locator_text` / `resolve_archive_entry`) is supported.
    pub supports_reveal_resolve: bool,
}

/// Sampling/reading strategy passed in [`ExtractContext::read_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadPlan {
    /// Read the full stream.
    #[default]
    Full,
    /// Deterministic stratified sampling.
    FastScan {
        /// `SplitMix64` PRNG seed.
        seed: u64,
        /// Number of sampled strata windows.
        num_windows: u64,
        /// Byte size of each sampled window.
        window_size: u64,
    },
}

/// Recursive container anti-bomb limits passed in [`ExtractContext::limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntiBombLimits {
    /// Maximum allowed inclusive container nesting depth.
    pub max_depth: u32,
    /// Current container nesting depth (`0` for root object).
    pub current_depth: u32,
    /// Maximum allowed container entries.
    pub max_entries: u64,
    /// Maximum allowed cumulative expanded bytes.
    pub max_expanded_bytes: u64,
    /// Minimum expanded byte volume before ratio checks trigger.
    pub min_ratio_check_bytes: u64,
    /// Maximum allowed integer expansion ratio `expanded / compressed`.
    pub max_expansion_ratio: u64,
}

impl Default for AntiBombLimits {
    fn default() -> Self {
        Self {
            max_depth: 8,
            current_depth: 0,
            max_entries: 10_000,
            max_expanded_bytes: 512 * 1024 * 1024,
            min_ratio_check_bytes: 10 * 1024 * 1024,
            max_expansion_ratio: 100,
        }
    }
}

/// Execution parameters passed to [`ExtractorPlugin::extract_stream_v2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractContext<'a> {
    /// Optional filename.
    pub file_name: Option<&'a str>,
    /// Optional lowercase extension without leading dot.
    pub extension: Option<&'a str>,
    /// Optional MIME type hint.
    pub mime_hint: Option<&'a str>,
    /// Read plan (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Anti-bomb limits and current nesting depth.
    pub limits: AntiBombLimits,
    /// Maximum nested CPU threads permitted.
    pub max_cpu_threads: u32,
    /// Whether an OCR-capable extractor is available in the host registry (`ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE`).
    pub ocr_available: bool,
}

/// Piecewise-linear run inside [`OffsetMap::Runs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffsetRun {
    /// Inclusive UTF-8 byte start offset in the decoded text chunk.
    pub utf8_start: u64,
    /// Exclusive UTF-8 byte end offset in the decoded text chunk.
    pub utf8_end: u64,
    /// Inclusive raw byte start offset in the source object.
    pub raw_start: u64,
    /// Raw bytes consumed per character in this run.
    pub raw_unit_len: u8,
    /// UTF-8 bytes emitted per character in this run.
    pub utf8_unit_len: u8,
}

/// Reverse UTF-8-to-raw byte offset map compatible with `ads_extract::text::OffsetMap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffsetMap {
    /// Strict 1:1 mapping (`raw = raw_start + utf8_offset`).
    Identity {
        /// Inclusive raw byte start offset.
        raw_start: u64,
        /// Byte length of both UTF-8 text and raw input slice.
        len: u64,
    },
    /// Compressed run-length mapping for transcoded encodings.
    Runs {
        /// Inclusive raw byte start offset.
        raw_start: u64,
        /// Exclusive raw byte end offset.
        raw_end: u64,
        /// Total decoded UTF-8 byte length.
        utf8_len: u64,
        /// Contiguous runs covering `[0, utf8_len)`.
        runs: Vec<OffsetRun>,
    },
}

/// Terminal or escalation outcome returned by [`ExtractorPlugin::extract_stream_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractOutcome {
    /// Extraction completed cleanly.
    Completed {
        /// `true` when sampling skipped portions of the input (`FastScan`).
        estimated: bool,
        /// Optional detected character encoding.
        encoding: Option<String>,
        /// Optional detected canonical format (for multi-format extractors).
        detected_format: Option<String>,
    },
    /// Object was intentionally skipped (`ADS_SKIP_REASON_*`).
    Skipped {
        /// Skip reason code (`ADS_SKIP_REASON_*`).
        reason_code: u32,
    },
    /// Cooperative escalation requested (`ADS_ESCALATE_REASON_*`).
    Escalate {
        /// Escalation reason code (`ADS_ESCALATE_REASON_*`).
        reason_code: u32,
        /// Optional diagnostic detail.
        detail: String,
    },
}

/// Leaf text and structural metadata returned by [`ExtractorPlugin::resolve_locator_text`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedLocatorText {
    /// Resolved UTF-8 text content.
    pub text: String,
    /// Optional logical format name.
    pub format: Option<String>,
    /// Optional database schema/catalog name.
    pub schema: Option<String>,
    /// Optional table name.
    pub table: Option<String>,
    /// Optional 64-bit/string row locator.
    pub row_locator: Option<String>,
    /// Optional column name.
    pub column_name: Option<String>,
    /// Optional tabular header line.
    pub header_line: Option<String>,
}

/// Streaming container/format extractor plugin (`ADS_PLUGIN_KIND_EXTRACTOR`).
pub trait ExtractorPlugin: NativePlugin {
    /// Probes format compatibility and returns a tier score.
    fn probe(&self, info: &ProbeInfo<'_>) -> SdkResult<ExtractorTierScore>;

    /// Extracts UTF-8 chunks, structured record batches, or child streams from `source` into
    /// `sink` (v1.1 entrypoint).
    fn extract_stream(
        &self,
        host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<()>;

    /// v1.2: Returns static extractor capabilities (`None` if not advertised).
    fn capabilities(&self) -> Option<ExtractorCapabilities> {
        None
    }

    /// v1.2: Extracts text, records, or child streams with full [`ExtractContext`] and returns
    /// [`ExtractOutcome`]. Defaults to delegating to [`Self::extract_stream`].
    fn extract_stream_v2(
        &self,
        host: &HostContext<'_>,
        source: &mut ExtractorSource<'_>,
        _ctx: &ExtractContext<'_>,
        sink: &mut ExtractorSink<'_>,
    ) -> SdkResult<ExtractOutcome> {
        self.extract_stream(host, source, sink)?;
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }

    /// v1.2: Resolves leaf text and metadata for `segments` during Reveal (without keys/catalog).
    fn resolve_locator_text(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        _segments: &[LocatorSegment<'_>],
    ) -> SdkResult<Option<ResolvedLocatorText>> {
        Ok(None)
    }

    /// v1.2: Streams a single archive entry into `out_child` during Reveal.
    fn resolve_archive_entry(
        &self,
        _host: &HostContext<'_>,
        _source: &mut ExtractorSource<'_>,
        _entry_path: &str,
        _out_child: ChildStream<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported_dialect(
            "resolve_archive_entry is not supported",
        ))
    }
}

// ---------------------------------------------------------------------------
// 5. Connector
// ---------------------------------------------------------------------------

/// Object open mode passed to [`ConnectorPlugin::open_object`] /
/// [`ConnectorPlugin::open_object_v2`] (`ADS_CONNECTOR_OPEN_*` in `spec/c/ads_plugin.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ConnectorOpenMode {
    /// Sequential raw byte read (`ADS_CONNECTOR_OPEN_READ = 1`).
    ///
    /// In `ADS_ABI_V1` v1.4, opened handles are read sequentially via
    /// [`ConnectorPlugin::read_bytes`] and metadata is captured atomically via
    /// [`ConnectorPlugin::get_object_meta`]. Tabular-only connectors should reject this mode with
    /// `SdkError::unsupported(...)`.
    Read = ADS_CONNECTOR_OPEN_READ,
    /// Structured multi-row record stream (`ADS_CONNECTOR_OPEN_RECORD_STREAM = 2`).
    ///
    /// Opened handles are drained via repeated calls to [`ConnectorPlugin::next_row_batch_v2`]
    /// (or v1.1 [`ConnectorPlugin::next_row_batch`]) until `Ok(None)` is returned, then closed
    /// automatically via `close_object` (`Drop`).
    RecordStream = ADS_CONNECTOR_OPEN_RECORD_STREAM,
    /// Random-access byte read (`ADS_CONNECTOR_OPEN_RANDOM_ACCESS = 3`).
    ///
    /// In `ADS_ABI_V1` v1.4, opened handles support thread-safe (`&self`) random-access reads via
    /// [`ConnectorPlugin::read_bytes_at`]. Connectors that do not advertise
    /// `ADS_CONNECTOR_CAP_RANDOM_ACCESS` should reject this mode with `SdkError::unsupported(...)`.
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
    pub const fn written_len(&self) -> usize {
        self.written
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

/// Static capability descriptor advertised by an `ADS_ABI_V1` v1.4 [`ConnectorPlugin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorCapabilities {
    /// Bitmask of `ADS_CONNECTOR_CAP_*` flags.
    pub cap_flags: u32,
    /// Maximum recommended concurrent open handles.
    pub max_concurrent_opens: u32,
    /// URI schemes handled by this connector (e.g. `["s3", "s3a"]`).
    pub uri_schemes: Vec<String>,
}

impl ConnectorCapabilities {
    /// Returns `true` when `ADS_CONNECTOR_CAP_LIST_CHILDREN` is set.
    #[must_use]
    pub const fn supports_list_children(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_LIST_CHILDREN) != 0
    }

    /// Returns `true` when `ADS_CONNECTOR_CAP_MULTI_ROOT` is set.
    #[must_use]
    pub const fn supports_multi_root(&self) -> bool {
        (self.cap_flags & ADS_CONNECTOR_CAP_MULTI_ROOT) != 0
    }

    /// Sets or clears `ADS_CONNECTOR_CAP_LIST_CHILDREN`.
    #[must_use]
    pub const fn with_list_children(mut self, enabled: bool) -> Self {
        if enabled {
            self.cap_flags |= ADS_CONNECTOR_CAP_LIST_CHILDREN;
        } else {
            self.cap_flags &= !ADS_CONNECTOR_CAP_LIST_CHILDREN;
        }
        self
    }

    /// Sets or clears `ADS_CONNECTOR_CAP_MULTI_ROOT`.
    #[must_use]
    pub const fn with_multi_root(mut self, enabled: bool) -> Self {
        if enabled {
            self.cap_flags |= ADS_CONNECTOR_CAP_MULTI_ROOT;
        } else {
            self.cap_flags &= !ADS_CONNECTOR_CAP_MULTI_ROOT;
        }
        self
    }
}

impl Default for ConnectorCapabilities {
    fn default() -> Self {
        Self {
            cap_flags: 0,
            max_concurrent_opens: 1,
            uri_schemes: Vec::new(),
        }
    }
}

/// Hierarchy child entry kind returned by [`ConnectorPlugin::list_children`]
/// (`ADS_CONNECTOR_CHILD_KIND_*` in `spec/c/ads_plugin.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ConnectorChildKind {
    /// Directory (`ADS_CONNECTOR_CHILD_KIND_DIR = 1`).
    Dir = ADS_CONNECTOR_CHILD_KIND_DIR,
    /// Object-storage prefix (`ADS_CONNECTOR_CHILD_KIND_PREFIX = 2`).
    Prefix = ADS_CONNECTOR_CHILD_KIND_PREFIX,
    /// Object-storage bucket (`ADS_CONNECTOR_CHILD_KIND_BUCKET = 3`).
    Bucket = ADS_CONNECTOR_CHILD_KIND_BUCKET,
    /// Database schema (`ADS_CONNECTOR_CHILD_KIND_SCHEMA = 4`).
    Schema = ADS_CONNECTOR_CHILD_KIND_SCHEMA,
    /// Database table (`ADS_CONNECTOR_CHILD_KIND_TABLE = 5`).
    Table = ADS_CONNECTOR_CHILD_KIND_TABLE,
    /// Document/NoSQL collection (`ADS_CONNECTOR_CHILD_KIND_COLLECTION = 6`).
    Collection = ADS_CONNECTOR_CHILD_KIND_COLLECTION,
    /// Leaf file or object (`ADS_CONNECTOR_CHILD_KIND_FILE = 7`).
    File = ADS_CONNECTOR_CHILD_KIND_FILE,
    /// Database or catalog (`ADS_CONNECTOR_CHILD_KIND_DATABASE = 8`).
    Database = ADS_CONNECTOR_CHILD_KIND_DATABASE,
}

impl ConnectorChildKind {
    /// Converts a raw `ADS_CONNECTOR_CHILD_KIND_*` `u32` into [`ConnectorChildKind`].
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            ADS_CONNECTOR_CHILD_KIND_DIR => Some(Self::Dir),
            ADS_CONNECTOR_CHILD_KIND_PREFIX => Some(Self::Prefix),
            ADS_CONNECTOR_CHILD_KIND_BUCKET => Some(Self::Bucket),
            ADS_CONNECTOR_CHILD_KIND_SCHEMA => Some(Self::Schema),
            ADS_CONNECTOR_CHILD_KIND_TABLE => Some(Self::Table),
            ADS_CONNECTOR_CHILD_KIND_COLLECTION => Some(Self::Collection),
            ADS_CONNECTOR_CHILD_KIND_FILE => Some(Self::File),
            ADS_CONNECTOR_CHILD_KIND_DATABASE => Some(Self::Database),
            _ => None,
        }
    }

    /// Returns the numeric `ADS_CONNECTOR_CHILD_KIND_*` value.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Hint indicating whether a [`ConnectorChildEntry`] may have nested children
/// (`ADS_CONNECTOR_HAS_CHILDREN_*` in `spec/c/ads_plugin.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum ConnectorHasChildrenHint {
    /// Unknown whether the node has children (`ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN = 0`).
    #[default]
    Unknown = ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN,
    /// Node is known to have no children (`ADS_CONNECTOR_HAS_CHILDREN_FALSE = 1`).
    False = ADS_CONNECTOR_HAS_CHILDREN_FALSE,
    /// Node is known to have children (`ADS_CONNECTOR_HAS_CHILDREN_TRUE = 2`).
    True = ADS_CONNECTOR_HAS_CHILDREN_TRUE,
}

impl ConnectorHasChildrenHint {
    /// Converts a raw `ADS_CONNECTOR_HAS_CHILDREN_*` `u8` into [`ConnectorHasChildrenHint`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN => Some(Self::Unknown),
            ADS_CONNECTOR_HAS_CHILDREN_FALSE => Some(Self::False),
            ADS_CONNECTOR_HAS_CHILDREN_TRUE => Some(Self::True),
            _ => None,
        }
    }

    /// Returns the numeric `ADS_CONNECTOR_HAS_CHILDREN_*` value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Hierarchy listing request passed to [`ConnectorPlugin::list_children`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorListRequest<'a> {
    /// Optional parent node opaque key (`None` lists top-level roots).
    pub parent_key: Option<&'a str>,
    /// Optional prefix filter for child names/keys.
    pub prefix_filter: Option<&'a str>,
    /// Optional pagination cursor returned by a previous page (max 4 KiB).
    pub cursor: Option<&'a str>,
    /// Maximum entries requested for this page (`1..=1000`; `0` on the wire is normalized to `200`).
    pub page_size: u32,
}

/// Single child node entry returned by [`ConnectorPlugin::list_children`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorChildEntry {
    /// Structural kind of this child node.
    pub kind: ConnectorChildKind,
    /// Hint indicating whether this node has children.
    pub has_children_hint: ConnectorHasChildrenHint,
    /// Optional approximate child/item count.
    pub item_count_hint: Option<u64>,
    /// Optional byte size for file/object entries.
    pub size_bytes: Option<u64>,
    /// Opaque key passed back to `list_children` or `discover_v2` (`selected_roots`).
    pub opaque_key: String,
    /// Human-readable display name for UI/CLI presentation.
    pub display_name: String,
}

/// Single page of hierarchy entries returned by [`ConnectorPlugin::list_children`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorListPage {
    /// Entries in this page.
    pub entries: Vec<ConnectorChildEntry>,
    /// Optional pagination cursor for fetching the next page.
    pub next_cursor: Option<String>,
    /// `true` when additional entries exist beyond this page.
    pub truncated: bool,
}

/// Discovery parameters passed to [`ConnectorPlugin::discover_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorDiscoverContext<'a> {
    /// Read plan kind (`ADS_READ_PLAN_FULL` or `ADS_READ_PLAN_FAST_SCAN`).
    pub read_plan_kind: u32,
    /// Maximum file size in bytes (`0` means unlimited).
    pub max_file_size_bytes: u64,
    /// Optional JSON array of include glob patterns.
    pub include_globs_json: Option<&'a str>,
    /// Optional JSON array of exclude glob patterns.
    pub exclude_globs_json: Option<&'a str>,
    /// v1.5: Optional selected root opaque keys restricting discovery scope (empty = full source).
    pub selected_roots: Vec<String>,
}

/// Object open options passed to [`ConnectorPlugin::open_object_v2`].
#[derive(Debug, Clone)]
pub struct ConnectorOpenOptions<'a> {
    /// Requested open mode (`Read`, `RecordStream`, `RandomAccess`).
    pub mode: ConnectorOpenMode,
    /// Read plan kind (`ADS_READ_PLAN_FULL` or `ADS_READ_PLAN_FAST_SCAN`).
    pub read_plan_kind: u32,
    /// Maximum rows to read under `FastScan` pushdown (`0` means unlimited).
    pub fast_scan_max_rows: u64,
    /// Maximum bytes to read under `FastScan` pushdown (`0` means unlimited).
    pub fast_scan_max_bytes: u64,
    /// Optional opaque cursor for checkpoint resumption.
    pub resume_cursor: Option<&'a str>,
    /// Handle-scoped cooperative cancellation token (automatically revoked on `close_object`).
    pub cancel: ConnectorCancelToken,
}

/// Atomic object metadata captured from an open READ handle via [`ConnectorPlugin::get_object_meta`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorObjectMeta {
    /// Known total byte length of the object.
    pub total_len: Option<u64>,
    /// Modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: Option<i64>,
    /// Whether `read_bytes_at` is supported on this handle.
    pub supports_random_access: bool,
    /// Optional `ETag` or inode identifier.
    pub etag_or_inode: Option<String>,
    /// Optional MIME content type.
    pub content_type: Option<String>,
}

/// Batch of v1.4 structured rows and optional checkpoint cursor returned by
/// [`ConnectorPlugin::next_row_batch_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorRowBatchV2 {
    /// Rows in this batch (with 64-bit locator segments).
    pub rows: Vec<OwnedRecordRow>,
    /// Optional opaque checkpoint cursor after this batch.
    pub cursor: Option<String>,
}

/// Write-back request metadata passed to [`ConnectorPlugin::write_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorWriteRequest<'a> {
    /// Target connector opaque key.
    pub opaque_key: &'a str,
    /// Total byte size of the new masked payload.
    pub total_bytes: u64,
    /// Optional expected original size in bytes (for SMB TOCTOU verification).
    pub expected_size_bytes: Option<u64>,
    /// Optional expected original modification timestamp in nanoseconds.
    pub expected_mtime_ns: Option<i64>,
    /// Optional expected original `ETag` (always `None` when `has_expected_etag == 0`).
    pub expected_etag: Option<&'a str>,
    /// Optional SHA-256 digest of the new masked payload.
    pub content_sha256: Option<[u8; 32]>,
    /// Optional MIME content type for the written object.
    pub content_type: Option<&'a str>,
    /// Whether a backup copy must be created before overwriting.
    pub create_backup_copy: bool,
    /// Optional backup file extension (e.g. `".bak"`).
    pub backup_ext: Option<&'a str>,
}

#[doc(hidden)]
pub trait ConnectorWriteReaderOps {
    fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize>;
    fn is_cancelled(&self) -> bool;
}

/// Safe streaming payload reader passed to [`ConnectorPlugin::write_object`].
pub struct ConnectorWriteReader<'a> {
    ops: &'a mut dyn ConnectorWriteReaderOps,
}

impl fmt::Debug for ConnectorWriteReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorWriteReader")
            .field("is_cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl<'a> ConnectorWriteReader<'a> {
    #[doc(hidden)]
    pub fn new(ops: &'a mut dyn ConnectorWriteReaderOps) -> Self {
        Self { ops }
    }

    /// Reads up to `buf.len()` bytes of masked payload. Returns `0` at EOF.
    pub fn read_chunk(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        self.ops.read(buf)
    }

    /// Returns `true` if the host cooperatively cancelled the write operation.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.ops.is_cancelled()
    }
}

impl Read for ConnectorWriteReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ops
            .read(buf)
            .map_err(|err| io::Error::other(err.to_string()))
    }
}

/// Result returned by [`ConnectorPlugin::write_object`] after committing the write.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectorWriteResult {
    /// Size of the newly written object in bytes.
    pub new_size_bytes: u64,
    /// Optional new modification timestamp in nanoseconds since Unix epoch.
    pub new_mtime_ns: Option<i64>,
    /// Optional new `ETag` (truncated with `new_etag_truncated = 1` if it exceeds host buffer).
    pub new_etag: Option<String>,
    /// Optional SHA-256 digest of the newly written object.
    pub new_content_sha256: Option<[u8; 32]>,
}

/// External data source connector plugin (`ADS_PLUGIN_KIND_CONNECTOR`).
///
/// Supports both `ADS_ABI_V1` v1.1 base methods and additive v1.4 streaming, random-access,
/// cursor-resume, health-check, and write-back methods.
pub trait ConnectorPlugin: NativePlugin {
    /// Per-object cursor/session handle created by [`Self::open_object`] or [`Self::open_object_v2`]
    /// and released on `Drop`. Must be `Sync` to support thread-safe `&self` [`Self::read_bytes_at`].
    type ObjectHandle: Send + Sync + 'static;

    /// Discovers scannable objects/tables/collections in the configured external source (v1.1).
    fn discover(&self, callbacks: &mut DiscoverCallbacks<'_>) -> SdkResult<()>;

    /// Opens an object by its `opaque_key` (from [`DiscoveredObject::opaque_key`]) in `mode` (v1.1).
    fn open_object(
        &self,
        opaque_key: &str,
        mode: ConnectorOpenMode,
    ) -> SdkResult<Self::ObjectHandle>;

    /// Pulls the next batch of structured rows from `handle`, or `Ok(None)` at EOF (v1.1).
    fn next_row_batch(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<Vec<OwnedRecordRow>>>;

    /// Fetches raw bytes for a locator (`uri` + JSON-encoded `segments`) into `out_buf` (v1.1).
    fn fetch_locator_slice(
        &self,
        uri: &str,
        segments_json: &[u8],
        out_buf: &mut MutableSlice<'_>,
    ) -> SdkResult<()>;

    /// v1.4: Returns static connector capability flags, concurrency limit, and URI schemes.
    fn capabilities(&self) -> ConnectorCapabilities {
        ConnectorCapabilities::default()
    }

    /// v1.4: Probes connectivity to the configured external source, optionally writing a diagnostic
    /// UTF-8 detail string into `out_detail`.
    fn test_connection(
        &self,
        _host: &HostContext<'_>,
        _cancel: &ConnectorCallCancel<'_>,
        _out_detail: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported("test_connection is not supported"))
    }

    /// v1.4: Discovers objects with `ReadPlan`, max file size, and glob pushdown context.
    /// Defaults to delegating to [`Self::discover`].
    fn discover_v2(
        &self,
        _host: &HostContext<'_>,
        _ctx: &ConnectorDiscoverContext<'_>,
        callbacks: &mut DiscoverCallbacks<'_>,
    ) -> SdkResult<()> {
        self.discover(callbacks)
    }

    /// v1.4: Opens an object with `ReadPlan`, resume cursor, and cooperative cancellation options.
    /// Defaults to delegating to [`Self::open_object`].
    fn open_object_v2(
        &self,
        _host: &HostContext<'_>,
        opaque_key: &str,
        opts: &ConnectorOpenOptions<'_>,
    ) -> SdkResult<Self::ObjectHandle> {
        self.open_object(opaque_key, opts.mode)
    }

    /// v1.4: Captures atomic metadata from an open handle without a separate `HEAD` request.
    fn get_object_meta(&self, _handle: &Self::ObjectHandle) -> SdkResult<ConnectorObjectMeta> {
        Ok(ConnectorObjectMeta::default())
    }

    /// v1.4: Sequential byte read on an open handle (`Ok(0)` indicates EOF).
    fn read_bytes(
        &self,
        _handle: &mut Self::ObjectHandle,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported("read_bytes is not supported"))
    }

    /// v1.4: Thread-safe (`&self`) random-access byte read at `offset` on an open handle (`Ok(0)` at EOF).
    fn read_bytes_at(
        &self,
        _handle: &Self::ObjectHandle,
        _offset: u64,
        _out_buf: &mut [u8],
    ) -> SdkResult<usize> {
        Err(SdkError::unsupported("read_bytes_at is not supported"))
    }

    /// v1.4: Pulls the next batch of 64-bit structured rows and optional checkpoint cursor.
    /// Defaults to delegating to [`Self::next_row_batch`].
    fn next_row_batch_v2(
        &self,
        handle: &mut Self::ObjectHandle,
    ) -> SdkResult<Option<ConnectorRowBatchV2>> {
        Ok(self
            .next_row_batch(handle)?
            .map(|rows| ConnectorRowBatchV2 { rows, cursor: None }))
    }

    /// v1.4: Atomically writes masked payload bytes back to the external source.
    ///
    /// **No-retry-after-mutation contract:** When `req.create_backup_copy` is `true`, the
    /// implementation MUST validate `backup_uri.capacity()` (via `backup_uri.write_bytes(...)` or
    /// `backup_uri.report_required_len(...)`) strictly BEFORE any remote mutation.
    fn write_object(
        &self,
        _host: &HostContext<'_>,
        _req: &ConnectorWriteRequest<'_>,
        _reader: &mut ConnectorWriteReader<'_>,
        _backup_uri: &mut MutableSlice<'_>,
    ) -> SdkResult<ConnectorWriteResult> {
        Err(SdkError::unsupported("write_object is not supported"))
    }

    /// v1.4: Resolves a canonical URI back to its connector `opaque_key` in `out_opaque_key`.
    fn resolve_uri_to_key(
        &self,
        _uri: &str,
        _out_opaque_key: &mut MutableSlice<'_>,
    ) -> SdkResult<()> {
        Err(SdkError::unsupported("resolve_uri_to_key is not supported"))
    }

    /// v1.5: Lists direct children of a container node (or top-level roots when `req.parent_key`
    /// is `None`).
    fn list_children(
        &self,
        _host: &HostContext<'_>,
        _req: &ConnectorListRequest<'_>,
        _cancel: &ConnectorCallCancel<'_>,
    ) -> SdkResult<ConnectorListPage> {
        Err(SdkError::unsupported("list_children is not supported"))
    }
}

// ---------------------------------------------------------------------------
// 6. Exporter
// ---------------------------------------------------------------------------

#[doc(hidden)]
pub trait ExportSinkOps {
    fn write(&mut self, bytes: &[u8]) -> SdkResult<()>;
    fn flush(&mut self) -> SdkResult<()>;
    fn is_cancelled(&self) -> bool;
}

/// Safe wrapper over `ads_export_sink_v1_t`.
pub struct ExportSink<'a> {
    ops: &'a mut dyn ExportSinkOps,
}

impl fmt::Debug for ExportSink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportSink")
            .field("is_cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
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

    /// v1.2: Returns `true` if the host cancelled the export (`false` on v1.1 hosts).
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.ops.is_cancelled()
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

/// Terminal status of a scanned object in Stage B export (`ADS_EXPORT_OBJECT_STATUS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ExportObjectStatus {
    /// Object had at least one finding (`ADS_EXPORT_OBJECT_STATUS_AFFECTED = 1`).
    Affected = ADS_EXPORT_OBJECT_STATUS_AFFECTED,
    /// Object was scanned cleanly with zero findings (`ADS_EXPORT_OBJECT_STATUS_CLEAN = 2`).
    Clean = ADS_EXPORT_OBJECT_STATUS_CLEAN,
    /// Object was skipped during scan (`ADS_EXPORT_OBJECT_STATUS_SKIPPED = 3`).
    Skipped = ADS_EXPORT_OBJECT_STATUS_SKIPPED,
    /// Object failed to scan due to an error (`ADS_EXPORT_OBJECT_STATUS_ERRORED = 4`).
    Errored = ADS_EXPORT_OBJECT_STATUS_ERRORED,
}

impl ExportObjectStatus {
    /// Parses a raw `ADS_EXPORT_OBJECT_STATUS_*` integer.
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            ADS_EXPORT_OBJECT_STATUS_AFFECTED => Some(Self::Affected),
            ADS_EXPORT_OBJECT_STATUS_CLEAN => Some(Self::Clean),
            ADS_EXPORT_OBJECT_STATUS_SKIPPED => Some(Self::Skipped),
            ADS_EXPORT_OBJECT_STATUS_ERRORED => Some(Self::Errored),
            _ => None,
        }
    }
}

/// Scanned object summary v1.2 passed to [`ExporterPlugin::write_object_v2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportObjectV2<'a> {
    /// Terminal disposition of the scanned object.
    pub status: ExportObjectStatus,
    /// Dense object ID.
    pub object_id: u64,
    /// Canonical source URI.
    pub source_uri: &'a str,
    /// Optional detected format.
    pub format: Option<&'a str>,
    /// Total object bytes.
    pub total_bytes: u64,
    /// Total findings emitted for this object.
    pub finding_count: u64,
    /// Bytes actually scanned.
    pub scanned_bytes: u64,
    /// Distinct normalized values found in this object.
    pub distinct_value_count: u64,
    /// Optional skip reason code string (`status == Skipped`).
    pub skip_reason: Option<&'a str>,
    /// Optional error diagnostic message (`status == Errored`).
    pub error_message: Option<&'a str>,
}

impl<'a> ExportObjectV2<'a> {
    /// Projects this v1.2 DTO to the v1.1 [`ExportObject`] view.
    #[must_use]
    pub const fn as_v1(&self) -> ExportObject<'a> {
        ExportObject {
            object_id: self.object_id,
            source_uri: self.source_uri,
            format: self.format,
            total_bytes: self.total_bytes,
            finding_count: self.finding_count,
        }
    }
}

/// Finding record DTO v1.2 passed to [`ExporterPlugin::write_finding_v2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportFindingV2<'a> {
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
    /// Optional normalized value HMAC hex (`Some` only when `include_value_hmac = true`).
    pub value_hmac: Option<&'a str>,
}

impl<'a> ExportFindingV2<'a> {
    /// Projects this v1.2 DTO to the v1.1 [`ExportFinding`] view.
    #[must_use]
    pub const fn as_v1(&self) -> ExportFinding<'a> {
        ExportFinding {
            severity: self.severity,
            confidence_bp: self.confidence_bp,
            object_id: self.object_id,
            source_uri: self.source_uri,
            format: self.format,
            detector_key: self.detector_key,
            detector_name: self.detector_name,
            category: self.category,
            jurisdiction: self.jurisdiction,
            masked_preview: self.masked_preview,
            locator: self.locator,
            sanitized_context: self.sanitized_context,
            raw_value: self.raw_value,
            reveal_status: self.reveal_status,
        }
    }
}

/// Distinct-value summary DTO v1.2 passed to [`ExporterPlugin::write_distinct_v2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportDistinctV2<'a> {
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
    /// Optional normalized value HMAC hex (`Some` only when `include_value_hmac = true`).
    pub value_hmac: Option<&'a str>,
}

impl<'a> ExportDistinctV2<'a> {
    /// Projects this v1.2 DTO to the v1.1 [`ExportDistinct`] view.
    #[must_use]
    pub const fn as_v1(&self) -> ExportDistinct<'a> {
        ExportDistinct {
            severity: self.severity,
            total_count: self.total_count,
            affected_object_count: self.affected_object_count,
            detector_key: self.detector_key,
            detector_name: self.detector_name,
            category: self.category,
            masked_preview: self.masked_preview,
            raw_value: self.raw_value,
            reveal_status: self.reveal_status,
        }
    }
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

    /// Starts a new export session from JSON scan metadata and a host output `sink` (v1.1).
    fn begin_export(
        &self,
        meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession>;

    /// Writes a scanned object summary record into `session` (v1.1).
    fn write_object(
        &self,
        session: &mut Self::ExportSession,
        object: &ExportObject<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()>;

    /// Writes an occurrence finding DTO into `session` (v1.1).
    fn write_finding(
        &self,
        session: &mut Self::ExportSession,
        finding: &ExportFinding<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()>;

    /// Writes a distinct-value summary DTO into `session` (v1.1).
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

    /// v1.2: Starts a new export session with host callbacks (`module_dir`, `alloc`, `log`).
    fn begin_export_v2(
        &self,
        _host: &HostContext<'_>,
        meta_json: &[u8],
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<Self::ExportSession> {
        self.begin_export(meta_json, sink)
    }

    /// v1.2: Writes a scanned object summary record with Stage B status.
    fn write_object_v2(
        &self,
        session: &mut Self::ExportSession,
        object: &ExportObjectV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        self.write_object(session, &object.as_v1(), sink)
    }

    /// v1.2: Writes an occurrence finding DTO with optional `value_hmac`.
    fn write_finding_v2(
        &self,
        session: &mut Self::ExportSession,
        finding: &ExportFindingV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        self.write_finding(session, &finding.as_v1(), sink)
    }

    /// v1.2: Writes a distinct-value summary DTO with optional `value_hmac`.
    fn write_distinct_v2(
        &self,
        session: &mut Self::ExportSession,
        distinct: &ExportDistinctV2<'_>,
        sink: &mut ExportSink<'_>,
    ) -> SdkResult<()> {
        self.write_distinct(session, &distinct.as_v1(), sink)
    }

    /// v1.2: Aborts and cleans up an in-progress export session on cancellation or error.
    fn abort_export(&self, _session: Self::ExportSession, _sink: &mut ExportSink<'_>) {}
}

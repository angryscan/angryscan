//! Native C11 Plugin ABI v1 (`ADS_ABI_V1`) definitions matching `spec/c/ads_plugin.h`
//! and quota-backed `AdsHostApi` callbacks guarded by `std::panic::catch_unwind`.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, c_char, c_void};
use std::fmt;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{AlignedBuffer, MemoryGovernor, PoolKind, PoolStats};
use ads_validate::Verdict;

use crate::error::PluginError;
use crate::manifest::PluginKind;
use crate::supervisor::pool_for_kind;

/// Maximum log message bytes copied from a native plugin callback.
const MAX_PLUGIN_LOG_BYTES: usize = 16 * 1024;
/// Maximum number of log entries retained per [`AdsHostApi`] instance.
const MAX_PLUGIN_LOG_ENTRIES: usize = 1024;

/// Native Plugin ABI version 1 (`ADS_ABI_V1 = 1` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_V1: u32 = 1;
/// Native Plugin ABI minor version 1.1 (`ADS_ABI_MINOR_V1_1 = 1` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_MINOR_V1_1: u32 = 1;

/// `ADS_PLUGIN_KIND_VALIDATOR = 1`
pub const ADS_PLUGIN_KIND_VALIDATOR: u32 = 1;
/// `ADS_PLUGIN_KIND_ANALYZER = 2`
pub const ADS_PLUGIN_KIND_ANALYZER: u32 = 2;
/// `ADS_PLUGIN_KIND_ENGINE = 3`
pub const ADS_PLUGIN_KIND_ENGINE: u32 = 3;
/// `ADS_PLUGIN_KIND_EXTRACTOR = 4`
pub const ADS_PLUGIN_KIND_EXTRACTOR: u32 = 4;
/// `ADS_PLUGIN_KIND_CONNECTOR = 5`
pub const ADS_PLUGIN_KIND_CONNECTOR: u32 = 5;
/// `ADS_PLUGIN_KIND_EXPORTER = 6`
pub const ADS_PLUGIN_KIND_EXPORTER: u32 = 6;

/// `ADS_OK = 0`
pub const ADS_OK: i32 = 0;
/// `ADS_ERR_INVALID_ARGUMENT = 1`
pub const ADS_ERR_INVALID_ARGUMENT: i32 = 1;
/// `ADS_ERR_RESOURCE_LIMIT = 12`
pub const ADS_ERR_RESOURCE_LIMIT: i32 = 12;
/// `ADS_ERR_ABI_VERSION = 13`
pub const ADS_ERR_ABI_VERSION: i32 = 13;
/// `ADS_ERR_INVALID_STRUCT_SIZE = 14`
pub const ADS_ERR_INVALID_STRUCT_SIZE: i32 = 14;
/// `ADS_ERR_INTERNAL_PANIC = 255`
pub const ADS_ERR_INTERNAL_PANIC: i32 = 255;

/// `ADS_VERDICT_FAIL = 0`
pub const ADS_VERDICT_FAIL: u8 = 0;
/// `ADS_VERDICT_PASS = 1`
pub const ADS_VERDICT_PASS: u8 = 1;
/// `ADS_VERDICT_UNKNOWN = 2`
pub const ADS_VERDICT_UNKNOWN: u8 = 2;

/// `ADS_PROBE_MATCH_NONE = 0`
pub const ADS_PROBE_MATCH_NONE: u8 = 0;
/// `ADS_PROBE_MATCH_EXTENSION_ONLY = 1`
pub const ADS_PROBE_MATCH_EXTENSION_ONLY: u8 = 1;
/// `ADS_PROBE_MATCH_MAGIC = 2`
pub const ADS_PROBE_MATCH_MAGIC: u8 = 2;
/// `ADS_PROBE_MATCH_CONTAINER_SPECIALIZED = 3`
pub const ADS_PROBE_MATCH_CONTAINER_SPECIALIZED: u8 = 3;

/// `ADS_LOCATOR_FILE_BYTE_RANGE = 1`
pub const ADS_LOCATOR_FILE_BYTE_RANGE: u32 = 1;
/// `ADS_LOCATOR_ARCHIVE_ENTRY = 2`
pub const ADS_LOCATOR_ARCHIVE_ENTRY: u32 = 2;
/// `ADS_LOCATOR_DOCUMENT_PAGE = 3`
pub const ADS_LOCATOR_DOCUMENT_PAGE: u32 = 3;
/// `ADS_LOCATOR_SPREADSHEET_CELL = 4`
pub const ADS_LOCATOR_SPREADSHEET_CELL: u32 = 4;
/// `ADS_LOCATOR_DB_CELL = 5`
pub const ADS_LOCATOR_DB_CELL: u32 = 5;
/// `ADS_LOCATOR_JSON_PATH = 6`
pub const ADS_LOCATOR_JSON_PATH: u32 = 6;
/// `ADS_LOCATOR_DB_RECORD = 7`
pub const ADS_LOCATOR_DB_RECORD: u32 = 7;

/// `ADS_CONNECTOR_OPEN_READ = 1`
pub const ADS_CONNECTOR_OPEN_READ: u32 = 1;
/// `ADS_CONNECTOR_OPEN_RECORD_STREAM = 2`
pub const ADS_CONNECTOR_OPEN_RECORD_STREAM: u32 = 2;
/// `ADS_CONNECTOR_OPEN_RANDOM_ACCESS = 3`
pub const ADS_CONNECTOR_OPEN_RANDOM_ACCESS: u32 = 3;

/// Borrowed byte slice matching `ads_slice_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsSlice {
    /// Pointer to borrowed bytes (may be `NULL` only when `len == 0`).
    pub ptr: *const u8,
    /// Byte length.
    pub len: usize,
}

/// Host callback table matching `ads_host_api_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsHostApiV1 {
    /// Host ABI version (`ADS_ABI_V1`).
    pub abi_version: u32,
    /// Size of this struct (`size_of::<AdsHostApiV1>()`).
    pub struct_size: u32,
    /// Opaque host context pointer passed to callbacks.
    pub host_ctx: *mut c_void,
    /// Aligned memory allocator backed by `MemoryGovernor`.
    pub alloc: Option<
        unsafe extern "C" fn(host_ctx: *mut c_void, size: usize, align: usize) -> *mut c_void,
    >,
    /// Memory deallocator returning quota to `MemoryGovernor`.
    pub free: Option<
        unsafe extern "C" fn(host_ctx: *mut c_void, ptr: *mut c_void, size: usize, align: usize),
    >,
    /// Structured host log callback.
    pub log:
        Option<unsafe extern "C" fn(host_ctx: *mut c_void, level: u32, msg: *const u8, len: usize)>,
}

/// Validator operations vtable matching `ads_validator_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsValidatorOpsV1 {
    /// Size of the operations struct (`>= ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Batched candidate validation entrypoint.
    pub validate_batch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            detector_key_utf8: *const c_char,
            detector_key_len: usize,
            items: *const AdsSlice,
            count: usize,
            out_verdicts: *mut u8,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_validator_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsValidatorOpsV1>() as u32;

/// Input chunk passed to an analyzer plugin matching `ads_chunk_input_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsChunkInputV1 {
    /// Monotonic chunk identifier.
    pub chunk_id: u64,
    /// Borrowed chunk bytes.
    pub data: AdsSlice,
    /// Optional UTF-8 field name pointer (`NULL` when absent).
    pub field_name_utf8: *const c_char,
    /// Byte length of `field_name_utf8`.
    pub field_name_len: usize,
}

/// Span finding emitted by an analyzer plugin matching `ads_span_finding_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsSpanFindingV1 {
    /// Chunk identifier matching the input [`AdsChunkInputV1`].
    pub chunk_id: u64,
    /// Canonical detector key UTF-8 pointer.
    pub detector_key_utf8: *const c_char,
    /// Byte length of `detector_key_utf8`.
    pub detector_key_len: usize,
    /// Inclusive UTF-8 byte start offset in the chunk.
    pub start: u32,
    /// Exclusive UTF-8 byte end offset in the chunk.
    pub end: u32,
    /// Confidence score in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Non-zero when `external_llr` is populated.
    pub has_external_llr: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: [u8; 5],
    /// External log-likelihood ratio contribution (valid when `has_external_llr != 0`).
    pub external_llr: f64,
}

/// Analyzer operations vtable matching `ads_analyzer_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsAnalyzerOpsV1 {
    /// Size of the operations struct (`>= ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Batched chunk analysis entrypoint.
    pub analyze_batch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            chunks: *const AdsChunkInputV1,
            chunk_count: usize,
            out_findings: *mut *mut AdsSpanFindingV1,
            out_count: *mut usize,
        ) -> i32,
    >,
    /// Releases findings buffer returned by `analyze_batch`.
    pub free_findings: Option<
        unsafe extern "C" fn(state: *mut c_void, findings: *mut AdsSpanFindingV1, count: usize),
    >,
}

/// Minimum required `struct_size` for `ads_analyzer_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsAnalyzerOpsV1>() as u32;

/// Match span emitted by an engine plugin matching `ads_engine_match_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsEngineMatchV1 {
    /// Index of the matched rule in the compiled rule array.
    pub rule_index: u32,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u32,
    /// Inclusive byte start offset in the scanned window.
    pub start: usize,
    /// Exclusive byte end offset in the scanned window.
    pub end: usize,
}

/// Linear scan engine operations vtable matching `ads_engine_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsEngineOpsV1 {
    /// Size of the operations struct (`>= ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Compiles JSON-encoded rules into an opaque engine program handle.
    pub compile_rules: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            rules_json: *const u8,
            rules_len: usize,
            out_prog: *mut *mut c_void,
        ) -> i32,
    >,
    /// Destroys a program handle created by `compile_rules`.
    pub destroy_program: Option<unsafe extern "C" fn(state: *mut c_void, prog: *mut c_void)>,
    /// Allocates per-thread scratch state for `prog`.
    pub new_scratch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            prog: *const c_void,
            out_scratch: *mut *mut c_void,
        ) -> i32,
    >,
    /// Destroys scratch state created by `new_scratch`.
    pub destroy_scratch: Option<unsafe extern "C" fn(state: *mut c_void, scratch: *mut c_void)>,
    /// Scans a byte window and writes matches into `out_matches`.
    pub scan_window: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            prog: *const c_void,
            scratch: *mut c_void,
            data: *const u8,
            data_len: usize,
            out_matches: *mut AdsEngineMatchV1,
            matches_cap: usize,
            out_match_count: *mut usize,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_engine_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsEngineOpsV1>() as u32;

/// Probe metadata passed to an extractor plugin matching `ads_probe_info_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsProbeInfoV1 {
    /// Size of this struct (`size_of::<AdsProbeInfoV1>()`).
    pub struct_size: u32,
    /// Non-zero when `tail` is present.
    pub has_tail: u8,
    /// Non-zero when `total_len` is known.
    pub has_total_len: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 2],
    /// Leading object bytes.
    pub head: AdsSlice,
    /// Optional trailing object bytes.
    pub tail: AdsSlice,
    /// Optional UTF-8 filename pointer.
    pub file_name_utf8: *const c_char,
    /// Byte length of `file_name_utf8`.
    pub file_name_len: usize,
    /// Optional UTF-8 extension pointer (without leading dot).
    pub extension_utf8: *const c_char,
    /// Byte length of `extension_utf8`.
    pub extension_len: usize,
    /// Optional UTF-8 MIME hint pointer.
    pub mime_hint_utf8: *const c_char,
    /// Byte length of `mime_hint_utf8`.
    pub mime_hint_len: usize,
    /// Known total byte length (valid when `has_total_len != 0`).
    pub total_len: u64,
}

/// Probe score returned by an extractor plugin matching `ads_extractor_tier_score_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsExtractorTierScoreV1 {
    /// Non-zero when the extractor supports the probed object.
    pub supported: u8,
    /// Match strength (`ADS_PROBE_MATCH_*`).
    pub probe_match: u8,
    /// Probe confidence (`0..=100`).
    pub confidence: u8,
    /// Extractor tier rank (e.g. `150` for `PluginNative`).
    pub tier: u8,
    /// Tie-breaker priority (smaller runs first).
    pub priority: u16,
    /// Explicit alignment padding.
    pub reserved: u16,
}

/// Locator segment matching `ads_locator_segment_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsLocatorSegmentV1 {
    /// Segment kind (`ADS_LOCATOR_*`).
    pub kind: u32,
    /// 1-based page index (`DocumentPage`) or 0-based row (`SpreadsheetCell`).
    pub page_or_row: u32,
    /// 0-based column index (`SpreadsheetCell`).
    pub col: u32,
    /// Non-zero when `start`/`end` byte range is populated.
    pub has_byte_range: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 3],
    /// Inclusive byte start offset.
    pub start: u64,
    /// Exclusive byte end offset.
    pub end: u64,
    /// Primary UTF-8 string (`path` / `sheet` / `table` / `json_path`).
    pub primary_utf8: *const c_char,
    /// Byte length of `primary_utf8`.
    pub primary_len: usize,
    /// Secondary UTF-8 string (`column` for `DbCell`, `row_locator` for `DbRecord`).
    pub secondary_utf8: *const c_char,
    /// Byte length of `secondary_utf8`.
    pub secondary_len: usize,
    /// Optional schema UTF-8 string (`DbRecord`).
    pub schema_utf8: *const c_char,
    /// Byte length of `schema_utf8`.
    pub schema_len: usize,
    /// Column UTF-8 string (`DbRecord`).
    pub column_utf8: *const c_char,
    /// Byte length of `column_utf8`.
    pub column_len: usize,
    /// 16-byte primary-key hash (`DbCell`).
    pub pk_hash: [u8; 16],
}

/// Host child-stream writer returned by `open_child_stream`, matching `ads_child_stream_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsChildStreamV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// Opaque host child-stream context.
    pub child_ctx: *mut c_void,
    /// Writes bytes into the child stream.
    pub write:
        Option<unsafe extern "C" fn(child_ctx: *mut c_void, ptr: *const u8, len: usize) -> i32>,
    /// Finalizes and commits the child stream for recursive scanning.
    pub finish: Option<unsafe extern "C" fn(child_ctx: *mut c_void) -> i32>,
    /// Aborts and discards the child stream on extraction error.
    pub abort: Option<unsafe extern "C" fn(child_ctx: *mut c_void)>,
}

/// Owned record field descriptor matching `ads_record_field_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsRecordFieldV1 {
    /// UTF-8 field/column name.
    pub name_utf8: *const c_char,
    /// Byte length of `name_utf8`.
    pub name_len: usize,
    /// UTF-8 field value text.
    pub value_utf8: *const c_char,
    /// Byte length of `value_utf8`.
    pub value_len: usize,
    /// Optional relative locator segments for this field.
    pub locator_segments: *const AdsLocatorSegmentV1,
    /// Number of entries in `locator_segments`.
    pub locator_segment_count: usize,
}

/// Host source callbacks passed to `extract_stream`, matching `ads_extractor_source_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractorSourceV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Non-zero when `total_len` is known.
    pub has_total_len: u8,
    /// Non-zero when `read_at` is supported.
    pub is_random_access: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 2],
    /// Opaque host source context.
    pub source_ctx: *mut c_void,
    /// Total byte length if `has_total_len != 0`.
    pub total_len: u64,
    /// Sequential read callback (`*out_read == 0` indicates EOF).
    pub read: Option<
        unsafe extern "C" fn(
            source_ctx: *mut c_void,
            out_buf: *mut u8,
            max_bytes: usize,
            out_read: *mut usize,
        ) -> i32,
    >,
    /// Random-access read callback at `offset`.
    pub read_at: Option<
        unsafe extern "C" fn(
            source_ctx: *mut c_void,
            offset: u64,
            out_buf: *mut u8,
            max_bytes: usize,
            out_read: *mut usize,
        ) -> i32,
    >,
}

/// Host sink callbacks passed to `extract_stream`, matching `ads_extractor_sink_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractorSinkV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// Opaque host sink context.
    pub sink_ctx: *mut c_void,
    /// Emits an extracted UTF-8 text chunk.
    pub emit_chunk: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            utf8_ptr: *const u8,
            utf8_len: usize,
            base_offset: u64,
            has_base_offset: u8,
            encoding_utf8: *const c_char,
            encoding_len: usize,
        ) -> i32,
    >,
    /// Pushes a locator segment onto the active locator stack.
    pub push_locator: Option<
        unsafe extern "C" fn(sink_ctx: *mut c_void, segment: *const AdsLocatorSegmentV1) -> i32,
    >,
    /// Pops the top locator segment from the active locator stack.
    pub pop_locator: Option<unsafe extern "C" fn(sink_ctx: *mut c_void)>,
    /// Opens a streaming child entry inside a container.
    pub open_child_stream: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            entry_path_utf8: *const c_char,
            entry_path_len: usize,
            known_len: u64,
            has_known_len: u8,
            locator: *const AdsLocatorSegmentV1,
            out_child: *mut AdsChildStreamV1,
        ) -> i32,
    >,
    /// Emits a structured record batch of named fields.
    pub emit_record_batch: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            fields: *const AdsRecordFieldV1,
            field_count: usize,
        ) -> i32,
    >,
    /// Signals cooperative escalation to a higher-tier extractor.
    pub escalate: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            reason_code: u32,
            detail_utf8: *const c_char,
            detail_len: usize,
        ) -> i32,
    >,
    /// Returns non-zero if extraction was cooperatively cancelled.
    pub check_cancelled: Option<unsafe extern "C" fn(sink_ctx: *mut c_void) -> u8>,
}

/// Extractor operations vtable matching `ads_extractor_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractorOpsV1 {
    /// Size of the operations struct (`>= ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Probes format compatibility and tier score.
    pub probe: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            probe_info: *const AdsProbeInfoV1,
            out_tier_score: *mut AdsExtractorTierScoreV1,
        ) -> i32,
    >,
    /// Extracts text chunks, record batches, or child streams.
    pub extract_stream: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            source: *const AdsExtractorSourceV1,
            sink: *const AdsExtractorSinkV1,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_extractor_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsExtractorOpsV1>() as u32;

/// Discovered object metadata reported by a connector plugin matching `ads_discovered_object_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsDiscoveredObjectV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Non-zero when `mtime_ns` is populated.
    pub has_mtime_ns: u8,
    /// Non-zero when `content_sha256` is populated.
    pub has_content_sha256: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 2],
    /// Total byte length (`0` when unknown).
    pub total_bytes: u64,
    /// Modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: i64,
    /// Canonical URI UTF-8 pointer.
    pub uri_utf8: *const c_char,
    /// Byte length of `uri_utf8`.
    pub uri_len: usize,
    /// Logical source ID UTF-8 pointer.
    pub source_id_utf8: *const c_char,
    /// Byte length of `source_id_utf8`.
    pub source_id_len: usize,
    /// Optional base file/object name UTF-8 pointer.
    pub file_name_utf8: *const c_char,
    /// Byte length of `file_name_utf8`.
    pub file_name_len: usize,
    /// Optional lowercase extension UTF-8 pointer.
    pub extension_utf8: *const c_char,
    /// Byte length of `extension_utf8`.
    pub extension_len: usize,
    /// Optional MIME hint UTF-8 pointer.
    pub mime_hint_utf8: *const c_char,
    /// Byte length of `mime_hint_utf8`.
    pub mime_hint_len: usize,
    /// Opaque key passed back to `open_object`.
    pub opaque_key_utf8: *const c_char,
    /// Byte length of `opaque_key_utf8`.
    pub opaque_key_len: usize,
    /// Optional `ETag` or inode identifier UTF-8 pointer.
    pub etag_or_inode_utf8: *const c_char,
    /// Byte length of `etag_or_inode_utf8`.
    pub etag_or_inode_len: usize,
    /// Optional SHA-256 content digest.
    pub content_sha256: [u8; 32],
}

/// Host discovery callbacks passed to `discover`, matching `ads_discover_callbacks_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsDiscoverCallbacksV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// Opaque host callback context.
    pub ctx: *mut c_void,
    /// Emits a discovered object selected for scanning.
    pub on_object: Option<
        unsafe extern "C" fn(ctx: *mut c_void, obj: *const AdsDiscoveredObjectV1) -> i32,
    >,
    /// Emits a pre-scan skipped item.
    pub on_skipped: Option<
        unsafe extern "C" fn(ctx: *mut c_void, bytes: u64, skip_reason_code: u32) -> i32,
    >,
    /// Emits a non-fatal discovery error.
    pub on_error: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            uri_utf8: *const c_char,
            uri_len: usize,
            error_kind_code: u32,
            message_utf8: *const c_char,
            message_len: usize,
        ) -> i32,
    >,
    /// Returns non-zero if discovery was cancelled.
    pub check_cancelled: Option<unsafe extern "C" fn(ctx: *mut c_void) -> u8>,
}

/// Single row of record fields returned by `next_row_batch`, matching `ads_record_row_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsRecordRowV1 {
    /// Pointer to field array.
    pub fields: *const AdsRecordFieldV1,
    /// Number of fields in `fields`.
    pub field_count: usize,
}

/// Host-owned mutable byte buffer passed to `fetch_locator_slice`, matching `ads_mutable_slice_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsMutableSliceV1 {
    /// Host-owned destination buffer pointer.
    pub ptr: *mut u8,
    /// Capacity of `ptr` in bytes.
    pub cap: usize,
    /// Actual (or required) byte length written by the connector.
    pub len: usize,
}

/// Connector operations vtable matching `ads_connector_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorOpsV1 {
    /// Size of the operations struct (`>= ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Discovers objects or tables/collections in the external source.
    pub discover: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            discover_cb: *const AdsDiscoverCallbacksV1,
        ) -> i32,
    >,
    /// Opens an object by `opaque_key` in the requested `mode` (`ADS_CONNECTOR_OPEN_*`).
    pub open_object: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            opaque_key_utf8: *const c_char,
            opaque_key_len: usize,
            mode: u32,
            out_handle: *mut *mut c_void,
        ) -> i32,
    >,
    /// Pulls the next batch of record rows (`*out_row_count == 0` at EOF).
    pub next_row_batch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            handle: *mut c_void,
            out_rows: *mut *const AdsRecordRowV1,
            out_row_count: *mut usize,
        ) -> i32,
    >,
    /// Closes an object handle opened via `open_object`.
    pub close_object: Option<unsafe extern "C" fn(state: *mut c_void, handle: *mut c_void)>,
    /// Fetches raw bytes for a locator (`uri` + JSON-encoded `segments`) into `out_buf`.
    pub fetch_locator_slice: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            uri_utf8: *const c_char,
            uri_len: usize,
            segments_json: *const u8,
            segments_json_len: usize,
            out_buf: *mut AdsMutableSliceV1,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_connector_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsConnectorOpsV1>() as u32;

/// Host output sink callbacks passed to `begin_export`, matching `ads_export_sink_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportSinkV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// Opaque host sink context.
    pub sink_ctx: *mut c_void,
    /// Writes encoded export bytes to the host output stream.
    pub write: Option<
        unsafe extern "C" fn(sink_ctx: *mut c_void, ptr: *const u8, len: usize) -> i32,
    >,
    /// Flushes buffered output on the host stream.
    pub flush: Option<unsafe extern "C" fn(sink_ctx: *mut c_void) -> i32>,
}

/// Scanned object summary passed to `write_object`, matching `ads_export_object_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportObjectV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// Dense object ID.
    pub object_id: u64,
    /// Canonical source URI UTF-8 pointer.
    pub source_uri_utf8: *const c_char,
    /// Byte length of `source_uri_utf8`.
    pub source_uri_len: usize,
    /// Optional detected format UTF-8 pointer.
    pub format_utf8: *const c_char,
    /// Byte length of `format_utf8`.
    pub format_len: usize,
    /// Total object bytes scanned.
    pub total_bytes: u64,
    /// Total findings emitted for this object.
    pub finding_count: u64,
}

/// Finding record DTO passed to `write_finding` (structurally excludes `value_hmac`), matching `ads_export_finding_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportFindingV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Severity (`ADS_SEVERITY_*`).
    pub severity: u16,
    /// Confidence in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Dense object ID.
    pub object_id: u64,
    /// Source URI UTF-8 pointer.
    pub source_uri_utf8: *const c_char,
    /// Byte length of `source_uri_utf8`.
    pub source_uri_len: usize,
    /// Optional format UTF-8 pointer.
    pub format_utf8: *const c_char,
    /// Byte length of `format_utf8`.
    pub format_len: usize,
    /// Canonical detector key UTF-8 pointer.
    pub detector_key_utf8: *const c_char,
    /// Byte length of `detector_key_utf8`.
    pub detector_key_len: usize,
    /// Localized detector display name UTF-8 pointer.
    pub detector_name_utf8: *const c_char,
    /// Byte length of `detector_name_utf8`.
    pub detector_name_len: usize,
    /// Detector category UTF-8 pointer.
    pub category_utf8: *const c_char,
    /// Byte length of `category_utf8`.
    pub category_len: usize,
    /// Optional jurisdiction UTF-8 pointer.
    pub jurisdiction_utf8: *const c_char,
    /// Byte length of `jurisdiction_utf8`.
    pub jurisdiction_len: usize,
    /// Masked preview UTF-8 pointer.
    pub masked_preview_utf8: *const c_char,
    /// Byte length of `masked_preview_utf8`.
    pub masked_preview_len: usize,
    /// Human-readable locator UTF-8 pointer.
    pub locator_utf8: *const c_char,
    /// Byte length of `locator_utf8`.
    pub locator_len: usize,
    /// Optional sanitized context UTF-8 pointer.
    pub sanitized_context_utf8: *const c_char,
    /// Byte length of `sanitized_context_utf8`.
    pub sanitized_context_len: usize,
    /// Optional raw matched value UTF-8 pointer (`NULL` when redacted).
    pub raw_value_utf8: *const c_char,
    /// Byte length of `raw_value_utf8`.
    pub raw_value_len: usize,
    /// Reveal status code.
    pub reveal_status: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
}

/// Distinct-value summary DTO passed to `write_distinct` (structurally excludes `value_hmac`), matching `ads_export_distinct_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportDistinctV1 {
    /// Size of this struct.
    pub struct_size: u32,
    /// Highest observed severity (`ADS_SEVERITY_*`).
    pub severity: u16,
    /// Explicit alignment padding.
    pub reserved: u16,
    /// Total occurrences across the scan.
    pub total_count: u64,
    /// Number of affected objects containing this value.
    pub affected_object_count: u64,
    /// Canonical detector key UTF-8 pointer.
    pub detector_key_utf8: *const c_char,
    /// Byte length of `detector_key_utf8`.
    pub detector_key_len: usize,
    /// Localized detector display name UTF-8 pointer.
    pub detector_name_utf8: *const c_char,
    /// Byte length of `detector_name_utf8`.
    pub detector_name_len: usize,
    /// Detector category UTF-8 pointer.
    pub category_utf8: *const c_char,
    /// Byte length of `category_utf8`.
    pub category_len: usize,
    /// Masked preview UTF-8 pointer.
    pub masked_preview_utf8: *const c_char,
    /// Byte length of `masked_preview_utf8`.
    pub masked_preview_len: usize,
    /// Optional raw matched value UTF-8 pointer (`NULL` when redacted).
    pub raw_value_utf8: *const c_char,
    /// Byte length of `raw_value_utf8`.
    pub raw_value_len: usize,
    /// Reveal status code.
    pub reveal_status: u32,
    /// Explicit alignment padding.
    pub reserved2: u32,
}

/// Exporter operations vtable matching `ads_exporter_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExporterOpsV1 {
    /// Size of the operations struct (`>= ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Non-zero when the exporter streams directly into `sink_write_cb`.
    pub supports_streaming: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 3],
    /// NUL-terminated UTF-8 format identifier (e.g. `"parquet"`).
    pub format_id_utf8: *const c_char,
    /// Starts an export session and returns an opaque `export_ctx`.
    pub begin_export: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            meta_json: *const u8,
            meta_json_len: usize,
            sink_write_cb: *const AdsExportSinkV1,
            out_export_ctx: *mut *mut c_void,
        ) -> i32,
    >,
    /// Writes a scanned object summary record.
    pub write_object: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            object: *const AdsExportObjectV1,
        ) -> i32,
    >,
    /// Writes an occurrence finding DTO.
    pub write_finding: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            finding: *const AdsExportFindingV1,
        ) -> i32,
    >,
    /// Writes a distinct-value summary DTO.
    pub write_distinct: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            distinct: *const AdsExportDistinctV1,
        ) -> i32,
    >,
    /// Finalizes the export session and releases `export_ctx`.
    pub finish_export:
        Option<unsafe extern "C" fn(state: *mut c_void, export_ctx: *mut c_void) -> i32>,
}

/// Minimum required `struct_size` for `ads_exporter_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsExporterOpsV1>() as u32;

/// Validated operations vtable for any of the 6 `ADS_ABI_V1` plugin roles.
#[derive(Debug, Clone, Copy)]
pub enum AdsPluginOpsV1 {
    /// Custom candidate validator operations (`ADS_PLUGIN_KIND_VALIDATOR`).
    Validator(AdsValidatorOpsV1),
    /// Batched chunk analyzer operations (`ADS_PLUGIN_KIND_ANALYZER`).
    Analyzer(AdsAnalyzerOpsV1),
    /// Linear scan engine operations (`ADS_PLUGIN_KIND_ENGINE`).
    Engine(AdsEngineOpsV1),
    /// Streaming extractor operations (`ADS_PLUGIN_KIND_EXTRACTOR`).
    Extractor(AdsExtractorOpsV1),
    /// External data source connector operations (`ADS_PLUGIN_KIND_CONNECTOR`).
    Connector(AdsConnectorOpsV1),
    /// External findings/analytics exporter operations (`ADS_PLUGIN_KIND_EXPORTER`).
    Exporter(AdsExporterOpsV1),
}

/// Native plugin descriptor matching `ads_plugin_descriptor_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsPluginDescriptorV1 {
    /// Plugin ABI version (must be `ADS_ABI_V1`).
    pub abi_version: u32,
    /// Size of this struct (`>= ADS_PLUGIN_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Plugin kind (`ADS_PLUGIN_KIND_*`).
    pub kind: u32,
    /// Reserved capability/behavior flags.
    pub flags: u32,
    /// Optional NUL-terminated UTF-8 plugin ID.
    pub id_utf8: *const c_char,
    /// Optional NUL-terminated UTF-8 plugin version.
    pub version_utf8: *const c_char,
    /// Optional plugin state initialization callback.
    pub init: Option<
        unsafe extern "C" fn(
            host: *const AdsHostApiV1,
            cfg_json: *const u8,
            cfg_len: usize,
            out_state: *mut *mut c_void,
        ) -> i32,
    >,
    /// Optional plugin state teardown callback.
    pub shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    /// Kind-specific operations vtable pointer.
    pub ops: *const c_void,
}

/// Minimum required `struct_size` for `ads_plugin_descriptor_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_PLUGIN_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsPluginDescriptorV1>() as u32;

impl AdsPluginDescriptorV1 {
    /// Creates a zeroed descriptor ready for pre-population before calling `ads_plugin_entry_v1`.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            abi_version: 0,
            struct_size: 0,
            kind: 0,
            flags: 0,
            id_utf8: ptr::null(),
            version_utf8: ptr::null(),
            init: None,
            shutdown: None,
            ops: ptr::null(),
        }
    }

    /// Creates a pre-populated descriptor with `abi_version = ADS_ABI_V1` and
    /// `struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE` per `spec/c/ads_plugin.h`.
    #[must_use]
    pub const fn pre_populated() -> Self {
        let mut desc = Self::zeroed();
        desc.abi_version = ADS_ABI_V1;
        desc.struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
        desc
    }
}

/// Signature of `ads_plugin_entry_v1` exported by native `ADS_ABI_V1` modules.
pub type AdsPluginEntryV1Fn =
    unsafe extern "C" fn(host: *const AdsHostApiV1, out_desc: *mut AdsPluginDescriptorV1) -> i32;

#[derive(Debug)]
struct AdsHostContext {
    governor: Arc<MemoryGovernor>,
    pool: PoolKind,
    allocations: Mutex<HashMap<usize, AlignedBuffer>>,
    logs: Mutex<VecDeque<(u32, String)>>,
}

/// Quota-backed host API provider (`alloc`/`free`/`log`) for native `ADS_ABI_V1` plugins.
///
/// Tracks all live allocations and releases any remaining heap buffers and `MemoryGovernor`
/// leases when dropped.
#[derive(Debug, Clone)]
pub struct AdsHostApi {
    ctx: Arc<AdsHostContext>,
}

impl AdsHostApi {
    /// Creates an [`AdsHostApi`] charging all plugin allocations to `pool` in `governor`.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>, pool: PoolKind) -> Self {
        Self {
            ctx: Arc::new(AdsHostContext {
                governor,
                pool,
                allocations: Mutex::new(HashMap::new()),
                logs: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Creates an [`AdsHostApi`] mapped deterministically from `kind` to its `MemoryGovernor` pool.
    #[must_use]
    pub fn for_kind(governor: Arc<MemoryGovernor>, kind: PluginKind) -> Self {
        Self::new(governor, pool_for_kind(kind))
    }

    /// Builds the `#[repr(C)]` [`AdsHostApiV1`] vtable backed by `self`.
    ///
    /// The returned `host_ctx` pointer remains valid as long as `self` (or a clone) is alive.
    #[must_use]
    pub fn v1_table(&self) -> AdsHostApiV1 {
        AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: u32::try_from(size_of::<AdsHostApiV1>()).unwrap_or(u32::MAX),
            host_ctx: Arc::as_ptr(&self.ctx).cast_mut().cast::<c_void>(),
            alloc: Some(host_alloc_trampoline),
            free: Some(host_free_trampoline),
            log: Some(host_log_trampoline),
        }
    }

    /// Returns the number of live plugin allocations currently tracked.
    #[must_use]
    pub fn active_allocations(&self) -> usize {
        self.ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns the total bytes currently allocated through [`AdsHostApi`].
    #[must_use]
    pub fn allocated_bytes(&self) -> u64 {
        self.ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(AlignedBuffer::bytes)
            .sum()
    }

    /// Returns current `MemoryGovernor` pool statistics for this host's pool.
    #[must_use]
    pub fn pool_stats(&self) -> PoolStats {
        self.ctx.governor.pool_stats(self.ctx.pool)
    }

    /// Returns captured `(level, message)` log entries emitted by the plugin.
    #[must_use]
    pub fn logs(&self) -> Vec<(u32, String)> {
        self.ctx
            .logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_alloc_trampoline(
    host_ctx: *mut c_void,
    size: usize,
    align: usize,
) -> *mut c_void {
    catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || size == 0 || !align.is_power_of_two() || align < 8 {
            return ptr::null_mut();
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let Ok(mut buf) = ctx
            .governor
            .try_acquire_aligned_buffer(ctx.pool, size, align)
        else {
            return ptr::null_mut();
        };
        let ptr = buf.as_mut_ptr();
        let mut guard = ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(ptr as usize, buf);
        ptr.cast::<c_void>()
    }))
    .unwrap_or(ptr::null_mut())
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_free_trampoline(
    host_ctx: *mut c_void,
    ptr: *mut c_void,
    _size: usize,
    _align: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || ptr.is_null() {
            return;
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let mut guard = ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = guard.remove(&(ptr as usize));
        drop(guard);
        drop(removed);
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_log_trampoline(
    host_ctx: *mut c_void,
    level: u32,
    msg: *const u8,
    len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || msg.is_null() || len == 0 {
            return;
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let capped = len.min(MAX_PLUGIN_LOG_BYTES);
        // SAFETY: Caller promises `[msg, msg + len)` is readable for the duration of the callback.
        let bytes = unsafe { slice::from_raw_parts(msg, capped) };
        let text = String::from_utf8_lossy(bytes).into_owned();
        let mut logs = ctx.logs.lock().unwrap_or_else(PoisonError::into_inner);
        if logs.len() >= MAX_PLUGIN_LOG_ENTRIES {
            logs.pop_front();
        }
        logs.push_back((level, text));
    }));
}

fn validate_descriptor_header(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<(), PluginError> {
    if desc.abi_version != ADS_ABI_V1 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.abi_version,
            expected: ADS_ABI_V1,
        });
    }
    if desc.struct_size < ADS_PLUGIN_MIN_V1_STRUCT_SIZE {
        return Err(PluginError::InvalidStructSize {
            component: "ads_plugin_descriptor_v1_t",
            found: desc.struct_size,
            min: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
        });
    }
    if desc.kind != expected_kind.as_c_u32() {
        return Err(PluginError::PluginKindMismatch {
            expected: expected_kind,
            found: desc.kind,
        });
    }
    Ok(())
}

#[allow(unsafe_code)]
unsafe fn read_ops_vtable<T: Copy>(
    ops_ptr: *const c_void,
    component: &'static str,
    min_size: u32,
) -> Result<T, PluginError> {
    if ops_ptr.is_null() {
        return Err(PluginError::InvalidStructSize {
            component,
            found: 0,
            min: min_size,
        });
    }
    // SAFETY: Caller guarantees non-null `ops_ptr` starts with `uint32_t struct_size` per `ADS_ABI_V1`.
    let ops_size = unsafe { ptr::read_unaligned(ops_ptr.cast::<u32>()) };
    if ops_size < min_size {
        return Err(PluginError::InvalidStructSize {
            component,
            found: ops_size,
            min: min_size,
        });
    }
    // SAFETY: `ops_size >= size_of::<T>()` was just verified.
    Ok(unsafe { ptr::read_unaligned(ops_ptr.cast::<T>()) })
}

const fn require_op(
    present: bool,
    component: &'static str,
    min: u32,
) -> Result<(), PluginError> {
    if present {
        Ok(())
    } else {
        Err(PluginError::InvalidStructSize {
            component,
            found: 0,
            min,
        })
    }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_validator_ops(
    ops_ptr: *const c_void,
) -> Result<AdsValidatorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor*` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsValidatorOpsV1>(
            ops_ptr,
            "ads_validator_ops_v1_t",
            ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    require_op(
        ops.validate_batch.is_some(),
        "ads_validator_ops_v1_t.validate_batch",
        ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
    )?;
    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] returned by a native `ads_plugin_entry_v1` call.
///
/// # Safety
///
/// If `desc.ops` is non-null and `expected_kind` is [`PluginKind::Validator`], `desc.ops` MUST
/// point to a readable `ads_validator_ops_v1_t`-compatible object with at least
/// `size_of::<u32>()` bytes (and at least `ops_size` bytes when `ops_size >= ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE`)
/// that remains valid for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<Option<AdsValidatorOpsV1>, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;

    match expected_kind {
        // SAFETY: Same as function safety contract.
        PluginKind::Validator => unsafe { read_and_validate_validator_ops(desc.ops).map(Some) },
        other => Err(PluginError::UnsupportedPluginKind(other)),
    }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_analyzer_ops(
    ops_ptr: *const c_void,
) -> Result<AdsAnalyzerOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsAnalyzerOpsV1>(
            ops_ptr,
            "ads_analyzer_ops_v1_t",
            ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            ops.analyze_batch.is_some(),
            "ads_analyzer_ops_v1_t.analyze_batch",
        ),
        (
            ops.free_findings.is_some(),
            "ads_analyzer_ops_v1_t.free_findings",
        ),
    ] {
        require_op(present, component, ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_engine_ops(
    ops_ptr: *const c_void,
) -> Result<AdsEngineOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsEngineOpsV1>(
            ops_ptr,
            "ads_engine_ops_v1_t",
            ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            ops.compile_rules.is_some(),
            "ads_engine_ops_v1_t.compile_rules",
        ),
        (
            ops.destroy_program.is_some(),
            "ads_engine_ops_v1_t.destroy_program",
        ),
        (ops.new_scratch.is_some(), "ads_engine_ops_v1_t.new_scratch"),
        (
            ops.destroy_scratch.is_some(),
            "ads_engine_ops_v1_t.destroy_scratch",
        ),
        (ops.scan_window.is_some(), "ads_engine_ops_v1_t.scan_window"),
    ] {
        require_op(present, component, ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_extractor_ops(
    ops_ptr: *const c_void,
) -> Result<AdsExtractorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsExtractorOpsV1>(
            ops_ptr,
            "ads_extractor_ops_v1_t",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (ops.probe.is_some(), "ads_extractor_ops_v1_t.probe"),
        (
            ops.extract_stream.is_some(),
            "ads_extractor_ops_v1_t.extract_stream",
        ),
    ] {
        require_op(present, component, ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_connector_ops(
    ops_ptr: *const c_void,
) -> Result<AdsConnectorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsConnectorOpsV1>(
            ops_ptr,
            "ads_connector_ops_v1_t",
            ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (ops.discover.is_some(), "ads_connector_ops_v1_t.discover"),
        (
            ops.open_object.is_some(),
            "ads_connector_ops_v1_t.open_object",
        ),
        (
            ops.next_row_batch.is_some(),
            "ads_connector_ops_v1_t.next_row_batch",
        ),
        (
            ops.close_object.is_some(),
            "ads_connector_ops_v1_t.close_object",
        ),
        (
            ops.fetch_locator_slice.is_some(),
            "ads_connector_ops_v1_t.fetch_locator_slice",
        ),
    ] {
        require_op(present, component, ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_exporter_ops(
    ops_ptr: *const c_void,
) -> Result<AdsExporterOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_1` caller invariants.
    let ops = unsafe {
        read_ops_vtable::<AdsExporterOpsV1>(
            ops_ptr,
            "ads_exporter_ops_v1_t",
            ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    for (present, component) in [
        (
            !ops.format_id_utf8.is_null(),
            "ads_exporter_ops_v1_t.format_id_utf8",
        ),
        (
            ops.begin_export.is_some(),
            "ads_exporter_ops_v1_t.begin_export",
        ),
        (
            ops.write_object.is_some(),
            "ads_exporter_ops_v1_t.write_object",
        ),
        (
            ops.write_finding.is_some(),
            "ads_exporter_ops_v1_t.write_finding",
        ),
        (
            ops.write_distinct.is_some(),
            "ads_exporter_ops_v1_t.write_distinct",
        ),
        (
            ops.finish_export.is_some(),
            "ads_exporter_ops_v1_t.finish_export",
        ),
    ] {
        require_op(present, component, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1) plugin roles.
///
/// # Safety
///
/// If `desc.ops` is non-null, `desc.ops` MUST point to a readable role-matching `ads_*_ops_v1_t`
/// object with at least `size_of::<u32>()` bytes (and at least `ops_size` bytes when
/// `ops_size >= ADS_*_OPS_MIN_V1_STRUCT_SIZE`) that remains valid for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_1(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe {
        match expected_kind {
            PluginKind::Validator => {
                read_and_validate_validator_ops(desc.ops).map(AdsPluginOpsV1::Validator)
            }
            PluginKind::Analyzer => {
                read_and_validate_analyzer_ops(desc.ops).map(AdsPluginOpsV1::Analyzer)
            }
            PluginKind::Engine => {
                read_and_validate_engine_ops(desc.ops).map(AdsPluginOpsV1::Engine)
            }
            PluginKind::Extractor => {
                read_and_validate_extractor_ops(desc.ops).map(AdsPluginOpsV1::Extractor)
            }
            PluginKind::Connector => {
                read_and_validate_connector_ops(desc.ops).map(AdsPluginOpsV1::Connector)
            }
            PluginKind::Exporter => {
                read_and_validate_exporter_ops(desc.ops).map(AdsPluginOpsV1::Exporter)
            }
        }
    }
}

/// Loaded native `ADS_ABI_V1` validator plugin instance with automatic `shutdown` on [`Drop`].
pub struct NativeValidatorPlugin {
    host: AdsHostApi,
    _host_table: Arc<AdsHostApiV1>,
    plugin_id: Option<String>,
    plugin_version: Option<String>,
    state: *mut c_void,
    shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    ops: AdsValidatorOpsV1,
}

impl fmt::Debug for NativeValidatorPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeValidatorPlugin")
            .field("plugin_id", &self.plugin_id)
            .field("plugin_version", &self.plugin_version)
            .finish_non_exhaustive()
    }
}

impl NativeValidatorPlugin {
    /// Pre-populates `AdsPluginDescriptorV1`, invokes `entry_fn`, validates the descriptor,
    /// and initializes plugin state via `desc.init` if present.
    ///
    /// # Safety
    ///
    /// `entry_fn` MUST be a valid `ADS_ABI_V1` entrypoint adhering to `spec/c/ads_plugin.h`:
    /// - Any non-null `id_utf8` / `version_utf8` pointers written to `out_desc` MUST be valid
    ///   NUL-terminated C strings for the duration of this call.
    /// - Any non-null `ops` / `init` / `shutdown` / `validate_batch` pointers MUST conform to the
    ///   `ADS_ABI_V1` signatures and memory validity invariants, and the backing shared library
    ///   MUST remain loaded until the returned [`NativeValidatorPlugin`] is dropped.
    #[allow(unsafe_code)]
    pub unsafe fn load_with_entry(
        entry_fn: AdsPluginEntryV1Fn,
        expected_kind: PluginKind,
        cfg_json: &[u8],
        host: AdsHostApi,
    ) -> Result<Self, PluginError> {
        // `Arc` pins the heap address without `Box`'s `Unique`/`noalias` retagging when moved into `Self`.
        #[allow(clippy::arc_with_non_send_sync)]
        let host_table = Arc::new(host.v1_table());
        let host_table_ptr = Arc::as_ptr(&host_table);
        let mut desc = AdsPluginDescriptorV1::pre_populated();

        let entry_result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `entry_fn` upholds `ADS_ABI_V1` entrypoint invariants.
            unsafe { entry_fn(host_table_ptr, &raw mut desc) }
        }));

        let Ok(status) = entry_result else {
            return Err(PluginError::PluginInitFailed {
                status: ADS_ERR_INTERNAL_PANIC,
                message: String::from("ads_plugin_entry_v1 panicked"),
            });
        };

        if status != ADS_OK {
            return Err(match status {
                ADS_ERR_ABI_VERSION => PluginError::UnsupportedAbiVersion {
                    found: desc.abi_version,
                    expected: ADS_ABI_V1,
                },
                ADS_ERR_INVALID_STRUCT_SIZE => PluginError::InvalidStructSize {
                    component: "ads_plugin_descriptor_v1_t",
                    found: desc.struct_size,
                    min: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
                },
                _ => PluginError::PluginInitFailed {
                    status,
                    message: String::from("ads_plugin_entry_v1 returned error"),
                },
            });
        }

        // SAFETY: Caller guarantees `desc` pointers populated by `entry_fn` conform to `ADS_ABI_V1`.
        let ops = unsafe { validate_plugin_descriptor(&desc, expected_kind)? }
            .ok_or(PluginError::UnsupportedPluginKind(expected_kind))?;

        // SAFETY: `id_utf8` and `version_utf8`, when non-null, are NUL-terminated C strings per `entry_fn` contract.
        let plugin_id = unsafe { read_optional_cstr(desc.id_utf8) };
        // SAFETY: Same as above.
        let plugin_version = unsafe { read_optional_cstr(desc.version_utf8) };

        let mut state: *mut c_void = ptr::null_mut();
        if let Some(init_fn) = desc.init {
            let cfg_ptr = if cfg_json.is_empty() {
                NonNull::dangling().as_ptr()
            } else {
                cfg_json.as_ptr()
            };

            let init_res = catch_unwind(AssertUnwindSafe(|| {
                // SAFETY: `host_table_ptr` stays valid via `Arc` for plugin lifetime; `cfg_ptr`/`cfg_json.len()` is valid for this call.
                unsafe { init_fn(host_table_ptr, cfg_ptr, cfg_json.len(), &raw mut state) }
            }));

            let Ok(init_status) = init_res else {
                return Err(PluginError::PluginInitFailed {
                    status: ADS_ERR_INTERNAL_PANIC,
                    message: String::from("plugin init callback panicked"),
                });
            };
            if init_status != ADS_OK {
                return Err(PluginError::PluginInitFailed {
                    status: init_status,
                    message: String::from("plugin init returned error"),
                });
            }
        }

        Ok(Self {
            host,
            _host_table: host_table,
            plugin_id,
            plugin_version,
            state,
            shutdown: desc.shutdown,
            ops,
        })
    }

    /// Returns the plugin identifier reported by the descriptor, if provided.
    #[must_use]
    pub fn plugin_id(&self) -> Option<&str> {
        self.plugin_id.as_deref()
    }

    /// Returns the plugin version reported by the descriptor, if provided.
    #[must_use]
    pub fn plugin_version(&self) -> Option<&str> {
        self.plugin_version.as_deref()
    }

    /// Returns a reference to the backing [`AdsHostApi`].
    #[must_use]
    pub const fn host(&self) -> &AdsHostApi {
        &self.host
    }

    /// Invokes `validate_batch` on the loaded native validator plugin.
    pub fn validate_batch(
        &self,
        detector_key: &str,
        candidates: &[&[u8]],
    ) -> Result<Vec<Verdict>, PluginError> {
        let validate_fn = self
            .ops
            .validate_batch
            .ok_or(PluginError::InvalidStructSize {
                component: "ads_validator_ops_v1_t.validate_batch",
                found: 0,
                min: ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
            })?;

        let slices: Vec<AdsSlice> = candidates
            .iter()
            .map(|c| AdsSlice {
                ptr: if c.is_empty() {
                    NonNull::dangling().as_ptr()
                } else {
                    c.as_ptr()
                },
                len: c.len(),
            })
            .collect();
        let mut raw_verdicts = vec![ADS_VERDICT_UNKNOWN; candidates.len()];

        let key_ptr = if detector_key.is_empty() {
            NonNull::<c_char>::dangling().as_ptr()
        } else {
            detector_key.as_ptr().cast::<c_char>()
        };
        let slices_ptr = if slices.is_empty() {
            NonNull::<AdsSlice>::dangling().as_ptr()
        } else {
            slices.as_ptr()
        };
        let out_ptr = if raw_verdicts.is_empty() {
            NonNull::<u8>::dangling().as_ptr()
        } else {
            raw_verdicts.as_mut_ptr()
        };

        #[allow(unsafe_code)]
        let call_res = catch_unwind(AssertUnwindSafe(|| unsafe {
            validate_fn(
                self.state,
                key_ptr,
                detector_key.len(),
                slices_ptr,
                candidates.len(),
                out_ptr,
            )
        }));

        let Ok(status) = call_res else {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INTERNAL_PANIC,
                message: String::from("validate_batch panicked"),
            });
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("validate_batch returned error"),
            });
        }

        raw_verdicts
            .into_iter()
            .map(|b| Verdict::from_u32(u32::from(b)).ok_or(PluginError::InvalidVerdictByte(b)))
            .collect()
    }
}

impl Drop for NativeValidatorPlugin {
    fn drop(&mut self) {
        if let Some(shutdown_fn) = self.shutdown {
            let state = self.state;
            #[allow(unsafe_code)]
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                shutdown_fn(state);
            }));
        }
    }
}

#[allow(unsafe_code)]
unsafe fn read_optional_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Some(cstr.to_string_lossy().into_owned())
}

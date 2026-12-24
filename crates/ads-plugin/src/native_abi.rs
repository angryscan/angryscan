//! Native C11 Plugin ABI v1 (`ADS_ABI_V1`) definitions matching `spec/c/ads_plugin.h`
//! and quota-backed `AdsHostApi` callbacks guarded by `std::panic::catch_unwind`.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, c_char, c_void};
use std::fmt;
use std::mem::{MaybeUninit, offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{AlignedBuffer, MemoryGovernor, PoolKind, PoolStats};
use ads_types::LocatorSegment;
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
/// Native Plugin ABI minor version 1.2 (`ADS_ABI_MINOR_V1_2 = 2` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_MINOR_V1_2: u32 = 2;
/// Native Plugin ABI minor version 1.3 (`ADS_ABI_MINOR_V1_3 = 3` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_MINOR_V1_3: u32 = 3;
/// Native Plugin ABI minor version 1.4 (`ADS_ABI_MINOR_V1_4 = 4` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_MINOR_V1_4: u32 = 4;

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
/// `ADS_ERR_BUFFER_TOO_SMALL = 2`
pub const ADS_ERR_BUFFER_TOO_SMALL: i32 = 2;
/// `ADS_ERR_IO = 11`
pub const ADS_ERR_IO: i32 = 11;
/// `ADS_ERR_RESOURCE_LIMIT = 12`
pub const ADS_ERR_RESOURCE_LIMIT: i32 = 12;
/// `ADS_ERR_ABI_VERSION = 13`
pub const ADS_ERR_ABI_VERSION: i32 = 13;
/// `ADS_ERR_INVALID_STRUCT_SIZE = 14`
pub const ADS_ERR_INVALID_STRUCT_SIZE: i32 = 14;
/// `ADS_ERR_UNSUPPORTED = 15`
pub const ADS_ERR_UNSUPPORTED: i32 = 15;
/// `ADS_ERR_PRECONDITION_FAILED = 16`
pub const ADS_ERR_PRECONDITION_FAILED: i32 = 16;
/// `ADS_ERR_PERMISSION_DENIED = 17`
pub const ADS_ERR_PERMISSION_DENIED: i32 = 17;
/// `ADS_ERR_CANCELLED = 18`
pub const ADS_ERR_CANCELLED: i32 = 18;
/// `ADS_ERR_NOT_FOUND = 19`
pub const ADS_ERR_NOT_FOUND: i32 = 19;
/// `ADS_ERR_AUTH_FAILED = 20`
pub const ADS_ERR_AUTH_FAILED: i32 = 20;
/// `ADS_ERR_LOCKED = 21`
pub const ADS_ERR_LOCKED: i32 = 21;
/// `ADS_ERR_ALREADY_EXISTS = 22`
pub const ADS_ERR_ALREADY_EXISTS: i32 = 22;
/// `ADS_ERR_CURSOR_INVALID = 23`
pub const ADS_ERR_CURSOR_INVALID: i32 = 23;
/// `ADS_ERR_INTERNAL_PANIC = 255`
pub const ADS_ERR_INTERNAL_PANIC: i32 = 255;

/// `ADS_VERDICT_FAIL = 0`
pub const ADS_VERDICT_FAIL: u8 = 0;
/// `ADS_VERDICT_PASS = 1`
pub const ADS_VERDICT_PASS: u8 = 1;
/// `ADS_VERDICT_UNKNOWN = 2`
pub const ADS_VERDICT_UNKNOWN: u8 = 2;

/// `ADS_SPAN_SIGNAL_BOOST_ONLY = 1 << 0`
pub const ADS_SPAN_SIGNAL_BOOST_ONLY: u8 = 1 << 0;

/// `ADS_ENGINE_MATCH_END_ONLY = 1 << 0`
pub const ADS_ENGINE_MATCH_END_ONLY: u8 = 1 << 0;

/// `ADS_ENGINE_RULE_STATUS_REJECTED = 0`
pub const ADS_ENGINE_RULE_STATUS_REJECTED: u8 = 0;
/// `ADS_ENGINE_RULE_STATUS_END_ONLY = 1`
pub const ADS_ENGINE_RULE_STATUS_END_ONLY: u8 = 1;
/// `ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST = 2`
pub const ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST: u8 = 2;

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

/// `ADS_CONNECTOR_CAP_RECORD_STREAM = 1 << 0`
pub const ADS_CONNECTOR_CAP_RECORD_STREAM: u32 = 1 << 0;
/// `ADS_CONNECTOR_CAP_BYTE_READ = 1 << 1`
pub const ADS_CONNECTOR_CAP_BYTE_READ: u32 = 1 << 1;
/// `ADS_CONNECTOR_CAP_RANDOM_ACCESS = 1 << 2`
pub const ADS_CONNECTOR_CAP_RANDOM_ACCESS: u32 = 1 << 2;
/// `ADS_CONNECTOR_CAP_WRITE_BACK = 1 << 3`
pub const ADS_CONNECTOR_CAP_WRITE_BACK: u32 = 1 << 3;
/// `ADS_CONNECTOR_CAP_CURSOR_RESUME = 1 << 4`
pub const ADS_CONNECTOR_CAP_CURSOR_RESUME: u32 = 1 << 4;
/// `ADS_CONNECTOR_CAP_TEST_CONNECTION = 1 << 5`
pub const ADS_CONNECTOR_CAP_TEST_CONNECTION: u32 = 1 << 5;
/// `ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN = 1 << 6`
pub const ADS_CONNECTOR_CAP_FAST_SCAN_PUSHDOWN: u32 = 1 << 6;

/// `ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES = 1 MiB`
pub const ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES: usize = 1024 * 1024;

/// `ADS_OFFSET_MAP_IDENTITY = 1`
pub const ADS_OFFSET_MAP_IDENTITY: u32 = 1;
/// `ADS_OFFSET_MAP_RUNS = 2`
pub const ADS_OFFSET_MAP_RUNS: u32 = 2;

/// `ADS_READ_PLAN_FULL = 0`
pub const ADS_READ_PLAN_FULL: u32 = 0;
/// `ADS_READ_PLAN_FAST_SCAN = 1`
pub const ADS_READ_PLAN_FAST_SCAN: u32 = 1;

/// `ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE = 1 << 0`
pub const ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE: u32 = 1 << 0;

/// `ADS_EXTRACT_OUTCOME_COMPLETED = 1`
pub const ADS_EXTRACT_OUTCOME_COMPLETED: u32 = 1;
/// `ADS_EXTRACT_OUTCOME_SKIPPED = 2`
pub const ADS_EXTRACT_OUTCOME_SKIPPED: u32 = 2;
/// `ADS_EXTRACT_OUTCOME_ESCALATE = 3`
pub const ADS_EXTRACT_OUTCOME_ESCALATE: u32 = 3;

/// `ADS_SKIP_REASON_NONE = 0`
pub const ADS_SKIP_REASON_NONE: u32 = 0;
/// `ADS_SKIP_REASON_ENCRYPTED = 1`
pub const ADS_SKIP_REASON_ENCRYPTED: u32 = 1;
/// `ADS_SKIP_REASON_BINARY_UNSUPPORTED = 2`
pub const ADS_SKIP_REASON_BINARY_UNSUPPORTED: u32 = 2;
/// `ADS_SKIP_REASON_PRE_SCAN_FILTERED = 3`
pub const ADS_SKIP_REASON_PRE_SCAN_FILTERED: u32 = 3;
/// `ADS_SKIP_REASON_UNCHANGED_INCREMENTAL = 4`
pub const ADS_SKIP_REASON_UNCHANGED_INCREMENTAL: u32 = 4;
/// `ADS_SKIP_REASON_ESCALATION_UNAVAILABLE = 5`
pub const ADS_SKIP_REASON_ESCALATION_UNAVAILABLE: u32 = 5;

/// `ADS_ESCALATE_REASON_NONE = 0`
pub const ADS_ESCALATE_REASON_NONE: u32 = 0;
/// `ADS_ESCALATE_REASON_ENCRYPTED = 1`
pub const ADS_ESCALATE_REASON_ENCRYPTED: u32 = 1;
/// `ADS_ESCALATE_REASON_UNSUPPORTED_FILTER = 2`
pub const ADS_ESCALATE_REASON_UNSUPPORTED_FILTER: u32 = 2;
/// `ADS_ESCALATE_REASON_UNMAPPABLE_FONT = 3`
pub const ADS_ESCALATE_REASON_UNMAPPABLE_FONT: u32 = 3;
/// `ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY = 4`
pub const ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY: u32 = 4;
/// `ADS_ESCALATE_REASON_XFA_FORM = 5`
pub const ADS_ESCALATE_REASON_XFA_FORM: u32 = 5;
/// `ADS_ESCALATE_REASON_COMPLEX_LAYOUT = 6`
pub const ADS_ESCALATE_REASON_COMPLEX_LAYOUT: u32 = 6;
/// `ADS_ESCALATE_REASON_CORRUPT_STRUCTURE = 7`
pub const ADS_ESCALATE_REASON_CORRUPT_STRUCTURE: u32 = 7;
/// `ADS_ESCALATE_REASON_FORMAT_SPECIFIC = 8`
pub const ADS_ESCALATE_REASON_FORMAT_SPECIFIC: u32 = 8;

/// `ADS_EXPORT_OBJECT_STATUS_AFFECTED = 1`
pub const ADS_EXPORT_OBJECT_STATUS_AFFECTED: u32 = 1;
/// `ADS_EXPORT_OBJECT_STATUS_CLEAN = 2`
pub const ADS_EXPORT_OBJECT_STATUS_CLEAN: u32 = 2;
/// `ADS_EXPORT_OBJECT_STATUS_SKIPPED = 3`
pub const ADS_EXPORT_OBJECT_STATUS_SKIPPED: u32 = 3;
/// `ADS_EXPORT_OBJECT_STATUS_ERRORED = 4`
pub const ADS_EXPORT_OBJECT_STATUS_ERRORED: u32 = 4;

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
    /// Size of this struct (`ADS_HOST_API_MIN_V1_1_STRUCT_SIZE` or `ADS_HOST_API_V1_2_STRUCT_SIZE`).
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
    /// Optional v1.2 absolute UTF-8 path to `<plugins_modules_dir>/<id>/`.
    pub module_dir_utf8: *const c_char,
    /// Byte length of `module_dir_utf8`.
    pub module_dir_len: usize,
}

/// Minimum required `struct_size` for `ads_host_api_v1_t` (v1.1 prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_HOST_API_MIN_V1_1_STRUCT_SIZE: u32 = (offset_of!(AdsHostApiV1, log)
    + size_of::<Option<unsafe extern "C" fn(*mut c_void, u32, *const u8, usize)>>())
    as u32;

/// Full `struct_size` for `ads_host_api_v1_t` (v1.2).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_HOST_API_V1_2_STRUCT_SIZE: u32 = size_of::<AdsHostApiV1>() as u32;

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
    /// Bitflags controlling how the host interprets this span signal (`ADS_SPAN_SIGNAL_*`).
    pub signal_flags: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: [u8; 4],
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
    /// Match bitflags (`ADS_ENGINE_MATCH_END_ONLY`; unknown bits ignored).
    pub match_flags: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: [u8; 3],
    /// Inclusive byte start offset in the scanned window (ignored when `ADS_ENGINE_MATCH_END_ONLY` is set).
    pub start: usize,
    /// Exclusive byte end offset in the scanned window.
    pub end: usize,
}

/// Compiled engine program metadata matching `ads_engine_program_info_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsEngineProgramInfoV1 {
    /// Size of this struct (set by host on input; plugin writes up to `min(host, plugin)`).
    pub struct_size: u32,
    /// Number of rules successfully compiled (`som_rule_count + end_only_rule_count`).
    pub compiled_rule_count: u32,
    /// Number of rules compiled with `SOM_LEFTMOST` support.
    pub som_rule_count: u32,
    /// Number of rules compiled in end-only mode.
    pub end_only_rule_count: u32,
    /// Number of rules rejected during compilation.
    pub rejected_rule_count: u32,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u32,
    /// Compiled database memory footprint in bytes.
    pub database_bytes: u64,
    /// Per-thread scratch memory footprint in bytes.
    pub scratch_bytes: u64,
}

/// Full `struct_size` for `ads_engine_program_info_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE: u32 = size_of::<AdsEngineProgramInfoV1>() as u32;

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
    /// v1.3: Probes whether the current CPU/platform supports this engine.
    pub probe_platform: Option<unsafe extern "C" fn(state: *mut c_void) -> i32>,
    /// v1.3: Queries compiled program metadata and per-rule compilation statuses.
    pub get_program_info: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            prog: *const c_void,
            out_info: *mut AdsEngineProgramInfoV1,
            out_rule_statuses: *mut u8,
            rule_statuses_cap: usize,
            out_rule_status_count: *mut usize,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_engine_ops_v1_t` (v1.1 5-callback prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE: u32 = (offset_of!(AdsEngineOpsV1, scan_window)
    + size_of::<
        Option<
            unsafe extern "C" fn(
                *mut c_void,
                *const c_void,
                *mut c_void,
                *const u8,
                usize,
                *mut AdsEngineMatchV1,
                usize,
                *mut usize,
            ) -> i32,
        >,
    >()) as u32;

/// Full `struct_size` for `ads_engine_ops_v1_t` (v1.3).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_OPS_V1_3_STRUCT_SIZE: u32 = size_of::<AdsEngineOpsV1>() as u32;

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

/// Offset-map entry matching `ads_offset_map_entry_v1_2_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsOffsetMapEntryV1_2 {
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
    /// Explicit alignment padding.
    pub reserved: [u8; 6],
}

/// Reverse UTF-8-to-raw offset map matching `ads_offset_map_v1_2_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsOffsetMapV1_2 {
    /// Size of this struct (`ADS_OFFSET_MAP_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Offset map variant (`ADS_OFFSET_MAP_IDENTITY` or `ADS_OFFSET_MAP_RUNS`).
    pub kind: u32,
    /// Inclusive raw byte start offset of the chunk.
    pub raw_start: u64,
    /// Exclusive raw byte end offset of the chunk.
    pub raw_end: u64,
    /// Total decoded UTF-8 byte length.
    pub utf8_len: u64,
    /// Pointer to run entries (`ADS_OFFSET_MAP_RUNS`).
    pub entries: *const AdsOffsetMapEntryV1_2,
    /// Number of entries in `entries`.
    pub entry_count: usize,
}

/// Full `struct_size` for `ads_offset_map_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_OFFSET_MAP_V1_2_STRUCT_SIZE: u32 = size_of::<AdsOffsetMapV1_2>() as u32;

/// 64-bit locator segment matching `ads_locator_segment_v1_2_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsLocatorSegmentV1_2 {
    /// Size of this struct (`ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Segment kind (`ADS_LOCATOR_*`).
    pub kind: u32,
    /// 1-based page index (`DocumentPage`), 0-based row (`SpreadsheetCell`), or 64-bit hint.
    pub page_or_row: u64,
    /// 0-based column index (`SpreadsheetCell`).
    pub col: u64,
    /// Non-zero when `start`/`end` byte range is populated.
    pub has_byte_range: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 7],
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

/// Full `struct_size` for `ads_locator_segment_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE: u32 = size_of::<AdsLocatorSegmentV1_2>() as u32;

/// Owned record field v1.2 matching `ads_record_field_v1_2_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsRecordFieldV1_2 {
    /// Size of this struct (`ADS_RECORD_FIELD_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// UTF-8 field/column name.
    pub name_utf8: *const c_char,
    /// Byte length of `name_utf8`.
    pub name_len: usize,
    /// UTF-8 field value text.
    pub value_utf8: *const c_char,
    /// Byte length of `value_utf8`.
    pub value_len: usize,
    /// Optional relative 64-bit locator segments for this field.
    pub locator_segments: *const AdsLocatorSegmentV1_2,
    /// Number of entries in `locator_segments`.
    pub locator_segment_count: usize,
    /// Optional reverse offset map for `value_utf8`.
    pub offset_map: *const AdsOffsetMapV1_2,
}

/// Full `struct_size` for `ads_record_field_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_RECORD_FIELD_V1_2_STRUCT_SIZE: u32 = size_of::<AdsRecordFieldV1_2>() as u32;

/// Extractor capabilities matching `ads_extractor_capabilities_v1_2_t` in `spec/c/ads_plugin.h`.
///
/// # Pointer Lifetime Contract
///
/// `format_name_utf8` and `supported_formats_utf8` remain valid for the lifetime of `state`
/// until `shutdown(state)` is called.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractorCapabilitiesV1_2 {
    /// Size of this struct (`ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Non-zero when the extractor emits nested child streams.
    pub is_container: u8,
    /// Non-zero when `ReadPlan::FastScan` sampling is supported.
    pub supports_fast_scan: u8,
    /// Non-zero when structured record batches are emitted.
    pub supports_structured_records: u8,
    /// Non-zero when random-access byte striping is supported.
    pub supports_random_access_striping: u8,
    /// Non-zero when sequential inputs must be materialized to random-access first.
    pub requires_random_access: u8,
    /// Non-zero when `resolve_locator_text` / `resolve_archive_entry` is supported.
    pub supports_reveal_resolve: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 6],
    /// Primary canonical format name UTF-8 pointer.
    pub format_name_utf8: *const c_char,
    /// Byte length of `format_name_utf8`.
    pub format_name_len: usize,
    /// Semicolon-separated supported formats UTF-8 pointer (e.g. `"rar;cab;iso"`).
    pub supported_formats_utf8: *const c_char,
    /// Byte length of `supported_formats_utf8`.
    pub supported_formats_len: usize,
}

/// Full `struct_size` for `ads_extractor_capabilities_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE: u32 =
    size_of::<AdsExtractorCapabilitiesV1_2>() as u32;

/// Extraction context matching `ads_extract_context_v1_2_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractContextV1_2 {
    /// Size of this struct (`ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Read plan kind (`ADS_READ_PLAN_FULL` or `ADS_READ_PLAN_FAST_SCAN`).
    pub read_plan_kind: u32,
    /// Deterministic `SplitMix64` seed for `FastScan`.
    pub fast_scan_seed: u64,
    /// Number of sampled strata windows for `FastScan`.
    pub fast_scan_num_windows: u64,
    /// Byte size per sampled window for `FastScan`.
    pub fast_scan_window_size: u64,
    /// Maximum container nesting depth.
    pub max_depth: u32,
    /// Current container nesting depth (`0` for root object).
    pub current_depth: u32,
    /// Maximum container entries permitted.
    pub max_entries: u64,
    /// Maximum cumulative expanded bytes permitted.
    pub max_expanded_bytes: u64,
    /// Minimum expanded bytes before ratio checks trigger.
    pub min_ratio_check_bytes: u64,
    /// Maximum expansion ratio `expanded / compressed`.
    pub max_expansion_ratio: u64,
    /// Maximum nested CPU threads permitted.
    pub max_cpu_threads: u32,
    /// Bitflags controlling host-advertised extraction context capabilities (`ADS_EXTRACT_CTX_FLAG_*`).
    pub flags: u32,
    /// Optional filename UTF-8 pointer.
    pub file_name_utf8: *const c_char,
    /// Byte length of `file_name_utf8`.
    pub file_name_len: usize,
    /// Optional extension UTF-8 pointer (without leading dot).
    pub extension_utf8: *const c_char,
    /// Byte length of `extension_utf8`.
    pub extension_len: usize,
    /// Optional MIME hint UTF-8 pointer.
    pub mime_hint_utf8: *const c_char,
    /// Byte length of `mime_hint_utf8`.
    pub mime_hint_len: usize,
}

/// Full `struct_size` for `ads_extract_context_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExtractContextV1_2>() as u32;

/// Extraction outcome matching `ads_extract_outcome_v1_2_t` in `spec/c/ads_plugin.h`.
///
/// # Pointer Lifetime Contract
///
/// `encoding_utf8`, `detected_format_utf8`, and `detail_utf8` remain valid until the next call
/// to any method of this plugin on the same thread, or until `shutdown(state)` / thread exit.
/// The host MUST copy these strings immediately before the next call.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractOutcomeV1_2 {
    /// Size of this struct (`ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Outcome kind (`ADS_EXTRACT_OUTCOME_*`).
    pub kind: u32,
    /// Non-zero when sampling skipped portions of the input (`FastScan`).
    pub estimated: u8,
    /// Explicit alignment padding.
    pub reserved: [u8; 3],
    /// Skip reason code (`ADS_SKIP_REASON_*`).
    pub skip_reason_code: u32,
    /// Escalation reason code (`ADS_ESCALATE_REASON_*`).
    pub escalate_reason_code: u32,
    /// Explicit alignment padding.
    pub reserved2: u32,
    /// Optional detected character encoding UTF-8 pointer.
    pub encoding_utf8: *const c_char,
    /// Byte length of `encoding_utf8`.
    pub encoding_len: usize,
    /// Optional detected format UTF-8 pointer (for multi-format extractors).
    pub detected_format_utf8: *const c_char,
    /// Byte length of `detected_format_utf8`.
    pub detected_format_len: usize,
    /// Optional diagnostic detail UTF-8 pointer.
    pub detail_utf8: *const c_char,
    /// Byte length of `detail_utf8`.
    pub detail_len: usize,
}

/// Full `struct_size` for `ads_extract_outcome_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExtractOutcomeV1_2>() as u32;

/// Host sink callbacks passed to `extract_stream` / `extract_stream_v2`, matching `ads_extractor_sink_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExtractorSinkV1 {
    /// Size of this struct (`>= ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE`).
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
    /// v1.2: Emits an extracted UTF-8 text chunk with an optional [`AdsOffsetMapV1_2`].
    pub emit_chunk_v2: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            utf8_ptr: *const u8,
            utf8_len: usize,
            base_offset: u64,
            has_base_offset: u8,
            encoding_utf8: *const c_char,
            encoding_len: usize,
            offset_map: *const AdsOffsetMapV1_2,
        ) -> i32,
    >,
    /// v1.2: Pushes a 64-bit locator segment onto the active locator stack.
    pub push_locator_v2: Option<
        unsafe extern "C" fn(sink_ctx: *mut c_void, segment: *const AdsLocatorSegmentV1_2) -> i32,
    >,
    /// v1.2: Opens a streaming child entry with 64-bit locator and MIME hint.
    pub open_child_stream_v2: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            entry_path_utf8: *const c_char,
            entry_path_len: usize,
            known_len: u64,
            has_known_len: u8,
            locator: *const AdsLocatorSegmentV1_2,
            mime_hint_utf8: *const c_char,
            mime_hint_len: usize,
            out_child: *mut AdsChildStreamV1,
        ) -> i32,
    >,
    /// v1.2: Emits a structured record batch with 64-bit locator segments and offset maps.
    pub emit_record_batch_v2: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            fields: *const AdsRecordFieldV1_2,
            field_count: usize,
        ) -> i32,
    >,
    /// v1.2: Emits incremental byte and structural progress.
    pub emit_progress: Option<
        unsafe extern "C" fn(
            sink_ctx: *mut c_void,
            scanned_bytes_delta: u64,
            structural_unit_utf8: *const c_char,
            structural_unit_len: usize,
            current: u64,
            has_total: u8,
            total: u64,
        ) -> i32,
    >,
    /// v1.2: Signals intentional object skip (`ADS_SKIP_REASON_*`).
    pub skip: Option<unsafe extern "C" fn(sink_ctx: *mut c_void, reason_code: u32) -> i32>,
}

/// Minimum required `struct_size` for `ads_extractor_sink_v1_t` (v1.1 prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE: u32 =
    (offset_of!(AdsExtractorSinkV1, check_cancelled)
        + size_of::<Option<unsafe extern "C" fn(*mut c_void) -> u8>>()) as u32;

/// Full `struct_size` for `ads_extractor_sink_v1_t` (v1.2).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACTOR_SINK_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExtractorSinkV1>() as u32;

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
    /// Extracts text chunks, record batches, or child streams (v1.1).
    pub extract_stream: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            source: *const AdsExtractorSourceV1,
            sink: *const AdsExtractorSinkV1,
        ) -> i32,
    >,
    /// v1.2: Returns static extractor capability flags and supported formats.
    pub get_capabilities: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            out_caps: *mut AdsExtractorCapabilitiesV1_2,
        ) -> i32,
    >,
    /// v1.2: Extracts text chunks, record batches, or child streams with full context and outcome.
    pub extract_stream_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            source: *const AdsExtractorSourceV1,
            ctx: *const AdsExtractContextV1_2,
            sink: *const AdsExtractorSinkV1,
            out_outcome: *mut AdsExtractOutcomeV1_2,
        ) -> i32,
    >,
    /// v1.2: Resolves leaf text JSON (`<= 1 MiB`) for Reveal without exposing keys/catalog.
    pub resolve_locator_text: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            source: *const AdsExtractorSourceV1,
            segments: *const AdsLocatorSegmentV1_2,
            segment_count: usize,
            out_json_buf: *mut AdsMutableSliceV1,
        ) -> i32,
    >,
    /// v1.2: Streams a single archive entry into `out_child_stream` for Reveal.
    pub resolve_archive_entry: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            source: *const AdsExtractorSourceV1,
            entry_path_utf8: *const c_char,
            entry_path_len: usize,
            out_child_stream: *const AdsChildStreamV1,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_extractor_ops_v1_t` (v1.1 prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE: u32 =
    (offset_of!(AdsExtractorOpsV1, extract_stream)
        + size_of::<
            Option<
                unsafe extern "C" fn(
                    *mut c_void,
                    *const AdsHostApiV1,
                    *const AdsExtractorSourceV1,
                    *const AdsExtractorSinkV1,
                ) -> i32,
            >,
        >()) as u32;

/// Full `struct_size` for `ads_extractor_ops_v1_t` (v1.2).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExtractorOpsV1>() as u32;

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
    pub on_object:
        Option<unsafe extern "C" fn(ctx: *mut c_void, obj: *const AdsDiscoveredObjectV1) -> i32>,
    /// Emits a pre-scan skipped item.
    pub on_skipped:
        Option<unsafe extern "C" fn(ctx: *mut c_void, bytes: u64, skip_reason_code: u32) -> i32>,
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

/// Connector capabilities matching `ads_connector_capabilities_v1_4_t` in `spec/c/ads_plugin.h`.
///
/// # Pointer Lifetime Contract
///
/// `uri_schemes_utf8` (semicolon-separated URI schemes) remains valid for the lifetime of `state`
/// until `shutdown(state)` is called.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorCapabilitiesV1_4 {
    /// Size of this struct (`ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Bitmask of `ADS_CONNECTOR_CAP_*` flags.
    pub cap_flags: u32,
    /// Maximum recommended concurrent open handles.
    pub max_concurrent_opens: u32,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u32,
    /// Semicolon-separated URI schemes UTF-8 pointer (e.g. `"s3;s3a"`).
    pub uri_schemes_utf8: *const c_char,
    /// Byte length of `uri_schemes_utf8`.
    pub uri_schemes_len: usize,
}

/// Full `struct_size` for `ads_connector_capabilities_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorCapabilitiesV1_4>() as u32;

/// Discovery context matching `ads_connector_discover_ctx_v1_4_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorDiscoverCtxV1_4 {
    /// Size of this struct (`ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Read plan kind (`ADS_READ_PLAN_FULL` or `ADS_READ_PLAN_FAST_SCAN`).
    pub read_plan_kind: u32,
    /// Maximum file size in bytes (`0` means unlimited).
    pub max_file_size_bytes: u64,
    /// Optional JSON array of include globs UTF-8 pointer.
    pub include_globs_json_utf8: *const c_char,
    /// Byte length of `include_globs_json_utf8`.
    pub include_globs_json_len: usize,
    /// Optional JSON array of exclude globs UTF-8 pointer.
    pub exclude_globs_json_utf8: *const c_char,
    /// Byte length of `exclude_globs_json_utf8`.
    pub exclude_globs_json_len: usize,
}

/// Full `struct_size` for `ads_connector_discover_ctx_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorDiscoverCtxV1_4>() as u32;

/// Object open options matching `ads_connector_open_opts_v1_4_t` in `spec/c/ads_plugin.h`.
///
/// # Pointer Lifetime Contract
///
/// `cancel_ctx` MUST live in pinned/heap state inside the host handle until `close_object(state, handle)`
/// returns (never on the stack). On cooperative cancellation, the plugin returns `ADS_ERR_CANCELLED`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorOpenOptsV1_4 {
    /// Size of this struct (`ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Open mode (`ADS_CONNECTOR_OPEN_*`).
    pub mode: u32,
    /// Read plan kind (`ADS_READ_PLAN_FULL` or `ADS_READ_PLAN_FAST_SCAN`).
    pub read_plan_kind: u32,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u32,
    /// Maximum rows to read under `FastScan` pushdown (`0` means unlimited).
    pub fast_scan_max_rows: u64,
    /// Maximum bytes to read under `FastScan` pushdown (`0` means unlimited).
    pub fast_scan_max_bytes: u64,
    /// Optional opaque resume cursor UTF-8 pointer.
    pub resume_cursor_utf8: *const c_char,
    /// Byte length of `resume_cursor_utf8`.
    pub resume_cursor_len: usize,
    /// Optional cooperative cancellation context pointer (heap/pinned until `close_object`).
    pub cancel_ctx: *mut c_void,
    /// Optional cooperative cancellation predicate returning non-zero when cancelled.
    pub check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
}

/// Full `struct_size` for `ads_connector_open_opts_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OPEN_OPTS_V1_4_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorOpenOptsV1_4>() as u32;

/// Atomic object metadata captured from an open READ handle matching `ads_connector_object_meta_v1_4_t`.
///
/// # Pointer Lifetime Contract
///
/// `etag_or_inode_utf8` and `content_type_utf8` remain valid until the next call on `handle`
/// or `close_object`; the host MUST copy immediately.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorObjectMetaV1_4 {
    /// Size of this struct (`ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Non-zero when `total_len` is populated.
    pub has_total_len: u8,
    /// Non-zero when `mtime_ns` is populated.
    pub has_mtime_ns: u8,
    /// Non-zero when `read_bytes_at` is supported on this handle.
    pub supports_random_access: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u8,
    /// Total byte length when `has_total_len != 0`.
    pub total_len: u64,
    /// Modification timestamp in nanoseconds since Unix epoch when `has_mtime_ns != 0`.
    pub mtime_ns: i64,
    /// Optional `ETag` or inode identifier UTF-8 pointer.
    pub etag_or_inode_utf8: *const c_char,
    /// Byte length of `etag_or_inode_utf8`.
    pub etag_or_inode_len: usize,
    /// Optional MIME content type UTF-8 pointer.
    pub content_type_utf8: *const c_char,
    /// Byte length of `content_type_utf8`.
    pub content_type_len: usize,
}

/// Full `struct_size` for `ads_connector_object_meta_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorObjectMetaV1_4>() as u32;

/// Single row of v1.2 64-bit record fields returned by `next_row_batch_v2`, matching `ads_record_row_v1_4_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsRecordRowV1_4 {
    /// Size of this struct (`ADS_RECORD_ROW_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u32,
    /// Pointer to v1.2 field array (with 64-bit locator segments).
    pub fields: *const AdsRecordFieldV1_2,
    /// Number of fields in `fields`.
    pub field_count: usize,
}

/// Full `struct_size` for `ads_record_row_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_RECORD_ROW_V1_4_STRUCT_SIZE: u32 = size_of::<AdsRecordRowV1_4>() as u32;

/// Write-back request passed to `write_object`, matching `ads_connector_write_req_v1_4_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorWriteReqV1_4 {
    /// Size of this struct (`ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Non-zero when `expected_mtime_ns` is populated.
    pub has_expected_mtime_ns: u8,
    /// Non-zero when `expected_size_bytes` is populated.
    pub has_expected_size_bytes: u8,
    /// Non-zero when `expected_etag_utf8` is populated (ignored when `0`).
    pub has_expected_etag: u8,
    /// Non-zero when `content_sha256` is populated.
    pub has_content_sha256: u8,
    /// Non-zero when a backup copy must be created prior to overwrite.
    pub create_backup_copy: u8,
    /// Explicit alignment padding (16 bytes total before `total_bytes`, 0 implicit padding).
    pub reserved: [u8; 7],
    /// Total byte size of the new masked object payload.
    pub total_bytes: u64,
    /// Expected original object size in bytes (for SMB TOCTOU verification).
    pub expected_size_bytes: u64,
    /// Expected original object mtime in nanoseconds since Unix epoch.
    pub expected_mtime_ns: i64,
    /// Optional SHA-256 digest of the new masked payload.
    pub content_sha256: [u8; 32],
    /// Target opaque key UTF-8 pointer.
    pub opaque_key_utf8: *const c_char,
    /// Byte length of `opaque_key_utf8`.
    pub opaque_key_len: usize,
    /// Expected original `ETag` UTF-8 pointer (ignored when `has_expected_etag == 0`).
    pub expected_etag_utf8: *const c_char,
    /// Byte length of `expected_etag_utf8`.
    pub expected_etag_len: usize,
    /// Optional MIME content type UTF-8 pointer.
    pub content_type_utf8: *const c_char,
    /// Byte length of `content_type_utf8`.
    pub content_type_len: usize,
    /// Optional backup file extension UTF-8 pointer.
    pub backup_ext_utf8: *const c_char,
    /// Byte length of `backup_ext_utf8`.
    pub backup_ext_len: usize,
    /// Opaque reader context passed to `read` and `check_cancelled`.
    pub reader_ctx: *mut c_void,
    /// Streaming payload read callback (`*out_read == 0` indicates EOF).
    pub read: Option<
        unsafe extern "C" fn(
            reader_ctx: *mut c_void,
            out_buf: *mut u8,
            max_bytes: usize,
            out_read: *mut usize,
        ) -> i32,
    >,
    /// Optional cooperative cancellation predicate returning non-zero when cancelled.
    pub check_cancelled: Option<unsafe extern "C" fn(reader_ctx: *mut c_void) -> u8>,
}

/// Full `struct_size` for `ads_connector_write_req_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_WRITE_REQ_V1_4_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorWriteReqV1_4>() as u32;

/// Write-back result populated by `write_object`, matching `ads_connector_write_result_v1_4_t`.
///
/// # No-Retry-After-Mutation Contract
///
/// The plugin MUST check `backup_uri_buf.cap` strictly BEFORE any remote mutation (returning
/// `ADS_ERR_BUFFER_TOO_SMALL` safely before mutating). After committing the write, returning
/// `ADS_ERR_BUFFER_TOO_SMALL` is forbidden: if `new_etag` exceeds `new_etag_buf.cap`, the plugin
/// writes a prefix ending on a valid UTF-8 character boundary, sets `new_etag_truncated = 1`,
/// and returns `ADS_OK`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorWriteResultV1_4 {
    /// Size of this struct (`ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Non-zero when `new_mtime_ns` is populated.
    pub has_new_mtime_ns: u8,
    /// Non-zero when `new_content_sha256` is populated.
    pub has_new_sha256: u8,
    /// Non-zero when `new_etag` was truncated to fit `new_etag_buf.cap`.
    pub new_etag_truncated: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u8,
    /// Size of the newly written object in bytes.
    pub new_size_bytes: u64,
    /// Modification timestamp of the newly written object in nanoseconds since Unix epoch.
    pub new_mtime_ns: i64,
    /// Caller-allocated buffer (`>= 4 KiB`) for the new `ETag`.
    pub new_etag_buf: AdsMutableSliceV1,
    /// Caller-allocated buffer for the created backup URI.
    pub backup_uri_buf: AdsMutableSliceV1,
    /// Optional SHA-256 digest of the newly written object.
    pub new_content_sha256: [u8; 32],
}

/// Full `struct_size` for `ads_connector_write_result_v1_4_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorWriteResultV1_4>() as u32;

/// Connector operations vtable matching `ads_connector_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorOpsV1 {
    /// Size of the operations struct (`>= ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Discovers objects or tables/collections in the external source (v1.1).
    pub discover: Option<
        unsafe extern "C" fn(state: *mut c_void, discover_cb: *const AdsDiscoverCallbacksV1) -> i32,
    >,
    /// Opens an object by `opaque_key` in the requested `mode` (`ADS_CONNECTOR_OPEN_*`) (v1.1).
    pub open_object: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            opaque_key_utf8: *const c_char,
            opaque_key_len: usize,
            mode: u32,
            out_handle: *mut *mut c_void,
        ) -> i32,
    >,
    /// Pulls the next batch of record rows (`*out_row_count == 0` at EOF) (v1.1).
    pub next_row_batch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            handle: *mut c_void,
            out_rows: *mut *const AdsRecordRowV1,
            out_row_count: *mut usize,
        ) -> i32,
    >,
    /// Closes an object handle opened via `open_object` or `open_object_v2`.
    pub close_object: Option<unsafe extern "C" fn(state: *mut c_void, handle: *mut c_void)>,
    /// Fetches raw bytes for a locator (`uri` + JSON-encoded `segments`) into `out_buf` (v1.1).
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
    /// v1.4: Returns static connector capabilities and URI schemes.
    pub get_capabilities: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            out_caps: *mut AdsConnectorCapabilitiesV1_4,
        ) -> i32,
    >,
    /// v1.4: Tests connectivity to the external source.
    pub test_connection: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            cancel_ctx: *mut c_void,
            check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
            out_detail_utf8: *mut AdsMutableSliceV1,
        ) -> i32,
    >,
    /// v1.4: Discovers objects with `ReadPlan`, size limit, and glob pushdown context.
    pub discover_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            ctx: *const AdsConnectorDiscoverCtxV1_4,
            discover_cb: *const AdsDiscoverCallbacksV1,
        ) -> i32,
    >,
    /// v1.4: Opens an object with `ReadPlan`, cursor resume, and cancellation options.
    pub open_object_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            opaque_key_utf8: *const c_char,
            opaque_key_len: usize,
            opts: *const AdsConnectorOpenOptsV1_4,
            out_handle: *mut *mut c_void,
        ) -> i32,
    >,
    /// v1.4: Captures atomic object metadata from an open handle without a separate HEAD request.
    pub get_object_meta: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            handle: *mut c_void,
            out_meta: *mut AdsConnectorObjectMetaV1_4,
        ) -> i32,
    >,
    /// v1.4: Sequential byte read on an open handle (`*out_read == 0` at EOF).
    pub read_bytes: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            handle: *mut c_void,
            out_buf: *mut u8,
            max_bytes: usize,
            out_read: *mut usize,
        ) -> i32,
    >,
    /// v1.4: Thread-safe (`&self`) random-access byte read at `offset` on an open handle.
    pub read_bytes_at: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            handle: *mut c_void,
            offset: u64,
            out_buf: *mut u8,
            max_bytes: usize,
            out_read: *mut usize,
        ) -> i32,
    >,
    /// v1.4: Pulls the next batch of 64-bit record rows and optional resume cursor.
    pub next_row_batch_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            handle: *mut c_void,
            out_rows: *mut *const AdsRecordRowV1_4,
            out_row_count: *mut usize,
            out_cursor_utf8: *mut *const c_char,
            out_cursor_len: *mut usize,
        ) -> i32,
    >,
    /// v1.4: Atomically writes masked bytes back to the external source with TOCTOU preconditions.
    pub write_object: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            req: *const AdsConnectorWriteReqV1_4,
            out_result: *mut AdsConnectorWriteResultV1_4,
        ) -> i32,
    >,
    /// v1.4: Resolves a canonical URI back to its connector `opaque_key`.
    pub resolve_uri_to_key: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            uri_utf8: *const c_char,
            uri_len: usize,
            out_opaque_key: *mut AdsMutableSliceV1,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_connector_ops_v1_t` (v1.1 5-callback prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE: u32 =
    (offset_of!(AdsConnectorOpsV1, fetch_locator_slice)
        + size_of::<
            Option<
                unsafe extern "C" fn(
                    *mut c_void,
                    *const c_char,
                    usize,
                    *const u8,
                    usize,
                    *mut AdsMutableSliceV1,
                ) -> i32,
            >,
        >()) as u32;

/// Full `struct_size` for `ads_connector_ops_v1_t` (v1.4).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE: u32 = size_of::<AdsConnectorOpsV1>() as u32;

/// Host output sink callbacks passed to `begin_export` / `begin_export_v2`, matching `ads_export_sink_v1_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportSinkV1 {
    /// Size of this struct (`>= ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Explicit alignment padding.
    pub reserved: u32,
    /// Opaque host sink context.
    pub sink_ctx: *mut c_void,
    /// Writes encoded export bytes to the host output stream.
    pub write:
        Option<unsafe extern "C" fn(sink_ctx: *mut c_void, ptr: *const u8, len: usize) -> i32>,
    /// Flushes buffered output on the host stream.
    pub flush: Option<unsafe extern "C" fn(sink_ctx: *mut c_void) -> i32>,
    /// v1.2: Returns non-zero if export was cancelled by the host.
    pub check_cancelled: Option<unsafe extern "C" fn(sink_ctx: *mut c_void) -> u8>,
}

/// Minimum required `struct_size` for `ads_export_sink_v1_t` (v1.1 prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE: u32 = (offset_of!(AdsExportSinkV1, flush)
    + size_of::<Option<unsafe extern "C" fn(*mut c_void) -> i32>>())
    as u32;

/// Full `struct_size` for `ads_export_sink_v1_t` (v1.2).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORT_SINK_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExportSinkV1>() as u32;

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

/// Scanned object summary v1.2 passed to `write_object_v2`, matching `ads_export_object_v1_2_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportObjectV1_2 {
    /// Size of this struct (`ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Terminal object status (`ADS_EXPORT_OBJECT_STATUS_*`).
    pub status: u32,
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
    /// Total object bytes.
    pub total_bytes: u64,
    /// Total findings emitted for this object.
    pub finding_count: u64,
    /// Bytes actually scanned.
    pub scanned_bytes: u64,
    /// Distinct normalized values found in this object.
    pub distinct_value_count: u64,
    /// Optional skip reason code string (`status == Skipped`).
    pub skip_reason_utf8: *const c_char,
    /// Byte length of `skip_reason_utf8`.
    pub skip_reason_len: usize,
    /// Optional diagnostic error message (`status == Errored`).
    pub error_message_utf8: *const c_char,
    /// Byte length of `error_message_utf8`.
    pub error_message_len: usize,
}

/// Full `struct_size` for `ads_export_object_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExportObjectV1_2>() as u32;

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

/// Finding record DTO v1.2 passed to `write_finding_v2` (includes optional `value_hmac`), matching `ads_export_finding_v1_2_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportFindingV1_2 {
    /// Size of this struct (`ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE`).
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
    /// Optional normalized value HMAC hex UTF-8 pointer (`NULL` unless `include_value_hmac = true`).
    pub value_hmac_utf8: *const c_char,
    /// Byte length of `value_hmac_utf8`.
    pub value_hmac_len: usize,
}

/// Full `struct_size` for `ads_export_finding_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExportFindingV1_2>() as u32;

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

/// Distinct-value summary DTO v1.2 passed to `write_distinct_v2` (includes optional `value_hmac`), matching `ads_export_distinct_v1_2_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsExportDistinctV1_2 {
    /// Size of this struct (`ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE`).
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
    /// Optional normalized value HMAC hex UTF-8 pointer (`NULL` unless `include_value_hmac = true`).
    pub value_hmac_utf8: *const c_char,
    /// Byte length of `value_hmac_utf8`.
    pub value_hmac_len: usize,
}

/// Full `struct_size` for `ads_export_distinct_v1_2_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExportDistinctV1_2>() as u32;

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
    /// Starts an export session and returns an opaque `export_ctx` (v1.1).
    pub begin_export: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            meta_json: *const u8,
            meta_json_len: usize,
            sink_write_cb: *const AdsExportSinkV1,
            out_export_ctx: *mut *mut c_void,
        ) -> i32,
    >,
    /// Writes a scanned object summary record (v1.1).
    pub write_object: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            object: *const AdsExportObjectV1,
        ) -> i32,
    >,
    /// Writes an occurrence finding DTO (v1.1).
    pub write_finding: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            finding: *const AdsExportFindingV1,
        ) -> i32,
    >,
    /// Writes a distinct-value summary DTO (v1.1).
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
    /// v1.2: Starts an export session with host callbacks (`module_dir_utf8`, `alloc`, `log`).
    pub begin_export_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            meta_json: *const u8,
            meta_json_len: usize,
            sink_write_cb: *const AdsExportSinkV1,
            out_export_ctx: *mut *mut c_void,
        ) -> i32,
    >,
    /// v1.2: Writes a scanned object summary record with Stage B status (`Affected`/`Clean`/`Skipped`/`Errored`).
    pub write_object_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            object: *const AdsExportObjectV1_2,
        ) -> i32,
    >,
    /// v1.2: Writes an occurrence finding DTO with optional `value_hmac`.
    pub write_finding_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            finding: *const AdsExportFindingV1_2,
        ) -> i32,
    >,
    /// v1.2: Writes a distinct-value summary DTO with optional `value_hmac`.
    pub write_distinct_v2: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            export_ctx: *mut c_void,
            distinct: *const AdsExportDistinctV1_2,
        ) -> i32,
    >,
    /// v1.2: Aborts and cleans up an in-progress export session on cancellation or error.
    pub abort_export: Option<unsafe extern "C" fn(state: *mut c_void, export_ctx: *mut c_void)>,
}

/// Minimum required `struct_size` for `ads_exporter_ops_v1_t` (v1.1 prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE: u32 = (offset_of!(AdsExporterOpsV1, finish_export)
    + size_of::<Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32>>())
    as u32;

/// Full `struct_size` for `ads_exporter_ops_v1_t` (v1.2).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE: u32 = size_of::<AdsExporterOpsV1>() as u32;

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
    module_dir: Option<String>,
    allocations: Mutex<HashMap<usize, AlignedBuffer>>,
    logs: Mutex<VecDeque<(u32, String)>>,
}

/// Quota-backed host API provider (`alloc`/`free`/`log`/`module_dir`) for native `ADS_ABI_V1` plugins.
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
                module_dir: None,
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

    /// Attaches `<plugins_modules_dir>/<id>/` (`module_dir_utf8`) for v1.2 native modules.
    #[must_use]
    pub fn with_module_dir(mut self, dir: impl Into<String>) -> Self {
        let dir_str = dir.into();
        if let Some(ctx) = Arc::get_mut(&mut self.ctx) {
            ctx.module_dir = Some(dir_str);
            return self;
        }
        Self {
            ctx: Arc::new(AdsHostContext {
                governor: Arc::clone(&self.ctx.governor),
                pool: self.ctx.pool,
                module_dir: Some(dir_str),
                allocations: Mutex::new(HashMap::new()),
                logs: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Returns the configured `module_dir`, if set.
    #[must_use]
    pub fn module_dir(&self) -> Option<&str> {
        self.ctx.module_dir.as_deref()
    }

    /// Builds the `#[repr(C)]` [`AdsHostApiV1`] vtable backed by `self`.
    ///
    /// The returned `host_ctx` and `module_dir_utf8` pointers remain valid as long as `self`
    /// (or a clone) is alive.
    #[must_use]
    pub fn v1_table(&self) -> AdsHostApiV1 {
        let (module_dir_utf8, module_dir_len) = match self.ctx.module_dir.as_deref() {
            Some(dir) if !dir.is_empty() => (dir.as_ptr().cast::<c_char>(), dir.len()),
            Some(_) => (NonNull::<c_char>::dangling().as_ptr().cast_const(), 0),
            None => (ptr::null(), 0),
        };
        AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: ADS_HOST_API_V1_2_STRUCT_SIZE,
            host_ctx: Arc::as_ptr(&self.ctx).cast_mut().cast::<c_void>(),
            alloc: Some(host_alloc_trampoline),
            free: Some(host_free_trampoline),
            log: Some(host_log_trampoline),
            module_dir_utf8,
            module_dir_len,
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
    let mut out = MaybeUninit::<T>::zeroed();
    // Never copy a partial v1.2 tail (`min_size < ops_size < size_of::<T>()`), which
    // would populate `Option<unsafe extern "C" fn>` with a torn pointer.
    let copy_bytes = if (ops_size as usize) >= size_of::<T>() {
        size_of::<T>()
    } else {
        min_size as usize
    };
    // SAFETY: `ops_ptr` is readable for at least `ops_size` bytes (`>= min_size`), and
    // `copy_bytes <= size_of::<T>()`, leaving any absent or partial trailing v1.2 fields zeroed (`None`).
    unsafe {
        ptr::copy_nonoverlapping(
            ops_ptr.cast::<u8>(),
            out.as_mut_ptr().cast::<u8>(),
            copy_bytes,
        );
        Ok(out.assume_init())
    }
}

const fn require_op(present: bool, component: &'static str, min: u32) -> Result<(), PluginError> {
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

#[allow(unsafe_code)]
unsafe fn read_and_validate_extractor_ops_v1_2(
    ops_ptr: *const c_void,
) -> Result<AdsExtractorOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_2`.
    let ops = unsafe {
        read_ops_vtable::<AdsExtractorOpsV1>(
            ops_ptr,
            "ads_extractor_ops_v1_t",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?
    };
    require_op(
        ops.probe.is_some(),
        "ads_extractor_ops_v1_t.probe",
        ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
    )?;
    if ops.struct_size >= ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE {
        for (present, component) in [
            (
                ops.get_capabilities.is_some(),
                "ads_extractor_ops_v1_t.get_capabilities",
            ),
            (
                ops.extract_stream_v2.is_some(),
                "ads_extractor_ops_v1_t.extract_stream_v2",
            ),
        ] {
            require_op(present, component, ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE)?;
        }
    } else {
        require_op(
            ops.extract_stream.is_some(),
            "ads_extractor_ops_v1_t.extract_stream",
            ADS_EXTRACTOR_OPS_MIN_V1_STRUCT_SIZE,
        )?;
    }
    Ok(ops)
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_exporter_ops_v1_2(
    ops_ptr: *const c_void,
) -> Result<AdsExporterOpsV1, PluginError> {
    // SAFETY: Forwarded from `validate_plugin_descriptor_v1_2`.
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
            ops.finish_export.is_some(),
            "ads_exporter_ops_v1_t.finish_export",
        ),
    ] {
        require_op(present, component, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE)?;
    }
    if ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE {
        for (present, component) in [
            (
                ops.begin_export_v2.is_some(),
                "ads_exporter_ops_v1_t.begin_export_v2",
            ),
            (
                ops.write_object_v2.is_some(),
                "ads_exporter_ops_v1_t.write_object_v2",
            ),
            (
                ops.write_finding_v2.is_some(),
                "ads_exporter_ops_v1_t.write_finding_v2",
            ),
            (
                ops.write_distinct_v2.is_some(),
                "ads_exporter_ops_v1_t.write_distinct_v2",
            ),
            (
                ops.abort_export.is_some(),
                "ads_exporter_ops_v1_t.abort_export",
            ),
        ] {
            require_op(present, component, ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE)?;
        }
    } else {
        for (present, component) in [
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
        ] {
            require_op(present, component, ADS_EXPORTER_OPS_MIN_V1_STRUCT_SIZE)?;
        }
    }
    Ok(ops)
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1 and additive v1.2) plugin roles.
///
/// Accepts both v1.1 ops tables (`struct_size >= ADS_*_OPS_MIN_V1_STRUCT_SIZE`) and v1.2 ops
/// tables (`struct_size >= ADS_*_OPS_V1_2_STRUCT_SIZE`), validating v1.2 required callbacks when
/// a v1.2 ops table is advertised.
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_2(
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
            PluginKind::Connector => {
                read_and_validate_connector_ops(desc.ops).map(AdsPluginOpsV1::Connector)
            }
            PluginKind::Extractor => {
                read_and_validate_extractor_ops_v1_2(desc.ops).map(AdsPluginOpsV1::Extractor)
            }
            PluginKind::Exporter => {
                read_and_validate_exporter_ops_v1_2(desc.ops).map(AdsPluginOpsV1::Exporter)
            }
        }
    }
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1, v1.2, and additive v1.3)
/// plugin roles.
///
/// Requires `desc.flags` (`abi_minor`) to be in `ADS_ABI_MINOR_V1_1..=ADS_ABI_MINOR_V1_3`.
/// For [`PluginKind::Engine`], accepts both v1.1 5-callback ops tables
/// (`struct_size >= ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE`, zero-initializing v1.3 tail fields to
/// `None`) and v1.3 7-callback ops tables (`struct_size >= ADS_ENGINE_OPS_V1_3_STRUCT_SIZE`).
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_3(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;
    if desc.flags < ADS_ABI_MINOR_V1_1 || desc.flags > ADS_ABI_MINOR_V1_3 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.flags,
            expected: ADS_ABI_MINOR_V1_3,
        });
    }

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe { validate_plugin_descriptor_v1_2(desc, expected_kind) }
}

#[allow(unsafe_code)]
unsafe fn read_and_validate_connector_ops_v1_4(
    desc: &AdsPluginDescriptorV1,
) -> Result<AdsConnectorOpsV1, PluginError> {
    if desc.ops.is_null() {
        return Err(PluginError::InvalidStructSize {
            component: "ads_connector_ops_v1_t",
            found: 0,
            min: ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        });
    }
    // SAFETY: Caller guarantees non-null `desc.ops` begins with `uint32_t struct_size`.
    let ops_size = unsafe { ptr::read_unaligned(desc.ops.cast::<u32>()) };
    if ops_size < ADS_CONNECTOR_OPS_MIN_V1_STRUCT_SIZE {
        return Err(PluginError::InvalidStructSize {
            component: "ads_connector_ops_v1_t",
            found: ops_size,
            min: ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        });
    }
    if ops_size < ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE {
        // SAFETY: Caller guarantees non-null `desc.id_utf8` is a NUL-terminated C string.
        let plugin_id = unsafe { read_optional_cstr(desc.id_utf8) }
            .unwrap_or_else(|| String::from("<unknown>"));
        return Err(PluginError::ConnectorAbiTooOld {
            plugin_id,
            found_struct_size: ops_size,
            required_struct_size: ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        });
    }

    // SAFETY: `ops_size >= ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE == size_of::<AdsConnectorOpsV1>()`.
    let ops = unsafe {
        read_ops_vtable::<AdsConnectorOpsV1>(
            desc.ops,
            "ads_connector_ops_v1_t",
            ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE,
        )?
    };

    for (present, name) in [
        (ops.close_object.is_some(), "close_object"),
        (ops.get_capabilities.is_some(), "get_capabilities"),
        (ops.discover_v2.is_some(), "discover_v2"),
        (ops.open_object_v2.is_some(), "open_object_v2"),
        (ops.get_object_meta.is_some(), "get_object_meta"),
        (ops.resolve_uri_to_key.is_some(), "resolve_uri_to_key"),
    ] {
        if !present {
            return Err(PluginError::InvalidDescriptor(format!(
                "v1.4 connector ops missing required callback '{name}'"
            )));
        }
    }

    Ok(ops)
}

/// Validates that optional v1.4 connector callbacks required by `cap_flags` are non-null.
///
/// Callbacks whose corresponding capability bit is not set in `cap_flags` may be `None`.
pub fn validate_connector_ops_for_capabilities(
    ops: &AdsConnectorOpsV1,
    cap_flags: u32,
) -> Result<(), PluginError> {
    let checks = [
        (
            ADS_CONNECTOR_CAP_TEST_CONNECTION,
            ops.test_connection.is_some(),
            "test_connection",
            "ADS_CONNECTOR_CAP_TEST_CONNECTION",
        ),
        (
            ADS_CONNECTOR_CAP_BYTE_READ,
            ops.read_bytes.is_some(),
            "read_bytes",
            "ADS_CONNECTOR_CAP_BYTE_READ",
        ),
        (
            ADS_CONNECTOR_CAP_RANDOM_ACCESS,
            ops.read_bytes_at.is_some(),
            "read_bytes_at",
            "ADS_CONNECTOR_CAP_RANDOM_ACCESS",
        ),
        (
            ADS_CONNECTOR_CAP_RECORD_STREAM,
            ops.next_row_batch_v2.is_some(),
            "next_row_batch_v2",
            "ADS_CONNECTOR_CAP_RECORD_STREAM",
        ),
        (
            ADS_CONNECTOR_CAP_WRITE_BACK,
            ops.write_object.is_some(),
            "write_object",
            "ADS_CONNECTOR_CAP_WRITE_BACK",
        ),
    ];

    for (flag, present, callback_name, flag_name) in checks {
        if (cap_flags & flag) != 0 && !present {
            return Err(PluginError::InvalidDescriptor(format!(
                "connector declared {flag_name} but '{callback_name}' callback is null"
            )));
        }
    }

    Ok(())
}

/// Validates an [`AdsPluginDescriptorV1`] for all 6 `ADS_ABI_V1` (v1.1–v1.4) plugin roles.
///
/// Requires `desc.flags` (`abi_minor`) to be in `ADS_ABI_MINOR_V1_1..=ADS_ABI_MINOR_V1_4`.
/// - For [`PluginKind::Connector`]: requires `ops.struct_size >= ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE`
///   (returning [`PluginError::ConnectorAbiTooOld`] for older v1.1 connectors) and non-null
///   always-required callbacks (`close_object`, `get_capabilities`, `discover_v2`, `open_object_v2`,
///   `get_object_meta`, `resolve_uri_to_key`), returning [`PluginError::InvalidDescriptor`] if any
///   required callback is null. Optional callbacks gated by `cap_flags` are validated post-`init`
///   via [`validate_connector_ops_for_capabilities`].
/// - For all other 5 roles: preserves full v1.1–v1.3 compatibility.
///
/// # Safety
///
/// Same safety invariants as [`validate_plugin_descriptor_v1_1`].
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor_v1_4(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<AdsPluginOpsV1, PluginError> {
    validate_descriptor_header(desc, expected_kind)?;
    if desc.flags < ADS_ABI_MINOR_V1_1 || desc.flags > ADS_ABI_MINOR_V1_4 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.flags,
            expected: ADS_ABI_MINOR_V1_4,
        });
    }

    if expected_kind == PluginKind::Connector {
        // SAFETY: Caller guarantees `desc.ops` matches `PluginKind::Connector` when non-null.
        return unsafe {
            read_and_validate_connector_ops_v1_4(desc).map(AdsPluginOpsV1::Connector)
        };
    }

    // SAFETY: Caller guarantees `desc.ops` matches `expected_kind` when non-null.
    unsafe { validate_plugin_descriptor_v1_2(desc, expected_kind) }
}

#[allow(unsafe_code)]
unsafe fn decode_c_utf8_required(ptr: *const c_char, len: usize) -> Result<String, i32> {
    if len == 0 {
        return Ok(String::new());
    }
    if ptr.is_null() {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is valid for the duration of this call.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)
}

#[allow(unsafe_code)]
unsafe fn decode_c_utf8_optional(ptr: *const c_char, len: usize) -> Result<Option<String>, i32> {
    if ptr.is_null() {
        return if len == 0 {
            Ok(None)
        } else {
            Err(ADS_ERR_INVALID_ARGUMENT)
        };
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is valid for the duration of this call.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes)
        .map(|s| Some(s.to_owned()))
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)
}

/// Decodes a C-ABI v1.2 [`AdsLocatorSegmentV1_2`] into a core [`LocatorSegment`], enforcing
/// coordinate bounds (`DocumentPage` and `SpreadsheetCell` reject values `> u32::MAX` with
/// [`ADS_ERR_INVALID_ARGUMENT`]) while preserving 64-bit/string `DbRecord` `row_locator` without
/// truncation.
///
/// # Safety
///
/// All non-null UTF-8 string pointers in `seg` MUST be readable for their corresponding byte
/// lengths for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn decode_locator_segment_v1_2(
    seg: &AdsLocatorSegmentV1_2,
) -> Result<LocatorSegment, i32> {
    if seg.struct_size < ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE {
        return Err(ADS_ERR_INVALID_STRUCT_SIZE);
    }
    match seg.kind {
        ADS_LOCATOR_FILE_BYTE_RANGE => Ok(LocatorSegment::FileByteRange {
            start: seg.start,
            end: seg.end,
        }),
        ADS_LOCATOR_ARCHIVE_ENTRY => {
            // SAFETY: Forwarded from function safety contract.
            let path = unsafe { decode_c_utf8_required(seg.primary_utf8, seg.primary_len)? };
            Ok(LocatorSegment::ArchiveEntry { path })
        }
        ADS_LOCATOR_DOCUMENT_PAGE => {
            let page = u32::try_from(seg.page_or_row).map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
            Ok(LocatorSegment::DocumentPage { page })
        }
        ADS_LOCATOR_SPREADSHEET_CELL => {
            let row = u32::try_from(seg.page_or_row).map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
            let col = u32::try_from(seg.col).map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
            // SAFETY: Forwarded from function safety contract.
            let sheet = unsafe { decode_c_utf8_required(seg.primary_utf8, seg.primary_len)? };
            Ok(LocatorSegment::SpreadsheetCell { sheet, row, col })
        }
        ADS_LOCATOR_DB_CELL => {
            // SAFETY: Forwarded from function safety contract.
            let table = unsafe { decode_c_utf8_required(seg.primary_utf8, seg.primary_len)? };
            // SAFETY: Forwarded from function safety contract.
            let column = unsafe { decode_c_utf8_required(seg.secondary_utf8, seg.secondary_len)? };
            Ok(LocatorSegment::DbCell {
                table,
                pk_hash: seg.pk_hash,
                column,
            })
        }
        ADS_LOCATOR_JSON_PATH => {
            // SAFETY: Forwarded from function safety contract.
            let path = unsafe { decode_c_utf8_required(seg.primary_utf8, seg.primary_len)? };
            Ok(LocatorSegment::JsonPath { path })
        }
        ADS_LOCATOR_DB_RECORD => {
            // SAFETY: Forwarded from function safety contract.
            let schema = unsafe { decode_c_utf8_optional(seg.schema_utf8, seg.schema_len)? };
            // SAFETY: Forwarded from function safety contract.
            let table = unsafe { decode_c_utf8_required(seg.primary_utf8, seg.primary_len)? };
            // SAFETY: Forwarded from function safety contract.
            let row_locator =
                unsafe { decode_c_utf8_required(seg.secondary_utf8, seg.secondary_len)? };
            // SAFETY: Forwarded from function safety contract.
            let column = unsafe { decode_c_utf8_required(seg.column_utf8, seg.column_len)? };
            let byte_range = (seg.has_byte_range != 0).then_some((seg.start, seg.end));
            Ok(LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                byte_range,
            })
        }
        _ => Err(ADS_ERR_INVALID_ARGUMENT),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_context_v1_2_flags_layout_and_constant() {
        assert_eq!(ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE, 1 << 0);
        assert_eq!(offset_of!(AdsExtractContextV1_2, struct_size), 0);
        assert_eq!(offset_of!(AdsExtractContextV1_2, flags), 76);
        assert_eq!(offset_of!(AdsExtractContextV1_2, file_name_utf8), 80);
        assert_eq!(
            ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE as usize,
            size_of::<AdsExtractContextV1_2>()
        );
    }
}

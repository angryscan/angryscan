//! Extractor plugin C-ABI v1/v1.2 probe, source, sink, context, outcome, and operations vtable.

use std::ffi::{c_char, c_void};
use std::mem::{offset_of, size_of};

use super::types::{
    AdsHostApiV1, AdsLocatorSegmentV1, AdsLocatorSegmentV1_2, AdsMutableSliceV1, AdsOffsetMapV1_2,
    AdsRecordFieldV1, AdsRecordFieldV1_2, AdsSlice,
};

/// `ADS_PROBE_MATCH_NONE = 0`
pub const ADS_PROBE_MATCH_NONE: u8 = 0;
/// `ADS_PROBE_MATCH_EXTENSION_ONLY = 1`
pub const ADS_PROBE_MATCH_EXTENSION_ONLY: u8 = 1;
/// `ADS_PROBE_MATCH_MAGIC = 2`
pub const ADS_PROBE_MATCH_MAGIC: u8 = 2;
/// `ADS_PROBE_MATCH_CONTAINER_SPECIALIZED = 3`
pub const ADS_PROBE_MATCH_CONTAINER_SPECIALIZED: u8 = 3;

/// `ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES = 1 MiB`
pub const ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES: usize = 1024 * 1024;

/// `ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE = 1 << 0`
pub const ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE: u32 = 1 << 0;

/// `ADS_EXTRACT_OUTCOME_COMPLETED = 1`
pub const ADS_EXTRACT_OUTCOME_COMPLETED: u32 = 1;
/// `ADS_EXTRACT_OUTCOME_SKIPPED = 2`
pub const ADS_EXTRACT_OUTCOME_SKIPPED: u32 = 2;
/// `ADS_EXTRACT_OUTCOME_ESCALATE = 3`
pub const ADS_EXTRACT_OUTCOME_ESCALATE: u32 = 3;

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

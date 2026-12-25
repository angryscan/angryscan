//! Exporter plugin C-ABI v1/v1.2 sink, object/finding/distinct DTOs, and operations vtable.

use std::ffi::{c_char, c_void};
use std::mem::{offset_of, size_of};

use super::types::AdsHostApiV1;

/// `ADS_EXPORT_OBJECT_STATUS_AFFECTED = 1`
pub const ADS_EXPORT_OBJECT_STATUS_AFFECTED: u32 = 1;
/// `ADS_EXPORT_OBJECT_STATUS_CLEAN = 2`
pub const ADS_EXPORT_OBJECT_STATUS_CLEAN: u32 = 2;
/// `ADS_EXPORT_OBJECT_STATUS_SKIPPED = 3`
pub const ADS_EXPORT_OBJECT_STATUS_SKIPPED: u32 = 3;
/// `ADS_EXPORT_OBJECT_STATUS_ERRORED = 4`
pub const ADS_EXPORT_OBJECT_STATUS_ERRORED: u32 = 4;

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

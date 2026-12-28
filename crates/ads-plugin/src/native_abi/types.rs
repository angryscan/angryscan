//! Core `ADS_ABI_V1` version, status, locator, record-field, host-table, and descriptor types.

use std::ffi::{c_char, c_void};
use std::mem::{offset_of, size_of};
use std::ptr;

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
/// Native Plugin ABI minor version 1.5 (`ADS_ABI_MINOR_V1_5 = 5` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_MINOR_V1_5: u32 = 5;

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

/// `ADS_OFFSET_MAP_IDENTITY = 1`
pub const ADS_OFFSET_MAP_IDENTITY: u32 = 1;
/// `ADS_OFFSET_MAP_RUNS = 2`
pub const ADS_OFFSET_MAP_RUNS: u32 = 2;

/// `ADS_READ_PLAN_FULL = 0`
pub const ADS_READ_PLAN_FULL: u32 = 0;
/// `ADS_READ_PLAN_FAST_SCAN = 1`
pub const ADS_READ_PLAN_FAST_SCAN: u32 = 1;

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

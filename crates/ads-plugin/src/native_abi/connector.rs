//! Connector plugin C-ABI v1/v1.4/v1.5 capabilities, discovery, hierarchy browsing, read,
//! write-back, and operations vtable.

use std::ffi::{c_char, c_void};
use std::mem::{offset_of, size_of};

use crate::error::PluginError;

use super::types::{AdsHostApiV1, AdsMutableSliceV1, AdsRecordFieldV1, AdsRecordFieldV1_2};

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
/// `ADS_CONNECTOR_CAP_LIST_CHILDREN = 1 << 7`
pub const ADS_CONNECTOR_CAP_LIST_CHILDREN: u32 = 1 << 7;
/// `ADS_CONNECTOR_CAP_MULTI_ROOT = 1 << 8`
pub const ADS_CONNECTOR_CAP_MULTI_ROOT: u32 = 1 << 8;

/// `ADS_CONNECTOR_CHILD_KIND_DIR = 1`
pub const ADS_CONNECTOR_CHILD_KIND_DIR: u32 = 1;
/// `ADS_CONNECTOR_CHILD_KIND_PREFIX = 2`
pub const ADS_CONNECTOR_CHILD_KIND_PREFIX: u32 = 2;
/// `ADS_CONNECTOR_CHILD_KIND_BUCKET = 3`
pub const ADS_CONNECTOR_CHILD_KIND_BUCKET: u32 = 3;
/// `ADS_CONNECTOR_CHILD_KIND_SCHEMA = 4`
pub const ADS_CONNECTOR_CHILD_KIND_SCHEMA: u32 = 4;
/// `ADS_CONNECTOR_CHILD_KIND_TABLE = 5`
pub const ADS_CONNECTOR_CHILD_KIND_TABLE: u32 = 5;
/// `ADS_CONNECTOR_CHILD_KIND_COLLECTION = 6`
pub const ADS_CONNECTOR_CHILD_KIND_COLLECTION: u32 = 6;
/// `ADS_CONNECTOR_CHILD_KIND_FILE = 7`
pub const ADS_CONNECTOR_CHILD_KIND_FILE: u32 = 7;
/// `ADS_CONNECTOR_CHILD_KIND_DATABASE = 8`
pub const ADS_CONNECTOR_CHILD_KIND_DATABASE: u32 = 8;

/// `ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN = 0`
pub const ADS_CONNECTOR_HAS_CHILDREN_UNKNOWN: u8 = 0;
/// `ADS_CONNECTOR_HAS_CHILDREN_FALSE = 1`
pub const ADS_CONNECTOR_HAS_CHILDREN_FALSE: u8 = 1;
/// `ADS_CONNECTOR_HAS_CHILDREN_TRUE = 2`
pub const ADS_CONNECTOR_HAS_CHILDREN_TRUE: u8 = 2;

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
    /// Size of this struct (`ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE` or `ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE`).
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
    /// v1.5 tail: Optional JSON array of selected root opaque keys UTF-8 pointer.
    pub selected_roots_json_utf8: *const c_char,
    /// v1.5 tail: Byte length of `selected_roots_json_utf8`.
    pub selected_roots_json_len: usize,
}

/// v1.4 prefix `struct_size` for `ads_connector_discover_ctx_v1_4_t` (48 bytes on 64-bit).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE: u32 =
    (offset_of!(AdsConnectorDiscoverCtxV1_4, exclude_globs_json_len) + size_of::<usize>()) as u32;

/// Full v1.5 `struct_size` for `ads_connector_discover_ctx_v1_4_t` (64 bytes on 64-bit).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE: u32 =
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

/// Single hierarchy child entry emitted by `list_children`, matching `ads_connector_child_entry_v1_5_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(clippy::pub_underscore_fields)]
pub struct AdsConnectorChildEntryV1_5 {
    /// Size of this struct (`ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Child entry kind (`ADS_CONNECTOR_CHILD_KIND_*`).
    pub entry_kind: u32,
    /// Hint indicating whether this node has children (`ADS_CONNECTOR_HAS_CHILDREN_*`).
    pub has_children_hint: u8,
    /// Non-zero when `item_count_hint` is populated.
    pub has_item_count_hint: u8,
    /// Non-zero when `size_bytes` is populated.
    pub has_size_bytes: u8,
    /// Explicit alignment padding (must be zeroed).
    pub _reserved0: u8,
    /// Explicit alignment padding (must be zeroed; aligns `item_count_hint` to offset 16).
    pub _reserved1: u32,
    /// Optional approximate child/item count when `has_item_count_hint != 0`.
    pub item_count_hint: u64,
    /// Optional byte size when `has_size_bytes != 0`.
    pub size_bytes: u64,
    /// Opaque child key UTF-8 pointer.
    pub opaque_key_utf8: *const c_char,
    /// Byte length of `opaque_key_utf8`.
    pub opaque_key_len: usize,
    /// Human-readable display name UTF-8 pointer.
    pub display_name_utf8: *const c_char,
    /// Byte length of `display_name_utf8`.
    pub display_name_len: usize,
}

/// Full `struct_size` for `ads_connector_child_entry_v1_5_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorChildEntryV1_5>() as u32;

/// Request passed to `list_children`, matching `ads_connector_list_req_v1_5_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsConnectorListReqV1_5 {
    /// Size of this struct (`ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Maximum entries per page (`0` = default 200; `> 1000` returns `ADS_ERR_INVALID_ARGUMENT`).
    pub page_size: u32,
    /// Optional parent node opaque key UTF-8 pointer (`NULL`/empty lists roots).
    pub parent_key_utf8: *const c_char,
    /// Byte length of `parent_key_utf8`.
    pub parent_key_len: usize,
    /// Optional prefix filter UTF-8 pointer.
    pub prefix_filter_utf8: *const c_char,
    /// Byte length of `prefix_filter_utf8`.
    pub prefix_filter_len: usize,
    /// Optional pagination cursor UTF-8 pointer (max 4 KiB).
    pub cursor_utf8: *const c_char,
    /// Byte length of `cursor_utf8`.
    pub cursor_len: usize,
    /// Optional cooperative cancellation context pointer.
    pub cancel_ctx: *mut c_void,
    /// Optional cooperative cancellation predicate returning non-zero when cancelled.
    pub check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
}

/// Full `struct_size` for `ads_connector_list_req_v1_5_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_LIST_REQ_V1_5_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorListReqV1_5>() as u32;

/// Host callbacks passed to `list_children`, matching `ads_connector_list_callbacks_v1_5_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(clippy::pub_underscore_fields)]
pub struct AdsConnectorListCallbacksV1_5 {
    /// Size of this struct (`ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Explicit alignment padding (must be zeroed).
    pub _reserved: u32,
    /// Opaque host callback context pointer.
    pub ctx: *mut c_void,
    /// Emits a single child entry; returning `0` requests early stop.
    pub on_entry: Option<
        unsafe extern "C" fn(ctx: *mut c_void, entry: *const AdsConnectorChildEntryV1_5) -> u8,
    >,
    /// Reports end-of-page pagination cursor and truncation flag.
    pub on_page_end: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            next_cursor_utf8: *const c_char,
            next_cursor_len: usize,
            truncated: u8,
        ),
    >,
}

/// Full `struct_size` for `ads_connector_list_callbacks_v1_5_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_LIST_CALLBACKS_V1_5_STRUCT_SIZE: u32 =
    size_of::<AdsConnectorListCallbacksV1_5>() as u32;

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
    /// v1.5: Lists direct children of a container node (or roots when `parent_key` is empty).
    pub list_children: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            req: *const AdsConnectorListReqV1_5,
            cb: *const AdsConnectorListCallbacksV1_5,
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

/// v1.4 `struct_size` for `ads_connector_ops_v1_t` (v1.1 + 10 v1.4 callbacks).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE: u32 =
    (offset_of!(AdsConnectorOpsV1, resolve_uri_to_key)
        + size_of::<
            Option<
                unsafe extern "C" fn(
                    *mut c_void,
                    *const c_char,
                    usize,
                    *mut AdsMutableSliceV1,
                ) -> i32,
            >,
        >()) as u32;

/// Full `struct_size` for `ads_connector_ops_v1_t` (v1.5, including `list_children`).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE: u32 = size_of::<AdsConnectorOpsV1>() as u32;

/// Validates that optional v1.4/v1.5 connector callbacks required by `cap_flags` are non-null.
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
        (
            ADS_CONNECTOR_CAP_LIST_CHILDREN,
            ops.list_children.is_some(),
            "list_children",
            "ADS_CONNECTOR_CAP_LIST_CHILDREN",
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

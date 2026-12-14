//! Isolated `unsafe` FFI trampolines and `ads_plugin_entry_v1` descriptor writer.
//!
//! Every `extern "C"` callback is wrapped in `std::panic::catch_unwind` so Rust panics never
//! unwind across the C11-ABI boundary.

pub mod analyzer;
pub mod connector;
pub mod engine;
pub mod exporter;
pub mod extractor;
pub mod validator;

use std::ffi::{c_char, c_void};
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;
use std::str;

use ads_plugin::native_abi::{
    ADS_ABI_V1, ADS_LOCATOR_ARCHIVE_ENTRY, ADS_LOCATOR_DB_CELL, ADS_LOCATOR_DB_RECORD,
    ADS_LOCATOR_DOCUMENT_PAGE, ADS_LOCATOR_FILE_BYTE_RANGE, ADS_LOCATOR_JSON_PATH,
    ADS_LOCATOR_SPREADSHEET_CELL, ADS_PLUGIN_MIN_V1_STRUCT_SIZE, AdsAnalyzerOpsV1,
    AdsConnectorOpsV1, AdsEngineOpsV1, AdsExporterOpsV1, AdsExtractorOpsV1, AdsHostApiV1,
    AdsLocatorSegmentV1, AdsPluginDescriptorV1, AdsValidatorOpsV1,
};

use crate::error::{
    ADS_ERR_ABI_VERSION, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_STRUCT_SIZE, ADS_OK, SdkError,
};
use crate::host::HostContext;
use crate::traits::{LocatorSegment, NativePlugin, OwnedLocatorSegment};

mod sealed {
    pub trait VtableOps {}
}

impl sealed::VtableOps for AdsValidatorOpsV1 {}
impl sealed::VtableOps for AdsAnalyzerOpsV1 {}
impl sealed::VtableOps for AdsEngineOpsV1 {}
impl sealed::VtableOps for AdsExtractorOpsV1 {}
impl sealed::VtableOps for AdsConnectorOpsV1 {}
impl sealed::VtableOps for AdsExporterOpsV1 {}

/// Wrapper allowing static C ops vtables (containing raw function/string pointers) to be `Sync`.
///
/// Sealed to the six `ADS_ABI_V1` ops table types and constructible only via the crate's
/// `const fn *_vtable` helpers.
#[derive(Debug)]
#[repr(transparent)]
pub struct StaticVtable<T: sealed::VtableOps>(T);

#[allow(unsafe_code)]
// SAFETY: `StaticVtable<T>` is sealed to immutable `ADS_ABI_V1` vtables containing only
// `u32`/`u8` fields, `const` function pointers, and `'static` C-string pointers.
unsafe impl<T: sealed::VtableOps> Sync for StaticVtable<T> {}

impl<T: sealed::VtableOps> StaticVtable<T> {
    pub(crate) const fn new(ops: T) -> Self {
        Self(ops)
    }

    /// Returns an erased `*const c_void` pointer to the inner vtable.
    #[must_use]
    pub const fn as_void_ptr(&self) -> *const c_void {
        (&raw const self.0).cast::<c_void>()
    }
}

#[allow(clippy::cast_possible_truncation)]
pub(super) const fn u32_size_of<T>() -> u32 {
    size_of::<T>() as u32
}

pub(super) fn err_status(err: &SdkError) -> i32 {
    if err.status() == ADS_OK {
        ADS_ERR_INVALID_ARGUMENT
    } else {
        err.status()
    }
}

#[allow(unsafe_code)]
pub(super) unsafe fn read_sized_struct<'a, T>(ptr: *const T) -> Result<&'a T, i32> {
    if ptr.is_null() {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees `ptr` points to a readable 4-byte `struct_size` header at offset 0.
    let struct_size = unsafe { ptr::read_unaligned(ptr.cast::<u32>()) };
    if struct_size < u32_size_of::<T>() {
        return Err(ADS_ERR_INVALID_STRUCT_SIZE);
    }
    // SAFETY: `struct_size >= size_of::<T>()` was verified above and caller guarantees `ptr` is
    // valid and aligned for `T` for lifetime `'a`.
    Ok(unsafe { &*ptr })
}

#[allow(unsafe_code)]
pub(super) unsafe fn copy_sized_struct<T: Copy>(ptr: *const T) -> Result<T, i32> {
    // SAFETY: Forwarded from `read_sized_struct` safety contract.
    Ok(*unsafe { read_sized_struct(ptr)? })
}

#[allow(unsafe_code)]
pub(super) unsafe fn read_bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable for lifetime `'a`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

#[allow(unsafe_code)]
pub(super) unsafe fn read_required_str<'a>(
    ptr: *const c_char,
    len: usize,
) -> Result<&'a str, i32> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable for lifetime `'a`.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    str::from_utf8(bytes).map_err(|_| ADS_ERR_INVALID_ARGUMENT)
}

#[allow(unsafe_code)]
pub(super) unsafe fn read_optional_str<'a>(
    ptr: *const c_char,
    len: usize,
) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return if len == 0 {
            Ok(None)
        } else {
            Err(ADS_ERR_INVALID_ARGUMENT)
        };
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable for lifetime `'a`.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    str::from_utf8(bytes)
        .map(Some)
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)
}

pub(super) const fn str_to_c(s: &str) -> (*const c_char, usize) {
    if s.is_empty() {
        (NonNull::<c_char>::dangling().as_ptr(), 0)
    } else {
        (s.as_ptr().cast::<c_char>(), s.len())
    }
}

pub(super) const fn opt_str_to_c(s: Option<&str>) -> (*const c_char, usize) {
    match s {
        Some(val) => str_to_c(val),
        None => (ptr::null(), 0),
    }
}

pub(super) const fn bytes_to_c(b: &[u8]) -> (*const u8, usize) {
    if b.is_empty() {
        (NonNull::<u8>::dangling().as_ptr(), 0)
    } else {
        (b.as_ptr(), b.len())
    }
}

pub(super) const fn segment_to_c(seg: LocatorSegment<'_>) -> AdsLocatorSegmentV1 {
    let mut out = AdsLocatorSegmentV1 {
        kind: 0,
        page_or_row: 0,
        col: 0,
        has_byte_range: 0,
        reserved: [0; 3],
        start: 0,
        end: 0,
        primary_utf8: ptr::null(),
        primary_len: 0,
        secondary_utf8: ptr::null(),
        secondary_len: 0,
        schema_utf8: ptr::null(),
        schema_len: 0,
        column_utf8: ptr::null(),
        column_len: 0,
        pk_hash: [0; 16],
    };
    match seg {
        LocatorSegment::FileByteRange { start, end } => {
            out.kind = ADS_LOCATOR_FILE_BYTE_RANGE;
            out.has_byte_range = 1;
            out.start = start;
            out.end = end;
        }
        LocatorSegment::ArchiveEntry { path } => {
            out.kind = ADS_LOCATOR_ARCHIVE_ENTRY;
            (out.primary_utf8, out.primary_len) = str_to_c(path);
        }
        LocatorSegment::DocumentPage { page } => {
            out.kind = ADS_LOCATOR_DOCUMENT_PAGE;
            out.page_or_row = page;
        }
        LocatorSegment::SpreadsheetCell { sheet, row, col } => {
            out.kind = ADS_LOCATOR_SPREADSHEET_CELL;
            (out.primary_utf8, out.primary_len) = str_to_c(sheet);
            out.page_or_row = row;
            out.col = col;
        }
        LocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => {
            out.kind = ADS_LOCATOR_DB_CELL;
            (out.primary_utf8, out.primary_len) = str_to_c(table);
            out.pk_hash = pk_hash;
            (out.secondary_utf8, out.secondary_len) = str_to_c(column);
        }
        LocatorSegment::JsonPath { path } => {
            out.kind = ADS_LOCATOR_JSON_PATH;
            (out.primary_utf8, out.primary_len) = str_to_c(path);
        }
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            byte_range,
        } => {
            out.kind = ADS_LOCATOR_DB_RECORD;
            (out.schema_utf8, out.schema_len) = opt_str_to_c(schema);
            (out.primary_utf8, out.primary_len) = str_to_c(table);
            (out.secondary_utf8, out.secondary_len) = str_to_c(row_locator);
            (out.column_utf8, out.column_len) = str_to_c(column);
            if let Some((start, end)) = byte_range {
                out.has_byte_range = 1;
                out.start = start;
                out.end = end;
            }
        }
    }
    out
}

pub(super) fn owned_segment_as_borrowed(seg: &OwnedLocatorSegment) -> LocatorSegment<'_> {
    match seg {
        OwnedLocatorSegment::FileByteRange { start, end } => LocatorSegment::FileByteRange {
            start: *start,
            end: *end,
        },
        OwnedLocatorSegment::ArchiveEntry { path } => LocatorSegment::ArchiveEntry { path },
        OwnedLocatorSegment::DocumentPage { page } => LocatorSegment::DocumentPage { page: *page },
        OwnedLocatorSegment::SpreadsheetCell { sheet, row, col } => {
            LocatorSegment::SpreadsheetCell {
                sheet,
                row: *row,
                col: *col,
            }
        }
        OwnedLocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => LocatorSegment::DbCell {
            table,
            pk_hash: *pk_hash,
            column,
        },
        OwnedLocatorSegment::JsonPath { path } => LocatorSegment::JsonPath { path },
        OwnedLocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            byte_range,
        } => LocatorSegment::DbRecord {
            schema: schema.as_deref(),
            table,
            row_locator,
            column,
            byte_range: *byte_range,
        },
    }
}

/// Writes an `ADS_ABI_V1` descriptor respecting the `ads_plugin.h` pre-population contract:
/// verifies `out_desc != NULL`, `abi_version == ADS_ABI_V1`,
/// `struct_size >= ADS_PLUGIN_MIN_V1_STRUCT_SIZE`, and writes at most
/// `min(host_cap, plugin_struct_size)` bytes.
///
/// # Safety
///
/// If `out_desc` is non-null, its `(abi_version, struct_size)` 8-byte header MUST be readable,
/// and if `struct_size >= ADS_PLUGIN_MIN_V1_STRUCT_SIZE`, at least
/// `min(out_desc.struct_size, size_of::<AdsPluginDescriptorV1>())` bytes MUST be writable.
#[allow(unsafe_code, clippy::too_many_arguments)]
pub unsafe fn write_descriptor(
    out_desc: *mut AdsPluginDescriptorV1,
    kind: u32,
    flags: u32,
    id_utf8: *const c_char,
    version_utf8: *const c_char,
    init: Option<
        unsafe extern "C" fn(
            host: *const AdsHostApiV1,
            cfg_json: *const u8,
            cfg_len: usize,
            out_state: *mut *mut c_void,
        ) -> i32,
    >,
    shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    ops: *const c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_desc.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `out_desc` header fields `(abi_version, struct_size)` are readable.
        let (host_abi, host_cap) = unsafe {
            let abi = ptr::read_unaligned(&raw const (*out_desc).abi_version);
            let cap = ptr::read_unaligned(&raw const (*out_desc).struct_size);
            (abi, cap)
        };
        if host_abi != ADS_ABI_V1 {
            return ADS_ERR_ABI_VERSION;
        }
        if host_cap < ADS_PLUGIN_MIN_V1_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }

        let plugin_struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
        let written_struct_size = host_cap.min(plugin_struct_size);
        let desc = AdsPluginDescriptorV1 {
            abi_version: ADS_ABI_V1,
            struct_size: written_struct_size,
            kind,
            flags,
            id_utf8,
            version_utf8,
            init,
            shutdown,
            ops,
        };
        let copy_bytes = (host_cap as usize).min(size_of::<AdsPluginDescriptorV1>());
        // SAFETY: Both `desc` and `out_desc` are valid for `copy_bytes` bytes and non-overlapping.
        unsafe {
            ptr::copy_nonoverlapping(
                (&raw const desc).cast::<u8>(),
                out_desc.cast::<u8>(),
                copy_bytes,
            );
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

/// Generic `init` trampoline boxing `T` into `*out_state`.
///
/// # Safety
///
/// Standard `ADS_ABI_V1` `init` pointer invariants apply to `host`, `cfg_json`, and `out_state`.
#[allow(unsafe_code)]
pub unsafe extern "C" fn plugin_init_trampoline<T: NativePlugin>(
    host: *const AdsHostApiV1,
    cfg_json: *const u8,
    cfg_len: usize,
    out_state: *mut *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_state` was checked non-null.
        unsafe {
            *out_state = ptr::null_mut();
        }
        // SAFETY: Caller guarantees `cfg_json`/`cfg_len` validity for this call.
        let Ok(cfg) = (unsafe { read_bytes(cfg_json, cfg_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `host` (when non-null) is valid for the duration of `init`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        match T::init(&host_ctx, cfg) {
            Ok(instance) => {
                let raw = Box::into_raw(Box::new(instance));
                // SAFETY: `out_state` was checked non-null.
                unsafe {
                    *out_state = raw.cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

/// Generic `shutdown` trampoline dropping `Box<T>`.
///
/// # Safety
///
/// `state` MUST be null or a pointer previously produced by `plugin_init_trampoline::<T>`.
#[allow(unsafe_code)]
pub unsafe extern "C" fn plugin_shutdown_trampoline<T: 'static>(state: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return;
        }
        // SAFETY: `state` was created by `Box::into_raw` in `plugin_init_trampoline::<T>`.
        drop(unsafe { Box::from_raw(state.cast::<T>()) });
    }));
}

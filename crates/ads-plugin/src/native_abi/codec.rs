//! C-ABI UTF-8 string and v1.2 locator segment decoding helpers.

use std::ffi::{CStr, c_char};
use std::slice;

use ads_types::LocatorSegment;

use super::types::{
    ADS_ERR_INVALID_ARGUMENT, ADS_ERR_INVALID_STRUCT_SIZE, ADS_LOCATOR_ARCHIVE_ENTRY,
    ADS_LOCATOR_DB_CELL, ADS_LOCATOR_DB_RECORD, ADS_LOCATOR_DOCUMENT_PAGE,
    ADS_LOCATOR_FILE_BYTE_RANGE, ADS_LOCATOR_JSON_PATH, ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
    ADS_LOCATOR_SPREADSHEET_CELL, AdsLocatorSegmentV1_2,
};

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

#[allow(unsafe_code)]
pub(super) unsafe fn read_optional_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Some(cstr.to_string_lossy().into_owned())
}

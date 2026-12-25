//! Shared C-ABI pointer, UTF-8 string, offset-map, locator-segment, and record-field codecs.

use std::ffi::{CStr, c_char};
use std::ptr;
use std::slice;

use ads_plugin::{
    ADS_ERR_INVALID_ARGUMENT, ADS_LOCATOR_ARCHIVE_ENTRY, ADS_LOCATOR_DB_CELL,
    ADS_LOCATOR_DB_RECORD, ADS_LOCATOR_DOCUMENT_PAGE, ADS_LOCATOR_FILE_BYTE_RANGE,
    ADS_LOCATOR_JSON_PATH, ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE, ADS_LOCATOR_SPREADSHEET_CELL,
    ADS_OFFSET_MAP_IDENTITY, ADS_OFFSET_MAP_RUNS, ADS_OFFSET_MAP_V1_2_STRUCT_SIZE,
    ADS_RECORD_FIELD_V1_2_STRUCT_SIZE, AdsLocatorSegmentV1, AdsLocatorSegmentV1_2,
    AdsOffsetMapV1_2, AdsRecordFieldV1_2, PluginError, decode_locator_segment_v1_2,
};
use ads_types::LocatorSegment;

use crate::types::{RuntimeOffsetMap, RuntimeOffsetRun, RuntimeRecordField};

pub(super) fn slice_ptr<T>(s: &[T]) -> *const T {
    if s.is_empty() {
        ptr::null()
    } else {
        s.as_ptr()
    }
}

pub(super) fn slice_mut_ptr<T>(s: &mut [T]) -> *mut T {
    if s.is_empty() {
        ptr::null_mut()
    } else {
        s.as_mut_ptr()
    }
}

pub(super) fn str_ptr(s: &str) -> (*const c_char, usize) {
    if s.is_empty() {
        (ptr::null(), 0)
    } else {
        (s.as_ptr().cast::<c_char>(), s.len())
    }
}

pub(super) fn opt_str_ptr(s: Option<&str>) -> (*const c_char, usize) {
    match s {
        Some(v) => str_ptr(v),
        None => (ptr::null(), 0),
    }
}

pub(super) fn opt_non_null_str_ptr(s: Option<&str>) -> (*const c_char, usize) {
    match s {
        Some("") => (ptr::NonNull::<c_char>::dangling().as_ptr(), 0),
        Some(v) => (v.as_ptr().cast::<c_char>(), v.len()),
        None => (ptr::null(), 0),
    }
}

#[allow(unsafe_code)]
pub(super) fn read_optional_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Descriptor/vtable NUL-terminated static UTF-8 C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().ok().map(str::to_owned)
}

#[allow(unsafe_code)]
pub(super) unsafe fn decode_utf8_required(
    ptr: *const c_char,
    len: usize,
) -> Result<String, PluginError> {
    if len == 0 {
        return Ok(String::new());
    }
    if ptr.is_null() {
        return Err(PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("NULL UTF-8 pointer with non-zero length"),
        });
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("invalid UTF-8 from native plugin"),
        })
}

#[allow(unsafe_code)]
pub(super) unsafe fn decode_utf8_optional(
    ptr: *const c_char,
    len: usize,
) -> Result<Option<String>, PluginError> {
    if ptr.is_null() {
        return if len == 0 {
            Ok(None)
        } else {
            Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("NULL optional UTF-8 pointer with non-zero length"),
            })
        };
    }
    // SAFETY: Caller guarantees `[ptr, ptr + len)` is readable.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes)
        .map(|s| Some(s.to_owned()))
        .map_err(|_| PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("invalid optional UTF-8 from native plugin"),
        })
}

#[allow(unsafe_code)]
pub(super) unsafe fn decode_offset_map(
    ptr: *const AdsOffsetMapV1_2,
) -> Result<Option<RuntimeOffsetMap>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller guarantees `ptr` points to a readable `AdsOffsetMapV1_2`.
    let raw = unsafe { &*ptr };
    if raw.struct_size < ADS_OFFSET_MAP_V1_2_STRUCT_SIZE {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    match raw.kind {
        ADS_OFFSET_MAP_IDENTITY => Ok(Some(RuntimeOffsetMap::Identity {
            raw_start: raw.raw_start,
            len: raw.utf8_len,
        })),
        ADS_OFFSET_MAP_RUNS => {
            if raw.entry_count > 0 && raw.entries.is_null() {
                return Err(ADS_ERR_INVALID_ARGUMENT);
            }
            let mut runs = Vec::with_capacity(raw.entry_count);
            if raw.entry_count > 0 {
                // SAFETY: Caller guarantees `[entries, entries + entry_count)` is readable.
                let slice = unsafe { slice::from_raw_parts(raw.entries, raw.entry_count) };
                for e in slice {
                    runs.push(RuntimeOffsetRun {
                        utf8_start: e.utf8_start,
                        utf8_end: e.utf8_end,
                        raw_start: e.raw_start,
                        raw_unit_len: e.raw_unit_len,
                        utf8_unit_len: e.utf8_unit_len,
                    });
                }
            }
            Ok(Some(RuntimeOffsetMap::Runs {
                raw_start: raw.raw_start,
                raw_end: raw.raw_end,
                utf8_len: raw.utf8_len,
                runs,
            }))
        }
        _ => Err(ADS_ERR_INVALID_ARGUMENT),
    }
}

#[allow(unsafe_code)]
pub(super) unsafe fn decode_locator_v1(seg: &AdsLocatorSegmentV1) -> Result<LocatorSegment, i32> {
    let v2 = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: seg.kind,
        page_or_row: u64::from(seg.page_or_row),
        col: u64::from(seg.col),
        has_byte_range: seg.has_byte_range,
        reserved: [0; 7],
        start: seg.start,
        end: seg.end,
        primary_utf8: seg.primary_utf8,
        primary_len: seg.primary_len,
        secondary_utf8: seg.secondary_utf8,
        secondary_len: seg.secondary_len,
        schema_utf8: seg.schema_utf8,
        schema_len: seg.schema_len,
        column_utf8: seg.column_utf8,
        column_len: seg.column_len,
        pk_hash: seg.pk_hash,
    };
    // SAFETY: Forwarded string pointers from `seg`.
    unsafe { decode_locator_segment_v1_2(&v2) }
}

pub(super) fn encode_locator_segment_v1_2(seg: &LocatorSegment) -> AdsLocatorSegmentV1_2 {
    let mut raw = AdsLocatorSegmentV1_2 {
        struct_size: ADS_LOCATOR_SEGMENT_V1_2_STRUCT_SIZE,
        kind: 0,
        page_or_row: 0,
        col: 0,
        has_byte_range: 0,
        reserved: [0; 7],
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
        LocatorSegment::FileByteRange { start, end } | LocatorSegment::Utf8Span { start, end } => {
            raw.kind = ADS_LOCATOR_FILE_BYTE_RANGE;
            raw.has_byte_range = 1;
            raw.start = *start;
            raw.end = *end;
        }
        LocatorSegment::ArchiveEntry { path } => {
            raw.kind = ADS_LOCATOR_ARCHIVE_ENTRY;
            (raw.primary_utf8, raw.primary_len) = str_ptr(path);
        }
        LocatorSegment::DocumentPage { page } => {
            raw.kind = ADS_LOCATOR_DOCUMENT_PAGE;
            raw.page_or_row = u64::from(*page);
        }
        LocatorSegment::SpreadsheetCell { sheet, row, col } => {
            raw.kind = ADS_LOCATOR_SPREADSHEET_CELL;
            (raw.primary_utf8, raw.primary_len) = str_ptr(sheet);
            raw.page_or_row = u64::from(*row);
            raw.col = u64::from(*col);
        }
        LocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => {
            raw.kind = ADS_LOCATOR_DB_CELL;
            (raw.primary_utf8, raw.primary_len) = str_ptr(table);
            (raw.secondary_utf8, raw.secondary_len) = str_ptr(column);
            raw.pk_hash = *pk_hash;
        }
        LocatorSegment::JsonPath { path } => {
            raw.kind = ADS_LOCATOR_JSON_PATH;
            (raw.primary_utf8, raw.primary_len) = str_ptr(path);
        }
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            byte_range,
        } => {
            raw.kind = ADS_LOCATOR_DB_RECORD;
            (raw.schema_utf8, raw.schema_len) = opt_str_ptr(schema.as_deref());
            (raw.primary_utf8, raw.primary_len) = str_ptr(table);
            (raw.secondary_utf8, raw.secondary_len) = str_ptr(row_locator);
            (raw.column_utf8, raw.column_len) = str_ptr(column);
            if let Some((s, e)) = byte_range {
                raw.has_byte_range = 1;
                raw.start = *s;
                raw.end = *e;
            }
        }
    }
    raw
}

#[allow(unsafe_code)]
pub(super) unsafe fn decode_record_field_v1_2(
    f: &AdsRecordFieldV1_2,
) -> Result<RuntimeRecordField, i32> {
    if f.struct_size < ADS_RECORD_FIELD_V1_2_STRUCT_SIZE {
        return Err(ADS_ERR_INVALID_ARGUMENT);
    }
    // SAFETY: Caller guarantees field string pointers are valid for the duration of this call.
    let name = unsafe { decode_utf8_required(f.name_utf8, f.name_len) }
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
    // SAFETY: Same as above.
    let value = unsafe { decode_utf8_required(f.value_utf8, f.value_len) }
        .map_err(|_| ADS_ERR_INVALID_ARGUMENT)?;
    let mut segs = Vec::with_capacity(f.locator_segment_count);
    if f.locator_segment_count > 0 {
        if f.locator_segments.is_null() {
            return Err(ADS_ERR_INVALID_ARGUMENT);
        }
        // SAFETY: Caller guarantees `[locator_segments, +locator_segment_count)` is readable.
        let raw_segs =
            unsafe { slice::from_raw_parts(f.locator_segments, f.locator_segment_count) };
        for s in raw_segs {
            // SAFETY: Segment valid for the duration of this call.
            segs.push(unsafe { decode_locator_segment_v1_2(s) }?);
        }
    }
    // SAFETY: Optional offset map valid for the duration of this call.
    let offset_map = unsafe { decode_offset_map(f.offset_map) }?;
    Ok(RuntimeRecordField {
        name,
        value,
        locator_segments: segs,
        offset_map,
    })
}

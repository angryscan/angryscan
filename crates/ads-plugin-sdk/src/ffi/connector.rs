//! C-ABI trampoline for [`ConnectorPlugin`].

use std::ffi::{c_char, c_void};
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use ads_plugin::native_abi::{
    AdsConnectorOpsV1, AdsDiscoverCallbacksV1, AdsDiscoveredObjectV1, AdsLocatorSegmentV1,
    AdsMutableSliceV1, AdsRecordFieldV1, AdsRecordRowV1,
};

use super::{
    StaticVtable, err_status, opt_str_to_c, owned_segment_as_borrowed, read_bytes,
    read_required_str, read_sized_struct, segment_to_c, str_to_c, u32_size_of,
};
use crate::error::{
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK, SdkError,
    SdkResult,
};
use crate::traits::{
    ConnectorOpenMode, ConnectorPlugin, DiscoverCallbacks, DiscoverCallbacksOps, DiscoveredObject,
    MutableSlice, OwnedRecordRow,
};

struct ConnectorHandleWrapper<H> {
    inner: H,
    // Drop C view tables before owned backing strings/vectors.
    c_rows: Vec<AdsRecordRowV1>,
    c_fields: Vec<AdsRecordFieldV1>,
    c_segments: Vec<AdsLocatorSegmentV1>,
    owned_rows: Vec<OwnedRecordRow>,
}

/// Builds a sealed [`StaticVtable`] wrapping `AdsConnectorOpsV1` for `T: ConnectorPlugin`.
#[must_use]
pub const fn connector_vtable<T: ConnectorPlugin>() -> StaticVtable<AdsConnectorOpsV1> {
    StaticVtable::new(AdsConnectorOpsV1 {
        struct_size: u32_size_of::<AdsConnectorOpsV1>(),
        discover: Some(connector_discover::<T>),
        open_object: Some(connector_open_object::<T>),
        next_row_batch: Some(connector_next_row_batch::<T>),
        close_object: Some(connector_close_object::<T>),
        fetch_locator_slice: Some(connector_fetch_locator_slice::<T>),
    })
}

struct FfiDiscoverCallbacks<'a> {
    raw: &'a AdsDiscoverCallbacksV1,
}

impl DiscoverCallbacksOps for FfiDiscoverCallbacks<'_> {
    #[allow(unsafe_code)]
    fn emit_object(&mut self, obj: &DiscoveredObject<'_>) -> SdkResult<()> {
        let Some(on_obj) = self.raw.on_object else {
            return Err(SdkError::invalid_struct_size(
                "ads_discover_callbacks_v1_t.on_object is null",
            ));
        };
        let (uri_utf8, uri_len) = str_to_c(obj.uri);
        let (source_id_utf8, source_id_len) = str_to_c(obj.source_id);
        let (file_name_utf8, file_name_len) = opt_str_to_c(obj.file_name);
        let (extension_utf8, extension_len) = opt_str_to_c(obj.extension);
        let (mime_hint_utf8, mime_hint_len) = opt_str_to_c(obj.mime_hint);
        let (opaque_key_utf8, opaque_key_len) = str_to_c(obj.opaque_key);
        let (etag_or_inode_utf8, etag_or_inode_len) = opt_str_to_c(obj.etag_or_inode);
        let (has_mtime_ns, mtime_ns) = match obj.mtime_ns {
            Some(ts) => (1, ts),
            None => (0, 0),
        };
        let (has_content_sha256, content_sha256) = match obj.content_sha256 {
            Some(digest) => (1, digest),
            None => (0, [0; 32]),
        };

        let c_obj = AdsDiscoveredObjectV1 {
            struct_size: u32_size_of::<AdsDiscoveredObjectV1>(),
            has_mtime_ns,
            has_content_sha256,
            reserved: [0; 2],
            total_bytes: obj.total_bytes,
            mtime_ns,
            uri_utf8,
            uri_len,
            source_id_utf8,
            source_id_len,
            file_name_utf8,
            file_name_len,
            extension_utf8,
            extension_len,
            mime_hint_utf8,
            mime_hint_len,
            opaque_key_utf8,
            opaque_key_len,
            etag_or_inode_utf8,
            etag_or_inode_len,
            content_sha256,
        };
        // SAFETY: `c_obj` borrows strings from `obj` which remain valid during `on_obj`.
        let status = unsafe { on_obj(self.raw.ctx, &raw const c_obj) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "discover on_object failed"))
        }
    }

    #[allow(unsafe_code)]
    fn emit_skipped(&mut self, bytes: u64, skip_reason_code: u32) -> SdkResult<()> {
        let Some(on_skip) = self.raw.on_skipped else {
            return Err(SdkError::invalid_struct_size(
                "ads_discover_callbacks_v1_t.on_skipped is null",
            ));
        };
        // SAFETY: `self.raw.ctx` is valid for the duration of `discover`.
        let status = unsafe { on_skip(self.raw.ctx, bytes, skip_reason_code) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "discover on_skipped failed"))
        }
    }

    #[allow(unsafe_code)]
    fn emit_error(&mut self, uri: &str, error_kind_code: u32, message: &str) -> SdkResult<()> {
        let Some(on_err) = self.raw.on_error else {
            return Err(SdkError::invalid_struct_size(
                "ads_discover_callbacks_v1_t.on_error is null",
            ));
        };
        let (uri_ptr, uri_len) = str_to_c(uri);
        let (msg_ptr, msg_len) = str_to_c(message);
        // SAFETY: `uri_ptr` and `msg_ptr` remain valid during `on_err`.
        let status = unsafe {
            on_err(
                self.raw.ctx,
                uri_ptr,
                uri_len,
                error_kind_code,
                msg_ptr,
                msg_len,
            )
        };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "discover on_error failed"))
        }
    }

    #[allow(unsafe_code)]
    fn is_cancelled(&self) -> bool {
        let Some(check_fn) = self.raw.check_cancelled else {
            return false;
        };
        // SAFETY: `self.raw.ctx` is valid for the duration of `discover`.
        unsafe { check_fn(self.raw.ctx) != 0 }
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_discover<T: ConnectorPlugin>(
    state: *mut c_void,
    discover_cb: *const AdsDiscoverCallbacksV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `discover_cb` has a readable `struct_size` header and valid
        // backing memory when `struct_size` meets minimum requirements.
        let raw_cb = match unsafe { read_sized_struct(discover_cb) } {
            Ok(cb) => cb,
            Err(code) => return code,
        };
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        let mut ffi_cb = FfiDiscoverCallbacks { raw: raw_cb };
        let mut cb_wrap = DiscoverCallbacks::new(&mut ffi_cb);
        match plugin.discover(&mut cb_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_open_object<T: ConnectorPlugin>(
    state: *mut c_void,
    opaque_key_utf8: *const c_char,
    opaque_key_len: usize,
    mode: u32,
    out_handle: *mut *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_handle.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_handle` was checked non-null.
        unsafe {
            *out_handle = ptr::null_mut();
        }
        let Some(open_mode) = ConnectorOpenMode::from_u32(mode) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `opaque_key_utf8`/`opaque_key_len` validity.
        let Ok(opaque_key) = (unsafe { read_required_str(opaque_key_utf8, opaque_key_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        match plugin.open_object(opaque_key, open_mode) {
            Ok(inner) => {
                let boxed = Box::new(ConnectorHandleWrapper {
                    inner,
                    c_rows: Vec::new(),
                    c_fields: Vec::new(),
                    c_segments: Vec::new(),
                    owned_rows: Vec::new(),
                });
                // SAFETY: `out_handle` was checked non-null.
                unsafe {
                    *out_handle = Box::into_raw(boxed).cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_next_row_batch<T: ConnectorPlugin>(
    state: *mut c_void,
    handle: *mut c_void,
    out_rows: *mut *const AdsRecordRowV1,
    out_row_count: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || handle.is_null() || out_rows.is_null() || out_row_count.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_rows` and `out_row_count` were checked non-null.
        unsafe {
            *out_rows = ptr::null();
            *out_row_count = 0;
        }

        // SAFETY: `state` and `handle` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `handle` is uniquely accessed for this call (`close_object` has not run).
        let wrapper = unsafe { &mut *(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) };

        wrapper.c_rows.clear();
        wrapper.c_fields.clear();
        wrapper.c_segments.clear();
        wrapper.owned_rows.clear();

        let rows = match plugin.next_row_batch(&mut wrapper.inner) {
            Ok(Some(rows)) if !rows.is_empty() => rows,
            Ok(_) => return ADS_OK,
            Err(err) => return err_status(&err),
        };

        let total_fields: usize = rows.iter().map(|r| r.fields.len()).sum();
        let total_segs: usize = rows
            .iter()
            .flat_map(|r| r.fields.iter())
            .map(|f| f.locator_segments.len())
            .sum();

        wrapper.owned_rows = rows;
        wrapper.c_segments.reserve(total_segs);
        wrapper.c_fields.reserve(total_fields);
        wrapper.c_rows.reserve(wrapper.owned_rows.len());

        for row in &wrapper.owned_rows {
            for field in &row.fields {
                for seg in &field.locator_segments {
                    wrapper
                        .c_segments
                        .push(segment_to_c(owned_segment_as_borrowed(seg)));
                }
            }
        }

        let mut seg_offset = 0usize;
        for row in &wrapper.owned_rows {
            for field in &row.fields {
                let (name_utf8, name_len) = str_to_c(&field.name);
                let (value_utf8, value_len) = str_to_c(&field.value);
                let seg_count = field.locator_segments.len();
                let seg_ptr = if seg_count == 0 {
                    ptr::null()
                } else {
                    // SAFETY: `c_segments` is fully populated and will not reallocate.
                    unsafe { wrapper.c_segments.as_ptr().add(seg_offset) }
                };
                seg_offset += seg_count;
                wrapper.c_fields.push(AdsRecordFieldV1 {
                    name_utf8,
                    name_len,
                    value_utf8,
                    value_len,
                    locator_segments: seg_ptr,
                    locator_segment_count: seg_count,
                });
            }
        }

        let mut field_offset = 0usize;
        for row in &wrapper.owned_rows {
            let field_count = row.fields.len();
            let fields_ptr = if field_count == 0 {
                ptr::null()
            } else {
                // SAFETY: `c_fields` is fully populated and will not reallocate.
                unsafe { wrapper.c_fields.as_ptr().add(field_offset) }
            };
            field_offset += field_count;
            wrapper.c_rows.push(AdsRecordRowV1 {
                fields: fields_ptr,
                field_count,
            });
        }

        // SAFETY: `out_rows` and `out_row_count` were checked non-null.
        unsafe {
            *out_rows = wrapper.c_rows.as_ptr();
            *out_row_count = wrapper.c_rows.len();
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_close_object<T: ConnectorPlugin>(
    state: *mut c_void,
    handle: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = state;
        if handle.is_null() {
            return;
        }
        // SAFETY: `handle` was created by `Box::into_raw` in `connector_open_object::<T>`.
        drop(unsafe { Box::from_raw(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) });
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_fetch_locator_slice<T: ConnectorPlugin>(
    state: *mut c_void,
    uri_utf8: *const c_char,
    uri_len: usize,
    segments_json: *const u8,
    segments_json_len: usize,
    out_buf: *mut AdsMutableSliceV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_buf.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `uri_utf8` and `segments_json` validity.
        let (Ok(uri), Ok(seg_bytes)) = (unsafe {
            (
                read_required_str(uri_utf8, uri_len),
                read_bytes(segments_json, segments_json_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        // SAFETY: `out_buf` was checked non-null.
        let raw_buf = unsafe { &mut *out_buf };
        raw_buf.len = 0;
        if raw_buf.cap > 0 && raw_buf.ptr.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        let dest = if raw_buf.cap == 0 {
            &mut []
        } else {
            // SAFETY: `raw_buf.ptr` is non-null and writable for `raw_buf.cap` possibly-uninitialized bytes.
            unsafe { slice::from_raw_parts_mut(raw_buf.ptr.cast::<MaybeUninit<u8>>(), raw_buf.cap) }
        };

        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        let mut slice_wrap = MutableSlice::new(dest);
        let res = plugin.fetch_locator_slice(uri, seg_bytes, &mut slice_wrap);
        match res {
            Ok(()) => {
                let out_len = slice_wrap.output_len();
                raw_buf.len = out_len;
                if slice_wrap.has_required_len() || out_len > raw_buf.cap {
                    ADS_ERR_BUFFER_TOO_SMALL
                } else {
                    ADS_OK
                }
            }
            Err(err) => {
                let status = err_status(&err);
                raw_buf.len = if status == ADS_ERR_BUFFER_TOO_SMALL {
                    slice_wrap.output_len()
                } else {
                    0
                };
                status
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

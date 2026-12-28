//! C-ABI trampoline for [`ConnectorPlugin`] (`ADS_ABI_V1` v1.1 + additive v1.4).

use std::ffi::{c_char, c_void};
use std::fmt;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use ads_plugin::native_abi::{
    ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE, ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE, ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE, ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
    ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE, ADS_RECORD_FIELD_V1_2_STRUCT_SIZE,
    ADS_RECORD_ROW_V1_4_STRUCT_SIZE, AdsConnectorCapabilitiesV1_4, AdsConnectorChildEntryV1_5,
    AdsConnectorDiscoverCtxV1_4, AdsConnectorListCallbacksV1_5, AdsConnectorListReqV1_5,
    AdsConnectorObjectMetaV1_4, AdsConnectorOpenOptsV1_4, AdsConnectorOpsV1,
    AdsConnectorWriteReqV1_4, AdsConnectorWriteResultV1_4, AdsDiscoverCallbacksV1,
    AdsDiscoveredObjectV1, AdsHostApiV1, AdsLocatorSegmentV1, AdsLocatorSegmentV1_2,
    AdsMutableSliceV1, AdsRecordFieldV1, AdsRecordFieldV1_2, AdsRecordRowV1, AdsRecordRowV1_4,
};

use super::{
    StaticVtable, copy_extensible_struct, err_status, opt_str_to_c, owned_segment_as_borrowed,
    read_bytes, read_optional_str, read_required_str, read_sized_struct, segment_to_c,
    segment_to_c_v1_2, str_to_c, u32_size_of,
};
use crate::error::{
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_STRUCT_SIZE, ADS_OK, SdkError, SdkResult,
};
use crate::host::HostContext;
use crate::traits::{
    ConnectorDiscoverContext, ConnectorListRequest, ConnectorOpenMode, ConnectorOpenOptions,
    ConnectorPlugin, ConnectorWriteReader, ConnectorWriteReaderOps, ConnectorWriteRequest,
    DiscoverCallbacks, DiscoverCallbacksOps, DiscoveredObject, MutableSlice, OwnedRecordRow,
};

const MAX_SELECTED_ROOTS: usize = 256;
const MAX_SELECTED_ROOTS_JSON_BYTES: usize = 64 * 1024;
const DEFAULT_LIST_PAGE_SIZE: u32 = 200;
const MAX_LIST_PAGE_SIZE: u32 = 1000;
const MAX_LIST_CURSOR_BYTES: usize = 4096;

/// Borrowed cooperative cancellation token scoped to a single FFI call (`test_connection`).
///
/// Bound to lifetime `'a` (neither `Copy` nor `Clone`) so safe plugin code cannot retain the
/// host's raw `cancel_ctx` pointer past the end of the call.
pub struct ConnectorCallCancel<'a> {
    cancel_ctx: *mut c_void,
    check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
    _marker: PhantomData<&'a ()>,
}

#[allow(unsafe_code)]
// SAFETY: `cancel_ctx` is valid for the duration of `'a` and `check_cancelled` is safe to invoke
// from shared references (e.g. inside `std::thread::scope`) while `'a` is active.
unsafe impl Sync for ConnectorCallCancel<'_> {}

impl fmt::Debug for ConnectorCallCancel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorCallCancel")
            .field("has_callback", &self.check_cancelled.is_some())
            .finish_non_exhaustive()
    }
}

impl ConnectorCallCancel<'static> {
    /// Creates a no-op call-scoped cancellation token that always reports `false`.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            cancel_ctx: ptr::null_mut(),
            check_cancelled: None,
            _marker: PhantomData,
        }
    }
}

impl ConnectorCallCancel<'_> {
    pub(crate) const fn from_raw(
        cancel_ctx: *mut c_void,
        check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
    ) -> Self {
        Self {
            cancel_ctx,
            check_cancelled,
            _marker: PhantomData,
        }
    }

    /// Returns `true` if the host requested cooperative cancellation during this call.
    #[allow(unsafe_code)]
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        let Some(check_fn) = self.check_cancelled else {
            return false;
        };
        // SAFETY: Host guarantees `cancel_ctx` remains valid for lifetime `'a` of this call.
        unsafe { check_fn(self.cancel_ctx) != 0 }
    }
}

#[derive(Clone, Copy)]
struct RawCancel {
    cancel_ctx: *mut c_void,
    check_cancelled: unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8,
}

#[allow(unsafe_code)]
// SAFETY: C-ABI v1.4 guarantees `cancel_ctx` lives in pinned/heap host state until
// `close_object(state, handle)` returns and `check_cancelled` is safe to call across threads.
// `CancelRevocationGuard` clears `Option<RawCancel>` under a write lock before `open_object_v2`
// (on error/panic) or `close_object` returns, preventing any UAF from surviving token clones.
unsafe impl Send for RawCancel {}

#[allow(unsafe_code)]
// SAFETY: Same as `Send` above.
unsafe impl Sync for RawCancel {}

struct CancelRevocationGuard {
    slot: Option<Arc<RwLock<Option<RawCancel>>>>,
}

impl CancelRevocationGuard {
    const fn none() -> Self {
        Self { slot: None }
    }
}

impl Drop for CancelRevocationGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let mut guard = slot.write().unwrap_or_else(PoisonError::into_inner);
            *guard = None;
        }
    }
}

/// Handle-scoped cooperative cancellation token passed to [`ConnectorPlugin::open_object_v2`].
///
/// Internally protected by a revocation lock: when `close_object` drops the handle (or if
/// `open_object_v2` fails or panics), the underlying raw callback is revoked under a write lock
/// before returning to the host, so any cloned token safely returns `false` without UAF.
#[derive(Clone, Default)]
pub struct ConnectorCancelToken {
    slot: Option<Arc<RwLock<Option<RawCancel>>>>,
}

impl fmt::Debug for ConnectorCancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorCancelToken")
            .field("has_callback", &self.slot.is_some())
            .finish_non_exhaustive()
    }
}

impl ConnectorCancelToken {
    /// Creates a no-op cancellation token that always reports `false`.
    #[must_use]
    pub const fn none() -> Self {
        Self { slot: None }
    }

    fn new_guarded(
        cancel_ctx: *mut c_void,
        check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
    ) -> (Self, CancelRevocationGuard) {
        match check_cancelled {
            Some(check_fn) => {
                let slot = Arc::new(RwLock::new(Some(RawCancel {
                    cancel_ctx,
                    check_cancelled: check_fn,
                })));
                (
                    Self {
                        slot: Some(Arc::clone(&slot)),
                    },
                    CancelRevocationGuard { slot: Some(slot) },
                )
            }
            None => (Self::none(), CancelRevocationGuard::none()),
        }
    }

    /// Returns `true` if the host requested cooperative cancellation, or `false` if no callback
    /// was provided or the handle has already been closed.
    #[allow(unsafe_code)]
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        let Some(slot) = &self.slot else {
            return false;
        };
        let guard = slot.read().unwrap_or_else(PoisonError::into_inner);
        let Some(raw) = *guard else {
            return false;
        };
        // SAFETY: Holding the read lock guarantees `CancelRevocationGuard::drop` has not
        // returned to the host yet, so `raw.cancel_ctx` is still alive.
        unsafe { (raw.check_cancelled)(raw.cancel_ctx) != 0 }
    }
}

#[derive(Debug)]
struct CachedConnectorCapabilities {
    cap_flags: u32,
    max_concurrent_opens: u32,
    uri_schemes: Box<str>,
}

/// Internal state wrapper for [`ConnectorPlugin`] caching capability strings for the full lifetime
/// of `state` (until `shutdown(state)`).
#[derive(Debug)]
pub struct ConnectorState<T: ConnectorPlugin> {
    plugin: T,
    cached_caps: OnceLock<CachedConnectorCapabilities>,
}

/// `init` trampoline for [`ConnectorPlugin`] wrapping `T` in [`ConnectorState<T>`].
///
/// # Safety
///
/// Standard `ADS_ABI_V1` `init` pointer invariants apply to `host`, `cfg_json`, and `out_state`.
#[allow(unsafe_code)]
pub unsafe extern "C" fn connector_init_trampoline<T: ConnectorPlugin>(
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
        // SAFETY: Caller guarantees `host` validity for `init`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        match T::init(&host_ctx, cfg) {
            Ok(plugin) => {
                let boxed = Box::new(ConnectorState {
                    plugin,
                    cached_caps: OnceLock::new(),
                });
                // SAFETY: `out_state` was checked non-null.
                unsafe {
                    *out_state = Box::into_raw(boxed).cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

struct ConnectorHandleWrapper<H> {
    inner: H,
    // Drop C view tables before owned backing strings/vectors.
    c_rows: Vec<AdsRecordRowV1>,
    c_fields: Vec<AdsRecordFieldV1>,
    c_segments: Vec<AdsLocatorSegmentV1>,
    c_rows_v2: Vec<AdsRecordRowV1_4>,
    c_fields_v2: Vec<AdsRecordFieldV1_2>,
    c_segments_v2: Vec<AdsLocatorSegmentV1_2>,
    owned_rows: Vec<OwnedRecordRow>,
    last_cursor: String,
    meta_etag: String,
    meta_content_type: String,
    // Dropped LAST so `inner` drops while `cancel_ctx` is still live, then `_cancel_guard`
    // revokes the raw callback under write-lock before `close_object` returns to the host.
    _cancel_guard: CancelRevocationGuard,
}

impl<H> ConnectorHandleWrapper<H> {
    fn new(inner: H, cancel_guard: CancelRevocationGuard) -> Self {
        Self {
            inner,
            c_rows: Vec::new(),
            c_fields: Vec::new(),
            c_segments: Vec::new(),
            c_rows_v2: Vec::new(),
            c_fields_v2: Vec::new(),
            c_segments_v2: Vec::new(),
            owned_rows: Vec::new(),
            last_cursor: String::new(),
            meta_etag: String::new(),
            meta_content_type: String::new(),
            _cancel_guard: cancel_guard,
        }
    }
}

/// Builds a sealed [`StaticVtable`] wrapping `AdsConnectorOpsV1` for `T: ConnectorPlugin`.
#[must_use]
pub const fn connector_vtable<T: ConnectorPlugin>() -> StaticVtable<AdsConnectorOpsV1> {
    StaticVtable::new(AdsConnectorOpsV1 {
        struct_size: ADS_CONNECTOR_OPS_V1_5_STRUCT_SIZE,
        discover: Some(connector_discover::<T>),
        open_object: Some(connector_open_object::<T>),
        next_row_batch: Some(connector_next_row_batch::<T>),
        close_object: Some(connector_close_object::<T>),
        fetch_locator_slice: Some(connector_fetch_locator_slice::<T>),
        get_capabilities: Some(connector_get_capabilities::<T>),
        test_connection: Some(connector_test_connection::<T>),
        discover_v2: Some(connector_discover_v2::<T>),
        open_object_v2: Some(connector_open_object_v2::<T>),
        get_object_meta: Some(connector_get_object_meta::<T>),
        read_bytes: Some(connector_read_bytes::<T>),
        read_bytes_at: Some(connector_read_bytes_at::<T>),
        next_row_batch_v2: Some(connector_next_row_batch_v2::<T>),
        write_object: Some(connector_write_object::<T>),
        resolve_uri_to_key: Some(connector_resolve_uri_to_key::<T>),
        list_children: Some(connector_list_children::<T>),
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

struct FfiWriteReader<'a> {
    raw: &'a AdsConnectorWriteReqV1_4,
}

impl ConnectorWriteReaderOps for FfiWriteReader<'_> {
    #[allow(unsafe_code)]
    fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        let Some(read_fn) = self.raw.read else {
            return Err(SdkError::invalid_argument(
                "ads_connector_write_req_v1_4_t.read is null",
            ));
        };
        let mut out_read: usize = 0;
        // SAFETY: `self.raw.reader_ctx` is valid for the duration of `write_object`, and `buf` is
        // writable for `buf.len()` bytes.
        let status = unsafe {
            read_fn(
                self.raw.reader_ctx,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out_read,
            )
        };
        if status != ADS_OK {
            return Err(SdkError::new(status, "write_object reader callback failed"));
        }
        if out_read > buf.len() {
            return Err(SdkError::invalid_argument(
                "write_object reader returned count exceeding buffer length",
            ));
        }
        Ok(out_read)
    }

    #[allow(unsafe_code)]
    fn is_cancelled(&self) -> bool {
        let Some(check_fn) = self.raw.check_cancelled else {
            return false;
        };
        // SAFETY: `self.raw.reader_ctx` is valid for the duration of `write_object`.
        unsafe { check_fn(self.raw.reader_ctx) != 0 }
    }
}

/// Helper to execute a callback writing into an [`AdsMutableSliceV1`] with standard
/// `ADS_ERR_BUFFER_TOO_SMALL` retry length reporting.
#[allow(unsafe_code)]
unsafe fn run_mutable_slice_op<F>(out_buf: *mut AdsMutableSliceV1, op: F) -> i32
where
    F: FnOnce(&mut MutableSlice<'_>) -> SdkResult<()>,
{
    if out_buf.is_null() {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    // SAFETY: `out_buf` was checked non-null.
    let raw_buf = unsafe { &mut *out_buf };
    raw_buf.len = 0;
    if raw_buf.cap > 0 && raw_buf.ptr.is_null() {
        return ADS_ERR_INVALID_ARGUMENT;
    }
    let dest = if raw_buf.cap == 0 {
        &mut []
    } else {
        // SAFETY: `raw_buf.ptr` is non-null and writable for `raw_buf.cap` bytes.
        unsafe { slice::from_raw_parts_mut(raw_buf.ptr.cast::<MaybeUninit<u8>>(), raw_buf.cap) }
    };

    let mut slice_wrap = MutableSlice::new(dest);
    match op(&mut slice_wrap) {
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
}

/// Finds the largest UTF-8 char boundary `<= max_bytes` so truncated `new_etag` remains valid UTF-8.
fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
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
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        let mut ffi_cb = FfiDiscoverCallbacks { raw: raw_cb };
        let mut cb_wrap = DiscoverCallbacks::new(&mut ffi_cb);
        match st.plugin.discover(&mut cb_wrap) {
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
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        match st.plugin.open_object(opaque_key, open_mode) {
            Ok(inner) => {
                let boxed = Box::new(ConnectorHandleWrapper::new(
                    inner,
                    CancelRevocationGuard::none(),
                ));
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
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: `handle` is uniquely accessed for this call (`close_object` has not run).
        let wrapper = unsafe { &mut *(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) };

        wrapper.c_rows.clear();
        wrapper.c_fields.clear();
        wrapper.c_segments.clear();
        wrapper.owned_rows.clear();

        let rows = match st.plugin.next_row_batch(&mut wrapper.inner) {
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
        // SAFETY: `handle` was created by `Box::into_raw` in `connector_open_object*::<T>`.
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
        if state.is_null() {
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
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: `out_buf` pointer invariants checked in `run_mutable_slice_op`.
        unsafe {
            run_mutable_slice_op(out_buf, |slice_wrap| {
                st.plugin.fetch_locator_slice(uri, seg_bytes, slice_wrap)
            })
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

// ---------------------------------------------------------------------------
// v1.4 Connector Trampolines
// ---------------------------------------------------------------------------

#[allow(unsafe_code)]
unsafe extern "C" fn connector_get_capabilities<T: ConnectorPlugin>(
    state: *mut c_void,
    out_caps: *mut AdsConnectorCapabilitiesV1_4,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_caps.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees non-null `out_caps` starts with `uint32_t struct_size`.
        let host_size = unsafe { ptr::read_unaligned(out_caps.cast::<u32>()) };
        if host_size != 0 && host_size < ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        let cached = st.cached_caps.get_or_init(|| {
            let caps = st.plugin.capabilities();
            let joined = caps.uri_schemes.join(";");
            CachedConnectorCapabilities {
                cap_flags: caps.cap_flags,
                max_concurrent_opens: caps.max_concurrent_opens,
                uri_schemes: joined.into_boxed_str(),
            }
        });
        let (uri_schemes_utf8, uri_schemes_len) = str_to_c(&cached.uri_schemes);
        let result = AdsConnectorCapabilitiesV1_4 {
            struct_size: ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE,
            cap_flags: cached.cap_flags,
            max_concurrent_opens: cached.max_concurrent_opens,
            reserved: 0,
            uri_schemes_utf8,
            uri_schemes_len,
        };
        // SAFETY: `out_caps` is valid for at least `ADS_CONNECTOR_CAPABILITIES_V1_4_STRUCT_SIZE` bytes.
        unsafe {
            ptr::write(out_caps, result);
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_test_connection<T: ConnectorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    cancel_ctx: *mut c_void,
    check_cancelled: Option<unsafe extern "C" fn(cancel_ctx: *mut c_void) -> u8>,
    out_detail_utf8: *mut AdsMutableSliceV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for this call.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let cancel = ConnectorCallCancel::from_raw(cancel_ctx, check_cancelled);
        // SAFETY: `out_detail_utf8` checked in `run_mutable_slice_op`.
        unsafe {
            run_mutable_slice_op(out_detail_utf8, |slice_wrap| {
                st.plugin.test_connection(&host_ctx, &cancel, slice_wrap)
            })
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_discover_v2<T: ConnectorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    ctx: *const AdsConnectorDiscoverCtxV1_4,
    discover_cb: *const AdsDiscoverCallbacksV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `ctx` and `discover_cb` begin with `struct_size`.
        let raw_ctx = match unsafe {
            copy_extensible_struct(ctx, ADS_CONNECTOR_DISCOVER_CTX_V1_4_STRUCT_SIZE)
        } {
            Ok(c) => c,
            Err(code) => return code,
        };
        // SAFETY: Same as above.
        let raw_cb = match unsafe { read_sized_struct(discover_cb) } {
            Ok(cb) => cb,
            Err(code) => return code,
        };
        // SAFETY: Caller guarantees glob string pointer/length validity.
        let (Ok(include_globs_json), Ok(exclude_globs_json)) = (unsafe {
            (
                read_optional_str(
                    raw_ctx.include_globs_json_utf8,
                    raw_ctx.include_globs_json_len,
                ),
                read_optional_str(
                    raw_ctx.exclude_globs_json_utf8,
                    raw_ctx.exclude_globs_json_len,
                ),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let selected_roots = if raw_ctx.struct_size >= ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE {
            if raw_ctx.selected_roots_json_len > MAX_SELECTED_ROOTS_JSON_BYTES {
                return ADS_ERR_INVALID_ARGUMENT;
            }
            // SAFETY: `struct_size >= ADS_CONNECTOR_DISCOVER_CTX_V1_5_STRUCT_SIZE` guarantees the
            // v1.5 tail fields were populated by the host and remain valid for this call.
            let Ok(selected_roots_json) = (unsafe {
                read_optional_str(
                    raw_ctx.selected_roots_json_utf8,
                    raw_ctx.selected_roots_json_len,
                )
            }) else {
                return ADS_ERR_INVALID_ARGUMENT;
            };
            match selected_roots_json {
                None | Some("") => Vec::new(),
                Some(json) => match parse_json_string_array(json, MAX_SELECTED_ROOTS) {
                    Ok(roots) => roots,
                    Err(()) => return ADS_ERR_INVALID_ARGUMENT,
                },
            }
        } else {
            Vec::new()
        };

        let discover_ctx = ConnectorDiscoverContext {
            read_plan_kind: raw_ctx.read_plan_kind,
            max_file_size_bytes: raw_ctx.max_file_size_bytes,
            include_globs_json,
            exclude_globs_json,
            selected_roots,
        };
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for this call.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_cb = FfiDiscoverCallbacks { raw: raw_cb };
        let mut cb_wrap = DiscoverCallbacks::new(&mut ffi_cb);
        match st
            .plugin
            .discover_v2(&host_ctx, &discover_ctx, &mut cb_wrap)
        {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_open_object_v2<T: ConnectorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    opaque_key_utf8: *const c_char,
    opaque_key_len: usize,
    opts: *const AdsConnectorOpenOptsV1_4,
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
        // SAFETY: Caller guarantees `opts` starts with `struct_size`.
        let raw_opts = match unsafe { read_sized_struct(opts) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let Some(open_mode) = ConnectorOpenMode::from_u32(raw_opts.mode) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `opaque_key` and `resume_cursor` validity.
        let (Ok(opaque_key), Ok(resume_cursor)) = (unsafe {
            (
                read_required_str(opaque_key_utf8, opaque_key_len),
                read_optional_str(raw_opts.resume_cursor_utf8, raw_opts.resume_cursor_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let (cancel, cancel_guard) =
            ConnectorCancelToken::new_guarded(raw_opts.cancel_ctx, raw_opts.check_cancelled);
        let open_opts = ConnectorOpenOptions {
            mode: open_mode,
            read_plan_kind: raw_opts.read_plan_kind,
            fast_scan_max_rows: raw_opts.fast_scan_max_rows,
            fast_scan_max_bytes: raw_opts.fast_scan_max_bytes,
            resume_cursor,
            cancel,
        };
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for this call.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        match st.plugin.open_object_v2(&host_ctx, opaque_key, &open_opts) {
            Ok(inner) => {
                let boxed = Box::new(ConnectorHandleWrapper::new(inner, cancel_guard));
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
unsafe extern "C" fn connector_get_object_meta<T: ConnectorPlugin>(
    state: *mut c_void,
    handle: *mut c_void,
    out_meta: *mut AdsConnectorObjectMetaV1_4,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || handle.is_null() || out_meta.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees non-null `out_meta` starts with `uint32_t struct_size`.
        let host_size = unsafe { ptr::read_unaligned(out_meta.cast::<u32>()) };
        if host_size != 0 && host_size < ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }
        // SAFETY: `state` and `handle` are valid live pointers for this call.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: `handle` is uniquely accessed for `get_object_meta` (metadata strings stored in wrapper).
        let wrapper = unsafe { &mut *(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) };

        let meta = match st.plugin.get_object_meta(&wrapper.inner) {
            Ok(m) => m,
            Err(err) => return err_status(&err),
        };

        wrapper.meta_etag.clear();
        let (etag_or_inode_utf8, etag_or_inode_len) = match meta.etag_or_inode {
            Some(etag) => {
                wrapper.meta_etag = etag;
                str_to_c(&wrapper.meta_etag)
            }
            None => (ptr::null(), 0),
        };

        wrapper.meta_content_type.clear();
        let (content_type_utf8, content_type_len) = match meta.content_type {
            Some(ct) => {
                wrapper.meta_content_type = ct;
                str_to_c(&wrapper.meta_content_type)
            }
            None => (ptr::null(), 0),
        };

        let (has_total_len, total_len) = match meta.total_len {
            Some(v) => (1, v),
            None => (0, 0),
        };
        let (has_mtime_ns, mtime_ns) = match meta.mtime_ns {
            Some(v) => (1, v),
            None => (0, 0),
        };

        let c_meta = AdsConnectorObjectMetaV1_4 {
            struct_size: ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE,
            has_total_len,
            has_mtime_ns,
            supports_random_access: u8::from(meta.supports_random_access),
            reserved: 0,
            total_len,
            mtime_ns,
            etag_or_inode_utf8,
            etag_or_inode_len,
            content_type_utf8,
            content_type_len,
        };
        // SAFETY: `out_meta` is valid for at least `ADS_CONNECTOR_OBJECT_META_V1_4_STRUCT_SIZE` bytes.
        unsafe {
            ptr::write(out_meta, c_meta);
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_read_bytes<T: ConnectorPlugin>(
    state: *mut c_void,
    handle: *mut c_void,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || handle.is_null() || out_read.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_read` was checked non-null.
        unsafe {
            *out_read = 0;
        }
        if max_bytes > 0 && out_buf.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `state` and `handle` are valid live pointers for this call.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: `read_bytes` is sequential/exclusive on `handle`.
        let wrapper = unsafe { &mut *(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) };

        let buf = if max_bytes == 0 {
            &mut []
        } else {
            // SAFETY: Zero-initialize caller buffer so `&mut [u8]` never observes uninitialized bytes.
            unsafe {
                ptr::write_bytes(out_buf, 0, max_bytes);
                slice::from_raw_parts_mut(out_buf, max_bytes)
            }
        };

        match st.plugin.read_bytes(&mut wrapper.inner, buf) {
            Ok(n) => {
                // SAFETY: `out_read` was checked non-null.
                unsafe {
                    *out_read = n.min(max_bytes);
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_read_bytes_at<T: ConnectorPlugin>(
    state: *mut c_void,
    handle: *mut c_void,
    offset: u64,
    out_buf: *mut u8,
    max_bytes: usize,
    out_read: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || handle.is_null() || out_read.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_read` was checked non-null.
        unsafe {
            *out_read = 0;
        }
        if max_bytes > 0 && out_buf.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `state` was created by `connector_init_trampoline::<T>` and `T: Sync`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: Shared `&` reference only — safe for concurrent `read_bytes_at` calls (`T::ObjectHandle: Sync`).
        let wrapper = unsafe { &*(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) };

        let buf = if max_bytes == 0 {
            &mut []
        } else {
            // SAFETY: Zero-initialize caller buffer so `&mut [u8]` never observes uninitialized bytes.
            unsafe {
                ptr::write_bytes(out_buf, 0, max_bytes);
                slice::from_raw_parts_mut(out_buf, max_bytes)
            }
        };

        match st.plugin.read_bytes_at(&wrapper.inner, offset, buf) {
            Ok(n) => {
                // SAFETY: `out_read` was checked non-null.
                unsafe {
                    *out_read = n.min(max_bytes);
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code, clippy::too_many_lines)]
unsafe extern "C" fn connector_next_row_batch_v2<T: ConnectorPlugin>(
    state: *mut c_void,
    handle: *mut c_void,
    out_rows: *mut *const AdsRecordRowV1_4,
    out_row_count: *mut usize,
    out_cursor_utf8: *mut *const c_char,
    out_cursor_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null()
            || handle.is_null()
            || out_rows.is_null()
            || out_row_count.is_null()
            || out_cursor_utf8.is_null()
            || out_cursor_len.is_null()
        {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Output pointers were checked non-null.
        unsafe {
            *out_rows = ptr::null();
            *out_row_count = 0;
            *out_cursor_utf8 = ptr::null();
            *out_cursor_len = 0;
        }

        // SAFETY: `state` and `handle` are valid live pointers for this call.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: `handle` is uniquely accessed for this call (`close_object` has not run).
        let wrapper = unsafe { &mut *(handle.cast::<ConnectorHandleWrapper<T::ObjectHandle>>()) };

        wrapper.c_rows_v2.clear();
        wrapper.c_fields_v2.clear();
        wrapper.c_segments_v2.clear();
        wrapper.owned_rows.clear();
        wrapper.last_cursor.clear();

        let batch = match st.plugin.next_row_batch_v2(&mut wrapper.inner) {
            Ok(Some(batch)) => batch,
            Ok(None) => return ADS_OK,
            Err(err) => return err_status(&err),
        };

        if let Some(cursor) = batch.cursor {
            wrapper.last_cursor = cursor;
            let (c_ptr, c_len) = str_to_c(&wrapper.last_cursor);
            // SAFETY: `out_cursor_*` checked non-null.
            unsafe {
                *out_cursor_utf8 = c_ptr;
                *out_cursor_len = c_len;
            }
        }

        if batch.rows.is_empty() {
            return ADS_OK;
        }

        let total_fields: usize = batch.rows.iter().map(|r| r.fields.len()).sum();
        let total_segs: usize = batch
            .rows
            .iter()
            .flat_map(|r| r.fields.iter())
            .map(|f| f.locator_segments.len())
            .sum();

        wrapper.owned_rows = batch.rows;
        wrapper.c_segments_v2.reserve(total_segs);
        wrapper.c_fields_v2.reserve(total_fields);
        wrapper.c_rows_v2.reserve(wrapper.owned_rows.len());

        for row in &wrapper.owned_rows {
            for field in &row.fields {
                for seg in &field.locator_segments {
                    wrapper
                        .c_segments_v2
                        .push(segment_to_c_v1_2(owned_segment_as_borrowed(seg)));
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
                    // SAFETY: `c_segments_v2` is fully populated and will not reallocate.
                    unsafe { wrapper.c_segments_v2.as_ptr().add(seg_offset) }
                };
                seg_offset += seg_count;
                wrapper.c_fields_v2.push(AdsRecordFieldV1_2 {
                    struct_size: ADS_RECORD_FIELD_V1_2_STRUCT_SIZE,
                    reserved: 0,
                    name_utf8,
                    name_len,
                    value_utf8,
                    value_len,
                    locator_segments: seg_ptr,
                    locator_segment_count: seg_count,
                    offset_map: ptr::null(),
                });
            }
        }

        let mut field_offset = 0usize;
        for row in &wrapper.owned_rows {
            let field_count = row.fields.len();
            let fields_ptr = if field_count == 0 {
                ptr::null()
            } else {
                // SAFETY: `c_fields_v2` is fully populated and will not reallocate.
                unsafe { wrapper.c_fields_v2.as_ptr().add(field_offset) }
            };
            field_offset += field_count;
            wrapper.c_rows_v2.push(AdsRecordRowV1_4 {
                struct_size: ADS_RECORD_ROW_V1_4_STRUCT_SIZE,
                reserved: 0,
                fields: fields_ptr,
                field_count,
            });
        }

        // SAFETY: `out_rows` and `out_row_count` were checked non-null.
        unsafe {
            *out_rows = wrapper.c_rows_v2.as_ptr();
            *out_row_count = wrapper.c_rows_v2.len();
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code, clippy::too_many_lines)]
unsafe extern "C" fn connector_write_object<T: ConnectorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    req: *const AdsConnectorWriteReqV1_4,
    out_result: *mut AdsConnectorWriteResultV1_4,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_result.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `req` starts with `struct_size`.
        let raw_req = match unsafe { read_sized_struct(req) } {
            Ok(r) => r,
            Err(code) => return code,
        };
        // SAFETY: Caller guarantees non-null `out_result` starts with `struct_size`.
        let res_size = unsafe { ptr::read_unaligned(out_result.cast::<u32>()) };
        if res_size < ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }

        // SAFETY: `out_result` is valid for at least `size_of::<AdsConnectorWriteResultV1_4>()`.
        let result_out = unsafe { &mut *out_result };
        if (result_out.new_etag_buf.cap > 0 && result_out.new_etag_buf.ptr.is_null())
            || (result_out.backup_uri_buf.cap > 0 && result_out.backup_uri_buf.ptr.is_null())
        {
            return ADS_ERR_INVALID_ARGUMENT;
        }

        // Reset output metadata fields while preserving caller-provided buffer ptr/cap.
        result_out.struct_size = ADS_CONNECTOR_WRITE_RESULT_V1_4_STRUCT_SIZE;
        result_out.has_new_mtime_ns = 0;
        result_out.has_new_sha256 = 0;
        result_out.new_etag_truncated = 0;
        result_out.reserved = 0;
        result_out.new_size_bytes = 0;
        result_out.new_mtime_ns = 0;
        result_out.new_etag_buf.len = 0;
        result_out.backup_uri_buf.len = 0;
        result_out.new_content_sha256 = [0; 32];

        // SAFETY: Caller guarantees string pointer/len validity in `raw_req`.
        let Ok(opaque_key) =
            (unsafe { read_required_str(raw_req.opaque_key_utf8, raw_req.opaque_key_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // `expected_etag_utf8` is explicitly ignored when `has_expected_etag == 0`.
        let expected_etag = if raw_req.has_expected_etag != 0 {
            // SAFETY: Caller guarantees `expected_etag_utf8`/`expected_etag_len` validity.
            match unsafe {
                read_optional_str(raw_req.expected_etag_utf8, raw_req.expected_etag_len)
            } {
                Ok(v) => v,
                Err(code) => return code,
            }
        } else {
            None
        };
        // SAFETY: Caller guarantees optional string validity.
        let (Ok(content_type), Ok(backup_ext)) = (unsafe {
            (
                read_optional_str(raw_req.content_type_utf8, raw_req.content_type_len),
                read_optional_str(raw_req.backup_ext_utf8, raw_req.backup_ext_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let write_req = ConnectorWriteRequest {
            opaque_key,
            total_bytes: raw_req.total_bytes,
            expected_size_bytes: (raw_req.has_expected_size_bytes != 0)
                .then_some(raw_req.expected_size_bytes),
            expected_mtime_ns: (raw_req.has_expected_mtime_ns != 0)
                .then_some(raw_req.expected_mtime_ns),
            expected_etag,
            content_sha256: (raw_req.has_content_sha256 != 0).then_some(raw_req.content_sha256),
            content_type,
            create_backup_copy: raw_req.create_backup_copy != 0,
            backup_ext,
        };

        let backup_dest = if result_out.backup_uri_buf.cap == 0 {
            &mut []
        } else {
            // SAFETY: `backup_uri_buf.ptr` checked non-null above and writable for `cap` bytes.
            unsafe {
                slice::from_raw_parts_mut(
                    result_out.backup_uri_buf.ptr.cast::<MaybeUninit<u8>>(),
                    result_out.backup_uri_buf.cap,
                )
            }
        };
        let mut backup_slice = MutableSlice::new(backup_dest);

        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for this call.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_reader = FfiWriteReader { raw: raw_req };
        let mut reader_wrap = ConnectorWriteReader::new(&mut ffi_reader);

        match st
            .plugin
            .write_object(&host_ctx, &write_req, &mut reader_wrap, &mut backup_slice)
        {
            Ok(res) => {
                result_out.new_size_bytes = res.new_size_bytes;
                if let Some(mtime) = res.new_mtime_ns {
                    result_out.has_new_mtime_ns = 1;
                    result_out.new_mtime_ns = mtime;
                }
                if let Some(sha) = res.new_content_sha256 {
                    result_out.has_new_sha256 = 1;
                    result_out.new_content_sha256 = sha;
                }
                // Use `written_len()` (never `output_len()`) so that if a plugin ignored a
                // `BUFFER_TOO_SMALL` error on `backup_uri`, we never report uninitialized bytes.
                result_out.backup_uri_buf.len = backup_slice
                    .written_len()
                    .min(result_out.backup_uri_buf.cap);

                // Post-mutation invariant: NEVER return ADS_ERR_BUFFER_TOO_SMALL after write commit.
                // Truncate `new_etag` safely at a UTF-8 boundary and set `new_etag_truncated = 1`.
                if let Some(etag) = res.new_etag {
                    let cap = result_out.new_etag_buf.cap;
                    let (copy_len, truncated) = if etag.len() <= cap {
                        (etag.len(), false)
                    } else {
                        (floor_utf8_boundary(&etag, cap), true)
                    };
                    if copy_len > 0 {
                        // SAFETY: `new_etag_buf.ptr` checked non-null when `cap > 0`, and `copy_len <= cap`.
                        unsafe {
                            ptr::copy_nonoverlapping(
                                etag.as_ptr(),
                                result_out.new_etag_buf.ptr,
                                copy_len,
                            );
                        }
                    }
                    result_out.new_etag_buf.len = copy_len;
                    result_out.new_etag_truncated = u8::from(truncated);
                }

                ADS_OK
            }
            Err(err) => {
                let status = err_status(&err);
                if status == ADS_ERR_BUFFER_TOO_SMALL {
                    result_out.backup_uri_buf.len = backup_slice.output_len();
                }
                status
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn connector_resolve_uri_to_key<T: ConnectorPlugin>(
    state: *mut c_void,
    uri_utf8: *const c_char,
    uri_len: usize,
    out_opaque_key: *mut AdsMutableSliceV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `uri_utf8`/`uri_len` validity.
        let Ok(uri) = (unsafe { read_required_str(uri_utf8, uri_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: `out_opaque_key` checked in `run_mutable_slice_op`.
        unsafe {
            run_mutable_slice_op(out_opaque_key, |slice_wrap| {
                st.plugin.resolve_uri_to_key(uri, slice_wrap)
            })
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

// ---------------------------------------------------------------------------
// v1.5 Connector Trampoline & Minimal JSON String-Array Parser
// ---------------------------------------------------------------------------

#[allow(unsafe_code)]
unsafe extern "C" fn connector_list_children<T: ConnectorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    req: *const AdsConnectorListReqV1_5,
    cb: *const AdsConnectorListCallbacksV1_5,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || host.is_null() || req.is_null() || cb.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `req` starts with `struct_size`.
        let raw_req = match unsafe { read_sized_struct(req) } {
            Ok(r) => r,
            Err(code) => return code,
        };
        // SAFETY: Caller guarantees `cb` starts with `struct_size`.
        let raw_cb = match unsafe { read_sized_struct(cb) } {
            Ok(c) => c,
            Err(code) => return code,
        };
        let (Some(on_entry), Some(on_page_end)) = (raw_cb.on_entry, raw_cb.on_page_end) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        if raw_req.page_size > MAX_LIST_PAGE_SIZE || raw_req.cursor_len > MAX_LIST_CURSOR_BYTES {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        let page_size = if raw_req.page_size == 0 {
            DEFAULT_LIST_PAGE_SIZE
        } else {
            raw_req.page_size
        };

        // SAFETY: Caller guarantees string pointer/len validity in `raw_req`.
        let (Ok(parent_key), Ok(prefix_filter), Ok(cursor)) = (unsafe {
            (
                read_optional_str(raw_req.parent_key_utf8, raw_req.parent_key_len),
                read_optional_str(raw_req.prefix_filter_utf8, raw_req.prefix_filter_len),
                read_optional_str(raw_req.cursor_utf8, raw_req.cursor_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let list_req = ConnectorListRequest {
            parent_key: parent_key.filter(|s| !s.is_empty()),
            prefix_filter: prefix_filter.filter(|s| !s.is_empty()),
            cursor: cursor.filter(|s| !s.is_empty()),
            page_size,
        };
        let cancel = ConnectorCallCancel::from_raw(raw_req.cancel_ctx, raw_req.check_cancelled);
        // SAFETY: `state` was created by `connector_init_trampoline::<T>`.
        let st = unsafe { &*(state.cast::<ConnectorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for this call.
        let host_ctx = unsafe { HostContext::from_raw(host) };

        let page = match st.plugin.list_children(&host_ctx, &list_req, &cancel) {
            Ok(p) => p,
            Err(err) => return err_status(&err),
        };

        let mut stopped_early = false;
        for entry in &page.entries {
            let (opaque_key_utf8, opaque_key_len) = str_to_c(&entry.opaque_key);
            let (display_name_utf8, display_name_len) = str_to_c(&entry.display_name);
            let (has_item_count_hint, item_count_hint) = match entry.item_count_hint {
                Some(v) => (1, v),
                None => (0, 0),
            };
            let (has_size_bytes, size_bytes) = match entry.size_bytes {
                Some(v) => (1, v),
                None => (0, 0),
            };
            let c_entry = AdsConnectorChildEntryV1_5 {
                struct_size: ADS_CONNECTOR_CHILD_ENTRY_V1_5_STRUCT_SIZE,
                entry_kind: entry.kind.as_u32(),
                has_children_hint: entry.has_children_hint.as_u8(),
                has_item_count_hint,
                has_size_bytes,
                _reserved0: 0,
                _reserved1: 0,
                item_count_hint,
                size_bytes,
                opaque_key_utf8,
                opaque_key_len,
                display_name_utf8,
                display_name_len,
            };
            // SAFETY: `raw_cb.ctx` and `c_entry` (borrowing from `entry`) are valid for `on_entry`.
            let keep_going = unsafe { on_entry(raw_cb.ctx, &raw const c_entry) };
            if keep_going == 0 {
                stopped_early = true;
                break;
            }
        }

        let (next_cursor_utf8, next_cursor_len) = if stopped_early {
            (ptr::null(), 0)
        } else {
            opt_str_to_c(page.next_cursor.as_deref())
        };
        let truncated = u8::from(page.truncated || stopped_early);
        // SAFETY: `raw_cb.ctx` and `next_cursor_utf8` are valid for `on_page_end`.
        unsafe {
            on_page_end(raw_cb.ctx, next_cursor_utf8, next_cursor_len, truncated);
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

/// Parses a strict RFC-8259 JSON array of strings (e.g. `["hr/", "finance/"]`) with a bounded
/// element count, without requiring `serde_json` in `ads-plugin-sdk`.
fn parse_json_string_array(input: &str, max_items: usize) -> Result<Vec<String>, ()> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };

    skip_ws(&mut pos);
    if pos >= bytes.len() || bytes[pos] != b'[' {
        return Err(());
    }
    pos += 1;
    skip_ws(&mut pos);

    let mut out = Vec::new();
    if pos < bytes.len() && bytes[pos] == b']' {
        pos += 1;
        skip_ws(&mut pos);
        return if pos == bytes.len() { Ok(out) } else { Err(()) };
    }

    loop {
        if out.len() >= max_items {
            return Err(());
        }
        let s = parse_json_string(bytes, &mut pos)?;
        out.push(s);
        skip_ws(&mut pos);
        if pos >= bytes.len() {
            return Err(());
        }
        match bytes[pos] {
            b',' => {
                pos += 1;
                skip_ws(&mut pos);
            }
            b']' => {
                pos += 1;
                skip_ws(&mut pos);
                return if pos == bytes.len() { Ok(out) } else { Err(()) };
            }
            _ => return Err(()),
        }
    }
}

fn parse_json_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, ()> {
    if *pos + 4 > bytes.len() {
        return Err(());
    }
    let mut val: u16 = 0;
    for &b in &bytes[*pos..*pos + 4] {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return Err(()),
        };
        val = (val << 4) | digit;
    }
    *pos += 4;
    Ok(val)
}

fn parse_json_string(bytes: &[u8], pos: &mut usize) -> Result<String, ()> {
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return Err(());
    }
    *pos += 1;
    let mut out = String::new();
    let mut chunk_start = *pos;

    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b < 0x20 {
            return Err(());
        }
        if b == b'"' {
            if chunk_start < *pos {
                let s = std::str::from_utf8(&bytes[chunk_start..*pos]).map_err(|_| ())?;
                out.push_str(s);
            }
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' {
            if chunk_start < *pos {
                let s = std::str::from_utf8(&bytes[chunk_start..*pos]).map_err(|_| ())?;
                out.push_str(s);
            }
            *pos += 1;
            if *pos >= bytes.len() {
                return Err(());
            }
            let esc = bytes[*pos];
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = parse_json_hex4(bytes, pos)?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if *pos + 2 > bytes.len() || bytes[*pos] != b'\\' || bytes[*pos + 1] != b'u'
                        {
                            return Err(());
                        }
                        *pos += 2;
                        let low = parse_json_hex4(bytes, pos)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(());
                        }
                        let scalar =
                            0x10000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                        let ch = char::from_u32(scalar).ok_or(())?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(());
                    } else {
                        let ch = char::from_u32(u32::from(code)).ok_or(())?;
                        out.push(ch);
                    }
                }
                _ => return Err(()),
            }
            chunk_start = *pos;
        } else {
            *pos += 1;
        }
    }
    Err(())
}

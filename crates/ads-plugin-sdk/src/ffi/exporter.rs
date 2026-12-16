//! C-ABI trampoline for [`ExporterPlugin`].

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use ads_plugin::native_abi::{
    ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE, ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, AdsExportDistinctV1,
    AdsExportDistinctV1_2, AdsExportFindingV1, AdsExportFindingV1_2, AdsExportObjectV1,
    AdsExportObjectV1_2, AdsExportSinkV1, AdsExporterOpsV1, AdsHostApiV1,
};
use ads_types::Severity;

use super::{
    StaticVtable, copy_extensible_struct, err_status, read_bytes, read_optional_str,
    read_required_str, read_sized_struct,
};
use crate::error::{ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK, SdkError, SdkResult};
use crate::host::HostContext;
use crate::traits::{
    ExportDistinct, ExportDistinctV2, ExportFinding, ExportFindingV2, ExportObject,
    ExportObjectStatus, ExportObjectV2, ExportSink, ExportSinkOps, ExporterPlugin,
};

struct ExportSessionWrapper<S> {
    inner: S,
    sink: AdsExportSinkV1,
}

struct FfiExportSink<'a> {
    raw: &'a AdsExportSinkV1,
}

impl ExportSinkOps for FfiExportSink<'_> {
    #[allow(unsafe_code)]
    fn write(&mut self, bytes: &[u8]) -> SdkResult<()> {
        let Some(write_fn) = self.raw.write else {
            return Err(SdkError::invalid_struct_size(
                "ads_export_sink_v1_t.write is null",
            ));
        };
        if bytes.is_empty() {
            return Ok(());
        }
        // SAFETY: `self.raw.sink_ctx` and `bytes` are valid for the duration of `write_fn`.
        let status = unsafe { write_fn(self.raw.sink_ctx, bytes.as_ptr(), bytes.len()) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "export sink write failed"))
        }
    }

    #[allow(unsafe_code)]
    fn flush(&mut self) -> SdkResult<()> {
        let Some(flush_fn) = self.raw.flush else {
            return Ok(());
        };
        // SAFETY: `self.raw.sink_ctx` is valid for the duration of the export session.
        let status = unsafe { flush_fn(self.raw.sink_ctx) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "export sink flush failed"))
        }
    }

    #[allow(unsafe_code)]
    fn is_cancelled(&self) -> bool {
        let Some(check_fn) = self.raw.check_cancelled else {
            return false;
        };
        // SAFETY: `self.raw.sink_ctx` is valid for the duration of the export session.
        unsafe { check_fn(self.raw.sink_ctx) != 0 }
    }
}

/// Builds a sealed [`StaticVtable`] wrapping `AdsExporterOpsV1` for `T: ExporterPlugin`.
#[must_use]
pub const fn exporter_vtable<T: ExporterPlugin>() -> StaticVtable<AdsExporterOpsV1> {
    StaticVtable::new(AdsExporterOpsV1 {
        struct_size: ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE,
        supports_streaming: if T::SUPPORTS_STREAMING { 1 } else { 0 },
        reserved: [0; 3],
        format_id_utf8: T::FORMAT_ID.as_ptr(),
        begin_export: Some(exporter_begin_export::<T>),
        write_object: Some(exporter_write_object::<T>),
        write_finding: Some(exporter_write_finding::<T>),
        write_distinct: Some(exporter_write_distinct::<T>),
        finish_export: Some(exporter_finish_export::<T>),
        begin_export_v2: Some(exporter_begin_export_v2::<T>),
        write_object_v2: Some(exporter_write_object_v2::<T>),
        write_finding_v2: Some(exporter_write_finding_v2::<T>),
        write_distinct_v2: Some(exporter_write_distinct_v2::<T>),
        abort_export: Some(exporter_abort_export::<T>),
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_begin_export<T: ExporterPlugin>(
    state: *mut c_void,
    meta_json: *const u8,
    meta_json_len: usize,
    sink_write_cb: *const AdsExportSinkV1,
    out_export_ctx: *mut *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_export_ctx` was checked non-null.
        unsafe {
            *out_export_ctx = ptr::null_mut();
        }
        // SAFETY: Caller guarantees `sink_write_cb` has a readable `struct_size` header and valid
        // backing memory when `struct_size >= ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE`.
        let sink_copy = match unsafe {
            copy_extensible_struct(sink_write_cb, ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE)
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: Caller guarantees `meta_json`/`meta_json_len` validity.
        let Ok(meta) = (unsafe { read_bytes(meta_json, meta_json_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        let mut ffi_sink = FfiExportSink { raw: &sink_copy };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.begin_export(meta, &mut sink_wrap) {
            Ok(inner) => {
                let boxed = Box::new(ExportSessionWrapper {
                    inner,
                    sink: sink_copy,
                });
                // SAFETY: `out_export_ctx` was checked non-null.
                unsafe {
                    *out_export_ctx = Box::into_raw(boxed).cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_write_object<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
    object: *const AdsExportObjectV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `object` has a readable `struct_size` header and valid
        // backing memory when `struct_size` meets minimum requirements.
        let raw_obj = match unsafe { read_sized_struct(object) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: Caller guarantees `raw_obj` strings are valid for this call.
        let (Ok(source_uri), Ok(format)) = (unsafe {
            (
                read_required_str(raw_obj.source_uri_utf8, raw_obj.source_uri_len),
                read_optional_str(raw_obj.format_utf8, raw_obj.format_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let dto = ExportObject {
            object_id: raw_obj.object_id,
            source_uri,
            format,
            total_bytes: raw_obj.total_bytes,
            finding_count: raw_obj.finding_count,
        };

        // SAFETY: `state` and `export_ctx` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` is uniquely accessed for this call.
        let session =
            unsafe { &mut *(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let mut ffi_sink = FfiExportSink { raw: &session.sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.write_object(&mut session.inner, &dto, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_write_finding<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
    finding: *const AdsExportFindingV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `finding` has a readable `struct_size` header and valid
        // backing memory when `struct_size` meets minimum requirements.
        let raw = match unsafe { read_sized_struct(finding) } {
            Ok(f) => f,
            Err(code) => return code,
        };
        let Some(severity) = Severity::from_u16(raw.severity) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `raw` string slices are valid for this call.
        let (
            Ok(source_uri),
            Ok(format),
            Ok(detector_key),
            Ok(detector_name),
            Ok(category),
            Ok(jurisdiction),
            Ok(masked_preview),
            Ok(locator),
            Ok(sanitized_context),
            Ok(raw_value),
        ) = (unsafe {
            (
                read_required_str(raw.source_uri_utf8, raw.source_uri_len),
                read_optional_str(raw.format_utf8, raw.format_len),
                read_required_str(raw.detector_key_utf8, raw.detector_key_len),
                read_required_str(raw.detector_name_utf8, raw.detector_name_len),
                read_required_str(raw.category_utf8, raw.category_len),
                read_optional_str(raw.jurisdiction_utf8, raw.jurisdiction_len),
                read_required_str(raw.masked_preview_utf8, raw.masked_preview_len),
                read_required_str(raw.locator_utf8, raw.locator_len),
                read_optional_str(raw.sanitized_context_utf8, raw.sanitized_context_len),
                read_optional_str(raw.raw_value_utf8, raw.raw_value_len),
            )
        })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let dto = ExportFinding {
            severity,
            confidence_bp: raw.confidence_bp,
            object_id: raw.object_id,
            source_uri,
            format,
            detector_key,
            detector_name,
            category,
            jurisdiction,
            masked_preview,
            locator,
            sanitized_context,
            raw_value,
            reveal_status: raw.reveal_status,
        };

        // SAFETY: `state` and `export_ctx` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` is uniquely accessed for this call.
        let session =
            unsafe { &mut *(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let mut ffi_sink = FfiExportSink { raw: &session.sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.write_finding(&mut session.inner, &dto, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_write_distinct<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
    distinct: *const AdsExportDistinctV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `distinct` has a readable `struct_size` header and valid
        // backing memory when `struct_size` meets minimum requirements.
        let raw = match unsafe { read_sized_struct(distinct) } {
            Ok(d) => d,
            Err(code) => return code,
        };
        let Some(severity) = Severity::from_u16(raw.severity) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `raw` string slices are valid for this call.
        let (Ok(detector_key), Ok(detector_name), Ok(category), Ok(masked_preview), Ok(raw_value)) =
            (unsafe {
                (
                    read_required_str(raw.detector_key_utf8, raw.detector_key_len),
                    read_required_str(raw.detector_name_utf8, raw.detector_name_len),
                    read_required_str(raw.category_utf8, raw.category_len),
                    read_required_str(raw.masked_preview_utf8, raw.masked_preview_len),
                    read_optional_str(raw.raw_value_utf8, raw.raw_value_len),
                )
            })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let dto = ExportDistinct {
            severity,
            total_count: raw.total_count,
            affected_object_count: raw.affected_object_count,
            detector_key,
            detector_name,
            category,
            masked_preview,
            raw_value,
            reveal_status: raw.reveal_status,
        };

        // SAFETY: `state` and `export_ctx` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` is uniquely accessed for this call.
        let session =
            unsafe { &mut *(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let mut ffi_sink = FfiExportSink { raw: &session.sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.write_distinct(&mut session.inner, &dto, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_finish_export<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` was created by `Box::into_raw` in `exporter_begin_export::<T>`.
        let wrapper =
            unsafe { Box::from_raw(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let ExportSessionWrapper { inner, sink } = *wrapper;
        let mut ffi_sink = FfiExportSink { raw: &sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.finish_export(inner, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_begin_export_v2<T: ExporterPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    meta_json: *const u8,
    meta_json_len: usize,
    sink_write_cb: *const AdsExportSinkV1,
    out_export_ctx: *mut *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_export_ctx` was checked non-null.
        unsafe {
            *out_export_ctx = ptr::null_mut();
        }
        // SAFETY: Caller guarantees `sink_write_cb` has a readable `struct_size` header and valid
        // backing memory when `struct_size >= ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE`.
        let sink_copy = match unsafe {
            copy_extensible_struct(sink_write_cb, ADS_EXPORT_SINK_MIN_V1_1_STRUCT_SIZE)
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: Caller guarantees `meta_json`/`meta_json_len` validity.
        let Ok(meta) = (unsafe { read_bytes(meta_json, meta_json_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: Caller guarantees `host` validity for `begin_export_v2`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_sink = FfiExportSink { raw: &sink_copy };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.begin_export_v2(&host_ctx, meta, &mut sink_wrap) {
            Ok(inner) => {
                let boxed = Box::new(ExportSessionWrapper {
                    inner,
                    sink: sink_copy,
                });
                // SAFETY: `out_export_ctx` was checked non-null.
                unsafe {
                    *out_export_ctx = Box::into_raw(boxed).cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_write_object_v2<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
    object: *const AdsExportObjectV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `object` validity.
        let raw_obj = match unsafe { read_sized_struct(object) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let Some(status) = ExportObjectStatus::from_u32(raw_obj.status) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `raw_obj` strings are valid for this call.
        let (Ok(source_uri), Ok(format), Ok(skip_reason), Ok(error_message)) = (unsafe {
            (
                read_required_str(raw_obj.source_uri_utf8, raw_obj.source_uri_len),
                read_optional_str(raw_obj.format_utf8, raw_obj.format_len),
                read_optional_str(raw_obj.skip_reason_utf8, raw_obj.skip_reason_len),
                read_optional_str(raw_obj.error_message_utf8, raw_obj.error_message_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let dto = ExportObjectV2 {
            status,
            object_id: raw_obj.object_id,
            source_uri,
            format,
            total_bytes: raw_obj.total_bytes,
            finding_count: raw_obj.finding_count,
            scanned_bytes: raw_obj.scanned_bytes,
            distinct_value_count: raw_obj.distinct_value_count,
            skip_reason,
            error_message,
        };

        // SAFETY: `state` and `export_ctx` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` is uniquely accessed for this call.
        let session =
            unsafe { &mut *(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let mut ffi_sink = FfiExportSink { raw: &session.sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.write_object_v2(&mut session.inner, &dto, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_write_finding_v2<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
    finding: *const AdsExportFindingV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `finding` validity.
        let raw = match unsafe { read_sized_struct(finding) } {
            Ok(f) => f,
            Err(code) => return code,
        };
        let Some(severity) = Severity::from_u16(raw.severity) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `raw` string slices are valid for this call.
        let (
            Ok(source_uri),
            Ok(format),
            Ok(detector_key),
            Ok(detector_name),
            Ok(category),
            Ok(jurisdiction),
            Ok(masked_preview),
            Ok(locator),
            Ok(sanitized_context),
            Ok(raw_value),
            Ok(value_hmac),
        ) = (unsafe {
            (
                read_required_str(raw.source_uri_utf8, raw.source_uri_len),
                read_optional_str(raw.format_utf8, raw.format_len),
                read_required_str(raw.detector_key_utf8, raw.detector_key_len),
                read_required_str(raw.detector_name_utf8, raw.detector_name_len),
                read_required_str(raw.category_utf8, raw.category_len),
                read_optional_str(raw.jurisdiction_utf8, raw.jurisdiction_len),
                read_required_str(raw.masked_preview_utf8, raw.masked_preview_len),
                read_required_str(raw.locator_utf8, raw.locator_len),
                read_optional_str(raw.sanitized_context_utf8, raw.sanitized_context_len),
                read_optional_str(raw.raw_value_utf8, raw.raw_value_len),
                read_optional_str(raw.value_hmac_utf8, raw.value_hmac_len),
            )
        })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let dto = ExportFindingV2 {
            severity,
            confidence_bp: raw.confidence_bp,
            object_id: raw.object_id,
            source_uri,
            format,
            detector_key,
            detector_name,
            category,
            jurisdiction,
            masked_preview,
            locator,
            sanitized_context,
            raw_value,
            reveal_status: raw.reveal_status,
            value_hmac,
        };

        // SAFETY: `state` and `export_ctx` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` is uniquely accessed for this call.
        let session =
            unsafe { &mut *(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let mut ffi_sink = FfiExportSink { raw: &session.sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.write_finding_v2(&mut session.inner, &dto, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_write_distinct_v2<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
    distinct: *const AdsExportDistinctV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `distinct` validity.
        let raw = match unsafe { read_sized_struct(distinct) } {
            Ok(d) => d,
            Err(code) => return code,
        };
        let Some(severity) = Severity::from_u16(raw.severity) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `raw` string slices are valid for this call.
        let (
            Ok(detector_key),
            Ok(detector_name),
            Ok(category),
            Ok(masked_preview),
            Ok(raw_value),
            Ok(value_hmac),
        ) = (unsafe {
            (
                read_required_str(raw.detector_key_utf8, raw.detector_key_len),
                read_required_str(raw.detector_name_utf8, raw.detector_name_len),
                read_required_str(raw.category_utf8, raw.category_len),
                read_required_str(raw.masked_preview_utf8, raw.masked_preview_len),
                read_optional_str(raw.raw_value_utf8, raw.raw_value_len),
                read_optional_str(raw.value_hmac_utf8, raw.value_hmac_len),
            )
        })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let dto = ExportDistinctV2 {
            severity,
            total_count: raw.total_count,
            affected_object_count: raw.affected_object_count,
            detector_key,
            detector_name,
            category,
            masked_preview,
            raw_value,
            reveal_status: raw.reveal_status,
            value_hmac,
        };

        // SAFETY: `state` and `export_ctx` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` is uniquely accessed for this call.
        let session =
            unsafe { &mut *(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let mut ffi_sink = FfiExportSink { raw: &session.sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        match plugin.write_distinct_v2(&mut session.inner, &dto, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn exporter_abort_export<T: ExporterPlugin>(
    state: *mut c_void,
    export_ctx: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || export_ctx.is_null() {
            return;
        }
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `export_ctx` was created by `Box::into_raw` in `exporter_begin_export*`.
        let wrapper =
            unsafe { Box::from_raw(export_ctx.cast::<ExportSessionWrapper<T::ExportSession>>()) };
        let ExportSessionWrapper { inner, sink } = *wrapper;
        let mut ffi_sink = FfiExportSink { raw: &sink };
        let mut sink_wrap = ExportSink::new(&mut ffi_sink);
        plugin.abort_export(inner, &mut sink_wrap);
    }));
}

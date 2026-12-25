//! In-process `Exporter` plugin execution, `NativeExportSession`, and C-ABI sink trampolines.

use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::Arc;

use ads_plugin::{
    ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_ERR_RESOURCE_LIMIT,
    ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE, ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
    ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE, ADS_EXPORT_SINK_V1_2_STRUCT_SIZE,
    ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE, ADS_OK, AdsExportDistinctV1, AdsExportDistinctV1_2,
    AdsExportFindingV1, AdsExportFindingV1_2, AdsExportObjectV1, AdsExportObjectV1_2,
    AdsExportSinkV1, AdsExporterOpsV1, AdsHostApiV1, AdsPluginOpsV1, PluginError,
};

use crate::types::{
    RuntimeExportDistinct, RuntimeExportFinding, RuntimeExportObject, RuntimeExportSink,
};

use super::codecs::{opt_str_ptr, read_optional_cstr, slice_ptr, str_ptr};
use super::library::LoadedNativePlugin;

impl LoadedNativePlugin {
    /// Returns the exporter format ID (`format_id_utf8`) for an `Exporter` plugin.
    #[must_use]
    pub fn exporter_format_id(&self) -> Option<String> {
        let AdsPluginOpsV1::Exporter(ops) = self.ops else {
            return None;
        };
        read_optional_cstr(ops.format_id_utf8)
    }

    /// Returns whether the `Exporter` plugin supports streaming into `sink`.
    #[must_use]
    pub const fn exporter_supports_streaming(&self) -> bool {
        matches!(self.ops, AdsPluginOpsV1::Exporter(ops) if ops.supports_streaming != 0)
    }

    /// Starts an export session (`begin_export_v2`, falling back to v1.1 `begin_export`).
    #[allow(unsafe_code)]
    pub fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        sink: Box<dyn RuntimeExportSink + 'a>,
    ) -> Result<NativeExportSession<'a>, PluginError> {
        let AdsPluginOpsV1::Exporter(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };

        // Resolve begin_export function BEFORE allocating `ExportSinkHolder` to avoid leaking on None.
        let begin_v2 = if ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE {
            ops.begin_export_v2
        } else {
            None
        };
        let begin_v1 = if begin_v2.is_none() {
            Some(
                ops.begin_export
                    .ok_or(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: String::from("exporter missing begin_export"),
                    })?,
            )
        } else {
            None
        };

        let sink_holder_ptr = Box::into_raw(Box::new(ExportSinkHolder {
            sink,
            raw_sink: AdsExportSinkV1 {
                struct_size: ADS_EXPORT_SINK_V1_2_STRUCT_SIZE,
                reserved: 0,
                sink_ctx: ptr::null_mut(),
                write: Some(export_sink_write_cb),
                flush: Some(export_sink_flush_cb),
                check_cancelled: Some(export_sink_check_cancelled_cb),
            },
        }));
        // SAFETY: `sink_holder_ptr` is uniquely owned heap memory; setting self-referential
        // `sink_ctx` and taking stable pointer to `raw_sink` valid until `NativeExportSession::drop`.
        let raw_sink_ptr: *const AdsExportSinkV1 = unsafe {
            (*sink_holder_ptr).raw_sink.sink_ctx = sink_holder_ptr.cast::<c_void>();
            &raw const (*sink_holder_ptr).raw_sink
        };
        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);
        let meta_ptr = slice_ptr(meta_json);

        let mut export_ctx: *mut c_void = ptr::null_mut();
        let status = if let Some(begin_v2) = begin_v2 {
            // SAFETY: `host_ptr`, `meta_ptr..len`, `raw_sink_ptr`, `&mut export_ctx` are valid.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                begin_v2(
                    self.state,
                    host_ptr,
                    meta_ptr,
                    meta_json.len(),
                    raw_sink_ptr,
                    &raw mut export_ctx,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else if let Some(begin_v1) = begin_v1 {
            // SAFETY: `meta_ptr..len`, `raw_sink_ptr`, `&mut export_ctx` are valid.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                begin_v1(
                    self.state,
                    meta_ptr,
                    meta_json.len(),
                    raw_sink_ptr,
                    &raw mut export_ctx,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            unreachable!("begin_v1 is Some whenever begin_v2 is None")
        };

        if status != ADS_OK {
            // SAFETY: `begin_export*` failed, so plugin does not retain `sink_holder_ptr`.
            drop(unsafe { Box::from_raw(sink_holder_ptr) });
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("begin_export returned non-OK status"),
            });
        }

        Ok(NativeExportSession {
            plugin: self,
            ops,
            export_ctx,
            sink_holder_ptr,
            finished: false,
        })
    }
}

/// Active native exporter session with RAII `abort_export` fallback on `Drop`.
pub struct NativeExportSession<'a> {
    plugin: &'a LoadedNativePlugin,
    ops: AdsExporterOpsV1,
    export_ctx: *mut c_void,
    sink_holder_ptr: *mut ExportSinkHolder<'a>,
    finished: bool,
}

impl fmt::Debug for NativeExportSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeExportSession")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl NativeExportSession<'_> {
    /// Writes a scanned object summary (`write_object_v2`, falling back to v1.1 `write_object`).
    #[allow(unsafe_code)]
    pub fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError> {
        let (uri_ptr, uri_len) = str_ptr(&obj.source_uri);
        let (fmt_ptr, fmt_len) = opt_str_ptr(obj.format.as_deref());
        let status = if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(write_v2) = self.ops.write_object_v2
        {
            let (skip_ptr, skip_len) = opt_str_ptr(obj.skip_reason.as_deref());
            let (err_ptr, err_len) = opt_str_ptr(obj.error_message.as_deref());
            let raw = AdsExportObjectV1_2 {
                struct_size: ADS_EXPORT_OBJECT_V1_2_STRUCT_SIZE,
                status: obj.status as u32,
                object_id: obj.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                total_bytes: obj.total_bytes,
                finding_count: obj.finding_count,
                scanned_bytes: obj.scanned_bytes,
                distinct_value_count: obj.distinct_value_count,
                skip_reason_utf8: skip_ptr,
                skip_reason_len: skip_len,
                error_message_utf8: err_ptr,
                error_message_len: err_len,
            };
            // SAFETY: `raw` borrows `obj` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v2(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            let write_v1 = self
                .ops
                .write_object
                .ok_or(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: String::from("exporter missing write_object"),
                })?;
            #[allow(clippy::cast_possible_truncation)]
            let raw = AdsExportObjectV1 {
                struct_size: size_of::<AdsExportObjectV1>() as u32,
                reserved: 0,
                object_id: obj.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                total_bytes: obj.total_bytes,
                finding_count: obj.finding_count,
            };
            // SAFETY: `raw` borrows `obj` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v1(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("write_object returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Writes a finding DTO (`write_finding_v2`, falling back to v1.1 `write_finding`).
    #[allow(unsafe_code)]
    pub fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError> {
        let (uri_ptr, uri_len) = str_ptr(&finding.source_uri);
        let (fmt_ptr, fmt_len) = opt_str_ptr(finding.format.as_deref());
        let (key_ptr, key_len) = str_ptr(&finding.detector_key);
        let (name_ptr, name_len) = str_ptr(&finding.detector_name);
        let (cat_ptr, cat_len) = str_ptr(&finding.category);
        let (jur_ptr, jur_len) = opt_str_ptr(finding.jurisdiction.as_deref());
        let (mp_ptr, mp_len) = str_ptr(&finding.masked_preview);
        let (loc_ptr, loc_len) = str_ptr(&finding.locator);
        let (ctx_ptr, ctx_len) = opt_str_ptr(finding.sanitized_context.as_deref());
        let (raw_ptr, raw_len) = opt_str_ptr(finding.raw_value.as_deref());

        let status = if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(write_v2) = self.ops.write_finding_v2
        {
            let (hmac_ptr, hmac_len) = opt_str_ptr(finding.value_hmac.as_deref());
            let raw = AdsExportFindingV1_2 {
                struct_size: ADS_EXPORT_FINDING_V1_2_STRUCT_SIZE,
                severity: finding.severity,
                confidence_bp: finding.confidence_bp,
                object_id: finding.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                jurisdiction_utf8: jur_ptr,
                jurisdiction_len: jur_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                locator_utf8: loc_ptr,
                locator_len: loc_len,
                sanitized_context_utf8: ctx_ptr,
                sanitized_context_len: ctx_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: finding.reveal_status,
                reserved: 0,
                value_hmac_utf8: hmac_ptr,
                value_hmac_len: hmac_len,
            };
            // SAFETY: `raw` borrows `finding` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v2(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            let write_v1 = self
                .ops
                .write_finding
                .ok_or(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: String::from("exporter missing write_finding"),
                })?;
            #[allow(clippy::cast_possible_truncation)]
            let raw = AdsExportFindingV1 {
                struct_size: size_of::<AdsExportFindingV1>() as u32,
                severity: finding.severity,
                confidence_bp: finding.confidence_bp,
                object_id: finding.object_id,
                source_uri_utf8: uri_ptr,
                source_uri_len: uri_len,
                format_utf8: fmt_ptr,
                format_len: fmt_len,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                jurisdiction_utf8: jur_ptr,
                jurisdiction_len: jur_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                locator_utf8: loc_ptr,
                locator_len: loc_len,
                sanitized_context_utf8: ctx_ptr,
                sanitized_context_len: ctx_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: finding.reveal_status,
                reserved: 0,
            };
            // SAFETY: `raw` borrows `finding` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v1(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("write_finding returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Writes a distinct-value summary (`write_distinct_v2`, falling back to v1.1 `write_distinct`).
    #[allow(unsafe_code)]
    pub fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError> {
        let (key_ptr, key_len) = str_ptr(&distinct.detector_key);
        let (name_ptr, name_len) = str_ptr(&distinct.detector_name);
        let (cat_ptr, cat_len) = str_ptr(&distinct.category);
        let (mp_ptr, mp_len) = str_ptr(&distinct.masked_preview);
        let (raw_ptr, raw_len) = opt_str_ptr(distinct.raw_value.as_deref());

        let status = if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(write_v2) = self.ops.write_distinct_v2
        {
            let (hmac_ptr, hmac_len) = opt_str_ptr(distinct.value_hmac.as_deref());
            let raw = AdsExportDistinctV1_2 {
                struct_size: ADS_EXPORT_DISTINCT_V1_2_STRUCT_SIZE,
                severity: distinct.severity,
                reserved: 0,
                total_count: distinct.total_count,
                affected_object_count: distinct.affected_object_count,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: distinct.reveal_status,
                reserved2: 0,
                value_hmac_utf8: hmac_ptr,
                value_hmac_len: hmac_len,
            };
            // SAFETY: `raw` borrows `distinct` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v2(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        } else {
            let write_v1 = self
                .ops
                .write_distinct
                .ok_or(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: String::from("exporter missing write_distinct"),
                })?;
            #[allow(clippy::cast_possible_truncation)]
            let raw = AdsExportDistinctV1 {
                struct_size: size_of::<AdsExportDistinctV1>() as u32,
                severity: distinct.severity,
                reserved: 0,
                total_count: distinct.total_count,
                affected_object_count: distinct.affected_object_count,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                detector_name_utf8: name_ptr,
                detector_name_len: name_len,
                category_utf8: cat_ptr,
                category_len: cat_len,
                masked_preview_utf8: mp_ptr,
                masked_preview_len: mp_len,
                raw_value_utf8: raw_ptr,
                raw_value_len: raw_len,
                reveal_status: distinct.reveal_status,
                reserved2: 0,
            };
            // SAFETY: `raw` borrows `distinct` for the duration of the call.
            catch_unwind(AssertUnwindSafe(|| unsafe {
                write_v1(self.plugin.state, self.export_ctx, &raw const raw)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC)
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("write_distinct returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Finalizes the export session and releases `export_ctx`.
    #[allow(unsafe_code)]
    pub fn finish(mut self) -> Result<(), PluginError> {
        self.finished = true;
        let finish_fn = self
            .ops
            .finish_export
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("exporter missing finish_export"),
            })?;
        // SAFETY: `export_ctx` was created by `begin_export*` and is consumed once here.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            finish_fn(self.plugin.state, self.export_ctx)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        self.export_ctx = ptr::null_mut();
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("finish_export returned non-OK status"),
            });
        }
        Ok(())
    }

    /// Explicitly aborts the export session (`abort_export`).
    #[allow(unsafe_code)]
    pub fn abort(mut self) {
        self.abort_inner();
    }

    #[allow(unsafe_code)]
    fn abort_inner(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.ops.struct_size >= ADS_EXPORTER_OPS_V1_2_STRUCT_SIZE
            && let Some(abort_fn) = self.ops.abort_export
        {
            // SAFETY: `export_ctx` was created by `begin_export*` and is aborted once.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                abort_fn(self.plugin.state, self.export_ctx);
            }));
        }
        self.export_ctx = ptr::null_mut();
    }
}

impl Drop for NativeExportSession<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        self.abort_inner();
        if !self.sink_holder_ptr.is_null() {
            let ptr = self.sink_holder_ptr;
            self.sink_holder_ptr = ptr::null_mut();
            // SAFETY: `abort_inner()` / `finish()` has already completed, so plugin will no
            // longer invoke `raw_sink` callbacks; reclaiming `Box::into_raw` heap allocation.
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

struct ExportSinkHolder<'a> {
    sink: Box<dyn RuntimeExportSink + 'a>,
    raw_sink: AdsExportSinkV1,
}

#[allow(unsafe_code)]
unsafe extern "C" fn export_sink_write_cb(
    sink_ctx: *mut c_void,
    ptr: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() || (len > 0 && ptr.is_null()) {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `ExportSinkHolder` owned by `NativeExportSession`.
        let holder = unsafe { &mut *sink_ctx.cast::<ExportSinkHolder<'_>>() };
        let bytes = if len == 0 {
            &[][..]
        } else {
            // SAFETY: Plugin guarantees `[ptr, ptr + len)` is readable.
            unsafe { slice::from_raw_parts(ptr, len) }
        };
        if holder.sink.write(bytes).is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn export_sink_flush_cb(sink_ctx: *mut c_void) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `sink_ctx` points to live `ExportSinkHolder` owned by `NativeExportSession`.
        let holder = unsafe { &mut *sink_ctx.cast::<ExportSinkHolder<'_>>() };
        if holder.sink.flush().is_ok() {
            ADS_OK
        } else {
            ADS_ERR_RESOURCE_LIMIT
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn export_sink_check_cancelled_cb(sink_ctx: *mut c_void) -> u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if sink_ctx.is_null() {
            return 0;
        }
        // SAFETY: `sink_ctx` points to live `ExportSinkHolder` owned by `NativeExportSession`.
        let holder = unsafe { &*sink_ctx.cast::<ExportSinkHolder<'_>>() };
        u8::from(holder.sink.is_cancelled())
    }))
    .unwrap_or(1)
}

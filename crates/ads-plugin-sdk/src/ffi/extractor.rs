//! C-ABI trampoline for [`ExtractorPlugin`].

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use ads_plugin::native_abi::{
    AdsChildStreamV1, AdsExtractorOpsV1, AdsExtractorSinkV1, AdsExtractorSourceV1,
    AdsExtractorTierScoreV1, AdsHostApiV1, AdsProbeInfoV1, AdsRecordFieldV1,
};

use super::{
    StaticVtable, bytes_to_c, err_status, opt_str_to_c, read_bytes, read_optional_str,
    read_sized_struct, segment_to_c, str_to_c, u32_size_of,
};
use crate::error::{ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK, SdkError, SdkResult};
use crate::host::HostContext;
use crate::traits::{
    ChildStream, ChildStreamOps, ExtractorPlugin, ExtractorSink, ExtractorSinkOps, ExtractorSource,
    ExtractorSourceOps, ExtractorTierScore, LocatorSegment, ProbeInfo, RecordField,
};

/// Builds a sealed [`StaticVtable`] wrapping `AdsExtractorOpsV1` for `T: ExtractorPlugin`.
#[must_use]
pub const fn extractor_vtable<T: ExtractorPlugin>() -> StaticVtable<AdsExtractorOpsV1> {
    StaticVtable::new(AdsExtractorOpsV1 {
        struct_size: u32_size_of::<AdsExtractorOpsV1>(),
        probe: Some(extractor_probe::<T>),
        extract_stream: Some(extractor_extract_stream::<T>),
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn extractor_probe<T: ExtractorPlugin>(
    state: *mut c_void,
    probe_info: *const AdsProbeInfoV1,
    out_tier_score: *mut AdsExtractorTierScoreV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_tier_score.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `probe_info` has a readable `struct_size` header and valid
        // backing memory when `struct_size >= size_of::<AdsProbeInfoV1>()`.
        let raw_info = match unsafe { read_sized_struct(probe_info) } {
            Ok(info) => info,
            Err(code) => return code,
        };

        // SAFETY: Caller guarantees `raw_info` slices and strings are valid for this call.
        let (Ok(head), Ok(tail), Ok(file_name), Ok(extension), Ok(mime_hint)) = (unsafe {
            (
                read_bytes(raw_info.head.ptr, raw_info.head.len),
                if raw_info.has_tail != 0 {
                    read_bytes(raw_info.tail.ptr, raw_info.tail.len).map(Some)
                } else {
                    Ok(None)
                },
                read_optional_str(raw_info.file_name_utf8, raw_info.file_name_len),
                read_optional_str(raw_info.extension_utf8, raw_info.extension_len),
                read_optional_str(raw_info.mime_hint_utf8, raw_info.mime_hint_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let info = ProbeInfo {
            head,
            tail,
            file_name,
            extension,
            mime_hint,
            total_len: (raw_info.has_total_len != 0).then_some(raw_info.total_len),
        };
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        match plugin.probe(&info) {
            Ok(ExtractorTierScore {
                supported,
                probe_match,
                confidence,
                tier,
                priority,
            }) => {
                // SAFETY: `out_tier_score` was checked non-null.
                unsafe {
                    *out_tier_score = AdsExtractorTierScoreV1 {
                        supported: u8::from(supported),
                        probe_match: probe_match.as_u8(),
                        confidence,
                        tier,
                        priority,
                        reserved: 0,
                    };
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

struct FfiExtractorSource<'a> {
    raw: &'a AdsExtractorSourceV1,
}

impl ExtractorSourceOps for FfiExtractorSource<'_> {
    fn total_len(&self) -> Option<u64> {
        (self.raw.has_total_len != 0).then_some(self.raw.total_len)
    }

    fn is_random_access(&self) -> bool {
        self.raw.is_random_access != 0 && self.raw.read_at.is_some()
    }

    #[allow(unsafe_code)]
    fn read(&mut self, buf: &mut [u8]) -> SdkResult<usize> {
        let Some(read_fn) = self.raw.read else {
            return Err(SdkError::invalid_struct_size(
                "ads_extractor_source_v1_t.read is null",
            ));
        };
        if buf.is_empty() {
            return Ok(0);
        }
        let mut out_read = 0usize;
        // SAFETY: `self.raw.source_ctx` and `buf` are valid for the duration of this call.
        let status = unsafe {
            read_fn(
                self.raw.source_ctx,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out_read,
            )
        };
        if status != ADS_OK {
            return Err(SdkError::new(status, "host source read failed"));
        }
        if out_read > buf.len() {
            return Err(SdkError::invalid_argument(
                "host source read returned count exceeding buffer length",
            ));
        }
        Ok(out_read)
    }

    #[allow(unsafe_code)]
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> SdkResult<usize> {
        if self.raw.is_random_access == 0 {
            return Err(SdkError::unsupported_dialect(
                "host source does not support random-access read_at",
            ));
        }
        let Some(read_at_fn) = self.raw.read_at else {
            return Err(SdkError::unsupported_dialect(
                "ads_extractor_source_v1_t.read_at is null",
            ));
        };
        if buf.is_empty() {
            return Ok(0);
        }
        let mut out_read = 0usize;
        // SAFETY: `self.raw.source_ctx` and `buf` are valid for the duration of this call.
        let status = unsafe {
            read_at_fn(
                self.raw.source_ctx,
                offset,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut out_read,
            )
        };
        if status != ADS_OK {
            return Err(SdkError::new(status, "host source read_at failed"));
        }
        if out_read > buf.len() {
            return Err(SdkError::invalid_argument(
                "host source read_at returned count exceeding buffer length",
            ));
        }
        Ok(out_read)
    }
}

struct FfiChildStream {
    raw: AdsChildStreamV1,
}

impl ChildStreamOps for FfiChildStream {
    #[allow(unsafe_code)]
    fn write(&mut self, data: &[u8]) -> SdkResult<()> {
        let Some(write_fn) = self.raw.write else {
            return Err(SdkError::invalid_struct_size(
                "ads_child_stream_v1_t.write is null",
            ));
        };
        let (ptr, len) = bytes_to_c(data);
        // SAFETY: `self.raw.child_ctx` and `[ptr, ptr + len)` are valid for this call.
        let status = unsafe { write_fn(self.raw.child_ctx, ptr, len) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "child stream write failed"))
        }
    }

    #[allow(unsafe_code)]
    fn finish(&mut self) -> SdkResult<()> {
        let Some(finish_fn) = self.raw.finish else {
            return Err(SdkError::invalid_struct_size(
                "ads_child_stream_v1_t.finish is null",
            ));
        };
        // SAFETY: `self.raw.child_ctx` is valid until `finish` returns.
        let status = unsafe { finish_fn(self.raw.child_ctx) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "child stream finish failed"))
        }
    }

    #[allow(unsafe_code)]
    fn abort(&mut self) {
        if let Some(abort_fn) = self.raw.abort {
            // SAFETY: `self.raw.child_ctx` is valid until `abort` returns.
            unsafe {
                abort_fn(self.raw.child_ctx);
            }
        }
    }
}

struct FfiExtractorSink<'a> {
    raw: &'a AdsExtractorSinkV1,
}

impl ExtractorSinkOps for FfiExtractorSink<'_> {
    #[allow(unsafe_code)]
    fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
    ) -> SdkResult<()> {
        let Some(emit_fn) = self.raw.emit_chunk else {
            return Err(SdkError::invalid_struct_size(
                "ads_extractor_sink_v1_t.emit_chunk is null",
            ));
        };
        let (ptr, len) = bytes_to_c(text.as_bytes());
        let (has_base, base) = match base_offset {
            Some(off) => (1, off),
            None => (0, 0),
        };
        let (enc_ptr, enc_len) = opt_str_to_c(encoding);
        // SAFETY: Host sink context and borrowed UTF-8 buffers are valid for this call.
        let status = unsafe {
            emit_fn(
                self.raw.sink_ctx,
                ptr,
                len,
                base,
                has_base,
                enc_ptr,
                enc_len,
            )
        };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink emit_chunk failed"))
        }
    }

    #[allow(unsafe_code)]
    fn push_locator(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        let Some(push_fn) = self.raw.push_locator else {
            return Err(SdkError::invalid_struct_size(
                "ads_extractor_sink_v1_t.push_locator is null",
            ));
        };
        let c_seg = segment_to_c(segment);
        // SAFETY: `c_seg` borrows strings from `segment` which stay valid during `push_fn`.
        let status = unsafe { push_fn(self.raw.sink_ctx, &raw const c_seg) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink push_locator failed"))
        }
    }

    #[allow(unsafe_code)]
    fn pop_locator(&mut self) {
        if let Some(pop_fn) = self.raw.pop_locator {
            // SAFETY: `self.raw.sink_ctx` is valid for the duration of `extract_stream`.
            unsafe {
                pop_fn(self.raw.sink_ctx);
            }
        }
    }

    #[allow(unsafe_code)]
    fn open_child_stream<'b>(
        &'b mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
    ) -> SdkResult<ChildStream<'b>> {
        let Some(open_fn) = self.raw.open_child_stream else {
            return Err(SdkError::invalid_struct_size(
                "ads_extractor_sink_v1_t.open_child_stream is null",
            ));
        };
        let (path_ptr, path_len) = str_to_c(entry_path);
        let (has_known, known) = match known_len {
            Some(v) => (1, v),
            None => (0, 0),
        };
        let c_loc = locator.map(segment_to_c);
        let loc_ptr = c_loc.as_ref().map_or(ptr::null(), |s| &raw const *s);
        let mut out_child = AdsChildStreamV1 {
            struct_size: 0,
            reserved: 0,
            child_ctx: ptr::null_mut(),
            write: None,
            finish: None,
            abort: None,
        };
        // SAFETY: All borrowed pointers stay alive for the duration of `open_fn`.
        let status = unsafe {
            open_fn(
                self.raw.sink_ctx,
                path_ptr,
                path_len,
                known,
                has_known,
                loc_ptr,
                &raw mut out_child,
            )
        };
        if status != ADS_OK {
            return Err(SdkError::new(status, "sink open_child_stream failed"));
        }
        if out_child.struct_size < u32_size_of::<AdsChildStreamV1>() {
            if let Some(abort_fn) = out_child.abort {
                // SAFETY: `out_child.child_ctx` was initialized by `open_fn`.
                unsafe {
                    abort_fn(out_child.child_ctx);
                }
            }
            return Err(SdkError::invalid_struct_size(
                "ads_child_stream_v1_t struct_size too small",
            ));
        }
        Ok(ChildStream::new(Box::new(FfiChildStream {
            raw: out_child,
        })))
    }

    #[allow(unsafe_code)]
    fn emit_record_batch(&mut self, fields: &[RecordField<'_>]) -> SdkResult<()> {
        let Some(emit_fn) = self.raw.emit_record_batch else {
            return Err(SdkError::invalid_struct_size(
                "ads_extractor_sink_v1_t.emit_record_batch is null",
            ));
        };
        if fields.is_empty() {
            // SAFETY: `fields` count is 0.
            let status = unsafe { emit_fn(self.raw.sink_ctx, ptr::null(), 0) };
            return if status == ADS_OK {
                Ok(())
            } else {
                Err(SdkError::new(status, "sink emit_record_batch failed"))
            };
        }

        let total_segs: usize = fields.iter().map(|f| f.locator_segments.len()).sum();
        let mut c_segs = Vec::with_capacity(total_segs);
        for field in fields {
            for seg in field.locator_segments {
                c_segs.push(segment_to_c(*seg));
            }
        }

        let mut c_fields = Vec::with_capacity(fields.len());
        let mut seg_offset = 0usize;
        for field in fields {
            let (name_ptr, name_len) = str_to_c(field.name);
            let (val_ptr, val_len) = str_to_c(field.value);
            let seg_count = field.locator_segments.len();
            let seg_ptr = if seg_count == 0 {
                ptr::null()
            } else {
                // SAFETY: `seg_offset < c_segs.len()` and `c_segs` is not mutated further.
                unsafe { c_segs.as_ptr().add(seg_offset) }
            };
            seg_offset += seg_count;
            c_fields.push(AdsRecordFieldV1 {
                name_utf8: name_ptr,
                name_len,
                value_utf8: val_ptr,
                value_len: val_len,
                locator_segments: seg_ptr,
                locator_segment_count: seg_count,
            });
        }

        // SAFETY: `c_fields` and `c_segs` remain live until `emit_fn` returns.
        let status = unsafe { emit_fn(self.raw.sink_ctx, c_fields.as_ptr(), c_fields.len()) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink emit_record_batch failed"))
        }
    }

    #[allow(unsafe_code)]
    fn escalate(&mut self, reason_code: u32, detail: &str) -> SdkResult<()> {
        let Some(escalate_fn) = self.raw.escalate else {
            return Err(SdkError::invalid_struct_size(
                "ads_extractor_sink_v1_t.escalate is null",
            ));
        };
        let (detail_ptr, detail_len) = str_to_c(detail);
        // SAFETY: `detail_ptr`/`detail_len` remain valid for `escalate_fn`.
        let status = unsafe { escalate_fn(self.raw.sink_ctx, reason_code, detail_ptr, detail_len) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink escalate failed"))
        }
    }

    #[allow(unsafe_code)]
    fn is_cancelled(&self) -> bool {
        let Some(check_fn) = self.raw.check_cancelled else {
            return false;
        };
        // SAFETY: `self.raw.sink_ctx` is valid during `extract_stream`.
        unsafe { check_fn(self.raw.sink_ctx) != 0 }
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn extractor_extract_stream<T: ExtractorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    source: *const AdsExtractorSourceV1,
    sink: *const AdsExtractorSinkV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `source` and `sink` have readable `struct_size` headers and
        // valid backing memory when `struct_size` meets minimum requirements.
        let raw_source = match unsafe { read_sized_struct(source) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let raw_sink = match unsafe { read_sized_struct(sink) } {
            Ok(s) => s,
            Err(code) => return code,
        };

        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: Caller guarantees `host` validity for `extract_stream`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_source = FfiExtractorSource { raw: raw_source };
        let mut ffi_sink = FfiExtractorSink { raw: raw_sink };
        let mut source_wrap = ExtractorSource::new(&mut ffi_source);
        let mut sink_wrap = ExtractorSink::new(&mut ffi_sink);
        match plugin.extract_stream(&host_ctx, &mut source_wrap, &mut sink_wrap) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

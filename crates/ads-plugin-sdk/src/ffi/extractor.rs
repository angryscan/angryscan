//! C-ABI trampoline for [`ExtractorPlugin`].

use std::cell::RefCell;
use std::ffi::{c_char, c_void};
use std::fmt::Write as _;
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::OnceLock;

use ads_plugin::native_abi::{
    ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE, ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE,
    ADS_EXTRACT_OUTCOME_COMPLETED, ADS_EXTRACT_OUTCOME_ESCALATE, ADS_EXTRACT_OUTCOME_SKIPPED,
    ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
    ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE, ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE,
    ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES, ADS_OFFSET_MAP_IDENTITY, ADS_OFFSET_MAP_RUNS,
    ADS_OFFSET_MAP_V1_2_STRUCT_SIZE, ADS_READ_PLAN_FAST_SCAN, ADS_READ_PLAN_FULL,
    ADS_RECORD_FIELD_V1_2_STRUCT_SIZE, AdsChildStreamV1, AdsExtractContextV1_2,
    AdsExtractOutcomeV1_2, AdsExtractorCapabilitiesV1_2, AdsExtractorOpsV1, AdsExtractorSinkV1,
    AdsExtractorSourceV1, AdsExtractorTierScoreV1, AdsHostApiV1, AdsMutableSliceV1,
    AdsOffsetMapEntryV1_2, AdsOffsetMapV1_2, AdsProbeInfoV1, AdsRecordFieldV1, AdsRecordFieldV1_2,
    decode_locator_segment_v1_2,
};

use super::{
    StaticVtable, bytes_to_c, copy_extensible_struct, copy_sized_struct, err_status, opt_str_to_c,
    read_bytes, read_optional_str, read_required_str, read_sized_struct, segment_to_c,
    segment_to_c_v1_2, str_to_c, u32_size_of,
};
use crate::error::{
    ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_ERR_INVALID_STRUCT_SIZE,
    ADS_ERR_RESOURCE_LIMIT, ADS_OK, SdkError, SdkResult,
};
use crate::host::HostContext;
use crate::traits::{
    AntiBombLimits, ChildStream, ChildStreamOps, ExtractContext, ExtractOutcome, ExtractorPlugin,
    ExtractorSink, ExtractorSinkOps, ExtractorSource, ExtractorSourceOps, ExtractorTierScore,
    LocatorSegment, MutableSlice, OffsetMap, ProbeInfo, ReadPlan, RecordField, RecordFieldV2,
    ResolvedLocatorText,
};

thread_local! {
    /// Thread-local backing storage for `ads_extract_outcome_v1_2_t` string pointers
    /// (`encoding_utf8`, `detected_format_utf8`, `detail_utf8`).
    ///
    /// Per the C-ABI v1.2 lifetime contract, outcome strings remain valid until the next call
    /// to any method of this plugin on the same thread, or until `shutdown(state)` / thread exit;
    /// the host MUST copy them immediately before making another call.
    static OUTCOME_STORAGE: RefCell<(String, String, String)> = const { RefCell::new((String::new(), String::new(), String::new())) };
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct CachedCapabilities {
    is_container: bool,
    supports_fast_scan: bool,
    supports_structured_records: bool,
    supports_random_access_striping: bool,
    requires_random_access: bool,
    supports_reveal_resolve: bool,
    format_name: Box<str>,
    supported_formats: Box<str>,
}

/// Internal state wrapper for `ExtractorPlugin` caching capability strings for the full lifetime
/// of `state` (until `shutdown(state)`).
#[derive(Debug)]
pub struct ExtractorState<T: ExtractorPlugin> {
    plugin: T,
    cached_caps: OnceLock<Option<CachedCapabilities>>,
}

/// `init` trampoline for [`ExtractorPlugin`] wrapping `T` in [`ExtractorState<T>`].
///
/// # Safety
///
/// Standard `ADS_ABI_V1` `init` pointer invariants apply to `host`, `cfg_json`, and `out_state`.
#[allow(unsafe_code)]
pub unsafe extern "C" fn extractor_init_trampoline<T: ExtractorPlugin>(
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
        // SAFETY: Caller guarantees `cfg_json`/`cfg_len` validity.
        let Ok(cfg) = (unsafe { read_bytes(cfg_json, cfg_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `host` validity for `init`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        match T::init(&host_ctx, cfg) {
            Ok(plugin) => {
                let boxed = Box::new(ExtractorState {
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

/// Builds a sealed [`StaticVtable`] wrapping `AdsExtractorOpsV1` for `T: ExtractorPlugin`.
#[must_use]
pub const fn extractor_vtable<T: ExtractorPlugin>() -> StaticVtable<AdsExtractorOpsV1> {
    StaticVtable::new(AdsExtractorOpsV1 {
        struct_size: ADS_EXTRACTOR_OPS_V1_2_STRUCT_SIZE,
        probe: Some(extractor_probe::<T>),
        extract_stream: Some(extractor_extract_stream::<T>),
        get_capabilities: Some(extractor_get_capabilities::<T>),
        extract_stream_v2: Some(extractor_extract_stream_v2::<T>),
        resolve_locator_text: Some(extractor_resolve_locator_text::<T>),
        resolve_archive_entry: Some(extractor_resolve_archive_entry::<T>),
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
        // SAFETY: `state` was created by `extractor_init_trampoline::<T>`.
        let state_ref = unsafe { &*(state.cast::<ExtractorState<T>>()) };
        match state_ref.plugin.probe(&info) {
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

struct FfiExtractorSink {
    raw: AdsExtractorSinkV1,
}

impl ExtractorSinkOps for FfiExtractorSink {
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
    fn emit_chunk_v2(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&OffsetMap>,
    ) -> SdkResult<()> {
        let Some(emit_v2) = self.raw.emit_chunk_v2 else {
            return self.emit_chunk(text, base_offset, encoding);
        };
        let (ptr, len) = bytes_to_c(text.as_bytes());
        let (has_base, base) = match base_offset {
            Some(off) => (1, off),
            None => (0, 0),
        };
        let (enc_ptr, enc_len) = opt_str_to_c(encoding);
        let mut c_runs = Vec::new();
        let c_map = offset_map.map(|map| offset_map_to_c(map, &mut c_runs));
        let map_ptr = c_map.as_ref().map_or(ptr::null(), |m| &raw const *m);
        // SAFETY: Host sink context, text buffer, and `c_map`/`c_runs` stay alive during `emit_v2`.
        let status = unsafe {
            emit_v2(
                self.raw.sink_ctx,
                ptr,
                len,
                base,
                has_base,
                enc_ptr,
                enc_len,
                map_ptr,
            )
        };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink emit_chunk_v2 failed"))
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
    fn push_locator_v2(&mut self, segment: LocatorSegment<'_>) -> SdkResult<()> {
        let Some(push_v2) = self.raw.push_locator_v2 else {
            return self.push_locator(segment);
        };
        let c_seg = segment_to_c_v1_2(segment);
        // SAFETY: `c_seg` borrows strings from `segment` which stay valid during `push_v2`.
        let status = unsafe { push_v2(self.raw.sink_ctx, &raw const c_seg) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink push_locator_v2 failed"))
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
        let mut out_child = empty_child_stream();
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
        wrap_opened_child(status, out_child)
    }

    #[allow(unsafe_code)]
    fn open_child_stream_v2<'b>(
        &'b mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment<'_>>,
        mime_hint: Option<&str>,
    ) -> SdkResult<ChildStream<'b>> {
        let Some(open_v2) = self.raw.open_child_stream_v2 else {
            return self.open_child_stream(entry_path, known_len, locator);
        };
        let (path_ptr, path_len) = str_to_c(entry_path);
        let (has_known, known) = match known_len {
            Some(v) => (1, v),
            None => (0, 0),
        };
        let c_loc = locator.map(segment_to_c_v1_2);
        let loc_ptr = c_loc.as_ref().map_or(ptr::null(), |s| &raw const *s);
        let (mime_ptr, mime_len) = opt_str_to_c(mime_hint);
        let mut out_child = empty_child_stream();
        // SAFETY: All borrowed pointers stay alive for the duration of `open_v2`.
        let status = unsafe {
            open_v2(
                self.raw.sink_ctx,
                path_ptr,
                path_len,
                known,
                has_known,
                loc_ptr,
                mime_ptr,
                mime_len,
                &raw mut out_child,
            )
        };
        wrap_opened_child(status, out_child)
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
    fn emit_record_batch_v2(&mut self, fields: &[RecordFieldV2<'_>]) -> SdkResult<()> {
        let Some(emit_v2) = self.raw.emit_record_batch_v2 else {
            let v1_fields: Vec<RecordField<'_>> = fields.iter().map(RecordFieldV2::as_v1).collect();
            return self.emit_record_batch(&v1_fields);
        };
        if fields.is_empty() {
            // SAFETY: `fields` count is 0.
            let status = unsafe { emit_v2(self.raw.sink_ctx, ptr::null(), 0) };
            return if status == ADS_OK {
                Ok(())
            } else {
                Err(SdkError::new(status, "sink emit_record_batch_v2 failed"))
            };
        }

        let total_segs: usize = fields.iter().map(|f| f.locator_segments.len()).sum();
        let mut c_segs = Vec::with_capacity(total_segs);
        for field in fields {
            for seg in field.locator_segments {
                c_segs.push(segment_to_c_v1_2(*seg));
            }
        }

        let (c_runs, c_maps) = build_record_offset_maps(fields);

        let mut c_fields = Vec::with_capacity(fields.len());
        let mut seg_offset = 0usize;
        let mut map_offset = 0usize;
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
            let map_ptr = if field.offset_map.is_some() {
                // SAFETY: `map_offset < c_maps.len()` and `c_maps` is not mutated further.
                let ptr = unsafe { c_maps.as_ptr().add(map_offset) };
                map_offset += 1;
                ptr
            } else {
                ptr::null()
            };
            c_fields.push(AdsRecordFieldV1_2 {
                struct_size: ADS_RECORD_FIELD_V1_2_STRUCT_SIZE,
                reserved: 0,
                name_utf8: name_ptr,
                name_len,
                value_utf8: val_ptr,
                value_len: val_len,
                locator_segments: seg_ptr,
                locator_segment_count: seg_count,
                offset_map: map_ptr,
            });
        }

        // SAFETY: `c_fields`, `c_segs`, `c_maps`, and `c_runs` remain live until `emit_v2` returns.
        let status = unsafe { emit_v2(self.raw.sink_ctx, c_fields.as_ptr(), c_fields.len()) };
        drop(c_fields);
        drop(c_maps);
        drop(c_runs);
        drop(c_segs);
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink emit_record_batch_v2 failed"))
        }
    }

    #[allow(unsafe_code)]
    fn emit_progress(
        &mut self,
        scanned_bytes_delta: u64,
        structural_unit: Option<&str>,
        current: u64,
        total: Option<u64>,
    ) -> SdkResult<()> {
        let Some(progress_fn) = self.raw.emit_progress else {
            return Ok(());
        };
        let (unit_ptr, unit_len) = opt_str_to_c(structural_unit);
        let (has_total, total_val) = match total {
            Some(v) => (1, v),
            None => (0, 0),
        };
        // SAFETY: `unit_ptr` remains valid during `progress_fn`.
        let status = unsafe {
            progress_fn(
                self.raw.sink_ctx,
                scanned_bytes_delta,
                unit_ptr,
                unit_len,
                current,
                has_total,
                total_val,
            )
        };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink emit_progress failed"))
        }
    }

    #[allow(unsafe_code)]
    fn skip(&mut self, reason_code: u32) -> SdkResult<()> {
        let Some(skip_fn) = self.raw.skip else {
            return Ok(());
        };
        // SAFETY: `self.raw.sink_ctx` is valid for the duration of extraction.
        let status = unsafe { skip_fn(self.raw.sink_ctx, reason_code) };
        if status == ADS_OK {
            Ok(())
        } else {
            Err(SdkError::new(status, "sink skip failed"))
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

const fn empty_child_stream() -> AdsChildStreamV1 {
    AdsChildStreamV1 {
        struct_size: 0,
        reserved: 0,
        child_ctx: ptr::null_mut(),
        write: None,
        finish: None,
        abort: None,
    }
}

#[allow(unsafe_code)]
fn wrap_opened_child<'b>(status: i32, out_child: AdsChildStreamV1) -> SdkResult<ChildStream<'b>> {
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
fn build_record_offset_maps(
    fields: &[RecordFieldV2<'_>],
) -> (Vec<AdsOffsetMapEntryV1_2>, Vec<AdsOffsetMapV1_2>) {
    let total_runs: usize = fields
        .iter()
        .filter_map(|f| f.offset_map)
        .map(|m| match m {
            OffsetMap::Identity { .. } => 0,
            OffsetMap::Runs { runs, .. } => runs.len(),
        })
        .sum();
    let mut c_runs = Vec::with_capacity(total_runs);
    for field in fields {
        if let Some(OffsetMap::Runs { runs, .. }) = field.offset_map {
            c_runs.extend(runs.iter().map(|r| AdsOffsetMapEntryV1_2 {
                utf8_start: r.utf8_start,
                utf8_end: r.utf8_end,
                raw_start: r.raw_start,
                raw_unit_len: r.raw_unit_len,
                utf8_unit_len: r.utf8_unit_len,
                reserved: [0; 6],
            }));
        }
    }

    let total_maps = fields.iter().filter(|f| f.offset_map.is_some()).count();
    let mut c_maps = Vec::with_capacity(total_maps);
    let mut run_offset = 0usize;
    for field in fields {
        if let Some(map) = field.offset_map {
            match map {
                OffsetMap::Identity { raw_start, len } => {
                    c_maps.push(AdsOffsetMapV1_2 {
                        struct_size: ADS_OFFSET_MAP_V1_2_STRUCT_SIZE,
                        kind: ADS_OFFSET_MAP_IDENTITY,
                        raw_start: *raw_start,
                        raw_end: raw_start.saturating_add(*len),
                        utf8_len: *len,
                        entries: ptr::null(),
                        entry_count: 0,
                    });
                }
                OffsetMap::Runs {
                    raw_start,
                    raw_end,
                    utf8_len,
                    runs,
                } => {
                    let run_count = runs.len();
                    let entries = if run_count == 0 {
                        ptr::null()
                    } else {
                        // SAFETY: `run_offset < c_runs.len()` and `c_runs` is not mutated further.
                        unsafe { c_runs.as_ptr().add(run_offset) }
                    };
                    run_offset += run_count;
                    c_maps.push(AdsOffsetMapV1_2 {
                        struct_size: ADS_OFFSET_MAP_V1_2_STRUCT_SIZE,
                        kind: ADS_OFFSET_MAP_RUNS,
                        raw_start: *raw_start,
                        raw_end: *raw_end,
                        utf8_len: *utf8_len,
                        entries,
                        entry_count: run_count,
                    });
                }
            }
        }
    }

    (c_runs, c_maps)
}

fn offset_map_to_c(map: &OffsetMap, runs_buf: &mut Vec<AdsOffsetMapEntryV1_2>) -> AdsOffsetMapV1_2 {
    match map {
        OffsetMap::Identity { raw_start, len } => AdsOffsetMapV1_2 {
            struct_size: ADS_OFFSET_MAP_V1_2_STRUCT_SIZE,
            kind: ADS_OFFSET_MAP_IDENTITY,
            raw_start: *raw_start,
            raw_end: raw_start.saturating_add(*len),
            utf8_len: *len,
            entries: ptr::null(),
            entry_count: 0,
        },
        OffsetMap::Runs {
            raw_start,
            raw_end,
            utf8_len,
            runs,
        } => {
            runs_buf.clear();
            runs_buf.extend(runs.iter().map(|r| AdsOffsetMapEntryV1_2 {
                utf8_start: r.utf8_start,
                utf8_end: r.utf8_end,
                raw_start: r.raw_start,
                raw_unit_len: r.raw_unit_len,
                utf8_unit_len: r.utf8_unit_len,
                reserved: [0; 6],
            }));
            let entries = if runs_buf.is_empty() {
                ptr::null()
            } else {
                runs_buf.as_ptr()
            };
            AdsOffsetMapV1_2 {
                struct_size: ADS_OFFSET_MAP_V1_2_STRUCT_SIZE,
                kind: ADS_OFFSET_MAP_RUNS,
                raw_start: *raw_start,
                raw_end: *raw_end,
                utf8_len: *utf8_len,
                entries,
                entry_count: runs_buf.len(),
            }
        }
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
        let raw_sink = match unsafe {
            copy_extensible_struct(sink, ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE)
        } {
            Ok(s) => s,
            Err(code) => return code,
        };

        // SAFETY: `state` was created by `extractor_init_trampoline::<T>`.
        let state_ref = unsafe { &*(state.cast::<ExtractorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for `extract_stream`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_source = FfiExtractorSource { raw: raw_source };
        let mut ffi_sink = FfiExtractorSink { raw: raw_sink };
        let mut source_wrap = ExtractorSource::new(&mut ffi_source);
        let mut sink_wrap = ExtractorSink::new(&mut ffi_sink);
        match state_ref
            .plugin
            .extract_stream(&host_ctx, &mut source_wrap, &mut sink_wrap)
        {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn extractor_get_capabilities<T: ExtractorPlugin>(
    state: *mut c_void,
    out_caps: *mut AdsExtractorCapabilitiesV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_caps.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `out_caps` is writable for at least 4 bytes (`struct_size`).
        let cap_size = unsafe { ptr::read_unaligned(&raw const (*out_caps).struct_size) };
        if cap_size != 0 && cap_size < ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }
        // SAFETY: `state` was created by `extractor_init_trampoline::<T>`.
        let state_ref = unsafe { &*(state.cast::<ExtractorState<T>>()) };
        let cached = state_ref.cached_caps.get_or_init(|| {
            state_ref.plugin.capabilities().map(|caps| {
                let joined = if caps.supported_formats.is_empty() {
                    caps.format_name.clone()
                } else {
                    caps.supported_formats.join(";")
                };
                CachedCapabilities {
                    is_container: caps.is_container,
                    supports_fast_scan: caps.supports_fast_scan,
                    supports_structured_records: caps.supports_structured_records,
                    supports_random_access_striping: caps.supports_random_access_striping,
                    requires_random_access: caps.requires_random_access,
                    supports_reveal_resolve: caps.supports_reveal_resolve,
                    format_name: caps.format_name.into_boxed_str(),
                    supported_formats: joined.into_boxed_str(),
                }
            })
        });
        let Some(caps) = cached.as_ref() else {
            // SAFETY: `out_caps` is valid for `AdsExtractorCapabilitiesV1_2`.
            unsafe {
                *out_caps = AdsExtractorCapabilitiesV1_2 {
                    struct_size: ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
                    is_container: 0,
                    supports_fast_scan: 0,
                    supports_structured_records: 0,
                    supports_random_access_striping: 0,
                    requires_random_access: 0,
                    supports_reveal_resolve: 0,
                    reserved: [0; 6],
                    format_name_utf8: ptr::null(),
                    format_name_len: 0,
                    supported_formats_utf8: ptr::null(),
                    supported_formats_len: 0,
                };
            }
            return ADS_OK;
        };

        let (fmt_ptr, fmt_len) = str_to_c(&caps.format_name);
        let (supp_ptr, supp_len) = str_to_c(&caps.supported_formats);
        // SAFETY: `out_caps` is valid and non-null; `caps` strings live in `ExtractorState<T>`
        // until `shutdown(state)`.
        unsafe {
            *out_caps = AdsExtractorCapabilitiesV1_2 {
                struct_size: ADS_EXTRACTOR_CAPABILITIES_V1_2_STRUCT_SIZE,
                is_container: u8::from(caps.is_container),
                supports_fast_scan: u8::from(caps.supports_fast_scan),
                supports_structured_records: u8::from(caps.supports_structured_records),
                supports_random_access_striping: u8::from(caps.supports_random_access_striping),
                requires_random_access: u8::from(caps.requires_random_access),
                supports_reveal_resolve: u8::from(caps.supports_reveal_resolve),
                reserved: [0; 6],
                format_name_utf8: fmt_ptr,
                format_name_len: fmt_len,
                supported_formats_utf8: supp_ptr,
                supported_formats_len: supp_len,
            };
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn extractor_extract_stream_v2<T: ExtractorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    source: *const AdsExtractorSourceV1,
    ctx: *const AdsExtractContextV1_2,
    sink: *const AdsExtractorSinkV1,
    out_outcome: *mut AdsExtractOutcomeV1_2,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_outcome.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `out_outcome` is readable/writable for `AdsExtractOutcomeV1_2`.
        let out_size = unsafe { ptr::read_unaligned(&raw const (*out_outcome).struct_size) };
        if out_size != 0 && out_size < ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }
        // SAFETY: Caller guarantees `source`, `ctx`, and `sink` headers are readable.
        let raw_source = match unsafe { read_sized_struct(source) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let raw_ctx = match unsafe { read_sized_struct(ctx) } {
            Ok(c) => c,
            Err(code) => return code,
        };
        if raw_ctx.struct_size < ADS_EXTRACT_CONTEXT_V1_2_STRUCT_SIZE {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }
        let raw_sink = match unsafe {
            copy_extensible_struct(sink, ADS_EXTRACTOR_SINK_MIN_V1_1_STRUCT_SIZE)
        } {
            Ok(s) => s,
            Err(code) => return code,
        };

        // SAFETY: Caller guarantees `raw_ctx` string slices are valid for this call.
        let (Ok(file_name), Ok(extension), Ok(mime_hint)) = (unsafe {
            (
                read_optional_str(raw_ctx.file_name_utf8, raw_ctx.file_name_len),
                read_optional_str(raw_ctx.extension_utf8, raw_ctx.extension_len),
                read_optional_str(raw_ctx.mime_hint_utf8, raw_ctx.mime_hint_len),
            )
        }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        let read_plan = match raw_ctx.read_plan_kind {
            ADS_READ_PLAN_FULL => ReadPlan::Full,
            ADS_READ_PLAN_FAST_SCAN => ReadPlan::FastScan {
                seed: raw_ctx.fast_scan_seed,
                num_windows: raw_ctx.fast_scan_num_windows,
                window_size: raw_ctx.fast_scan_window_size,
            },
            _ => return ADS_ERR_INVALID_ARGUMENT,
        };
        let sdk_ctx = ExtractContext {
            file_name,
            extension,
            mime_hint,
            read_plan,
            limits: AntiBombLimits {
                max_depth: raw_ctx.max_depth,
                current_depth: raw_ctx.current_depth,
                max_entries: raw_ctx.max_entries,
                max_expanded_bytes: raw_ctx.max_expanded_bytes,
                min_ratio_check_bytes: raw_ctx.min_ratio_check_bytes,
                max_expansion_ratio: raw_ctx.max_expansion_ratio,
            },
            max_cpu_threads: raw_ctx.max_cpu_threads,
            ocr_available: (raw_ctx.flags & ADS_EXTRACT_CTX_FLAG_OCR_AVAILABLE) != 0,
        };

        // SAFETY: `state` was created by `extractor_init_trampoline::<T>`.
        let state_ref = unsafe { &*(state.cast::<ExtractorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity for `extract_stream_v2`.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_source = FfiExtractorSource { raw: raw_source };
        let mut ffi_sink = FfiExtractorSink { raw: raw_sink };
        let mut source_wrap = ExtractorSource::new(&mut ffi_source);
        let mut sink_wrap = ExtractorSink::new(&mut ffi_sink);

        match state_ref.plugin.extract_stream_v2(
            &host_ctx,
            &mut source_wrap,
            &sdk_ctx,
            &mut sink_wrap,
        ) {
            Ok(outcome) => {
                // SAFETY: `out_outcome` was validated non-null and suitably sized.
                unsafe { write_extract_outcome_v2(outcome, out_outcome) };
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe fn write_extract_outcome_v2(
    outcome: ExtractOutcome,
    out_outcome: *mut AdsExtractOutcomeV1_2,
) {
    OUTCOME_STORAGE.with(|cell| {
        let mut storage = cell.borrow_mut();
        storage.0.clear();
        storage.1.clear();
        storage.2.clear();
        let mut c_out = AdsExtractOutcomeV1_2 {
            struct_size: ADS_EXTRACT_OUTCOME_V1_2_STRUCT_SIZE,
            kind: 0,
            estimated: 0,
            reserved: [0; 3],
            skip_reason_code: 0,
            escalate_reason_code: 0,
            reserved2: 0,
            encoding_utf8: ptr::null(),
            encoding_len: 0,
            detected_format_utf8: ptr::null(),
            detected_format_len: 0,
            detail_utf8: ptr::null(),
            detail_len: 0,
        };
        match outcome {
            ExtractOutcome::Completed {
                estimated,
                encoding,
                detected_format,
            } => {
                c_out.kind = ADS_EXTRACT_OUTCOME_COMPLETED;
                c_out.estimated = u8::from(estimated);
                if let Some(enc) = encoding {
                    storage.0 = enc;
                    (c_out.encoding_utf8, c_out.encoding_len) = str_to_c(&storage.0);
                }
                if let Some(fmt) = detected_format {
                    storage.1 = fmt;
                    (c_out.detected_format_utf8, c_out.detected_format_len) = str_to_c(&storage.1);
                }
            }
            ExtractOutcome::Skipped { reason_code } => {
                c_out.kind = ADS_EXTRACT_OUTCOME_SKIPPED;
                c_out.skip_reason_code = reason_code;
            }
            ExtractOutcome::Escalate {
                reason_code,
                detail,
            } => {
                c_out.kind = ADS_EXTRACT_OUTCOME_ESCALATE;
                c_out.escalate_reason_code = reason_code;
                if !detail.is_empty() {
                    storage.2 = detail;
                    (c_out.detail_utf8, c_out.detail_len) = str_to_c(&storage.2);
                }
            }
        }
        // SAFETY: Caller guarantees `out_outcome` is non-null and suitably sized.
        unsafe {
            *out_outcome = c_out;
        }
    });
}

#[allow(unsafe_code)]
unsafe extern "C" fn extractor_resolve_locator_text<T: ExtractorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    source: *const AdsExtractorSourceV1,
    segments: *const ads_plugin::native_abi::AdsLocatorSegmentV1_2,
    segment_count: usize,
    out_json_buf: *mut AdsMutableSliceV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_json_buf.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_json_buf` was checked non-null.
        let raw_buf = unsafe { &mut *out_json_buf };
        raw_buf.len = 0;

        // SAFETY: Caller guarantees `source` validity.
        let raw_source = match unsafe { read_sized_struct(source) } {
            Ok(s) => s,
            Err(code) => return code,
        };

        let owned_segments = if segment_count == 0 {
            Vec::new()
        } else {
            if segments.is_null() {
                return ADS_ERR_INVALID_ARGUMENT;
            }
            // SAFETY: `segments` is non-null and valid for `segment_count` elements.
            let raw_segs = unsafe { slice::from_raw_parts(segments, segment_count) };
            let mut decoded = Vec::with_capacity(segment_count);
            for raw_seg in raw_segs {
                // SAFETY: Caller guarantees `raw_seg` string pointers are valid for this call.
                match unsafe { decode_locator_segment_v1_2(raw_seg) } {
                    Ok(seg) => decoded.push(seg),
                    Err(code) => return code,
                }
            }
            decoded
        };
        let borrowed_segments: Vec<LocatorSegment<'_>> =
            owned_segments.iter().map(LocatorSegment::from).collect();

        // SAFETY: `state` was created by `extractor_init_trampoline::<T>`.
        let state_ref = unsafe { &*(state.cast::<ExtractorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_source = FfiExtractorSource { raw: raw_source };
        let mut source_wrap = ExtractorSource::new(&mut ffi_source);

        let resolved = match state_ref.plugin.resolve_locator_text(
            &host_ctx,
            &mut source_wrap,
            &borrowed_segments,
        ) {
            Ok(Some(res)) => res,
            Ok(None) => return ADS_OK,
            Err(err) => return err_status(&err),
        };

        let json = serialize_resolved_locator_json(&resolved);
        if json.len() > ADS_MAX_RESOLVE_LOCATOR_JSON_BYTES {
            return ADS_ERR_RESOURCE_LIMIT;
        }

        let uninit_dst = if raw_buf.cap == 0 {
            &mut []
        } else {
            if raw_buf.ptr.is_null() {
                return ADS_ERR_INVALID_ARGUMENT;
            }
            // SAFETY: `raw_buf.ptr` is writable for `raw_buf.cap` bytes.
            unsafe { slice::from_raw_parts_mut(raw_buf.ptr.cast::<MaybeUninit<u8>>(), raw_buf.cap) }
        };
        let mut slice_wrap = MutableSlice::new(uninit_dst);
        match slice_wrap.write_bytes(json.as_bytes()) {
            Ok(()) => {
                raw_buf.len = slice_wrap.output_len();
                ADS_OK
            }
            Err(err) => {
                if slice_wrap.has_required_len() {
                    raw_buf.len = slice_wrap.output_len();
                }
                err_status(&err)
            }
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn extractor_resolve_archive_entry<T: ExtractorPlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    source: *const AdsExtractorSourceV1,
    entry_path_utf8: *const c_char,
    entry_path_len: usize,
    out_child_stream: *const AdsChildStreamV1,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `source`, `entry_path`, and `out_child_stream` validity.
        let raw_source = match unsafe { read_sized_struct(source) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let Ok(entry_path) = (unsafe { read_required_str(entry_path_utf8, entry_path_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        let child_copy = match unsafe { copy_sized_struct(out_child_stream) } {
            Ok(c) => c,
            Err(code) => return code,
        };

        // SAFETY: `state` was created by `extractor_init_trampoline::<T>`.
        let state_ref = unsafe { &*(state.cast::<ExtractorState<T>>()) };
        // SAFETY: Caller guarantees `host` validity.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        let mut ffi_source = FfiExtractorSource { raw: raw_source };
        let mut source_wrap = ExtractorSource::new(&mut ffi_source);
        let child_wrap = ChildStream::new(Box::new(FfiChildStream { raw: child_copy }));

        match state_ref.plugin.resolve_archive_entry(
            &host_ctx,
            &mut source_wrap,
            entry_path,
            child_wrap,
        ) {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_opt_json_field(out: &mut String, key: &str, val: Option<&str>) {
    out.push(',');
    push_json_str(out, key);
    out.push(':');
    match val {
        Some(v) => push_json_str(out, v),
        None => out.push_str("null"),
    }
}

fn serialize_resolved_locator_json(res: &ResolvedLocatorText) -> String {
    let mut out = String::with_capacity(res.text.len() + 128);
    out.push('{');
    push_json_str(&mut out, "text");
    out.push(':');
    push_json_str(&mut out, &res.text);
    push_opt_json_field(&mut out, "format", res.format.as_deref());
    push_opt_json_field(&mut out, "schema", res.schema.as_deref());
    push_opt_json_field(&mut out, "table", res.table.as_deref());
    push_opt_json_field(&mut out, "row_locator", res.row_locator.as_deref());
    push_opt_json_field(&mut out, "column_name", res.column_name.as_deref());
    push_opt_json_field(&mut out, "header_line", res.header_line.as_deref());
    out.push('}');
    out
}

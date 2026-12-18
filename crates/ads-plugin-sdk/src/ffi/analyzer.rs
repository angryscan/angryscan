//! C-ABI trampoline for [`AnalyzerPlugin`].

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::{Mutex, PoisonError};

use ads_plugin::native_abi::{AdsAnalyzerOpsV1, AdsChunkInputV1, AdsHostApiV1, AdsSpanFindingV1};

use super::{StaticVtable, err_status, read_bytes, read_optional_str, str_to_c, u32_size_of};
use crate::error::{ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK};
use crate::host::HostContext;
use crate::traits::{AnalyzerPlugin, ChunkInput};

type FindingsAllocationMap = HashMap<usize, (usize, Vec<Box<str>>)>;

/// Internal state wrapper for `AnalyzerPlugin` tracking allocated findings arrays until
/// `free_findings`.
#[derive(Debug)]
pub struct AnalyzerState<T: AnalyzerPlugin> {
    plugin: T,
    live_findings: Mutex<FindingsAllocationMap>,
}

impl<T: AnalyzerPlugin> Drop for AnalyzerState<T> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        let map = self
            .live_findings
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for (addr, (count, _keys)) in map.drain() {
            if addr != 0 && count > 0 {
                let ptr = addr as *mut AdsSpanFindingV1;
                // SAFETY: `ptr` was created via `Box::into_raw` from a `Box<[AdsSpanFindingV1]>` of length `count`.
                drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, count)) });
            }
        }
    }
}

/// `init` trampoline for [`AnalyzerPlugin`] wrapping `T` in [`AnalyzerState<T>`].
///
/// # Safety
///
/// Standard `ADS_ABI_V1` `init` pointer invariants apply to `host`, `cfg_json`, and `out_state`.
#[allow(unsafe_code)]
pub unsafe extern "C" fn analyzer_init_trampoline<T: AnalyzerPlugin>(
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
                let boxed = Box::new(AnalyzerState {
                    plugin,
                    live_findings: Mutex::new(HashMap::new()),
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

/// Builds a sealed [`StaticVtable`] wrapping `AdsAnalyzerOpsV1` for `T: AnalyzerPlugin`.
#[must_use]
pub const fn analyzer_vtable<T: AnalyzerPlugin>() -> StaticVtable<AdsAnalyzerOpsV1> {
    StaticVtable::new(AdsAnalyzerOpsV1 {
        struct_size: u32_size_of::<AdsAnalyzerOpsV1>(),
        analyze_batch: Some(analyzer_analyze_batch::<T>),
        free_findings: Some(analyzer_free_findings::<T>),
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn analyzer_analyze_batch<T: AnalyzerPlugin>(
    state: *mut c_void,
    chunks: *const AdsChunkInputV1,
    chunk_count: usize,
    out_findings: *mut *mut AdsSpanFindingV1,
    out_count: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_findings.is_null() || out_count.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_findings` and `out_count` were checked non-null.
        unsafe {
            *out_findings = ptr::null_mut();
            *out_count = 0;
        }

        // SAFETY: `state` was created by `analyzer_init_trampoline::<T>`.
        let wrapper = unsafe { &*(state.cast::<AnalyzerState<T>>()) };

        let chunk_inputs = if chunk_count == 0 {
            Vec::new()
        } else {
            if chunks.is_null() {
                return ADS_ERR_INVALID_ARGUMENT;
            }
            // SAFETY: `chunks` is non-null and valid for `chunk_count` elements.
            let raw_chunks = unsafe { slice::from_raw_parts(chunks, chunk_count) };
            let mut parsed = Vec::with_capacity(chunk_count);
            for raw in raw_chunks {
                // SAFETY: Caller guarantees chunk byte slice validity.
                let Ok(data) = (unsafe { read_bytes(raw.data.ptr, raw.data.len) }) else {
                    return ADS_ERR_INVALID_ARGUMENT;
                };
                // SAFETY: Caller guarantees optional field name UTF-8 slice validity.
                let Ok(field_name) =
                    (unsafe { read_optional_str(raw.field_name_utf8, raw.field_name_len) })
                else {
                    return ADS_ERR_INVALID_ARGUMENT;
                };
                parsed.push(ChunkInput {
                    chunk_id: raw.chunk_id,
                    data,
                    field_name,
                });
            }
            parsed
        };

        let findings = match wrapper.plugin.analyze_batch(&chunk_inputs) {
            Ok(list) => list,
            Err(err) => return err_status(&err),
        };
        if findings.is_empty() {
            return ADS_OK;
        }

        // Two-pass materialization: build all owned `Box<str>` keys first so moving `Box<str>` into
        // `keys` never invalidates `detector_key_utf8` pointers taken in the second pass.
        let count = findings.len();
        let mut keys = Vec::with_capacity(count);
        let mut metadata = Vec::with_capacity(count);
        for finding in findings {
            keys.push(finding.detector_key.into_boxed_str());
            metadata.push((
                finding.chunk_id,
                finding.start,
                finding.end,
                finding.confidence_bp,
                finding.external_llr,
                finding.signal_flags,
            ));
        }

        let mut c_findings = Vec::with_capacity(count);
        for (key, (chunk_id, start, end, confidence_bp, ext_llr, signal_flags)) in
            keys.iter().zip(metadata)
        {
            let (key_ptr, key_len) = str_to_c(key);
            let (has_external_llr, external_llr) = match ext_llr {
                Some(val) => (1, val),
                None => (0, 0.0),
            };
            c_findings.push(AdsSpanFindingV1 {
                chunk_id,
                detector_key_utf8: key_ptr,
                detector_key_len: key_len,
                start,
                end,
                confidence_bp,
                has_external_llr,
                signal_flags,
                reserved: [0; 4],
                external_llr,
            });
        }

        let raw_ptr = Box::into_raw(c_findings.into_boxed_slice()).cast::<AdsSpanFindingV1>();
        let mut map = wrapper
            .live_findings
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.insert(raw_ptr as usize, (count, keys));
        // SAFETY: `out_findings` and `out_count` were checked non-null.
        unsafe {
            *out_findings = raw_ptr;
            *out_count = count;
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn analyzer_free_findings<T: AnalyzerPlugin>(
    state: *mut c_void,
    findings: *mut AdsSpanFindingV1,
    _count: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || findings.is_null() {
            return;
        }
        // SAFETY: `state` was created by `analyzer_init_trampoline::<T>`.
        let wrapper = unsafe { &*(state.cast::<AnalyzerState<T>>()) };
        let mut map = wrapper
            .live_findings
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((stored_count, _keys)) = map.remove(&(findings as usize))
            && stored_count > 0
        {
            // SAFETY: `findings` was created by `Box::into_raw` with length `stored_count`.
            drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(findings, stored_count)) });
        }
    }));
}

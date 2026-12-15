//! C-ABI trampoline for [`EnginePlugin`].

use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use ads_plugin::native_abi::{AdsEngineMatchV1, AdsEngineOpsV1, AdsHostApiV1};

use super::{StaticVtable, err_status, read_bytes, u32_size_of};
use crate::error::{
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK,
};
use crate::host::HostContext;
use crate::traits::{EngineMatch, EnginePlugin};

struct EngineScratchWrapper<S> {
    inner: S,
    matches: Vec<EngineMatch>,
}

/// Builds a sealed [`StaticVtable`] wrapping `AdsEngineOpsV1` for `T: EnginePlugin`.
#[must_use]
pub const fn engine_vtable<T: EnginePlugin>() -> StaticVtable<AdsEngineOpsV1> {
    StaticVtable::new(AdsEngineOpsV1 {
        struct_size: u32_size_of::<AdsEngineOpsV1>(),
        compile_rules: Some(engine_compile_rules::<T>),
        destroy_program: Some(engine_destroy_program::<T>),
        new_scratch: Some(engine_new_scratch::<T>),
        destroy_scratch: Some(engine_destroy_scratch::<T>),
        scan_window: Some(engine_scan_window::<T>),
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn engine_compile_rules<T: EnginePlugin>(
    state: *mut c_void,
    host: *const AdsHostApiV1,
    rules_json: *const u8,
    rules_len: usize,
    out_prog: *mut *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || out_prog.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_prog` was checked non-null.
        unsafe {
            *out_prog = ptr::null_mut();
        }
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: Caller guarantees `rules_json`/`rules_len` validity.
        let Ok(rules) = (unsafe { read_bytes(rules_json, rules_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };
        // SAFETY: Caller guarantees `host` validity for this call.
        let host_ctx = unsafe { HostContext::from_raw(host) };
        match plugin.compile_rules(&host_ctx, rules) {
            Ok(prog) => {
                // SAFETY: `out_prog` was checked non-null.
                unsafe {
                    *out_prog = Box::into_raw(Box::new(prog)).cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn engine_destroy_program<T: EnginePlugin>(
    state: *mut c_void,
    prog: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = state;
        if prog.is_null() {
            return;
        }
        // SAFETY: `prog` was created by `Box::into_raw` in `engine_compile_rules::<T>`.
        drop(unsafe { Box::from_raw(prog.cast::<T::Program>()) });
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn engine_new_scratch<T: EnginePlugin>(
    state: *mut c_void,
    prog: *const c_void,
    out_scratch: *mut *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || prog.is_null() || out_scratch.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_scratch` was checked non-null.
        unsafe {
            *out_scratch = ptr::null_mut();
        }
        // SAFETY: `state` and `prog` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `prog` was created by `engine_compile_rules::<T>`.
        let program = unsafe { &*(prog.cast::<T::Program>()) };
        match plugin.new_scratch(program) {
            Ok(inner) => {
                let boxed = Box::new(EngineScratchWrapper {
                    inner,
                    matches: Vec::new(),
                });
                // SAFETY: `out_scratch` was checked non-null.
                unsafe {
                    *out_scratch = Box::into_raw(boxed).cast::<c_void>();
                }
                ADS_OK
            }
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn engine_destroy_scratch<T: EnginePlugin>(
    state: *mut c_void,
    scratch: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = state;
        if scratch.is_null() {
            return;
        }
        // SAFETY: `scratch` was created by `Box::into_raw` in `engine_new_scratch::<T>`.
        drop(unsafe { Box::from_raw(scratch.cast::<EngineScratchWrapper<T::Scratch>>()) });
    }));
}

#[allow(unsafe_code, clippy::too_many_arguments)]
unsafe extern "C" fn engine_scan_window<T: EnginePlugin>(
    state: *mut c_void,
    prog: *const c_void,
    scratch: *mut c_void,
    data: *const u8,
    data_len: usize,
    out_matches: *mut AdsEngineMatchV1,
    matches_cap: usize,
    out_match_count: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() || prog.is_null() || scratch.is_null() || out_match_count.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_match_count` was checked non-null.
        unsafe {
            *out_match_count = 0;
        }
        if matches_cap > 0 && out_matches.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: Caller guarantees `data`/`data_len` validity.
        let Ok(window) = (unsafe { read_bytes(data, data_len) }) else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        // SAFETY: `state`, `prog`, and `scratch` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `prog` was created by `engine_compile_rules::<T>`.
        let program = unsafe { &*(prog.cast::<T::Program>()) };
        // SAFETY: `scratch` is uniquely borrowed for this call.
        let scratch_wrap = unsafe { &mut *(scratch.cast::<EngineScratchWrapper<T::Scratch>>()) };

        scratch_wrap.matches.clear();
        if let Err(err) = plugin.scan_window(
            program,
            &mut scratch_wrap.inner,
            window,
            &mut scratch_wrap.matches,
        ) {
            return err_status(&err);
        }

        let found = scratch_wrap.matches.len();
        // SAFETY: `out_match_count` was checked non-null.
        unsafe {
            *out_match_count = found;
        }

        let write_count = found.min(matches_cap);
        if write_count > 0 {
            // SAFETY: `out_matches` is non-null and writable for `write_count` possibly-uninitialized slots.
            let out_slice = unsafe {
                slice::from_raw_parts_mut(
                    out_matches.cast::<MaybeUninit<AdsEngineMatchV1>>(),
                    write_count,
                )
            };
            for (dst, m) in out_slice
                .iter_mut()
                .zip(&scratch_wrap.matches[..write_count])
            {
                dst.write(AdsEngineMatchV1 {
                    rule_index: m.rule_index,
                    reserved: 0,
                    start: m.start,
                    end: m.end,
                });
            }
        }

        if found > matches_cap {
            ADS_ERR_BUFFER_TOO_SMALL
        } else {
            ADS_OK
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

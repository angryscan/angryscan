//! C-ABI trampoline for [`EnginePlugin`].

use std::ffi::c_void;
use std::mem::{MaybeUninit, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use ads_plugin::native_abi::{
    AdsEngineMatchV1, AdsEngineOpsV1, AdsEngineProgramInfoV1, AdsHostApiV1,
};

use super::{StaticVtable, err_status, read_bytes, u32_size_of};
use crate::error::{
    ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT,
    ADS_ERR_INVALID_STRUCT_SIZE, ADS_ERR_RESOURCE_LIMIT, ADS_ERR_UNSUPPORTED, ADS_OK,
};
use crate::host::HostContext;
use crate::traits::{EngineMatch, EnginePlugin, EngineRuleStatus};

const ENGINE_MATCHES_SHRINK_THRESHOLD: usize = 4096;
const ENGINE_MATCHES_SHRINK_TARGET: usize = 256;

struct MatchesCleanupGuard<'a>(&'a mut Vec<EngineMatch>);

impl Drop for MatchesCleanupGuard<'_> {
    fn drop(&mut self) {
        self.0.clear();
        if self.0.capacity() > ENGINE_MATCHES_SHRINK_THRESHOLD {
            self.0.shrink_to(ENGINE_MATCHES_SHRINK_TARGET);
        }
    }
}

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
        probe_platform: Some(engine_probe_platform::<T>),
        get_program_info: Some(engine_get_program_info::<T>),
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
        let matches_guard = MatchesCleanupGuard(&mut scratch_wrap.matches);
        if let Err(err) =
            plugin.scan_window(program, &mut scratch_wrap.inner, window, matches_guard.0)
        {
            return err_status(&err);
        }

        let found = matches_guard.0.len();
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
            for (dst, m) in out_slice.iter_mut().zip(&matches_guard.0[..write_count]) {
                dst.write(AdsEngineMatchV1 {
                    rule_index: m.rule_index,
                    match_flags: m.match_flags,
                    reserved: [0; 3],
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

#[allow(unsafe_code)]
unsafe extern "C" fn engine_probe_platform<T: EnginePlugin>(state: *mut c_void) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `state` was created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        match plugin.probe_platform() {
            Ok(()) => ADS_OK,
            Err(err) => err_status(&err),
        }
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

#[allow(unsafe_code)]
unsafe extern "C" fn engine_get_program_info<T: EnginePlugin>(
    state: *mut c_void,
    prog: *const c_void,
    out_info: *mut AdsEngineProgramInfoV1,
    out_rule_statuses: *mut u8,
    rule_statuses_cap: usize,
    out_rule_status_count: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null()
            || prog.is_null()
            || out_info.is_null()
            || out_rule_status_count.is_null()
        {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `out_rule_status_count` was checked non-null.
        unsafe {
            *out_rule_status_count = 0;
        }
        if rule_statuses_cap > 0 && out_rule_statuses.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }

        // SAFETY: Caller guarantees non-null `out_info` begins with `uint32_t struct_size`.
        let host_struct_size = unsafe { ptr::read_unaligned(out_info.cast::<u32>()) };
        if (host_struct_size as usize) < size_of::<u32>() {
            return ADS_ERR_INVALID_STRUCT_SIZE;
        }

        // SAFETY: `state` and `prog` are valid live pointers for this call.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: `prog` was created by `engine_compile_rules::<T>`.
        let program = unsafe { &*(prog.cast::<T::Program>()) };

        let info = match plugin.program_info(program) {
            Ok(Some(info)) => info,
            Ok(None) => return ADS_ERR_UNSUPPORTED,
            Err(err) => return err_status(&err),
        };

        let mut som_rule_count: u32 = 0;
        let mut end_only_rule_count: u32 = 0;
        let mut rejected_rule_count: u32 = 0;
        for status in &info.rule_statuses {
            match status {
                EngineRuleStatus::Rejected => {
                    let Some(next) = rejected_rule_count.checked_add(1) else {
                        return ADS_ERR_RESOURCE_LIMIT;
                    };
                    rejected_rule_count = next;
                }
                EngineRuleStatus::EndOnly => {
                    let Some(next) = end_only_rule_count.checked_add(1) else {
                        return ADS_ERR_RESOURCE_LIMIT;
                    };
                    end_only_rule_count = next;
                }
                EngineRuleStatus::SomLeftmost => {
                    let Some(next) = som_rule_count.checked_add(1) else {
                        return ADS_ERR_RESOURCE_LIMIT;
                    };
                    som_rule_count = next;
                }
            }
        }
        let Some(compiled_rule_count) = som_rule_count.checked_add(end_only_rule_count) else {
            return ADS_ERR_RESOURCE_LIMIT;
        };

        let total_rules = info.rule_statuses.len();
        // SAFETY: `out_rule_status_count` was checked non-null.
        unsafe {
            *out_rule_status_count = total_rules;
        }

        let copy_len = (host_struct_size as usize).min(size_of::<AdsEngineProgramInfoV1>());
        #[allow(clippy::cast_possible_truncation)]
        let full_info = AdsEngineProgramInfoV1 {
            struct_size: copy_len as u32,
            compiled_rule_count,
            som_rule_count,
            end_only_rule_count,
            rejected_rule_count,
            reserved: 0,
            database_bytes: info.database_bytes,
            scratch_bytes: info.scratch_bytes,
        };
        // SAFETY: `out_info` is writable for at least `host_struct_size` bytes (`>= copy_len`),
        // and `full_info` is readable for `size_of::<AdsEngineProgramInfoV1>() >= copy_len` bytes.
        unsafe {
            ptr::copy_nonoverlapping(
                (&raw const full_info).cast::<u8>(),
                out_info.cast::<u8>(),
                copy_len,
            );
        }

        if rule_statuses_cap < total_rules {
            return ADS_ERR_BUFFER_TOO_SMALL;
        }

        if total_rules > 0 {
            // SAFETY: `out_rule_statuses` is non-null and writable for `total_rules` bytes.
            let dst_slice = unsafe {
                slice::from_raw_parts_mut(out_rule_statuses.cast::<MaybeUninit<u8>>(), total_rules)
            };
            for (dst, status) in dst_slice.iter_mut().zip(&info.rule_statuses) {
                dst.write(*status as u8);
            }
        }

        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

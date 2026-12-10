//! C11 `#[unsafe(no_mangle)] extern "C"` symbols exported by `libangryscan_detect`.
#![allow(clippy::missing_safety_doc)]

use std::os::raw::c_char;

use crate::runtime::{
    ADS_ABI_VERSION_V1, ads_detector_meta_t, ads_exported_meta_t, ads_mask_config_t, ads_pack_t,
    ads_pubkey_t, ads_slice_t, ads_status_t, ads_verdict_result_t, export_pattern_impl,
    ffi_free_box, ffi_guard, last_error_message_impl, mask_detector_impl, mask_impl,
    pack_builtin_impl, pack_detector_count_impl, pack_detector_key_impl,
    pack_detector_meta_impl, pack_find_detector_impl, pack_id_impl, pack_load_bytes_impl,
    pack_load_file_impl, refine_span_impl, verify_batch_impl, verify_impl,
};

/// Returns the C-ABI version (`1`).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub extern "C" fn ads_abi_version() -> u32 {
    ADS_ABI_VERSION_V1
}

/// Copies the thread-local error message into `out_buf` (read-only on TLS).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_last_error_message(
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> ads_status_t {
    // SAFETY: Caller upholds C-ABI output pointer contracts.
    unsafe { last_error_message_impl(out_buf, out_cap, out_len) }
}

/// Loads the compile-time built-in detector pack or returns `ADS_ERR_NO_BUILTIN_PACK`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_builtin(out_pack: *mut *mut ads_pack_t) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { pack_builtin_impl(out_pack) }
    })
}

/// Verifies and loads an `.adspack` container from an in-memory byte buffer.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_load_bytes(
    data: *const u8,
    len: usize,
    trusted_pubkeys: *const ads_pubkey_t,
    num_trusted_keys: usize,
    trust_flags: u32,
    out_pack: *mut *mut ads_pack_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            pack_load_bytes_impl(
                data,
                len,
                trusted_pubkeys,
                num_trusted_keys,
                trust_flags,
                out_pack,
            )
        }
    })
}

/// Verifies and loads an `.adspack` container from a NUL-terminated UTF-8 file path.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_load_file(
    path_utf8: *const c_char,
    trusted_pubkeys: *const ads_pubkey_t,
    num_trusted_keys: usize,
    trust_flags: u32,
    out_pack: *mut *mut ads_pack_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            pack_load_file_impl(
                path_utf8,
                trusted_pubkeys,
                num_trusted_keys,
                trust_flags,
                out_pack,
            )
        }
    })
}

/// Writes the canonical UTF-8 `pack_id` into `out_buf` (empty for legacy M0 packs).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_id(
    pack: *const ads_pack_t,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { pack_id_impl(pack, out_buf, out_cap, out_len) }
    })
}

/// Returns the number of detectors in `pack`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_detector_count(
    pack: *const ads_pack_t,
    out_count: *mut usize,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { pack_detector_count_impl(pack, out_count) }
    })
}

/// Looks up a detector's `DetectorId` by canonical UTF-8 key inside `pack`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_find_detector(
    pack: *const ads_pack_t,
    key_utf8: *const u8,
    key_len: usize,
    out_detector_id: *mut u16,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { pack_find_detector_impl(pack, key_utf8, key_len, out_detector_id) }
    })
}

/// Writes the canonical UTF-8 key for `detector_id` inside `pack`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_detector_key(
    pack: *const ads_pack_t,
    detector_id: u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { pack_detector_key_impl(pack, detector_id, out_buf, out_cap, out_len) }
    })
}

/// Populates `out_meta` with detector metadata and borrowed slices valid until `ads_pack_free`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_detector_meta(
    pack: *const ads_pack_t,
    detector_id: u16,
    out_meta: *mut ads_detector_meta_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { pack_detector_meta_impl(pack, detector_id, out_meta) }
    })
}

/// Frees an `ads_pack_t` handle (no-op on `NULL`).
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_pack_free(pack: *mut ads_pack_t) {
    // SAFETY: Caller passes null or a pointer returned by `ads_pack_*`.
    unsafe { ffi_free_box(pack) };
}

/// Exports a detector's core pattern and boundary metadata for `dialect`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_export_pattern(
    pack: *const ads_pack_t,
    detector_id: u16,
    dialect: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    out_meta: *mut ads_exported_meta_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            export_pattern_impl(
                pack,
                detector_id,
                dialect,
                out_buf,
                out_cap,
                out_len,
                out_meta,
            )
        }
    })
}

/// Verifies span boundaries and optionally trims a single leading/trailing wrapper code point.
#[unsafe(no_mangle)]
#[allow(unsafe_code, clippy::too_many_arguments)]
pub unsafe extern "C" fn ads_refine_span(
    pack: *const ads_pack_t,
    detector_id: u16,
    buf_ptr: *const u8,
    buf_len: usize,
    raw_start: usize,
    raw_end: usize,
    flags: u32,
    out_val_start: *mut usize,
    out_val_end: *mut usize,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            refine_span_impl(
                pack,
                detector_id,
                buf_ptr,
                buf_len,
                raw_start,
                raw_end,
                flags,
                out_val_start,
                out_val_end,
            )
        }
    })
}

/// Normalizes and validates a single candidate span using the detector's validator chain.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_verify(
    pack: *const ads_pack_t,
    detector_id: u16,
    val_ptr: *const u8,
    val_len: usize,
    out_verdict: *mut ads_verdict_result_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { verify_impl(pack, detector_id, val_ptr, val_len, out_verdict) }
    })
}

/// Normalizes and validates a batch of candidate slices using the detector's validator chain.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_verify_batch(
    pack: *const ads_pack_t,
    detector_id: u16,
    items: *const ads_slice_t,
    count: usize,
    out_verdicts: *mut ads_verdict_result_t,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { verify_batch_impl(pack, detector_id, items, count, out_verdicts) }
    })
}

/// Masks a UTF-8 value using an explicit `ads_mask_config_t`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_mask(
    cfg: *const ads_mask_config_t,
    val_ptr: *const u8,
    val_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe { mask_impl(cfg, val_ptr, val_len, out_buf, out_cap, out_len) }
    })
}

/// Masks a UTF-8 value using the `mask_default` configuration of `detector_id`.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn ads_mask_detector(
    pack: *const ads_pack_t,
    detector_id: u16,
    val_ptr: *const u8,
    val_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> ads_status_t {
    ffi_guard(|| {
        // SAFETY: Caller upholds C-ABI pointer contracts.
        unsafe {
            mask_detector_impl(
                pack,
                detector_id,
                val_ptr,
                val_len,
                out_buf,
                out_cap,
                out_len,
            )
        }
    })
}

/// Triggers an intentional panic inside `catch_unwind` for FFI test verification.
#[cfg(feature = "ffi-test-hooks")]
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub extern "C" fn ads_test_trigger_panic() -> ads_status_t {
    crate::runtime::test_trigger_panic_impl()
}

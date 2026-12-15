//! C-ABI trampoline for [`ValidatorPlugin`].

use std::ffi::{c_char, c_void};
use std::mem::MaybeUninit;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;

use ads_plugin::native_abi::{ADS_VERDICT_UNKNOWN, AdsSlice, AdsValidatorOpsV1};
use ads_validate::Verdict;

use super::{StaticVtable, err_status, read_bytes, read_required_str, u32_size_of};
use crate::error::{ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK};
use crate::traits::ValidatorPlugin;

/// Builds a sealed [`StaticVtable`] wrapping `AdsValidatorOpsV1` for `T: ValidatorPlugin`.
#[must_use]
pub const fn validator_vtable<T: ValidatorPlugin>() -> StaticVtable<AdsValidatorOpsV1> {
    StaticVtable::new(AdsValidatorOpsV1 {
        struct_size: u32_size_of::<AdsValidatorOpsV1>(),
        validate_batch: Some(validator_validate_batch::<T>),
    })
}

#[allow(unsafe_code)]
unsafe extern "C" fn validator_validate_batch<T: ValidatorPlugin>(
    state: *mut c_void,
    detector_key_utf8: *const c_char,
    detector_key_len: usize,
    items: *const AdsSlice,
    count: usize,
    out_verdicts: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if state.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }
        // SAFETY: `state` is a valid `T` pointer created by `plugin_init_trampoline::<T>`.
        let plugin = unsafe { &*(state.cast::<T>()) };
        // SAFETY: Caller guarantees `detector_key_utf8`/`detector_key_len` validity.
        let Ok(detector_key) = (unsafe { read_required_str(detector_key_utf8, detector_key_len) })
        else {
            return ADS_ERR_INVALID_ARGUMENT;
        };

        if count == 0 {
            return match plugin.validate_batch(detector_key, &[], &mut []) {
                Ok(()) => ADS_OK,
                Err(err) => err_status(&err),
            };
        }
        if items.is_null() || out_verdicts.is_null() {
            return ADS_ERR_INVALID_ARGUMENT;
        }

        // SAFETY: `items` is non-null and valid for `count` elements.
        let raw_items = unsafe { slice::from_raw_parts(items, count) };
        let mut item_slices = Vec::with_capacity(count);
        for item in raw_items {
            // SAFETY: Caller guarantees each `AdsSlice` points to `item.len` readable bytes.
            let Ok(slice_bytes) = (unsafe { read_bytes(item.ptr, item.len) }) else {
                return ADS_ERR_INVALID_ARGUMENT;
            };
            item_slices.push(slice_bytes);
        }

        let mut verdicts = vec![Verdict::Unknown; count];
        if let Err(err) = plugin.validate_batch(detector_key, &item_slices, &mut verdicts) {
            return err_status(&err);
        }

        // SAFETY: `out_verdicts` is non-null and writable for `count` possibly-uninitialized bytes.
        let out_bytes =
            unsafe { slice::from_raw_parts_mut(out_verdicts.cast::<MaybeUninit<u8>>(), count) };
        for (dst, verdict) in out_bytes.iter_mut().zip(verdicts) {
            dst.write(u8::try_from(verdict.as_u32()).unwrap_or(ADS_VERDICT_UNKNOWN));
        }
        ADS_OK
    }))
    .unwrap_or(ADS_ERR_INTERNAL_PANIC)
}

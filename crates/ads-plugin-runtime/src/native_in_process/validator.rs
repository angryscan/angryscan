//! In-process `Validator` plugin execution (`validate_batch`).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use ads_plugin::{
    ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK, AdsPluginOpsV1, AdsSlice, PluginError,
};
use ads_validate::Verdict;

use super::codecs::{slice_mut_ptr, slice_ptr, str_ptr};
use super::library::LoadedNativePlugin;

impl LoadedNativePlugin {
    /// Invokes `validate_batch` on a `Validator` plugin.
    #[allow(unsafe_code)]
    pub fn validate_batch(
        &self,
        detector_key: &str,
        candidates: &[&[u8]],
    ) -> Result<Vec<Verdict>, PluginError> {
        let AdsPluginOpsV1::Validator(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let validate_fn = ops
            .validate_batch
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("validator missing validate_batch"),
            })?;

        let slices: Vec<AdsSlice> = candidates
            .iter()
            .map(|c| AdsSlice {
                ptr: if c.is_empty() {
                    ptr::null()
                } else {
                    c.as_ptr()
                },
                len: c.len(),
            })
            .collect();
        let mut raw_verdicts = vec![2u8; candidates.len()];
        let (key_ptr, key_len) = str_ptr(detector_key);
        let slices_ptr = slice_ptr(&slices);
        let verdicts_ptr = slice_mut_ptr(&mut raw_verdicts);

        // SAFETY: All slices and `raw_verdicts` live for the duration of the FFI call.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            validate_fn(
                self.state,
                key_ptr,
                key_len,
                slices_ptr,
                slices.len(),
                verdicts_ptr,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("validate_batch returned non-OK status"),
            });
        }

        raw_verdicts
            .into_iter()
            .map(|b| match b {
                0 => Ok(Verdict::Fail),
                1 => Ok(Verdict::Pass),
                2 => Ok(Verdict::Unknown),
                other => Err(PluginError::InvalidVerdictByte(other)),
            })
            .collect()
    }
}

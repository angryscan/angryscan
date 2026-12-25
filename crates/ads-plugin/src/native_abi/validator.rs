//! Validator plugin C-ABI v1 vtable, verdict constants, and [`NativeValidatorPlugin`] loader.

use std::ffi::{c_char, c_void};
use std::fmt;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::sync::Arc;

use ads_validate::Verdict;

use crate::error::PluginError;
use crate::manifest::PluginKind;

use super::AdsHostApi;
use super::codec::read_optional_cstr;
use super::types::{
    ADS_ABI_V1, ADS_ERR_ABI_VERSION, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_STRUCT_SIZE, ADS_OK,
    ADS_PLUGIN_MIN_V1_STRUCT_SIZE, AdsHostApiV1, AdsPluginDescriptorV1, AdsPluginEntryV1Fn,
    AdsSlice,
};
use super::validate_descriptor::validate_plugin_descriptor;

/// `ADS_VERDICT_FAIL = 0`
pub const ADS_VERDICT_FAIL: u8 = 0;
/// `ADS_VERDICT_PASS = 1`
pub const ADS_VERDICT_PASS: u8 = 1;
/// `ADS_VERDICT_UNKNOWN = 2`
pub const ADS_VERDICT_UNKNOWN: u8 = 2;

/// Validator operations vtable matching `ads_validator_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsValidatorOpsV1 {
    /// Size of the operations struct (`>= ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Batched candidate validation entrypoint.
    pub validate_batch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            detector_key_utf8: *const c_char,
            detector_key_len: usize,
            items: *const AdsSlice,
            count: usize,
            out_verdicts: *mut u8,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_validator_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsValidatorOpsV1>() as u32;

/// Loaded native `ADS_ABI_V1` validator plugin instance with automatic `shutdown` on [`Drop`].
pub struct NativeValidatorPlugin {
    host: AdsHostApi,
    _host_table: Arc<AdsHostApiV1>,
    plugin_id: Option<String>,
    plugin_version: Option<String>,
    state: *mut c_void,
    shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    ops: AdsValidatorOpsV1,
}

impl fmt::Debug for NativeValidatorPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeValidatorPlugin")
            .field("plugin_id", &self.plugin_id)
            .field("plugin_version", &self.plugin_version)
            .finish_non_exhaustive()
    }
}

impl NativeValidatorPlugin {
    /// Pre-populates `AdsPluginDescriptorV1`, invokes `entry_fn`, validates the descriptor,
    /// and initializes plugin state via `desc.init` if present.
    ///
    /// # Safety
    ///
    /// `entry_fn` MUST be a valid `ADS_ABI_V1` entrypoint adhering to `spec/c/ads_plugin.h`:
    /// - Any non-null `id_utf8` / `version_utf8` pointers written to `out_desc` MUST be valid
    ///   NUL-terminated C strings for the duration of this call.
    /// - Any non-null `ops` / `init` / `shutdown` / `validate_batch` pointers MUST conform to the
    ///   `ADS_ABI_V1` signatures and memory validity invariants, and the backing shared library
    ///   MUST remain loaded until the returned [`NativeValidatorPlugin`] is dropped.
    #[allow(unsafe_code)]
    pub unsafe fn load_with_entry(
        entry_fn: AdsPluginEntryV1Fn,
        expected_kind: PluginKind,
        cfg_json: &[u8],
        host: AdsHostApi,
    ) -> Result<Self, PluginError> {
        // `Arc` pins the heap address without `Box`'s `Unique`/`noalias` retagging when moved into `Self`.
        #[allow(clippy::arc_with_non_send_sync)]
        let host_table = Arc::new(host.v1_table());
        let host_table_ptr = Arc::as_ptr(&host_table);
        let mut desc = AdsPluginDescriptorV1::pre_populated();

        let entry_result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller guarantees `entry_fn` upholds `ADS_ABI_V1` entrypoint invariants.
            unsafe { entry_fn(host_table_ptr, &raw mut desc) }
        }));

        let Ok(status) = entry_result else {
            return Err(PluginError::PluginInitFailed {
                status: ADS_ERR_INTERNAL_PANIC,
                message: String::from("ads_plugin_entry_v1 panicked"),
            });
        };

        if status != ADS_OK {
            return Err(match status {
                ADS_ERR_ABI_VERSION => PluginError::UnsupportedAbiVersion {
                    found: desc.abi_version,
                    expected: ADS_ABI_V1,
                },
                ADS_ERR_INVALID_STRUCT_SIZE => PluginError::InvalidStructSize {
                    component: "ads_plugin_descriptor_v1_t",
                    found: desc.struct_size,
                    min: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
                },
                _ => PluginError::PluginInitFailed {
                    status,
                    message: String::from("ads_plugin_entry_v1 returned error"),
                },
            });
        }

        // SAFETY: Caller guarantees `desc` pointers populated by `entry_fn` conform to `ADS_ABI_V1`.
        let ops = unsafe { validate_plugin_descriptor(&desc, expected_kind)? }
            .ok_or(PluginError::UnsupportedPluginKind(expected_kind))?;

        // SAFETY: `id_utf8` and `version_utf8`, when non-null, are NUL-terminated C strings per `entry_fn` contract.
        let plugin_id = unsafe { read_optional_cstr(desc.id_utf8) };
        // SAFETY: Same as above.
        let plugin_version = unsafe { read_optional_cstr(desc.version_utf8) };

        let mut state: *mut c_void = ptr::null_mut();
        if let Some(init_fn) = desc.init {
            let cfg_ptr = if cfg_json.is_empty() {
                NonNull::dangling().as_ptr()
            } else {
                cfg_json.as_ptr()
            };

            let init_res = catch_unwind(AssertUnwindSafe(|| {
                // SAFETY: `host_table_ptr` stays valid via `Arc` for plugin lifetime; `cfg_ptr`/`cfg_json.len()` is valid for this call.
                unsafe { init_fn(host_table_ptr, cfg_ptr, cfg_json.len(), &raw mut state) }
            }));

            let Ok(init_status) = init_res else {
                return Err(PluginError::PluginInitFailed {
                    status: ADS_ERR_INTERNAL_PANIC,
                    message: String::from("plugin init callback panicked"),
                });
            };
            if init_status != ADS_OK {
                return Err(PluginError::PluginInitFailed {
                    status: init_status,
                    message: String::from("plugin init returned error"),
                });
            }
        }

        Ok(Self {
            host,
            _host_table: host_table,
            plugin_id,
            plugin_version,
            state,
            shutdown: desc.shutdown,
            ops,
        })
    }

    /// Returns the plugin identifier reported by the descriptor, if provided.
    #[must_use]
    pub fn plugin_id(&self) -> Option<&str> {
        self.plugin_id.as_deref()
    }

    /// Returns the plugin version reported by the descriptor, if provided.
    #[must_use]
    pub fn plugin_version(&self) -> Option<&str> {
        self.plugin_version.as_deref()
    }

    /// Returns a reference to the backing [`AdsHostApi`].
    #[must_use]
    pub const fn host(&self) -> &AdsHostApi {
        &self.host
    }

    /// Invokes `validate_batch` on the loaded native validator plugin.
    pub fn validate_batch(
        &self,
        detector_key: &str,
        candidates: &[&[u8]],
    ) -> Result<Vec<Verdict>, PluginError> {
        let validate_fn = self
            .ops
            .validate_batch
            .ok_or(PluginError::InvalidStructSize {
                component: "ads_validator_ops_v1_t.validate_batch",
                found: 0,
                min: ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
            })?;

        let slices: Vec<AdsSlice> = candidates
            .iter()
            .map(|c| AdsSlice {
                ptr: if c.is_empty() {
                    NonNull::dangling().as_ptr()
                } else {
                    c.as_ptr()
                },
                len: c.len(),
            })
            .collect();
        let mut raw_verdicts = vec![ADS_VERDICT_UNKNOWN; candidates.len()];

        let key_ptr = if detector_key.is_empty() {
            NonNull::<c_char>::dangling().as_ptr()
        } else {
            detector_key.as_ptr().cast::<c_char>()
        };
        let slices_ptr = if slices.is_empty() {
            NonNull::<AdsSlice>::dangling().as_ptr()
        } else {
            slices.as_ptr()
        };
        let out_ptr = if raw_verdicts.is_empty() {
            NonNull::<u8>::dangling().as_ptr()
        } else {
            raw_verdicts.as_mut_ptr()
        };

        #[allow(unsafe_code)]
        let call_res = catch_unwind(AssertUnwindSafe(|| unsafe {
            validate_fn(
                self.state,
                key_ptr,
                detector_key.len(),
                slices_ptr,
                candidates.len(),
                out_ptr,
            )
        }));

        let Ok(status) = call_res else {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INTERNAL_PANIC,
                message: String::from("validate_batch panicked"),
            });
        };
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("validate_batch returned error"),
            });
        }

        raw_verdicts
            .into_iter()
            .map(|b| Verdict::from_u32(u32::from(b)).ok_or(PluginError::InvalidVerdictByte(b)))
            .collect()
    }
}

impl Drop for NativeValidatorPlugin {
    fn drop(&mut self) {
        if let Some(shutdown_fn) = self.shutdown {
            let state = self.state;
            #[allow(unsafe_code)]
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                shutdown_fn(state);
            }));
        }
    }
}

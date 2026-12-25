//! Dynamic library loader (`NativeInProcessRuntime`) and RAII handle (`LoadedNativePlugin`).

use std::ffi::c_void;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::sync::Arc;

use ads_mem::MemoryGovernor;
use ads_plugin::{
    ADS_ENGINE_OPS_V1_3_STRUCT_SIZE, ADS_ERR_INTERNAL_PANIC, ADS_ERR_INVALID_ARGUMENT, ADS_OK,
    AdsHostApi, AdsHostApiV1, AdsPluginDescriptorV1, AdsPluginEntryV1Fn, AdsPluginOpsV1,
    PluginError, PluginKind, validate_plugin_descriptor_v1_4,
};
use libloading::Library;

use crate::verify::VerifiedInstalledModule;

use super::codecs::read_optional_cstr;

/// Entrypoint facade for loading native `ADS_ABI_V1` plugins in-process.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeInProcessRuntime;

impl NativeInProcessRuntime {
    /// Loads a runtime-verified installed module in-process via `libloading`.
    pub fn load_verified(
        verified: &VerifiedInstalledModule,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
    ) -> Result<LoadedNativePlugin, PluginError> {
        Self::load_from_path(
            &verified.artifact_path,
            &verified.module_dir,
            verified.module.kind,
            cfg_json,
            governor,
        )
    }

    /// Loads a native `cdylib` from `library_path` with `module_dir` passed via `AdsHostApiV1`.
    #[allow(unsafe_code)]
    pub fn load_from_path(
        library_path: &Path,
        module_dir: &Path,
        expected_kind: PluginKind,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
    ) -> Result<LoadedNativePlugin, PluginError> {
        let module_dir_utf8 = module_dir
            .to_str()
            .ok_or_else(|| PluginError::PluginInitFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: format!("module_dir is not valid UTF-8: {}", module_dir.display()),
            })?;

        let host = AdsHostApi::for_kind(governor, expected_kind).with_module_dir(module_dir_utf8);
        #[allow(clippy::arc_with_non_send_sync)]
        let host_table = Arc::new(host.v1_table());
        let host_table_ptr: *const AdsHostApiV1 = Arc::as_ptr(&host_table);

        // SAFETY: `library_path` points to a native shared library verified by the caller.
        let library =
            unsafe { Library::new(library_path) }.map_err(|err| PluginError::PluginInitFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: format!("failed to load library '{}': {err}", library_path.display()),
            })?;
        let library = Arc::new(library);

        // SAFETY: Resolving standard `ads_plugin_entry_v1` C-ABI entrypoint symbol.
        let entry: AdsPluginEntryV1Fn = unsafe {
            *library
                .get::<AdsPluginEntryV1Fn>(b"ads_plugin_entry_v1\0")
                .map_err(|err| PluginError::PluginInitFailed {
                    status: ADS_ERR_INVALID_ARGUMENT,
                    message: format!("missing symbol ads_plugin_entry_v1: {err}"),
                })?
        };

        let mut desc = AdsPluginDescriptorV1::pre_populated();
        // SAFETY: `host_table_ptr` and `&mut desc` are valid for the duration of the call.
        let entry_status = catch_unwind(AssertUnwindSafe(|| unsafe {
            entry(host_table_ptr, &raw mut desc)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if entry_status != ADS_OK {
            return Err(PluginError::PluginInitFailed {
                status: entry_status,
                message: String::from("ads_plugin_entry_v1 returned non-OK status"),
            });
        }

        // SAFETY: `desc.ops` was populated by the loaded library and remains live while `library` is held.
        let ops = unsafe { validate_plugin_descriptor_v1_4(&desc, expected_kind)? };
        let plugin_id = read_optional_cstr(desc.id_utf8);
        let plugin_version = read_optional_cstr(desc.version_utf8);

        if expected_kind == PluginKind::Engine
            && let AdsPluginOpsV1::Engine(engine_ops) = ops
            && (engine_ops.struct_size < ADS_ENGINE_OPS_V1_3_STRUCT_SIZE
                || engine_ops.probe_platform.is_none()
                || engine_ops.get_program_info.is_none())
        {
            return Err(PluginError::EngineAbiTooOld {
                plugin_id: plugin_id.unwrap_or_else(|| String::from("unknown")),
                found_struct_size: engine_ops.struct_size,
                required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
            });
        }

        let mut state: *mut c_void = ptr::null_mut();
        if let Some(init_fn) = desc.init {
            let cfg_ptr = if cfg_json.is_empty() {
                ptr::null()
            } else {
                cfg_json.as_ptr()
            };
            // SAFETY: `host_table_ptr`, `cfg_ptr..cfg_len`, and `&mut state` are valid for `init`.
            let init_status = catch_unwind(AssertUnwindSafe(|| unsafe {
                init_fn(host_table_ptr, cfg_ptr, cfg_json.len(), &raw mut state)
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
            if init_status != ADS_OK {
                return Err(PluginError::PluginInitFailed {
                    status: init_status,
                    message: String::from("plugin init() returned non-OK status"),
                });
            }
        }

        Ok(LoadedNativePlugin {
            state,
            shutdown: desc.shutdown,
            ops,
            kind: expected_kind,
            plugin_id,
            plugin_version,
            host,
            host_table,
            _library: library,
        })
    }
}

/// Live in-process native `ADS_ABI_V1` plugin instance.
///
/// # RAII Teardown Ordering
///
/// `Drop::drop` invokes `shutdown(self.state)` **before** any struct fields are dropped, so
/// `_library` (`Arc<Library>`) and `host` remain alive throughout `shutdown(state)`.
pub struct LoadedNativePlugin {
    pub(super) state: *mut c_void,
    shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    pub(super) ops: AdsPluginOpsV1,
    pub(super) kind: PluginKind,
    pub(super) plugin_id: Option<String>,
    plugin_version: Option<String>,
    host: AdsHostApi,
    pub(super) host_table: Arc<AdsHostApiV1>,
    _library: Arc<Library>,
}

// SAFETY: `ADS_ABI_V1` plugins are required to be thread-safe (`Send + Sync` in SDK) or serialized
// by the host caller (e.g. single-threaded `ads-plugin-host` worker).
#[allow(unsafe_code)]
unsafe impl Send for LoadedNativePlugin {}
// SAFETY: Same as `Send`.
#[allow(unsafe_code)]
unsafe impl Sync for LoadedNativePlugin {}

impl fmt::Debug for LoadedNativePlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedNativePlugin")
            .field("kind", &self.kind)
            .field("plugin_id", &self.plugin_id)
            .field("plugin_version", &self.plugin_version)
            .finish_non_exhaustive()
    }
}

impl Drop for LoadedNativePlugin {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown {
            let state = self.state;
            self.state = ptr::null_mut();
            // SAFETY: `_library` and `host` are still alive during `Drop::drop` (fields are dropped
            // strictly after `Drop::drop` returns), so `shutdown` and `state` are valid.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                shutdown(state);
            }));
        }
    }
}

impl LoadedNativePlugin {
    /// Returns the loaded plugin kind.
    #[must_use]
    pub const fn kind(&self) -> PluginKind {
        self.kind
    }

    /// Returns the plugin ID reported in `AdsPluginDescriptorV1`, if present.
    #[must_use]
    pub fn plugin_id(&self) -> Option<&str> {
        self.plugin_id.as_deref()
    }

    /// Returns the plugin version reported in `AdsPluginDescriptorV1`, if present.
    #[must_use]
    pub fn plugin_version(&self) -> Option<&str> {
        self.plugin_version.as_deref()
    }

    /// Returns a reference to the backing [`AdsHostApi`].
    #[must_use]
    pub const fn host_api(&self) -> &AdsHostApi {
        &self.host
    }
}

//! Unified validator runtime adapter (`PluginValidatorBackend`, `ValidatorRuntimeBackend`)
//! and deterministic `PluginError -> SupervisorCallError` mapping across all 3 execution modes
//! (`NativeInProcess`, `OutOfProcess`, `WasmSandbox`).

use std::sync::Arc;

use ads_plugin::{
    ADS_ERR_INTERNAL_PANIC, IpcFault, PluginError, PluginSupervisor, PluginValidatorDispatcher,
    SupervisorCallError,
};

use crate::native_in_process::LoadedNativePlugin;
use crate::oop::OutOfProcessPool;
use crate::wasm_sandbox::{WasmSandbox, register_native_validator, register_wasm_validator};

/// Unified enum wrapping any of the 3 live validator execution runtimes.
#[derive(Debug, Clone)]
pub enum PluginValidatorBackend {
    /// Native `cdylib` loaded in-process via `libloading`.
    NativeInProcess(Arc<LoadedNativePlugin>),
    /// Native `cdylib` isolated in an `OutOfProcessPool` of `ads-plugin-host` workers.
    OutOfProcess(Arc<OutOfProcessPool>),
    /// Capability-restricted `WasmSandbox` (`validator-plugin`).
    Wasm(Arc<WasmSandbox>),
}

/// Verified validator runtime instance paired with canonical metadata for `plan_fingerprint`
/// and [`PluginValidatorDispatcher`] registration.
#[derive(Debug, Clone)]
pub struct ValidatorRuntimeBackend {
    plugin_id: String,
    version: String,
    config_sha256: String,
    backend: PluginValidatorBackend,
}

impl ValidatorRuntimeBackend {
    /// Creates a new [`ValidatorRuntimeBackend`] with its fingerprint metadata and live backend.
    #[must_use]
    pub fn new(
        plugin_id: impl Into<String>,
        version: impl Into<String>,
        config_sha256: impl Into<String>,
        backend: PluginValidatorBackend,
    ) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            version: version.into(),
            config_sha256: config_sha256.into(),
            backend,
        }
    }

    /// Returns the plugin module identifier.
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Returns the semantic version string of the verified validator module.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the hex-encoded SHA-256 digest of the canonical JSON plugin configuration.
    #[must_use]
    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }

    /// Returns a reference to the underlying [`PluginValidatorBackend`].
    #[must_use]
    pub const fn backend(&self) -> &PluginValidatorBackend {
        &self.backend
    }

    /// Registers this validator into `dispatcher` with `quota_bytes = 0` for all 3 execution modes
    /// (actual `ComputeScratch` accounting is performed inside `WasmSandbox`'s
    /// `GovernorResourceLimiter`, `LoadedNativePlugin`'s `AdsHostApi::alloc`, and worker scratch).
    pub fn register_into(
        &self,
        dispatcher: &mut PluginValidatorDispatcher,
        supervisor: PluginSupervisor,
    ) {
        match &self.backend {
            PluginValidatorBackend::NativeInProcess(plugin) => {
                register_native_validator(dispatcher, Arc::clone(plugin), supervisor, 0);
            }
            PluginValidatorBackend::OutOfProcess(pool) => {
                register_oop_validator(dispatcher, Arc::clone(pool), supervisor, 0);
            }
            PluginValidatorBackend::Wasm(sandbox) => {
                register_wasm_validator(dispatcher, Arc::clone(sandbox), supervisor, 0);
            }
        }
    }
}

/// Maps a runtime [`PluginError`] into the typed [`SupervisorCallError`] consumed by
/// [`PluginSupervisor`] and [`PluginValidatorDispatcher`].
#[must_use]
pub fn map_plugin_error_to_supervisor(err: PluginError) -> SupervisorCallError {
    match err {
        PluginError::QuotaExceeded(pool_err) => SupervisorCallError::QuotaExceeded(pool_err),
        PluginError::Ipc(IpcFault::TruncatedOrTimedOutFrame(msg)) => {
            SupervisorCallError::Timeout(msg)
        }
        PluginError::Ipc(fault) => SupervisorCallError::Ipc(fault),
        PluginError::PluginInvocationFailed { status, message }
            if status == ADS_ERR_INTERNAL_PANIC =>
        {
            SupervisorCallError::PluginError(format!("panic: {message}"))
        }
        other => SupervisorCallError::PluginError(other.to_string()),
    }
}

/// Registers an [`OutOfProcessPool`] (`Validator`) inside [`PluginValidatorDispatcher`].
pub fn register_oop_validator(
    dispatcher: &mut PluginValidatorDispatcher,
    pool: Arc<OutOfProcessPool>,
    supervisor: PluginSupervisor,
    quota_bytes: u64,
) {
    dispatcher.register_plugin(
        supervisor,
        quota_bytes,
        move |_plugin_id, detector_key, candidates, _lease| {
            pool.validate_batch(detector_key, candidates, None)
                .map_err(map_plugin_error_to_supervisor)
        },
    );
}

#[cfg(test)]
mod tests {
    use ads_mem::PoolError;
    use ads_plugin::ADS_ERR_INVALID_ARGUMENT;

    use super::*;

    #[test]
    fn maps_all_plugin_error_variants_to_supervisor_call_error() {
        let pool_err = PoolError::PoolExhausted {
            requested_bytes: 4096,
            available_bytes: 0,
            capacity_bytes: 1024,
        };
        assert_eq!(
            map_plugin_error_to_supervisor(PluginError::QuotaExceeded(pool_err.clone())),
            SupervisorCallError::QuotaExceeded(pool_err)
        );

        assert_eq!(
            map_plugin_error_to_supervisor(PluginError::Ipc(IpcFault::TruncatedOrTimedOutFrame(
                String::from("deadline exceeded")
            ))),
            SupervisorCallError::Timeout(String::from("deadline exceeded"))
        );

        let corrupt = IpcFault::CorruptFrame(String::from("bad crc"));
        assert_eq!(
            map_plugin_error_to_supervisor(PluginError::Ipc(corrupt.clone())),
            SupervisorCallError::Ipc(corrupt)
        );

        let panic_mapped = map_plugin_error_to_supervisor(PluginError::PluginInvocationFailed {
            status: ADS_ERR_INTERNAL_PANIC,
            message: String::from("index out of bounds"),
        });
        assert_eq!(
            panic_mapped,
            SupervisorCallError::PluginError(String::from("panic: index out of bounds"))
        );

        let non_panic = map_plugin_error_to_supervisor(PluginError::PluginInvocationFailed {
            status: ADS_ERR_INVALID_ARGUMENT,
            message: String::from("bad input"),
        });
        match non_panic {
            SupervisorCallError::PluginError(msg) => {
                assert!(msg.contains("bad input"), "unexpected msg: {msg}");
                assert!(!msg.starts_with("panic:"), "unexpected panic prefix: {msg}");
            }
            other => panic!("expected PluginError, got {other:?}"),
        }

        let other_mapped = map_plugin_error_to_supervisor(PluginError::InvalidVerdictByte(99));
        match other_mapped {
            SupervisorCallError::PluginError(msg) => assert!(msg.contains("99")),
            other => panic!("expected PluginError, got {other:?}"),
        }
    }
}

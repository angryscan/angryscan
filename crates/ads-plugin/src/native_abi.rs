//! Native C11 Plugin ABI v1 (`ADS_ABI_V1`) definitions matching `spec/c/ads_plugin.h`
//! and quota-backed `AdsHostApi` callbacks guarded by `std::panic::catch_unwind`.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, c_char, c_void};
use std::fmt;
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{AlignedBuffer, MemoryGovernor, PoolKind, PoolStats};
use ads_validate::Verdict;

use crate::error::PluginError;
use crate::manifest::PluginKind;
use crate::supervisor::pool_for_kind;

/// Maximum log message bytes copied from a native plugin callback.
const MAX_PLUGIN_LOG_BYTES: usize = 16 * 1024;
/// Maximum number of log entries retained per [`AdsHostApi`] instance.
const MAX_PLUGIN_LOG_ENTRIES: usize = 1024;

/// Native Plugin ABI version 1 (`ADS_ABI_V1 = 1` in `spec/c/ads_plugin.h`).
pub const ADS_ABI_V1: u32 = 1;

/// `ADS_PLUGIN_KIND_VALIDATOR = 1`
pub const ADS_PLUGIN_KIND_VALIDATOR: u32 = 1;
/// `ADS_PLUGIN_KIND_ANALYZER = 2`
pub const ADS_PLUGIN_KIND_ANALYZER: u32 = 2;
/// `ADS_PLUGIN_KIND_ENGINE = 3`
pub const ADS_PLUGIN_KIND_ENGINE: u32 = 3;
/// `ADS_PLUGIN_KIND_EXTRACTOR = 4`
pub const ADS_PLUGIN_KIND_EXTRACTOR: u32 = 4;
/// `ADS_PLUGIN_KIND_CONNECTOR = 5`
pub const ADS_PLUGIN_KIND_CONNECTOR: u32 = 5;
/// `ADS_PLUGIN_KIND_EXPORTER = 6`
pub const ADS_PLUGIN_KIND_EXPORTER: u32 = 6;

/// `ADS_OK = 0`
pub const ADS_OK: i32 = 0;
/// `ADS_ERR_INVALID_ARGUMENT = 1`
pub const ADS_ERR_INVALID_ARGUMENT: i32 = 1;
/// `ADS_ERR_RESOURCE_LIMIT = 12`
pub const ADS_ERR_RESOURCE_LIMIT: i32 = 12;
/// `ADS_ERR_ABI_VERSION = 13`
pub const ADS_ERR_ABI_VERSION: i32 = 13;
/// `ADS_ERR_INVALID_STRUCT_SIZE = 14`
pub const ADS_ERR_INVALID_STRUCT_SIZE: i32 = 14;
/// `ADS_ERR_INTERNAL_PANIC = 255`
pub const ADS_ERR_INTERNAL_PANIC: i32 = 255;

/// `ADS_VERDICT_FAIL = 0`
pub const ADS_VERDICT_FAIL: u8 = 0;
/// `ADS_VERDICT_PASS = 1`
pub const ADS_VERDICT_PASS: u8 = 1;
/// `ADS_VERDICT_UNKNOWN = 2`
pub const ADS_VERDICT_UNKNOWN: u8 = 2;

/// Borrowed byte slice matching `ads_slice_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsSlice {
    /// Pointer to borrowed bytes (may be `NULL` only when `len == 0`).
    pub ptr: *const u8,
    /// Byte length.
    pub len: usize,
}

/// Host callback table matching `ads_host_api_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsHostApiV1 {
    /// Host ABI version (`ADS_ABI_V1`).
    pub abi_version: u32,
    /// Size of this struct (`size_of::<AdsHostApiV1>()`).
    pub struct_size: u32,
    /// Opaque host context pointer passed to callbacks.
    pub host_ctx: *mut c_void,
    /// Aligned memory allocator backed by `MemoryGovernor`.
    pub alloc: Option<
        unsafe extern "C" fn(host_ctx: *mut c_void, size: usize, align: usize) -> *mut c_void,
    >,
    /// Memory deallocator returning quota to `MemoryGovernor`.
    pub free: Option<
        unsafe extern "C" fn(host_ctx: *mut c_void, ptr: *mut c_void, size: usize, align: usize),
    >,
    /// Structured host log callback.
    pub log:
        Option<unsafe extern "C" fn(host_ctx: *mut c_void, level: u32, msg: *const u8, len: usize)>,
}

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

/// Native plugin descriptor matching `ads_plugin_descriptor_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsPluginDescriptorV1 {
    /// Plugin ABI version (must be `ADS_ABI_V1`).
    pub abi_version: u32,
    /// Size of this struct (`>= ADS_PLUGIN_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Plugin kind (`ADS_PLUGIN_KIND_*`).
    pub kind: u32,
    /// Reserved capability/behavior flags.
    pub flags: u32,
    /// Optional NUL-terminated UTF-8 plugin ID.
    pub id_utf8: *const c_char,
    /// Optional NUL-terminated UTF-8 plugin version.
    pub version_utf8: *const c_char,
    /// Optional plugin state initialization callback.
    pub init: Option<
        unsafe extern "C" fn(
            host: *const AdsHostApiV1,
            cfg_json: *const u8,
            cfg_len: usize,
            out_state: *mut *mut c_void,
        ) -> i32,
    >,
    /// Optional plugin state teardown callback.
    pub shutdown: Option<unsafe extern "C" fn(state: *mut c_void)>,
    /// Kind-specific operations vtable pointer.
    pub ops: *const c_void,
}

/// Minimum required `struct_size` for `ads_plugin_descriptor_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_PLUGIN_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsPluginDescriptorV1>() as u32;

impl AdsPluginDescriptorV1 {
    /// Creates a zeroed descriptor ready for pre-population before calling `ads_plugin_entry_v1`.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            abi_version: 0,
            struct_size: 0,
            kind: 0,
            flags: 0,
            id_utf8: ptr::null(),
            version_utf8: ptr::null(),
            init: None,
            shutdown: None,
            ops: ptr::null(),
        }
    }

    /// Creates a pre-populated descriptor with `abi_version = ADS_ABI_V1` and
    /// `struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE` per `spec/c/ads_plugin.h`.
    #[must_use]
    pub const fn pre_populated() -> Self {
        let mut desc = Self::zeroed();
        desc.abi_version = ADS_ABI_V1;
        desc.struct_size = ADS_PLUGIN_MIN_V1_STRUCT_SIZE;
        desc
    }
}

/// Signature of `ads_plugin_entry_v1` exported by native `ADS_ABI_V1` modules.
pub type AdsPluginEntryV1Fn =
    unsafe extern "C" fn(host: *const AdsHostApiV1, out_desc: *mut AdsPluginDescriptorV1) -> i32;

#[derive(Debug)]
struct AdsHostContext {
    governor: Arc<MemoryGovernor>,
    pool: PoolKind,
    allocations: Mutex<HashMap<usize, AlignedBuffer>>,
    logs: Mutex<VecDeque<(u32, String)>>,
}

/// Quota-backed host API provider (`alloc`/`free`/`log`) for native `ADS_ABI_V1` plugins.
///
/// Tracks all live allocations and releases any remaining heap buffers and `MemoryGovernor`
/// leases when dropped.
#[derive(Debug, Clone)]
pub struct AdsHostApi {
    ctx: Arc<AdsHostContext>,
}

impl AdsHostApi {
    /// Creates an [`AdsHostApi`] charging all plugin allocations to `pool` in `governor`.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>, pool: PoolKind) -> Self {
        Self {
            ctx: Arc::new(AdsHostContext {
                governor,
                pool,
                allocations: Mutex::new(HashMap::new()),
                logs: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Creates an [`AdsHostApi`] mapped deterministically from `kind` to its `MemoryGovernor` pool.
    #[must_use]
    pub fn for_kind(governor: Arc<MemoryGovernor>, kind: PluginKind) -> Self {
        Self::new(governor, pool_for_kind(kind))
    }

    /// Builds the `#[repr(C)]` [`AdsHostApiV1`] vtable backed by `self`.
    ///
    /// The returned `host_ctx` pointer remains valid as long as `self` (or a clone) is alive.
    #[must_use]
    pub fn v1_table(&self) -> AdsHostApiV1 {
        AdsHostApiV1 {
            abi_version: ADS_ABI_V1,
            struct_size: u32::try_from(size_of::<AdsHostApiV1>()).unwrap_or(u32::MAX),
            host_ctx: Arc::as_ptr(&self.ctx).cast_mut().cast::<c_void>(),
            alloc: Some(host_alloc_trampoline),
            free: Some(host_free_trampoline),
            log: Some(host_log_trampoline),
        }
    }

    /// Returns the number of live plugin allocations currently tracked.
    #[must_use]
    pub fn active_allocations(&self) -> usize {
        self.ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns the total bytes currently allocated through [`AdsHostApi`].
    #[must_use]
    pub fn allocated_bytes(&self) -> u64 {
        self.ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(AlignedBuffer::bytes)
            .sum()
    }

    /// Returns current `MemoryGovernor` pool statistics for this host's pool.
    #[must_use]
    pub fn pool_stats(&self) -> PoolStats {
        self.ctx.governor.pool_stats(self.ctx.pool)
    }

    /// Returns captured `(level, message)` log entries emitted by the plugin.
    #[must_use]
    pub fn logs(&self) -> Vec<(u32, String)> {
        self.ctx
            .logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_alloc_trampoline(
    host_ctx: *mut c_void,
    size: usize,
    align: usize,
) -> *mut c_void {
    catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || size == 0 || !align.is_power_of_two() || align < 8 {
            return ptr::null_mut();
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let Ok(mut buf) = ctx
            .governor
            .try_acquire_aligned_buffer(ctx.pool, size, align)
        else {
            return ptr::null_mut();
        };
        let ptr = buf.as_mut_ptr();
        let mut guard = ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(ptr as usize, buf);
        ptr.cast::<c_void>()
    }))
    .unwrap_or(ptr::null_mut())
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_free_trampoline(
    host_ctx: *mut c_void,
    ptr: *mut c_void,
    _size: usize,
    _align: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || ptr.is_null() {
            return;
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let mut guard = ctx
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = guard.remove(&(ptr as usize));
        drop(guard);
        drop(removed);
    }));
}

#[allow(unsafe_code)]
unsafe extern "C" fn host_log_trampoline(
    host_ctx: *mut c_void,
    level: u32,
    msg: *const u8,
    len: usize,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if host_ctx.is_null() || msg.is_null() || len == 0 {
            return;
        }
        // SAFETY: `host_ctx` points to a live `AdsHostContext` owned by `AdsHostApi`.
        let ctx = unsafe { &*(host_ctx.cast::<AdsHostContext>()) };
        let capped = len.min(MAX_PLUGIN_LOG_BYTES);
        // SAFETY: Caller promises `[msg, msg + len)` is readable for the duration of the callback.
        let bytes = unsafe { slice::from_raw_parts(msg, capped) };
        let text = String::from_utf8_lossy(bytes).into_owned();
        let mut logs = ctx.logs.lock().unwrap_or_else(PoisonError::into_inner);
        if logs.len() >= MAX_PLUGIN_LOG_ENTRIES {
            logs.pop_front();
        }
        logs.push_back((level, text));
    }));
}

/// Validates an [`AdsPluginDescriptorV1`] returned by a native `ads_plugin_entry_v1` call.
///
/// # Safety
///
/// If `desc.ops` is non-null and `expected_kind` is [`PluginKind::Validator`], `desc.ops` MUST
/// point to a readable `ads_validator_ops_v1_t`-compatible object with at least
/// `size_of::<u32>()` bytes (and at least `ops_size` bytes when `ops_size >= ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE`)
/// that remains valid for the duration of this call.
#[allow(unsafe_code)]
pub unsafe fn validate_plugin_descriptor(
    desc: &AdsPluginDescriptorV1,
    expected_kind: PluginKind,
) -> Result<Option<AdsValidatorOpsV1>, PluginError> {
    if desc.abi_version != ADS_ABI_V1 {
        return Err(PluginError::UnsupportedAbiVersion {
            found: desc.abi_version,
            expected: ADS_ABI_V1,
        });
    }
    if desc.struct_size < ADS_PLUGIN_MIN_V1_STRUCT_SIZE {
        return Err(PluginError::InvalidStructSize {
            component: "ads_plugin_descriptor_v1_t",
            found: desc.struct_size,
            min: ADS_PLUGIN_MIN_V1_STRUCT_SIZE,
        });
    }
    if desc.kind != expected_kind.as_c_u32() {
        return Err(PluginError::PluginKindMismatch {
            expected: expected_kind,
            found: desc.kind,
        });
    }

    match expected_kind {
        PluginKind::Validator => {
            if desc.ops.is_null() {
                return Err(PluginError::InvalidStructSize {
                    component: "ads_validator_ops_v1_t",
                    found: 0,
                    min: ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
                });
            }
            // Read only `struct_size` first before reading the full vtable.
            #[allow(unsafe_code)]
            // SAFETY: Non-null `desc.ops` starts with `uint32_t struct_size` per `ADS_ABI_V1`.
            let ops_size = unsafe { ptr::read_unaligned(desc.ops.cast::<u32>()) };
            if ops_size < ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE {
                return Err(PluginError::InvalidStructSize {
                    component: "ads_validator_ops_v1_t",
                    found: ops_size,
                    min: ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
                });
            }
            #[allow(unsafe_code)]
            // SAFETY: `ops_size >= size_of::<AdsValidatorOpsV1>()` was just verified.
            let ops = unsafe { ptr::read_unaligned(desc.ops.cast::<AdsValidatorOpsV1>()) };
            if ops.validate_batch.is_none() {
                return Err(PluginError::InvalidStructSize {
                    component: "ads_validator_ops_v1_t.validate_batch",
                    found: 0,
                    min: ADS_VALIDATOR_OPS_MIN_V1_STRUCT_SIZE,
                });
            }
            Ok(Some(ops))
        }
        other => Err(PluginError::UnsupportedPluginKind(other)),
    }
}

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

#[allow(unsafe_code)]
unsafe fn read_optional_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Some(cstr.to_string_lossy().into_owned())
}

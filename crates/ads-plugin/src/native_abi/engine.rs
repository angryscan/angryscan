//! Linear scan engine plugin C-ABI v1/v1.3 match, program info, and operations vtable.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};

use super::types::AdsHostApiV1;

/// `ADS_ENGINE_MATCH_END_ONLY = 1 << 0`
pub const ADS_ENGINE_MATCH_END_ONLY: u8 = 1 << 0;

/// `ADS_ENGINE_RULE_STATUS_REJECTED = 0`
pub const ADS_ENGINE_RULE_STATUS_REJECTED: u8 = 0;
/// `ADS_ENGINE_RULE_STATUS_END_ONLY = 1`
pub const ADS_ENGINE_RULE_STATUS_END_ONLY: u8 = 1;
/// `ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST = 2`
pub const ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST: u8 = 2;

/// Match span emitted by an engine plugin matching `ads_engine_match_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsEngineMatchV1 {
    /// Index of the matched rule in the compiled rule array.
    pub rule_index: u32,
    /// Match bitflags (`ADS_ENGINE_MATCH_END_ONLY`; unknown bits ignored).
    pub match_flags: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: [u8; 3],
    /// Inclusive byte start offset in the scanned window (ignored when `ADS_ENGINE_MATCH_END_ONLY` is set).
    pub start: usize,
    /// Exclusive byte end offset in the scanned window.
    pub end: usize,
}

/// Compiled engine program metadata matching `ads_engine_program_info_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdsEngineProgramInfoV1 {
    /// Size of this struct (set by host on input; plugin writes up to `min(host, plugin)`).
    pub struct_size: u32,
    /// Number of rules successfully compiled (`som_rule_count + end_only_rule_count`).
    pub compiled_rule_count: u32,
    /// Number of rules compiled with `SOM_LEFTMOST` support.
    pub som_rule_count: u32,
    /// Number of rules compiled in end-only mode.
    pub end_only_rule_count: u32,
    /// Number of rules rejected during compilation.
    pub rejected_rule_count: u32,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: u32,
    /// Compiled database memory footprint in bytes.
    pub database_bytes: u64,
    /// Per-thread scratch memory footprint in bytes.
    pub scratch_bytes: u64,
}

/// Full `struct_size` for `ads_engine_program_info_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE: u32 = size_of::<AdsEngineProgramInfoV1>() as u32;

/// Linear scan engine operations vtable matching `ads_engine_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsEngineOpsV1 {
    /// Size of the operations struct (`>= ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Compiles JSON-encoded rules into an opaque engine program handle.
    pub compile_rules: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            host: *const AdsHostApiV1,
            rules_json: *const u8,
            rules_len: usize,
            out_prog: *mut *mut c_void,
        ) -> i32,
    >,
    /// Destroys a program handle created by `compile_rules`.
    pub destroy_program: Option<unsafe extern "C" fn(state: *mut c_void, prog: *mut c_void)>,
    /// Allocates per-thread scratch state for `prog`.
    pub new_scratch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            prog: *const c_void,
            out_scratch: *mut *mut c_void,
        ) -> i32,
    >,
    /// Destroys scratch state created by `new_scratch`.
    pub destroy_scratch: Option<unsafe extern "C" fn(state: *mut c_void, scratch: *mut c_void)>,
    /// Scans a byte window and writes matches into `out_matches`.
    pub scan_window: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            prog: *const c_void,
            scratch: *mut c_void,
            data: *const u8,
            data_len: usize,
            out_matches: *mut AdsEngineMatchV1,
            matches_cap: usize,
            out_match_count: *mut usize,
        ) -> i32,
    >,
    /// v1.3: Probes whether the current CPU/platform supports this engine.
    pub probe_platform: Option<unsafe extern "C" fn(state: *mut c_void) -> i32>,
    /// v1.3: Queries compiled program metadata and per-rule compilation statuses.
    pub get_program_info: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            prog: *const c_void,
            out_info: *mut AdsEngineProgramInfoV1,
            out_rule_statuses: *mut u8,
            rule_statuses_cap: usize,
            out_rule_status_count: *mut usize,
        ) -> i32,
    >,
}

/// Minimum required `struct_size` for `ads_engine_ops_v1_t` (v1.1 5-callback prefix).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_OPS_MIN_V1_STRUCT_SIZE: u32 = (offset_of!(AdsEngineOpsV1, scan_window)
    + size_of::<
        Option<
            unsafe extern "C" fn(
                *mut c_void,
                *const c_void,
                *mut c_void,
                *const u8,
                usize,
                *mut AdsEngineMatchV1,
                usize,
                *mut usize,
            ) -> i32,
        >,
    >()) as u32;

/// Full `struct_size` for `ads_engine_ops_v1_t` (v1.3).
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ENGINE_OPS_V1_3_STRUCT_SIZE: u32 = size_of::<AdsEngineOpsV1>() as u32;

//! In-process v1.3 `Engine` plugin compilation (`NativeEngineProgram`) and worker scratch (`NativeEngineScratch`).

use std::cell::Cell;
use std::ffi::c_void;
use std::fmt;
use std::marker::PhantomData;
use std::mem::{MaybeUninit, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;

use ads_detect::DetectError;
use ads_pattern::PatternScratch;
use ads_plugin::{
    ADS_ENGINE_OPS_V1_3_STRUCT_SIZE, ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
    ADS_ENGINE_RULE_STATUS_END_ONLY, ADS_ENGINE_RULE_STATUS_REJECTED,
    ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST, ADS_ERR_BUFFER_TOO_SMALL, ADS_ERR_INTERNAL_PANIC,
    ADS_ERR_INVALID_ARGUMENT, ADS_ERR_RESOURCE_LIMIT, ADS_ERR_UNSUPPORTED, ADS_OK,
    AdsEngineMatchV1, AdsEngineOpsV1, AdsEngineProgramInfoV1, AdsHostApiV1, AdsPluginOpsV1,
    PluginError,
};
use ads_types::MAX_DETECTORS;

use super::codecs::slice_ptr;
use super::library::LoadedNativePlugin;

impl LoadedNativePlugin {
    /// Probes whether the current CPU/platform supports this v1.3 `Engine` plugin.
    #[allow(unsafe_code)]
    pub fn probe_platform(&self) -> Result<(), PluginError> {
        let AdsPluginOpsV1::Engine(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let probe_fn = ops.probe_platform.ok_or(PluginError::EngineAbiTooOld {
            plugin_id: self
                .plugin_id
                .clone()
                .unwrap_or_else(|| String::from("unknown")),
            found_struct_size: ops.struct_size,
            required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
        })?;
        // SAFETY: `self.state` is live for the lifetime of `self`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe { probe_fn(self.state) }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: if status == ADS_ERR_UNSUPPORTED {
                    String::from("engine probe_platform returned ADS_ERR_UNSUPPORTED")
                } else {
                    String::from("engine probe_platform returned non-OK status")
                },
            });
        }
        Ok(())
    }

    /// Compiles canonical v1 `rules_json` into an immutable [`NativeEngineProgram`] and queries
    /// v1.3 `get_program_info` (with 2-step resize on `ADS_ERR_BUFFER_TOO_SMALL`).
    ///
    /// Returns [`NativeEngineCompileOutcome::ProgramInfoUnsupported`] strictly when
    /// `get_program_info` returns `ADS_ERR_UNSUPPORTED` (`15`), distinguishing it from
    /// `compile_rules` errors.
    ///
    /// Does not hold a persistent `ComputeScratch` lease; `prog` is wrapped in a RAII
    /// [`NativeEngineProgram`] immediately after `compile_rules` returns `ADS_OK` so
    /// `destroy_program` is guaranteed even if `get_program_info` fails.
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn compile_engine_rules_checked(
        self: &Arc<Self>,
        rules_json: &[u8],
    ) -> Result<NativeEngineCompileOutcome, PluginError> {
        let AdsPluginOpsV1::Engine(ops) = self.ops else {
            return Err(PluginError::UnsupportedPluginKind(self.kind));
        };
        let compile_fn = ops
            .compile_rules
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine missing compile_rules"),
            })?;
        let get_info_fn = ops.get_program_info.ok_or(PluginError::EngineAbiTooOld {
            plugin_id: self
                .plugin_id
                .clone()
                .unwrap_or_else(|| String::from("unknown")),
            found_struct_size: ops.struct_size,
            required_struct_size: ADS_ENGINE_OPS_V1_3_STRUCT_SIZE,
        })?;

        let host_ptr: *const AdsHostApiV1 = Arc::as_ptr(&self.host_table);
        let rules_ptr = slice_ptr(rules_json);
        let mut prog_ptr: *mut c_void = ptr::null_mut();

        // SAFETY: `self.state`, `host_ptr`, `rules_ptr..rules_json.len()`, and `&mut prog_ptr` are valid.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            compile_fn(
                self.state,
                host_ptr,
                rules_ptr,
                rules_json.len(),
                &raw mut prog_ptr,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("engine compile_rules returned non-OK status"),
            });
        }
        if prog_ptr.is_null() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine compile_rules returned NULL program pointer"),
            });
        }

        // Wrap immediately in RAII `NativeEngineProgram` so `destroy_program` always runs on error.
        let mut program = NativeEngineProgram {
            plugin: Arc::clone(self),
            ops,
            prog: prog_ptr,
            info: AdsEngineProgramInfoV1 {
                struct_size: ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
                compiled_rule_count: 0,
                som_rule_count: 0,
                end_only_rule_count: 0,
                rejected_rule_count: 0,
                reserved: 0,
                database_bytes: 0,
                scratch_bytes: 0,
            },
            rule_statuses: Vec::new(),
        };

        let mut raw_statuses = vec![0u8; 64];
        let mut out_count: usize = 0;
        let mut raw_info = MaybeUninit::<AdsEngineProgramInfoV1>::zeroed();
        // SAFETY: Pre-populating `struct_size` before calling `get_program_info`.
        unsafe {
            (*raw_info.as_mut_ptr()).struct_size = ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE;
        }

        // SAFETY: `program.prog`, `raw_info`, `raw_statuses`, and `out_count` are valid.
        let mut info_status = catch_unwind(AssertUnwindSafe(|| unsafe {
            get_info_fn(
                self.state,
                program.prog,
                raw_info.as_mut_ptr(),
                raw_statuses.as_mut_ptr(),
                raw_statuses.len(),
                &raw mut out_count,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if info_status == ADS_ERR_BUFFER_TOO_SMALL {
            if out_count <= raw_statuses.len() || out_count > MAX_DETECTORS {
                return Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_BUFFER_TOO_SMALL,
                    message: format!(
                        "engine get_program_info requested invalid rule_statuses capacity {out_count} (current {}, max {MAX_DETECTORS})",
                        raw_statuses.len()
                    ),
                });
            }
            raw_statuses.resize(out_count, 0);
            raw_info = MaybeUninit::<AdsEngineProgramInfoV1>::zeroed();
            // SAFETY: Pre-populating `struct_size` before retry.
            unsafe {
                (*raw_info.as_mut_ptr()).struct_size = ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE;
            }
            out_count = 0;
            // SAFETY: Retry once with resized `raw_statuses`.
            info_status = catch_unwind(AssertUnwindSafe(|| unsafe {
                get_info_fn(
                    self.state,
                    program.prog,
                    raw_info.as_mut_ptr(),
                    raw_statuses.as_mut_ptr(),
                    raw_statuses.len(),
                    &raw mut out_count,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        }

        if info_status == ADS_ERR_UNSUPPORTED {
            return Ok(NativeEngineCompileOutcome::ProgramInfoUnsupported);
        }
        if info_status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status: info_status,
                message: String::from("engine get_program_info returned non-OK status"),
            });
        }

        // SAFETY: Plugin returned `ADS_OK` and initialized `raw_info`.
        let info = unsafe { raw_info.assume_init() };
        if info.struct_size < ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE {
            return Err(PluginError::InvalidStructSize {
                component: "ads_engine_program_info_v1_t",
                found: info.struct_size,
                min: ADS_ENGINE_PROGRAM_INFO_V1_STRUCT_SIZE,
            });
        }
        if out_count > raw_statuses.len() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: format!(
                    "engine get_program_info returned out_rule_status_count {out_count} > capacity {}",
                    raw_statuses.len()
                ),
            });
        }

        let mut statuses = Vec::with_capacity(out_count);
        for &byte in &raw_statuses[..out_count] {
            let decoded = match byte {
                ADS_ENGINE_RULE_STATUS_REJECTED => NativeEngineRuleStatus::Rejected,
                ADS_ENGINE_RULE_STATUS_END_ONLY => NativeEngineRuleStatus::EndOnly,
                ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST => NativeEngineRuleStatus::SomLeftmost,
                other => {
                    return Err(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_INVALID_ARGUMENT,
                        message: format!("invalid engine rule status byte {other}"),
                    });
                }
            };
            statuses.push(decoded);
        }

        program.info = info;
        program.rule_statuses = statuses;
        Ok(NativeEngineCompileOutcome::Compiled(program))
    }

    /// Compiles canonical v1 `rules_json` into an immutable [`NativeEngineProgram`], mapping
    /// `ProgramInfoUnsupported` to `PluginError::PluginInvocationFailed { status: ADS_ERR_UNSUPPORTED, .. }`.
    pub fn compile_engine_rules(
        self: &Arc<Self>,
        rules_json: &[u8],
    ) -> Result<NativeEngineProgram, PluginError> {
        match self.compile_engine_rules_checked(rules_json)? {
            NativeEngineCompileOutcome::Compiled(program) => Ok(program),
            NativeEngineCompileOutcome::ProgramInfoUnsupported => {
                Err(PluginError::PluginInvocationFailed {
                    status: ADS_ERR_UNSUPPORTED,
                    message: String::from("engine get_program_info returned ADS_ERR_UNSUPPORTED"),
                })
            }
        }
    }
}

/// Outcome of [`LoadedNativePlugin::compile_engine_rules_checked`].
#[derive(Debug)]
pub enum NativeEngineCompileOutcome {
    /// Rules compiled and `get_program_info` succeeded.
    Compiled(NativeEngineProgram),
    /// `compile_rules` succeeded, but `get_program_info` returned `ADS_ERR_UNSUPPORTED` (`15`);
    /// the compiled native program has already been destroyed via RAII.
    ProgramInfoUnsupported,
}

/// Initial pre-allocated match buffer capacity (`256` entries) for [`NativeEngineScratch`].
pub const INITIAL_ENGINE_MATCH_BUF_CAP: usize = 256;

/// Per-rule compilation status reported by `ads_engine_ops_v1_t::get_program_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeEngineRuleStatus {
    /// Rule was rejected by the external engine (`ADS_ENGINE_RULE_STATUS_REJECTED = 0`).
    Rejected,
    /// Rule compiled in end-only mode (`ADS_ENGINE_RULE_STATUS_END_ONLY = 1`).
    EndOnly,
    /// Rule compiled with `SOM_LEFTMOST` support (`ADS_ENGINE_RULE_STATUS_SOM_LEFTMOST = 2`).
    SomLeftmost,
}

/// Compiled native v1.3 engine program (`Send + Sync`) with strict RAII teardown:
/// `destroy_program` executes strictly before `LoadedNativePlugin::drop` (`shutdown -> dlclose`).
pub struct NativeEngineProgram {
    plugin: Arc<LoadedNativePlugin>,
    ops: AdsEngineOpsV1,
    prog: *mut c_void,
    info: AdsEngineProgramInfoV1,
    rule_statuses: Vec<NativeEngineRuleStatus>,
}

// SAFETY: Compiled `ads_engine_ops_v1_t` programs are immutable and thread-safe for concurrent
// `new_scratch` and `scan_window` calls with distinct per-thread scratches.
#[allow(unsafe_code)]
unsafe impl Send for NativeEngineProgram {}
// SAFETY: Same as `Send`.
#[allow(unsafe_code)]
unsafe impl Sync for NativeEngineProgram {}

impl fmt::Debug for NativeEngineProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeEngineProgram")
            .field("info", &self.info)
            .field("rule_statuses_len", &self.rule_statuses.len())
            .finish_non_exhaustive()
    }
}

impl Drop for NativeEngineProgram {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.prog.is_null()
            && let Some(destroy_fn) = self.ops.destroy_program
        {
            let prog = self.prog;
            self.prog = ptr::null_mut();
            // SAFETY: `self.plugin` is dropped strictly after `Drop::drop` finishes, so
            // `plugin.state` and the shared library remain live throughout `destroy_program`.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                destroy_fn(self.plugin.state, prog);
            }));
        }
    }
}

impl NativeEngineProgram {
    /// Returns the `AdsEngineProgramInfoV1` metadata reported by `get_program_info`.
    #[must_use]
    pub const fn info(&self) -> &AdsEngineProgramInfoV1 {
        &self.info
    }

    /// Returns per-rule compilation statuses in the exact order of `rules_json`.
    #[must_use]
    pub fn rule_statuses(&self) -> &[NativeEngineRuleStatus] {
        &self.rule_statuses
    }

    /// Returns the compiled database memory footprint in bytes.
    #[must_use]
    pub const fn database_bytes(&self) -> u64 {
        self.info.database_bytes
    }

    /// Returns the per-thread native scratch footprint in bytes (`hs_scratch_bytes`).
    #[must_use]
    pub const fn scratch_bytes(&self) -> u64 {
        self.info.scratch_bytes
    }

    /// Allocates a per-worker [`NativeEngineScratch`] (`Send`, `!Sync`) bound to this program.
    #[allow(unsafe_code)]
    pub fn new_scratch(self: &Arc<Self>) -> Result<NativeEngineScratch, PluginError> {
        let new_scratch_fn = self
            .ops
            .new_scratch
            .ok_or(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine missing new_scratch"),
            })?;

        let mut scratch_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `self.plugin.state` and `self.prog` are valid for the lifetime of `self`.
        let status = catch_unwind(AssertUnwindSafe(|| unsafe {
            new_scratch_fn(self.plugin.state, self.prog, &raw mut scratch_ptr)
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status != ADS_OK {
            return Err(PluginError::PluginInvocationFailed {
                status,
                message: String::from("engine new_scratch returned non-OK status"),
            });
        }
        if scratch_ptr.is_null() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_INVALID_ARGUMENT,
                message: String::from("engine new_scratch returned NULL scratch pointer"),
            });
        }

        let zero_match = AdsEngineMatchV1 {
            rule_index: 0,
            match_flags: 0,
            reserved: [0; 3],
            start: 0,
            end: 0,
        };
        let mut match_buf = Vec::new();
        match_buf.reserve_exact(INITIAL_ENGINE_MATCH_BUF_CAP);
        match_buf.resize(INITIAL_ENGINE_MATCH_BUF_CAP, zero_match);

        Ok(NativeEngineScratch {
            program: Arc::clone(self),
            scratch: scratch_ptr,
            pattern_scratch: PatternScratch::new(),
            match_buf,
            _not_sync: PhantomData,
        })
    }
}

/// Per-worker mutable native engine scratch (`Send`, `!Sync`) with strict RAII teardown:
/// `destroy_scratch -> destroy_program -> shutdown -> dlclose`.
pub struct NativeEngineScratch {
    program: Arc<NativeEngineProgram>,
    scratch: *mut c_void,
    pattern_scratch: PatternScratch,
    match_buf: Vec<AdsEngineMatchV1>,
    _not_sync: PhantomData<Cell<()>>,
}

// SAFETY: A `NativeEngineScratch` is owned exclusively by one worker thread at a time (`!Sync`)
// and may be moved across threads (`Send`) while holding an `Arc<NativeEngineProgram>`.
#[allow(unsafe_code)]
unsafe impl Send for NativeEngineScratch {}

impl fmt::Debug for NativeEngineScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeEngineScratch")
            .field("match_buf_cap", &self.match_buf.capacity())
            .field("memory_bytes", &self.memory_bytes())
            .finish_non_exhaustive()
    }
}

impl Drop for NativeEngineScratch {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.scratch.is_null()
            && let Some(destroy_fn) = self.program.ops.destroy_scratch
        {
            let scratch = self.scratch;
            self.scratch = ptr::null_mut();
            // SAFETY: `self.program` is dropped strictly after `Drop::drop` finishes, guaranteeing
            // `destroy_scratch` runs before `destroy_program -> shutdown -> dlclose`.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
                destroy_fn(self.program.plugin.state, scratch);
            }));
        }
    }
}

impl NativeEngineScratch {
    /// Returns total working-buffer footprint in bytes:
    /// `hs_scratch_bytes + match_buf.capacity() * size_of::<AdsEngineMatchV1>() + pattern_scratch.total_bytes()`.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        let hs_scratch_bytes = usize::try_from(self.program.scratch_bytes()).unwrap_or(usize::MAX);
        let match_buf_bytes = self
            .match_buf
            .capacity()
            .saturating_mul(size_of::<AdsEngineMatchV1>());
        hs_scratch_bytes
            .saturating_add(match_buf_bytes)
            .saturating_add(self.pattern_scratch.total_bytes())
    }

    /// Releases oversized match buffer capacity (shrinking back to [`INITIAL_ENGINE_MATCH_BUF_CAP`])
    /// and any dynamic heap bitsets in `pattern_scratch`.
    pub fn reset(&mut self) {
        if self.match_buf.capacity() > INITIAL_ENGINE_MATCH_BUF_CAP {
            let zero_match = AdsEngineMatchV1 {
                rule_index: 0,
                match_flags: 0,
                reserved: [0; 3],
                start: 0,
                end: 0,
            };
            self.match_buf = Vec::new();
            self.match_buf.reserve_exact(INITIAL_ENGINE_MATCH_BUF_CAP);
            self.match_buf
                .resize(INITIAL_ENGINE_MATCH_BUF_CAP, zero_match);
        }
        if self.pattern_scratch.heap_bytes() > 0 {
            self.pattern_scratch = PatternScratch::new();
        }
    }

    /// Scans `text` via `ads_engine_ops_v1_t::scan_window`, performing at most one resize retry on
    /// `ADS_ERR_BUFFER_TOO_SMALL` bounded by `max_budget_bytes`.
    pub fn scan_window(
        &mut self,
        text: &[u8],
        max_budget_bytes: usize,
    ) -> Result<&[AdsEngineMatchV1], DetectError> {
        self.scan_window_with_pattern_scratch(text, max_budget_bytes)
            .map(|(matches, _, _)| matches)
    }

    /// Same as [`Self::scan_window`], returning a split borrow of raw matches, the reusable
    /// inline [`PatternScratch`], and the remaining byte budget available to `PatternScratch`
    /// (`max_budget_bytes - hs_scratch_bytes - match_buf_bytes`).
    #[allow(unsafe_code, clippy::too_many_lines)]
    pub fn scan_window_with_pattern_scratch(
        &mut self,
        text: &[u8],
        max_budget_bytes: usize,
    ) -> Result<(&[AdsEngineMatchV1], &mut PatternScratch, usize), DetectError> {
        let scan_fn = self.program.ops.scan_window.ok_or_else(|| {
            DetectError::InvalidArgument(String::from("engine missing scan_window"))
        })?;

        let data_ptr = slice_ptr(text);
        let mut out_count: usize = 0;

        // SAFETY: `self.program.plugin.state`, `self.program.prog`, `self.scratch`, `data_ptr..len`,
        // `self.match_buf`, and `&mut out_count` are valid for the duration of `scan_window`.
        let mut status = catch_unwind(AssertUnwindSafe(|| unsafe {
            scan_fn(
                self.program.plugin.state,
                self.program.prog,
                self.scratch,
                data_ptr,
                text.len(),
                self.match_buf.as_mut_ptr(),
                self.match_buf.len(),
                &raw mut out_count,
            )
        }))
        .unwrap_or(ADS_ERR_INTERNAL_PANIC);

        if status == ADS_ERR_BUFFER_TOO_SMALL {
            if out_count <= self.match_buf.len() {
                return Err(DetectError::InvalidArgument(format!(
                    "engine scan_window returned BUFFER_TOO_SMALL with count {out_count} <= cap {}",
                    self.match_buf.len()
                )));
            }
            let hs_scratch_bytes =
                usize::try_from(self.program.scratch_bytes()).unwrap_or(usize::MAX);
            let needed_match_bytes = out_count.saturating_mul(size_of::<AdsEngineMatchV1>());
            let projected_bytes = hs_scratch_bytes
                .saturating_add(needed_match_bytes)
                .saturating_add(self.pattern_scratch.total_bytes());
            if projected_bytes > max_budget_bytes {
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: projected_bytes,
                    limit: max_budget_bytes,
                });
            }

            let zero_match = AdsEngineMatchV1 {
                rule_index: 0,
                match_flags: 0,
                reserved: [0; 3],
                start: 0,
                end: 0,
            };
            self.match_buf = Vec::new();
            self.match_buf.reserve_exact(out_count);
            self.match_buf.resize(out_count, zero_match);

            let actual_bytes = self.memory_bytes();
            if actual_bytes > max_budget_bytes {
                // Reclaim oversized buffer so subsequent `memory_bytes()` calls do not stay over budget.
                self.match_buf = Vec::new();
                if hs_scratch_bytes
                    .saturating_add(
                        INITIAL_ENGINE_MATCH_BUF_CAP.saturating_mul(size_of::<AdsEngineMatchV1>()),
                    )
                    .saturating_add(self.pattern_scratch.total_bytes())
                    <= max_budget_bytes
                {
                    self.match_buf.reserve_exact(INITIAL_ENGINE_MATCH_BUF_CAP);
                    self.match_buf
                        .resize(INITIAL_ENGINE_MATCH_BUF_CAP, zero_match);
                }
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: actual_bytes,
                    limit: max_budget_bytes,
                });
            }

            out_count = 0;
            // SAFETY: Single retry with resized `self.match_buf`.
            status = catch_unwind(AssertUnwindSafe(|| unsafe {
                scan_fn(
                    self.program.plugin.state,
                    self.program.prog,
                    self.scratch,
                    data_ptr,
                    text.len(),
                    self.match_buf.as_mut_ptr(),
                    self.match_buf.len(),
                    &raw mut out_count,
                )
            }))
            .unwrap_or(ADS_ERR_INTERNAL_PANIC);
        }

        if status != ADS_OK {
            return Err(if status == ADS_ERR_RESOURCE_LIMIT {
                DetectError::ScratchLimitExceeded {
                    used_or_requested: self.memory_bytes(),
                    limit: max_budget_bytes,
                }
            } else {
                DetectError::InvalidArgument(format!(
                    "engine scan_window failed with status {status}"
                ))
            });
        }

        if out_count > self.match_buf.len() {
            return Err(DetectError::InvalidArgument(format!(
                "engine scan_window returned out_match_count {out_count} > capacity {}",
                self.match_buf.len()
            )));
        }

        let hs_scratch_bytes = usize::try_from(self.program.scratch_bytes()).unwrap_or(usize::MAX);
        let match_buf_bytes = self
            .match_buf
            .capacity()
            .saturating_mul(size_of::<AdsEngineMatchV1>());
        let pattern_scratch_limit = max_budget_bytes
            .saturating_sub(hs_scratch_bytes)
            .saturating_sub(match_buf_bytes);

        Ok((
            &self.match_buf[..out_count],
            &mut self.pattern_scratch,
            pattern_scratch_limit,
        ))
    }
}

//! `PluginAnalyzerAdapter`: lazy `OnceLock`-initialized analyzer host adapter with preflight
//! `> 4 MiB` companion verification, pre-timeout concurrency semaphore, record batching, span
//! sanitization, and `PluginSupervisor` fail-open fault tracking.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use ads_detect::{
    AnalyzerBackend, AnalyzerFingerprintMeta, AnalyzerOutput, ExternalSpanSignal, RecordField,
};
use ads_mem::MemoryGovernor;
use ads_plugin::{
    ADS_SPAN_SIGNAL_BOOST_ONLY, AnalyzerManifestMetadata, DEFAULT_MAX_CONSECUTIVE_FAULTS,
    PluginError, PluginKind, PluginState, PluginSupervisor, RegistryModuleEntry,
};
use ads_types::PluginFaultSummary;
use sha2::{Digest, Sha256};

use crate::native_in_process::{LoadedNativePlugin, NativeInProcessRuntime};
use crate::oop::{OutOfProcessPool, OutOfProcessPoolConfig};
use crate::types::{RuntimeChunkInput, RuntimeSpanFinding};
use crate::verify::{DeferredDigestCache, DeferredVerifyStats, LazyVerifiedInstalledModule};
use crate::wasm_sandbox::{WasmSandbox, WasmSandboxConfig};

/// Minimum allowed `max_concurrent_inferences` for [`PluginAnalyzerAdapter`].
pub const MIN_CONCURRENT_INFERENCES: usize = 1;
/// Maximum allowed `max_concurrent_inferences` for [`PluginAnalyzerAdapter`].
pub const MAX_CONCURRENT_INFERENCES: usize = 2;
/// Default `max_concurrent_inferences` for [`PluginAnalyzerAdapter`].
pub const DEFAULT_MAX_CONCURRENT_INFERENCES: usize = 1;
/// Lower clamp bound for sanitized `external_llr`.
pub const MIN_EXTERNAL_LLR: f64 = -12.0;
/// Upper clamp bound for sanitized `external_llr`.
pub const MAX_EXTERNAL_LLR: f64 = 12.0;

// ---------------------------------------------------------------------------
// Abstract analyzer runtime backend
// ---------------------------------------------------------------------------

/// Abstract analyzer runtime backend implemented uniformly by `LoadedNativePlugin`
/// (`NativeInProcess`), `OutOfProcessPool` (`NativeOutOfProcess`), and `WasmSandbox`.
pub trait AnalyzerRuntimeBackend: Send + Sync {
    /// Returns `true` when the underlying runtime supervisor has tripped into `DisabledFaulted`.
    fn is_disabled_faulted(&self) -> bool {
        false
    }

    /// Returns a fault summary from the underlying runtime supervisor, if any.
    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        None
    }

    /// Runs batched chunk analysis.
    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError>;
}

impl AnalyzerRuntimeBackend for LoadedNativePlugin {
    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        Self::analyze_batch(self, chunks)
    }
}

impl AnalyzerRuntimeBackend for OutOfProcessPool {
    fn is_disabled_faulted(&self) -> bool {
        self.supervisor_state() == PluginState::DisabledFaulted
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        let summary = self.fault_summary();
        summary.disabled_faulted.then_some(summary)
    }

    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        Self::analyze_batch(self, chunks, cancel)
    }
}

impl AnalyzerRuntimeBackend for WasmSandbox {
    fn is_disabled_faulted(&self) -> bool {
        self.supervisor_state() == PluginState::DisabledFaulted
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        let summary = self.fault_summary();
        summary.disabled_faulted.then_some(summary)
    }

    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        Self::analyze_batch(self, chunks, cancel)
    }
}

/// Unified enum wrapping any of the 3 live analyzer execution runtimes (or a custom mock backend).
pub enum PluginAnalyzerBackend {
    /// Native `cdylib` loaded in-process via `libloading`.
    NativeInProcess(Arc<LoadedNativePlugin>),
    /// Native `cdylib` isolated in a single-worker `OutOfProcessPool` without `RLIMIT_AS`.
    OutOfProcess(Arc<OutOfProcessPool>),
    /// Capability-restricted `WasmSandbox` (`ads:plugin@1.2.0`, `signal_flags = 0`).
    Wasm(Arc<WasmSandbox>),
    /// Custom/mock backend for deterministic unit tests.
    Custom(Arc<dyn AnalyzerRuntimeBackend>),
}

impl fmt::Debug for PluginAnalyzerBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NativeInProcess(p) => f.debug_tuple("NativeInProcess").field(p).finish(),
            Self::OutOfProcess(p) => f.debug_tuple("OutOfProcess").field(p).finish(),
            Self::Wasm(p) => f.debug_tuple("Wasm").field(p).finish(),
            Self::Custom(_) => f.debug_tuple("Custom").field(&"<dyn>").finish(),
        }
    }
}

impl Clone for PluginAnalyzerBackend {
    fn clone(&self) -> Self {
        match self {
            Self::NativeInProcess(p) => Self::NativeInProcess(Arc::clone(p)),
            Self::OutOfProcess(p) => Self::OutOfProcess(Arc::clone(p)),
            Self::Wasm(p) => Self::Wasm(Arc::clone(p)),
            Self::Custom(p) => Self::Custom(Arc::clone(p)),
        }
    }
}

impl AnalyzerRuntimeBackend for PluginAnalyzerBackend {
    fn is_disabled_faulted(&self) -> bool {
        match self {
            Self::NativeInProcess(p) => AnalyzerRuntimeBackend::is_disabled_faulted(&**p),
            Self::OutOfProcess(p) => AnalyzerRuntimeBackend::is_disabled_faulted(&**p),
            Self::Wasm(p) => AnalyzerRuntimeBackend::is_disabled_faulted(&**p),
            Self::Custom(p) => p.is_disabled_faulted(),
        }
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        match self {
            Self::NativeInProcess(p) => AnalyzerRuntimeBackend::runtime_fault_summary(&**p),
            Self::OutOfProcess(p) => AnalyzerRuntimeBackend::runtime_fault_summary(&**p),
            Self::Wasm(p) => AnalyzerRuntimeBackend::runtime_fault_summary(&**p),
            Self::Custom(p) => p.runtime_fault_summary(),
        }
    }

    fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        match self {
            Self::NativeInProcess(p) => AnalyzerRuntimeBackend::analyze_batch(&**p, chunks, cancel),
            Self::OutOfProcess(p) => AnalyzerRuntimeBackend::analyze_batch(&**p, chunks, cancel),
            Self::Wasm(p) => AnalyzerRuntimeBackend::analyze_batch(&**p, chunks, cancel),
            Self::Custom(p) => p.analyze_batch(chunks, cancel),
        }
    }
}

// ---------------------------------------------------------------------------
// Adapter configuration, DTOs, and sanitization counters
// ---------------------------------------------------------------------------

/// Runtime execution mode used by [`PluginAnalyzerAdapter::from_lazy_verified`].
#[derive(Debug, Clone)]
pub enum AnalyzerLaunchMode {
    /// Load native `cdylib` in-process via `libloading`.
    NativeInProcess,
    /// Spawn a single-worker `OutOfProcessPool` with `RLIMIT_AS` disabled.
    NativeOutOfProcess(OutOfProcessPoolConfig),
    /// Instantiate a `WasmSandbox` (`ads:plugin@1.2.0`).
    WasmSandbox(WasmSandboxConfig),
}

/// Configuration for [`PluginAnalyzerAdapter`].
#[derive(Debug, Clone)]
pub struct PluginAnalyzerConfig {
    /// Maximum concurrent inferences allowed through the pre-timeout semaphore (`1..=2`, default `1`).
    pub max_concurrent_inferences: usize,
    /// Consecutive fault threshold before [`PluginState::DisabledFaulted`] (default `3`).
    pub max_consecutive_faults: u32,
    /// Optional per-batch wall-clock timeout measured strictly AFTER acquiring a semaphore permit.
    pub call_timeout: Option<Duration>,
}

impl Default for PluginAnalyzerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_inferences: DEFAULT_MAX_CONCURRENT_INFERENCES,
            max_consecutive_faults: DEFAULT_MAX_CONSECUTIVE_FAULTS,
            call_timeout: None,
        }
    }
}

impl PluginAnalyzerConfig {
    /// Extracts optional `max_concurrent_inferences` from a JSON plugin configuration payload
    /// and clamps it into `1..=2`.
    #[must_use]
    pub fn with_config_json(mut self, cfg_json: &[u8]) -> Self {
        if let Some(limit) = parse_max_concurrent_inferences_from_json(cfg_json) {
            self.max_concurrent_inferences = limit;
        }
        self
    }

    /// Returns the effective semaphore permit count clamped to `1..=2`.
    #[must_use]
    pub fn effective_max_concurrent_inferences(&self) -> usize {
        self.max_concurrent_inferences
            .clamp(MIN_CONCURRENT_INFERENCES, MAX_CONCURRENT_INFERENCES)
    }
}

/// Parses optional `max_concurrent_inferences` from a JSON config object, clamped to `1..=2`.
#[must_use]
pub fn parse_max_concurrent_inferences_from_json(cfg_json: &[u8]) -> Option<usize> {
    let val: serde_json::Value = serde_json::from_slice(cfg_json).ok()?;
    let raw = val.get("max_concurrent_inferences")?.as_u64()?;
    let as_usize = usize::try_from(raw).unwrap_or(MAX_CONCURRENT_INFERENCES);
    Some(as_usize.clamp(MIN_CONCURRENT_INFERENCES, MAX_CONCURRENT_INFERENCES))
}

/// Deterministic drop counters recorded while sanitizing raw analyzer plugin spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_field_names)]
pub struct AnalyzerSanitizationStats {
    /// Spans dropped because `chunk_id` was unknown, `start >= end`, or `end > chunk.len()`.
    pub dropped_out_of_bounds: u64,
    /// Spans dropped because `start` or `end` did not lie on a UTF-8 character boundary.
    pub dropped_invalid_utf8: u64,
    /// Spans dropped because `external_llr` was `NaN` or `±Inf`.
    pub dropped_non_finite_llr: u64,
    /// Spans dropped because `detector_key` was not in `manifest.analyzer.target_detectors`.
    pub dropped_untargeted_detector: u64,
}

#[derive(Debug, Default)]
#[allow(clippy::struct_field_names)]
struct AtomicSanitizationCounters {
    dropped_out_of_bounds: AtomicU64,
    dropped_invalid_utf8: AtomicU64,
    dropped_non_finite_llr: AtomicU64,
    dropped_untargeted_detector: AtomicU64,
}

impl AtomicSanitizationCounters {
    fn snapshot(&self) -> AnalyzerSanitizationStats {
        AnalyzerSanitizationStats {
            dropped_out_of_bounds: self.dropped_out_of_bounds.load(Ordering::Relaxed),
            dropped_invalid_utf8: self.dropped_invalid_utf8.load(Ordering::Relaxed),
            dropped_non_finite_llr: self.dropped_non_finite_llr.load(Ordering::Relaxed),
            dropped_untargeted_detector: self.dropped_untargeted_detector.load(Ordering::Relaxed),
        }
    }
}

// ---------------------------------------------------------------------------
// Pre-timeout counting semaphore
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct InferenceSemaphore {
    available: Mutex<usize>,
    notify: Condvar,
}

impl InferenceSemaphore {
    fn new(permits: usize) -> Self {
        Self {
            available: Mutex::new(permits.max(1)),
            notify: Condvar::new(),
        }
    }

    fn acquire(&self) -> InferencePermit<'_> {
        let mut guard = self
            .available
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *guard == 0 {
            guard = self
                .notify
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *guard -= 1;
        InferencePermit { sem: self }
    }
}

struct InferencePermit<'a> {
    sem: &'a InferenceSemaphore,
}

impl Drop for InferencePermit<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .sem
            .available
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard += 1;
        self.sem.notify.notify_one();
    }
}

// ---------------------------------------------------------------------------
// PluginAnalyzerAdapter
// ---------------------------------------------------------------------------

type LazyBackendLoader = Box<
    dyn FnOnce() -> Result<(Arc<dyn AnalyzerRuntimeBackend>, Option<DeferredVerifyStats>), PluginError>
        + Send,
>;

/// Host adapter bridging live analyzer runtimes (`NativeInProcess`, `OutOfProcessPool`,
/// `WasmSandbox`) with lazy `OnceLock` initialization, `> 4 MiB` companion preflight,
/// pre-timeout concurrency semaphore, record batching, span sanitization, and `PluginSupervisor`.
pub struct PluginAnalyzerAdapter {
    plugin_id: String,
    metadata: AnalyzerManifestMetadata,
    target_detectors: BTreeSet<String>,
    config: PluginAnalyzerConfig,
    fingerprint_meta: Option<AnalyzerFingerprintMeta>,
    semaphore: InferenceSemaphore,
    supervisor: Mutex<PluginSupervisor>,
    counters: AtomicSanitizationCounters,
    loader: Mutex<Option<LazyBackendLoader>>,
    runtime: OnceLock<Result<Arc<dyn AnalyzerRuntimeBackend>, String>>,
    verify_stats: OnceLock<DeferredVerifyStats>,
}

impl fmt::Debug for PluginAnalyzerAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginAnalyzerAdapter")
            .field("plugin_id", &self.plugin_id)
            .field("metadata", &self.metadata)
            .field("config", &self.config)
            .field("initialized", &self.is_initialized())
            .field("sanitization_stats", &self.sanitization_stats())
            .finish_non_exhaustive()
    }
}

impl PluginAnalyzerAdapter {
    /// Creates an eagerly-initialized [`PluginAnalyzerAdapter`] backed by an already-loaded runtime.
    #[must_use]
    pub fn from_backend(
        plugin_id: impl Into<String>,
        metadata: AnalyzerManifestMetadata,
        config: PluginAnalyzerConfig,
        governor: Arc<MemoryGovernor>,
        backend: Arc<dyn AnalyzerRuntimeBackend>,
    ) -> Self {
        let runtime = OnceLock::new();
        let _ = runtime.set(Ok(backend));
        Self::new_inner(
            plugin_id.into(),
            metadata,
            config,
            None,
            governor,
            None,
            runtime,
        )
    }

    /// Creates a lazily-initialized [`PluginAnalyzerAdapter`] using a custom `OnceLock` loader.
    ///
    /// Neither verification nor `init()` runs until the first [`Self::ensure_initialized`] or
    /// [`Self::analyze_text`] / [`Self::analyze_record`] call.
    #[must_use]
    pub fn from_lazy_loader<F>(
        plugin_id: impl Into<String>,
        metadata: AnalyzerManifestMetadata,
        config: PluginAnalyzerConfig,
        governor: Arc<MemoryGovernor>,
        loader: F,
    ) -> Self
    where
        F: FnOnce() -> Result<Arc<dyn AnalyzerRuntimeBackend>, PluginError> + Send + 'static,
    {
        let boxed: LazyBackendLoader = Box::new(move || loader().map(|b| (b, None)));
        Self::new_inner(
            plugin_id.into(),
            metadata,
            config,
            None,
            governor,
            Some(boxed),
            OnceLock::new(),
        )
    }

    /// Creates a lazily-initialized [`PluginAnalyzerAdapter`] from a
    /// [`LazyVerifiedInstalledModule`], deferring `> 4 MiB` companion `SHA-256` verification
    /// and `load + init()` until [`Self::ensure_initialized`] or the first analysis call.
    #[must_use]
    pub fn from_lazy_verified(
        lazy_module: LazyVerifiedInstalledModule,
        metadata: AnalyzerManifestMetadata,
        mode: AnalyzerLaunchMode,
        cfg_json: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        config: PluginAnalyzerConfig,
    ) -> Self {
        Self::from_lazy_verified_with_cache(
            lazy_module,
            metadata,
            mode,
            cfg_json,
            governor,
            config,
            None,
        )
    }

    /// Same as [`Self::from_lazy_verified`] with an explicit [`DeferredDigestCache`] (primarily for tests).
    #[must_use]
    pub fn from_lazy_verified_with_cache(
        lazy_module: LazyVerifiedInstalledModule,
        metadata: AnalyzerManifestMetadata,
        mode: AnalyzerLaunchMode,
        cfg_json: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        config: PluginAnalyzerConfig,
        cache: Option<Arc<DeferredDigestCache>>,
    ) -> Self {
        let plugin_id = lazy_module.module().id.clone();
        let fingerprint_meta = Some(compute_analyzer_fingerprint_meta(
            lazy_module.module(),
            &cfg_json,
        ));
        let mut effective_cfg = config.with_config_json(&cfg_json);
        if matches!(mode, AnalyzerLaunchMode::NativeOutOfProcess(_)) {
            effective_cfg.max_concurrent_inferences = MIN_CONCURRENT_INFERENCES;
        }
        let loader_gov = Arc::clone(&governor);
        let loader: LazyBackendLoader = Box::new(move || {
            if lazy_module.module().kind != PluginKind::Analyzer {
                return Err(PluginError::UnsupportedPluginKind(
                    lazy_module.module().kind,
                ));
            }
            let (verified, stats) = match &cache {
                Some(custom_cache) => lazy_module.verify_deferred_files_with_cache(custom_cache),
                None => lazy_module.verify_deferred_files(),
            }
            .map_err(|err| PluginError::PluginInitFailed {
                status: 1,
                message: err.to_string(),
            })?;
            let backend: Arc<dyn AnalyzerRuntimeBackend> = match mode {
                AnalyzerLaunchMode::NativeInProcess => {
                    let loaded = NativeInProcessRuntime::load_verified(
                        verified,
                        &cfg_json,
                        loader_gov,
                    )?;
                    Arc::new(loaded)
                }
                AnalyzerLaunchMode::NativeOutOfProcess(oop_cfg) => {
                    let pool = OutOfProcessPool::from_verified(
                        verified,
                        cfg_json,
                        loader_gov,
                        oop_cfg.for_kind(PluginKind::Analyzer),
                    )?;
                    pool.warmup()?;
                    Arc::new(pool)
                }
                AnalyzerLaunchMode::WasmSandbox(wasm_cfg) => {
                    let sandbox = WasmSandbox::from_verified(verified, loader_gov, wasm_cfg)?;
                    if !cfg_json.is_empty() {
                        let cfg_str =
                            String::from_utf8(cfg_json).map_err(|err| {
                                PluginError::PluginInitFailed {
                                    status: 1,
                                    message: format!("invalid UTF-8 analyzer config JSON: {err}"),
                                }
                            })?;
                        sandbox.set_config_json(cfg_str);
                    }
                    Arc::new(sandbox)
                }
            };
            Ok((backend, Some(stats)))
        });
        Self::new_inner(
            plugin_id,
            metadata,
            effective_cfg,
            fingerprint_meta,
            governor,
            Some(loader),
            OnceLock::new(),
        )
    }

    /// Attaches explicit [`AnalyzerFingerprintMeta`] (primarily for custom/mock adapters).
    #[must_use]
    pub fn with_fingerprint_meta(mut self, meta: AnalyzerFingerprintMeta) -> Self {
        self.fingerprint_meta = Some(meta);
        self
    }

    fn new_inner(
        plugin_id: String,
        metadata: AnalyzerManifestMetadata,
        config: PluginAnalyzerConfig,
        fingerprint_meta: Option<AnalyzerFingerprintMeta>,
        governor: Arc<MemoryGovernor>,
        loader: Option<LazyBackendLoader>,
        runtime: OnceLock<Result<Arc<dyn AnalyzerRuntimeBackend>, String>>,
    ) -> Self {
        let target_detectors: BTreeSet<String> =
            metadata.target_detectors.iter().cloned().collect();
        let permits = config.effective_max_concurrent_inferences();
        let supervisor = PluginSupervisor::new(
            plugin_id.clone(),
            PluginKind::Analyzer,
            governor,
            config.max_consecutive_faults,
        );
        Self {
            plugin_id,
            metadata,
            target_detectors,
            config,
            fingerprint_meta,
            semaphore: InferenceSemaphore::new(permits),
            supervisor: Mutex::new(supervisor),
            counters: AtomicSanitizationCounters::default(),
            loader: Mutex::new(loader),
            runtime,
            verify_stats: OnceLock::new(),
        }
    }

    /// Returns the plugin identifier.
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Returns the `[analyzer]` manifest metadata.
    #[must_use]
    pub const fn metadata(&self) -> &AnalyzerManifestMetadata {
        &self.metadata
    }

    /// Returns the effective semaphore concurrency limit (`1..=2`).
    #[must_use]
    pub fn max_concurrent_inferences(&self) -> usize {
        self.config.effective_max_concurrent_inferences()
    }

    /// Returns `true` if `OnceLock` initialization has already run.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.runtime.get().is_some()
    }

    /// Returns the `> 4 MiB` deferred verification stats if lazy verification has completed.
    #[must_use]
    pub fn deferred_verify_stats(&self) -> Option<DeferredVerifyStats> {
        self.verify_stats.get().copied()
    }

    /// Returns the current [`PluginState`] from the adapter's [`PluginSupervisor`] and underlying backend.
    #[must_use]
    pub fn supervisor_state(&self) -> PluginState {
        let local = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state();
        if local == PluginState::DisabledFaulted {
            return PluginState::DisabledFaulted;
        }
        if let Some(Ok(backend)) = self.runtime.get()
            && backend.is_disabled_faulted()
        {
            return PluginState::DisabledFaulted;
        }
        local
    }

    /// Returns a [`PluginFaultSummary`] snapshot from the adapter's [`PluginSupervisor`] and underlying backend.
    #[must_use]
    pub fn fault_summary(&self) -> PluginFaultSummary {
        let backend = self.runtime.get().and_then(|r| r.as_ref().ok());
        self.build_fault_summary(backend)
    }

    fn build_fault_summary(
        &self,
        backend: Option<&Arc<dyn AnalyzerRuntimeBackend>>,
    ) -> PluginFaultSummary {
        let mut local = {
            let sup = self
                .supervisor
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            sup.fault_summary()
        };
        if local.disabled_faulted {
            return local;
        }
        if let Some(backend) = backend
            && backend.is_disabled_faulted()
        {
            if let Some(mut runtime_summary) = backend.runtime_fault_summary() {
                runtime_summary.disabled_faulted = true;
                return runtime_summary;
            }
            local.disabled_faulted = true;
        }
        local
    }

    /// Returns deterministic sanitization drop counters accumulated across all calls.
    #[must_use]
    pub fn sanitization_stats(&self) -> AnalyzerSanitizationStats {
        self.counters.snapshot()
    }

    /// Runs `> 4 MiB` companion preflight verification and `load + init()` strictly once.
    pub fn ensure_initialized(&self) -> Result<(), String> {
        self.get_or_init_backend().map(|_| ())
    }

    fn get_or_init_backend(&self) -> Result<&Arc<dyn AnalyzerRuntimeBackend>, String> {
        let res = self.runtime.get_or_init(|| {
            let loader = self
                .loader
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let Some(loader) = loader else {
                return Err(format!(
                    "analyzer '{}' has no initialization loader configured",
                    self.plugin_id
                ));
            };
            match loader() {
                Ok((backend, stats)) => {
                    if let Some(s) = stats {
                        let _ = self.verify_stats.set(s);
                    }
                    Ok(backend)
                }
                Err(err) => Err(err.to_string()),
            }
        });
        res.as_ref().map_err(Clone::clone)
    }

    /// Analyzes a single UTF-8 text buffer, chunking by `max_chunk_bytes` and `max_batch_chunks`.
    #[must_use]
    pub fn analyze_text(&self, text: &str) -> AnalyzerOutput {
        if text.is_empty() {
            return AnalyzerOutput::default();
        }
        let max_chunk_bytes = usize::try_from(self.metadata.max_chunk_bytes).unwrap_or(usize::MAX);
        let pieces = split_utf8_chunks(text, max_chunk_bytes);
        let mut prepared = Vec::with_capacity(pieces.len());
        for (idx, (byte_offset, slice)) in pieces.into_iter().enumerate() {
            prepared.push(PreparedChunk {
                chunk_id: u64::try_from(idx + 1).unwrap_or(u64::MAX),
                field_index: None,
                field_name: None,
                byte_offset,
                slice,
            });
        }
        self.execute_prepared_chunks(&prepared)
    }

    /// Analyzes named record fields, passing `field_name` when `supports_field_names == true`
    /// and batching across `max_batch_chunks` / `max_chunk_bytes`.
    #[must_use]
    pub fn analyze_record(&self, fields: &[RecordField<'_>]) -> AnalyzerOutput {
        if fields.is_empty() {
            return AnalyzerOutput::default();
        }
        let max_chunk_bytes = usize::try_from(self.metadata.max_chunk_bytes).unwrap_or(usize::MAX);
        let mut prepared = Vec::new();
        let mut next_chunk_id: u64 = 1;
        for (idx, field) in fields.iter().enumerate() {
            if field.value.is_empty() {
                continue;
            }
            let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            let field_name = self.metadata.supports_field_names.then_some(field.name);
            for (byte_offset, slice) in split_utf8_chunks(field.value, max_chunk_bytes) {
                prepared.push(PreparedChunk {
                    chunk_id: next_chunk_id,
                    field_index: Some(field_idx),
                    field_name,
                    byte_offset,
                    slice,
                });
                next_chunk_id = next_chunk_id.saturating_add(1);
            }
        }
        if prepared.is_empty() {
            return AnalyzerOutput::default();
        }
        self.execute_prepared_chunks(&prepared)
    }

    fn check_disabled_fault(
        &self,
        backend: &Arc<dyn AnalyzerRuntimeBackend>,
    ) -> Option<PluginFaultSummary> {
        let summary = self.build_fault_summary(Some(backend));
        summary.disabled_faulted.then_some(summary)
    }

    fn execute_prepared_chunks(&self, prepared: &[PreparedChunk<'_>]) -> AnalyzerOutput {
        // Fast-path bypass when already DisabledFaulted.
        {
            let sup = self
                .supervisor
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if sup.state() == PluginState::DisabledFaulted {
                return AnalyzerOutput {
                    signals: Vec::new(),
                    fault: Some(sup.fault_summary()),
                };
            }
        }

        let backend = match self.get_or_init_backend() {
            Ok(b) => b,
            Err(err_msg) => {
                let mut sup = self
                    .supervisor
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                sup.record_fault(err_msg);
                return AnalyzerOutput {
                    signals: Vec::new(),
                    fault: Some(sup.fault_summary()),
                };
            }
        };

        let max_batch_chunks =
            usize::try_from(self.metadata.max_batch_chunks.max(1)).unwrap_or(1);
        let mut all_signals = Vec::new();
        let mut latest_fault: Option<PluginFaultSummary> = None;

        for batch in prepared.chunks(max_batch_chunks) {
            // Check adapter and backend supervisors before each batch.
            if let Some(fault) = self.check_disabled_fault(backend) {
                latest_fault = Some(fault);
                break;
            }

            let runtime_inputs: Vec<RuntimeChunkInput> = batch
                .iter()
                .map(|c| RuntimeChunkInput {
                    chunk_id: c.chunk_id,
                    data: c.slice.as_bytes().to_vec(),
                    field_name: c.field_name.map(str::to_owned),
                })
                .collect();

            // Acquire concurrency semaphore strictly BEFORE starting timeout / supervisor accounting.
            let permit = self.semaphore.acquire();

            // Re-check adapter and backend supervisors after acquiring the permit so a queued
            // thread does not invoke a plugin that tripped into DisabledFaulted while waiting.
            if let Some(fault) = self.check_disabled_fault(backend) {
                latest_fault = Some(fault);
                drop(permit);
                break;
            }

            let started = Instant::now();
            let call_res = backend.analyze_batch(&runtime_inputs, None);
            let elapsed = started.elapsed();

            match call_res {
                Ok(raw_findings) => {
                    if let Some(timeout) = self.config.call_timeout
                        && elapsed > timeout
                    {
                        {
                            let mut sup = self
                                .supervisor
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            sup.record_fault(format!(
                                "analyzer '{}' batch exceeded timeout ({elapsed:?} > {timeout:?})",
                                self.plugin_id
                            ));
                            latest_fault = Some(sup.fault_summary());
                        }
                        drop(permit);
                        continue;
                    }
                    {
                        let mut sup = self
                            .supervisor
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        sup.record_success();
                    }
                    drop(permit);
                    self.sanitize_batch_findings(batch, raw_findings, &mut all_signals);
                }
                Err(err) => {
                    {
                        let mut sup = self
                            .supervisor
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        sup.record_fault(err.to_string());
                        latest_fault = Some(sup.fault_summary());
                    }
                    drop(permit);
                }
            }
        }

        AnalyzerOutput {
            signals: all_signals,
            fault: latest_fault,
        }
    }

    fn sanitize_batch_findings(
        &self,
        batch: &[PreparedChunk<'_>],
        raw_findings: Vec<RuntimeSpanFinding>,
        out: &mut Vec<ExternalSpanSignal>,
    ) {
        let by_id: HashMap<u64, &PreparedChunk<'_>> =
            batch.iter().map(|c| (c.chunk_id, c)).collect();

        for finding in raw_findings {
            if !self.target_detectors.contains(&finding.detector_key) {
                self.counters
                    .dropped_untargeted_detector
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let Some(chunk) = by_id.get(&finding.chunk_id) else {
                self.counters
                    .dropped_out_of_bounds
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };

            let start = finding.start as usize;
            let end = finding.end as usize;
            if start >= end || end > chunk.slice.len() {
                self.counters
                    .dropped_out_of_bounds
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            if !chunk.slice.is_char_boundary(start) || !chunk.slice.is_char_boundary(end) {
                self.counters
                    .dropped_invalid_utf8
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let external_llr = match finding.external_llr {
                Some(v) if v.is_finite() => v.clamp(MIN_EXTERNAL_LLR, MAX_EXTERNAL_LLR),
                Some(_) => {
                    self.counters
                        .dropped_non_finite_llr
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                None => 0.0,
            };

            let boost_only = (finding.signal_flags & ADS_SPAN_SIGNAL_BOOST_ONLY) != 0;

            out.push(ExternalSpanSignal {
                detector_key: finding.detector_key,
                start: chunk.byte_offset.saturating_add(start),
                end: chunk.byte_offset.saturating_add(end),
                field_index: chunk.field_index,
                confidence_bp: finding.confidence_bp.min(10_000),
                external_llr,
                boost_only,
            });
        }
    }
}

struct PreparedChunk<'a> {
    chunk_id: u64,
    field_index: Option<u32>,
    field_name: Option<&'a str>,
    byte_offset: usize,
    slice: &'a str,
}

/// Splits `text` into contiguous UTF-8 slices of at most `max_chunk_bytes` bytes, always aligning
/// on valid UTF-8 character boundaries.
fn split_utf8_chunks(text: &str, max_chunk_bytes: usize) -> Vec<(usize, &str)> {
    if text.is_empty() {
        return Vec::new();
    }
    let limit = max_chunk_bytes.max(4);
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < text.len() {
        let mut end = offset.saturating_add(limit).min(text.len());
        while end > offset && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == offset {
            // Unreachable when `limit >= 4`, but guards against infinite loops defensively.
            let ch_len = text[offset..].chars().next().map_or(1, char::len_utf8);
            end = offset.saturating_add(ch_len).min(text.len());
        }
        out.push((offset, &text[offset..end]));
        offset = end;
    }
    out
}

impl AnalyzerBackend for PluginAnalyzerAdapter {
    fn backend_id(&self) -> &str {
        self.plugin_id()
    }

    fn fingerprint_meta(&self) -> Option<AnalyzerFingerprintMeta> {
        self.fingerprint_meta.clone()
    }

    fn ensure_initialized(&self) -> Result<(), String> {
        Self::ensure_initialized(self)
    }

    fn analyze_text(&self, text: &str) -> AnalyzerOutput {
        Self::analyze_text(self, text)
    }

    fn analyze_record(&self, fields: &[RecordField<'_>]) -> AnalyzerOutput {
        Self::analyze_record(self, fields)
    }
}

/// Computes deterministic [`AnalyzerFingerprintMeta`] from verified `bundle-index.json` metadata
/// and effective JSON configuration without reading any `> 4 MiB` companion files from disk.
#[must_use]
pub fn compute_analyzer_fingerprint_meta(
    module: &RegistryModuleEntry,
    cfg_json: &[u8],
) -> AnalyzerFingerprintMeta {
    AnalyzerFingerprintMeta {
        plugin_id: module.id.clone(),
        version: module.version.to_string(),
        config_sha256: compute_canonical_config_sha256_hex(cfg_json),
        companion_digest_sha256: compute_companion_digest_sha256_hex(module),
    }
}

fn compute_canonical_config_sha256_hex(cfg_json: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ads.v1.analyzer_config\0");
    if cfg_json.is_empty() {
        let empty = serde_json::Value::Object(serde_json::Map::new());
        hash_canonical_json(&mut hasher, &empty);
    } else if let Ok(val) = serde_json::from_slice::<serde_json::Value>(cfg_json) {
        hash_canonical_json(&mut hasher, &val);
    } else {
        hasher.update(cfg_json);
    }
    hex::encode(hasher.finalize())
}

fn hash_canonical_json(hasher: &mut Sha256, val: &serde_json::Value) {
    match val {
        serde_json::Value::Null => hasher.update(b"null"),
        serde_json::Value::Bool(b) => {
            hasher.update(if *b { &b"true"[..] } else { &b"false"[..] });
        }
        serde_json::Value::Number(n) => hasher.update(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                hasher.update(encoded.as_bytes());
            } else {
                hasher.update(s.as_bytes());
            }
        }
        serde_json::Value::Array(items) => {
            hasher.update(b"[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                hash_canonical_json(hasher, item);
            }
            hasher.update(b"]");
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            hasher.update(b"{");
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    hasher.update(b",");
                }
                if let Ok(encoded) = serde_json::to_string(key) {
                    hasher.update(encoded.as_bytes());
                } else {
                    hasher.update(key.as_bytes());
                }
                hasher.update(b":");
                if let Some(child) = map.get(key) {
                    hash_canonical_json(hasher, child);
                }
            }
            hasher.update(b"}");
        }
    }
}

fn compute_companion_digest_sha256_hex(module: &RegistryModuleEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ads.v1.analyzer_companion_digest\0");
    hash_len_str(&mut hasher, &module.filename);
    hash_len_str(&mut hasher, &module.sha256_hex.to_ascii_lowercase());
    hasher.update(module.size_bytes.to_le_bytes());

    let mut companions: Vec<(&str, String, u64)> = module
        .companions
        .iter()
        .map(|c| {
            (
                c.effective_install_relpath(),
                c.sha256_hex.to_ascii_lowercase(),
                c.size_bytes,
            )
        })
        .collect();
    companions.sort();
    hasher.update(u64::try_from(companions.len()).unwrap_or(u64::MAX).to_le_bytes());
    for (relpath, sha256_lower, size_bytes) in companions {
        hash_len_str(&mut hasher, relpath);
        hash_len_str(&mut hasher, &sha256_lower);
        hasher.update(size_bytes.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

fn hash_len_str(hasher: &mut Sha256, s: &str) {
    hasher.update(u64::try_from(s.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(s.as_bytes());
}

//! `LazyExtractorBackend`: lazily verified and initialized extractor backend with
//! pure-Rust host-side `probe()` (zero IPC, zero `> 4 MiB` companion hashing at startup)
//! and shared `PluginSupervisor` fault tracking.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use ads_extract::{has_raster_magic, has_safe_pdf_header_with_hints};
use ads_mem::MemoryGovernor;
use ads_plugin::{
    ExtractorManifestMetadata, PluginError, PluginKind, PluginState, PluginSupervisor,
};
use ads_types::{LocatorSegment, PluginFaultSummary};

use crate::native_in_process::NativeInProcessRuntime;
use crate::oop::{OutOfProcessPool, OutOfProcessPoolConfig};
use crate::types::{
    RuntimeChildStream, RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorCapabilities,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeProbeInfo,
    RuntimeProbeMatch, RuntimeResolvedLocatorText,
};
use crate::verify::{DeferredDigestCache, DeferredVerifyStats, LazyVerifiedInstalledModule};
use crate::wasm_sandbox::{WasmSandbox, WasmSandboxConfig};

use super::{ExtractorRuntimeBackend, PluginExtractorBackend, extract_ext_from_name};

/// Runtime execution mode used by [`LazyExtractorBackend`].
#[derive(Debug, Clone)]
pub enum ExtractorLaunchMode {
    /// Load native `cdylib` in-process via `libloading`.
    NativeInProcess,
    /// Spawn an isolated `OutOfProcessPool` with the given configuration.
    NativeOutOfProcess(OutOfProcessPoolConfig),
    /// Instantiate a `WasmSandbox` (`ads:plugin@1.2.0`).
    WasmSandbox(WasmSandboxConfig),
}

/// Lazily initialized [`ExtractorRuntimeBackend`] backed by a [`LazyVerifiedInstalledModule`].
///
/// - Construction performs **zero** `> 4 MiB` companion hashing and spawns **zero**
///   `ads-plugin-host` worker processes.
/// - `extractor_capabilities()` returns capabilities built directly from `manifest.toml`.
/// - `probe()` ALWAYS executes in pure Rust on the host (`uses_host_side_probe() == true`),
///   never triggering initialization or IPC (even after initialization or in `DisabledFaulted`).
/// - Shares a single `Arc<Mutex<PluginSupervisor>>` with its underlying `OutOfProcessPool` /
///   `WasmSandbox` (no split-brain) and uses a lock-free `OnceLock` for steady-state reads.
pub struct LazyExtractorBackend {
    plugin_id: String,
    lazy_module: LazyVerifiedInstalledModule,
    metadata: ExtractorManifestMetadata,
    capabilities: RuntimeExtractorCapabilities,
    mode: ExtractorLaunchMode,
    cfg_json_str: String,
    cfg_json_bytes: Vec<u8>,
    governor: Arc<MemoryGovernor>,
    supervisor: Arc<Mutex<PluginSupervisor>>,
    digest_cache: Option<Arc<DeferredDigestCache>>,
    inner: OnceLock<Arc<PluginExtractorBackend>>,
    init_lock: Mutex<()>,
    verify_stats: OnceLock<DeferredVerifyStats>,
    verify_attempts: AtomicU64,
}

impl fmt::Debug for LazyExtractorBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyExtractorBackend")
            .field("plugin_id", &self.plugin_id)
            .field("capabilities", &self.capabilities)
            .field("mode", &self.mode)
            .field("initialized", &self.is_initialized())
            .field("verify_attempts", &self.verify_attempts())
            .finish_non_exhaustive()
    }
}

impl LazyExtractorBackend {
    /// Creates a new [`LazyExtractorBackend`] without verifying deferred `> 4 MiB` files or
    /// spawning any worker process.
    #[must_use]
    pub fn new(
        lazy_module: LazyVerifiedInstalledModule,
        metadata: ExtractorManifestMetadata,
        mode: ExtractorLaunchMode,
        cfg_json_str: String,
        cfg_json_bytes: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        supervisor: Arc<Mutex<PluginSupervisor>>,
    ) -> Self {
        let plugin_id = lazy_module.module().id.clone();
        let capabilities = capabilities_from_metadata(&metadata);
        Self {
            plugin_id,
            lazy_module,
            metadata,
            capabilities,
            mode,
            cfg_json_str,
            cfg_json_bytes,
            governor,
            supervisor,
            digest_cache: None,
            inner: OnceLock::new(),
            init_lock: Mutex::new(()),
            verify_stats: OnceLock::new(),
            verify_attempts: AtomicU64::new(0),
        }
    }

    /// Attaches an explicit [`DeferredDigestCache`] (primarily for isolated tests).
    #[must_use]
    pub fn with_digest_cache(mut self, cache: Arc<DeferredDigestCache>) -> Self {
        self.digest_cache = Some(cache);
        self
    }

    /// Returns the plugin identifier.
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Returns the `[extractor]` manifest metadata.
    #[must_use]
    pub const fn metadata(&self) -> &ExtractorManifestMetadata {
        &self.metadata
    }

    /// Returns the prebuilt [`RuntimeExtractorCapabilities`] derived from `manifest.toml`.
    #[must_use]
    pub const fn capabilities(&self) -> &RuntimeExtractorCapabilities {
        &self.capabilities
    }

    /// Returns the shared [`PluginSupervisor`] handle.
    #[must_use]
    pub const fn supervisor(&self) -> &Arc<Mutex<PluginSupervisor>> {
        &self.supervisor
    }

    /// Returns `true` if the underlying [`PluginExtractorBackend`] has been initialized.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.inner.get().is_some()
    }

    /// Returns the deferred verification statistics from successful initialization, if any.
    #[must_use]
    pub fn verify_stats(&self) -> Option<DeferredVerifyStats> {
        self.verify_stats.get().copied()
    }

    /// Returns the number of times `verify_deferred_files_with_cache` was invoked.
    #[must_use]
    pub fn verify_attempts(&self) -> u64 {
        self.verify_attempts.load(Ordering::Relaxed)
    }

    /// Lazily verifies deferred `> 4 MiB` companions and initializes the runtime backend once.
    ///
    /// Checks [`PluginState::DisabledFaulted`] **before** returning any cached backend so
    /// direct callers (such as `PluginLocatorDelegate`) never invoke a faulted plugin, and
    /// never re-hashes large companions once tripped.
    pub fn ensure_initialized(&self) -> Result<Arc<PluginExtractorBackend>, PluginError> {
        if self.is_disabled_faulted() {
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!(
                    "plugin '{}' is DisabledFaulted and bypassed",
                    self.plugin_id
                ),
            });
        }
        if let Some(existing) = self.inner.get() {
            return Ok(Arc::clone(existing));
        }

        let _init_guard = self
            .init_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if self.is_disabled_faulted() {
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!(
                    "plugin '{}' is DisabledFaulted and bypassed",
                    self.plugin_id
                ),
            });
        }
        if let Some(existing) = self.inner.get() {
            return Ok(Arc::clone(existing));
        }

        if self.lazy_module.module().kind != PluginKind::Extractor {
            let err = PluginError::UnsupportedPluginKind(self.lazy_module.module().kind);
            self.record_supervisor_fault(&err);
            return Err(err);
        }

        self.verify_attempts.fetch_add(1, Ordering::Relaxed);
        let verify_res = match &self.digest_cache {
            Some(cache) => self.lazy_module.verify_deferred_files_with_cache(cache),
            None => self.lazy_module.verify_deferred_files(),
        };
        let (verified, stats) = match verify_res {
            Ok(ok) => ok,
            Err(bundle_err) => {
                let err = PluginError::Bundle(bundle_err);
                self.record_supervisor_fault(&err);
                return Err(err);
            }
        };

        let load_res = match &self.mode {
            ExtractorLaunchMode::NativeInProcess => NativeInProcessRuntime::load_verified(
                verified,
                &self.cfg_json_bytes,
                Arc::clone(&self.governor),
            )
            .map(|loaded| PluginExtractorBackend::NativeInProcess(Arc::new(loaded))),
            ExtractorLaunchMode::NativeOutOfProcess(oop_cfg) => {
                OutOfProcessPool::from_verified_with_supervisor(
                    verified,
                    self.cfg_json_bytes.clone(),
                    Arc::clone(&self.governor),
                    oop_cfg.clone(),
                    Arc::clone(&self.supervisor),
                )
                .map(|pool| PluginExtractorBackend::OutOfProcess(Arc::new(pool)))
            }
            ExtractorLaunchMode::WasmSandbox(wasm_cfg) => {
                WasmSandbox::from_verified_with_supervisor(
                    verified,
                    Arc::clone(&self.governor),
                    wasm_cfg.clone(),
                    Arc::clone(&self.supervisor),
                )
                .map(|sandbox| {
                    if !self.cfg_json_str.is_empty() {
                        sandbox.set_config_json(&self.cfg_json_str);
                    }
                    PluginExtractorBackend::Wasm(Arc::new(sandbox))
                })
            }
        };

        let backend = match load_res {
            Ok(b) => Arc::new(b),
            Err(err) => {
                self.record_supervisor_fault(&err);
                return Err(err);
            }
        };

        let _ = self.verify_stats.set(stats);
        let _ = self.inner.set(Arc::clone(&backend));
        Ok(backend)
    }

    fn record_supervisor_fault(&self, err: &PluginError) {
        let mut sup = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sup.state() == PluginState::DisabledFaulted {
            return;
        }
        match err {
            PluginError::Ipc(fault) => sup.record_ipc_fault(fault),
            other => sup.record_fault(other.to_string()),
        }
    }

    fn record_in_process_success(&self, inner: &PluginExtractorBackend) {
        if matches!(inner, PluginExtractorBackend::NativeInProcess(_)) {
            self.supervisor
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .record_success();
        }
    }

    fn default_tier_rank(&self) -> u8 {
        match &self.mode {
            ExtractorLaunchMode::WasmSandbox(_) => 140,
            ExtractorLaunchMode::NativeInProcess | ExtractorLaunchMode::NativeOutOfProcess(_) => {
                150
            }
        }
    }

    fn matches_metadata_hint(&self, info: &RuntimeProbeInfo) -> bool {
        let effective_ext = info
            .extension
            .as_deref()
            .or_else(|| info.file_name.as_deref().and_then(extract_ext_from_name));
        if let Some(ext) = effective_ext
            && (self
                .metadata
                .extensions
                .iter()
                .any(|e| e.eq_ignore_ascii_case(ext))
                || self.capabilities.format_name.eq_ignore_ascii_case(ext)
                || self
                    .capabilities
                    .supported_formats
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(ext)))
        {
            return true;
        }
        if let Some(mime) = info.mime_hint.as_deref()
            && self
                .metadata
                .mime_types
                .iter()
                .any(|m| m.eq_ignore_ascii_case(mime))
        {
            return true;
        }
        false
    }
}

impl ExtractorRuntimeBackend for LazyExtractorBackend {
    fn is_disabled_faulted(&self) -> bool {
        if self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state()
            == PluginState::DisabledFaulted
        {
            return true;
        }
        self.inner.get().is_some_and(|b| b.is_disabled_faulted())
    }

    fn runtime_fault_summary(&self) -> Option<PluginFaultSummary> {
        let sup_summary = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fault_summary();
        if sup_summary.disabled_faulted {
            return Some(sup_summary);
        }
        if let Some(inner) = self.inner.get()
            && let Some(summary) = inner.runtime_fault_summary()
        {
            return Some(summary);
        }
        None
    }

    fn record_application_fault(&self, reason: &str) {
        // `WasmSandbox` already classifies and records all WASM faults onto the shared
        // `self.supervisor`; avoid double-counting when backed by WASM.
        if matches!(
            self.inner.get().map(Arc::as_ref),
            Some(PluginExtractorBackend::Wasm(_))
        ) {
            return;
        }
        let mut sup = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sup.state() == PluginState::DisabledFaulted {
            return;
        }
        sup.record_fault(reason.to_owned());
    }

    fn uses_host_side_probe(&self) -> bool {
        true
    }

    fn extractor_capabilities(
        &self,
        _cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        Ok(Some(self.capabilities.clone()))
    }

    fn probe(
        &self,
        info: &RuntimeProbeInfo,
        _cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        let tier = self.default_tier_rank();
        let priority = self.metadata.priority.unwrap_or(100);

        if self.capabilities.supports_ocr {
            let effective_ext = info
                .extension
                .as_deref()
                .or_else(|| info.file_name.as_deref().and_then(extract_ext_from_name));
            if matches_strict_ocr_magic(&info.head, effective_ext, info.mime_hint.as_deref()) {
                return Ok(RuntimeExtractorTierScore {
                    supported: true,
                    probe_match: RuntimeProbeMatch::Magic,
                    confidence: 100,
                    tier,
                    priority,
                });
            }
            return Ok(RuntimeExtractorTierScore {
                supported: false,
                probe_match: RuntimeProbeMatch::None,
                confidence: 0,
                tier,
                priority,
            });
        }

        if self.matches_metadata_hint(info) {
            return Ok(RuntimeExtractorTierScore {
                supported: true,
                probe_match: RuntimeProbeMatch::ExtensionOnly,
                confidence: 50,
                tier,
                priority,
            });
        }

        Ok(RuntimeExtractorTierScore {
            supported: false,
            probe_match: RuntimeProbeMatch::None,
            confidence: 0,
            tier,
            priority,
        })
    }

    fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        let inner = self.ensure_initialized()?;
        let res = inner.extract_stream(source, ctx, sink, cancel);
        if res.is_ok() {
            self.record_in_process_success(&inner);
        }
        res
    }

    fn extract_stream_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        let inner = self.ensure_initialized()?;
        let res = inner.extract_stream_with_cancel_fn(source, ctx, sink, cancel);
        if res.is_ok() {
            self.record_in_process_success(&inner);
        }
        res
    }

    fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        let inner = self.ensure_initialized()?;
        let res = inner.resolve_locator_text(source, segments, cancel);
        if res.is_ok() {
            self.record_in_process_success(&inner);
        }
        res
    }

    fn resolve_locator_text_with_cancel_fn(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        let inner = self.ensure_initialized()?;
        let res = inner.resolve_locator_text_with_cancel_fn(source, segments, cancel);
        if res.is_ok() {
            self.record_in_process_success(&inner);
        }
        res
    }

    fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        let inner = self.ensure_initialized()?;
        let res = inner.resolve_archive_entry(source, entry_path, child_stream, cancel);
        if res.is_ok() {
            self.record_in_process_success(&inner);
        }
        res
    }

    fn resolve_archive_entry_with_cancel_fn<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<(), PluginError> {
        let inner = self.ensure_initialized()?;
        let res =
            inner.resolve_archive_entry_with_cancel_fn(source, entry_path, child_stream, cancel);
        if res.is_ok() {
            self.record_in_process_success(&inner);
        }
        res
    }
}

fn capabilities_from_metadata(meta: &ExtractorManifestMetadata) -> RuntimeExtractorCapabilities {
    RuntimeExtractorCapabilities {
        format_name: meta.format_name.clone(),
        supported_formats: meta.all_formats(),
        is_container: meta.is_container,
        supports_fast_scan: meta.supports_fast_scan,
        supports_structured_records: meta.supports_structured_records,
        supports_random_access_striping: meta.supports_random_access_striping,
        requires_random_access: meta.requires_random_access,
        supports_reveal_resolve: meta.supports_reveal_resolve,
        supports_ocr: meta.supports_ocr,
    }
}

fn matches_strict_ocr_magic(head: &[u8], extension: Option<&str>, mime_hint: Option<&str>) -> bool {
    has_raster_magic(head) || has_safe_pdf_header_with_hints(head, extension, mime_hint)
}

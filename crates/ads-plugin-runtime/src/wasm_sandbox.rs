//! Capability-restricted WASM Component Model (`ads:plugin@1.2.0`) sandbox backed by `wasmtime`,
//! enforcing `MemoryGovernor` leases via `ResourceLimiter` (`StoreLimits`), per-call
//! `epoch_deadline_callback` deadlines/cancellation driven by a single shared ticker thread,
//! and `PluginSupervisor` fault isolation.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ads_mem::{BufferLease, MemoryGovernor, PoolKind};
use ads_plugin::{
    ADS_ESCALATE_REASON_COMPLEX_LAYOUT, ADS_ESCALATE_REASON_CORRUPT_STRUCTURE,
    ADS_ESCALATE_REASON_ENCRYPTED, ADS_ESCALATE_REASON_FORMAT_SPECIFIC, ADS_ESCALATE_REASON_NONE,
    ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY, ADS_ESCALATE_REASON_UNMAPPABLE_FONT,
    ADS_ESCALATE_REASON_UNSUPPORTED_FILTER, ADS_ESCALATE_REASON_XFA_FORM,
    ADS_SKIP_REASON_BINARY_UNSUPPORTED, ADS_SKIP_REASON_ENCRYPTED,
    ADS_SKIP_REASON_ESCALATION_UNAVAILABLE, ADS_SKIP_REASON_NONE,
    ADS_SKIP_REASON_PRE_SCAN_FILTERED, ADS_SKIP_REASON_UNCHANGED_INCREMENTAL,
    DEFAULT_FRAME_DEADLINE_MS, DEFAULT_MAX_CONSECUTIVE_FAULTS, PluginError, PluginKind,
    PluginState, PluginSupervisor, PluginValidatorDispatcher, pool_for_kind,
};
use ads_types::{LocatorSegment, PluginFaultSummary};
use ads_validate::Verdict;
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, ResourceLimiter, Store, UpdateDeadline};

use crate::native_in_process::LoadedNativePlugin;
use crate::types::{
    CancelSignal, RuntimeAntiBombLimits, RuntimeChildStream, RuntimeChunkInput,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorCapabilities,
    RuntimeExtractorSink, RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeOffsetMap,
    RuntimeOffsetRun, RuntimeProbeInfo, RuntimeProbeMatch, RuntimeProgressInfo, RuntimeReadPlan,
    RuntimeRecordField, RuntimeResolvedLocatorText, RuntimeSpanFinding,
};
use crate::verify::VerifiedInstalledModule;

#[allow(clippy::all, clippy::pedantic, missing_debug_implementations)]
mod wit_extractor {
    wasmtime::component::bindgen!({
        path: "../../spec/wit-v1_2",
        world: "extractor-plugin",
    });
}

#[allow(clippy::all, clippy::pedantic, missing_debug_implementations)]
mod wit_validator {
    wasmtime::component::bindgen!({
        path: "../../spec/wit-v1_2",
        world: "validator-plugin",
    });
}

#[allow(clippy::all, clippy::pedantic, missing_debug_implementations)]
mod wit_analyzer {
    wasmtime::component::bindgen!({
        path: "../../spec/wit-v1_2",
        world: "analyzer-plugin",
    });
}

const DEFAULT_WASM_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_WASM_MAX_TABLE_ELEMENTS: usize = 10_000;
const DEFAULT_EPOCH_TICK_MS: u64 = 10;
const WASM_CHUNK_PULL_BYTES: u32 = 64 * 1024;
const WASM_PLUGIN_TIER: u8 = 140;

/// Configuration for [`WasmSandbox`].
#[derive(Debug, Clone)]
pub struct WasmSandboxConfig {
    /// Hard cumulative linear memory ceiling per store instance (default `64 MiB`).
    pub max_memory_bytes: usize,
    /// Hard table element ceiling per store instance (default `10_000`).
    pub max_table_elements: usize,
    /// Epoch ticker interval (default `10 ms`).
    pub epoch_tick_interval: Duration,
    /// Per-call execution deadline enforced via `epoch_deadline_callback` (default `5000 ms`).
    pub call_deadline: Duration,
    /// Consecutive fault threshold before [`PluginState::DisabledFaulted`] (default `3`).
    pub max_consecutive_faults: u32,
}

impl Default for WasmSandboxConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_WASM_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_WASM_MAX_TABLE_ELEMENTS,
            epoch_tick_interval: Duration::from_millis(DEFAULT_EPOCH_TICK_MS),
            call_deadline: Duration::from_millis(DEFAULT_FRAME_DEADLINE_MS),
            max_consecutive_faults: DEFAULT_MAX_CONSECUTIVE_FAULTS,
        }
    }
}

/// `wasmtime::ResourceLimiter` backed by `MemoryGovernor` (`pool_for_kind(kind)`), tracking
/// cumulative linear memory growth across all memories in a component store.
struct GovernorResourceLimiter {
    governor: Arc<MemoryGovernor>,
    pool: PoolKind,
    max_memory_bytes: usize,
    max_table_elements: usize,
    leases: Vec<BufferLease>,
    leased_bytes: usize,
}

impl GovernorResourceLimiter {
    fn new(
        governor: Arc<MemoryGovernor>,
        pool: PoolKind,
        max_memory_bytes: usize,
        max_table_elements: usize,
    ) -> Self {
        Self {
            governor,
            pool,
            max_memory_bytes,
            max_table_elements,
            leases: Vec::new(),
            leased_bytes: 0,
        }
    }
}

impl ResourceLimiter for GovernorResourceLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }
        let delta = desired.saturating_sub(current);
        let Some(new_total) = self.leased_bytes.checked_add(delta) else {
            return Ok(false);
        };
        if new_total > self.max_memory_bytes {
            return Ok(false);
        }
        if delta > 0 {
            let Ok(lease) = self.governor.try_acquire_lease(self.pool, delta as u64) else {
                return Ok(false);
            };
            self.leases.push(lease);
            self.leased_bytes = new_total;
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_table_elements {
            return Ok(false);
        }
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Per-store deadline and cancellation state checked inside `epoch_deadline_callback`.
struct CallBudget {
    deadline: Instant,
    local_cancel: Option<Arc<AtomicBool>>,
}

impl CallBudget {
    fn new(call_deadline: Duration, local_cancel: Option<Arc<AtomicBool>>) -> Self {
        Self {
            deadline: Instant::now() + call_deadline,
            local_cancel,
        }
    }

    fn reset(&mut self, call_deadline: Duration) {
        self.deadline = Instant::now() + call_deadline;
    }

    fn is_expired_or_cancelled(&self) -> bool {
        self.local_cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
            || Instant::now() >= self.deadline
    }
}

/// Internal classification of WASM invocation errors so only plugin-attributed
/// faults penalize [`PluginSupervisor`], while host sink/child-stream errors and
/// normal `Ok(None)` archive-entry misses leave the plugin healthy.
enum WasmCallError {
    Fault(PluginError),
    NonFault(PluginError),
}

/// Unified channel message carrying both `host-source` pull requests and `sink`/archive events
/// so the caller thread handles every event with zero sleep latency.
enum BridgeMsg {
    SourceTotalLen {
        reply: mpsc::SyncSender<Option<u64>>,
    },
    SourceIsRandomAccess {
        reply: mpsc::SyncSender<bool>,
    },
    SourceRead {
        max_bytes: u32,
        reply: mpsc::SyncSender<Result<Option<Vec<u8>>, String>>,
    },
    SourceReadAt {
        offset: u64,
        max_bytes: u32,
        reply: mpsc::SyncSender<Result<Option<Vec<u8>>, String>>,
    },
    ExtractorEvent {
        event: wit_extractor::ads::plugin::types::ExtractorEvent,
        ack: mpsc::SyncSender<Result<(), WasmCallError>>,
    },
    Escalate {
        reason_code: u32,
        detail: String,
    },
    Skipped {
        reason_code: u32,
    },
    ArchiveChunk {
        data: Vec<u8>,
        ack: mpsc::SyncSender<Result<(), WasmCallError>>,
    },
}

struct ExtractorStoreState {
    limiter: GovernorResourceLimiter,
    budget: CallBudget,
    bridge_tx: Option<mpsc::SyncSender<BridgeMsg>>,
}

impl wit_extractor::ads::plugin::host_source::Host for ExtractorStoreState {
    fn read(
        &mut self,
        _source_id: u64,
        max_bytes: u32,
    ) -> Result<Option<Vec<u8>>, wit_extractor::ads::plugin::types::PluginError> {
        let Some(tx) = &self.bridge_tx else {
            return Err(wit_extractor::ads::plugin::types::PluginError {
                code: 1,
                message: String::from("no active host-source"),
            });
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(BridgeMsg::SourceRead {
            max_bytes,
            reply: reply_tx,
        })
        .map_err(|_| wit_extractor::ads::plugin::types::PluginError {
            code: 1,
            message: String::from("host-source bridge closed"),
        })?;
        reply_rx
            .recv()
            .map_err(|_| wit_extractor::ads::plugin::types::PluginError {
                code: 1,
                message: String::from("host-source bridge dropped"),
            })?
            .map_err(|message| wit_extractor::ads::plugin::types::PluginError { code: 12, message })
    }

    fn read_at(
        &mut self,
        _source_id: u64,
        offset: u64,
        max_bytes: u32,
    ) -> Result<Option<Vec<u8>>, wit_extractor::ads::plugin::types::PluginError> {
        let Some(tx) = &self.bridge_tx else {
            return Err(wit_extractor::ads::plugin::types::PluginError {
                code: 1,
                message: String::from("no active host-source"),
            });
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(BridgeMsg::SourceReadAt {
            offset,
            max_bytes,
            reply: reply_tx,
        })
        .map_err(|_| wit_extractor::ads::plugin::types::PluginError {
            code: 1,
            message: String::from("host-source bridge closed"),
        })?;
        reply_rx
            .recv()
            .map_err(|_| wit_extractor::ads::plugin::types::PluginError {
                code: 1,
                message: String::from("host-source bridge dropped"),
            })?
            .map_err(|message| wit_extractor::ads::plugin::types::PluginError { code: 12, message })
    }

    fn total_len(&mut self, _source_id: u64) -> Option<u64> {
        let tx = self.bridge_tx.as_ref()?;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(BridgeMsg::SourceTotalLen { reply: reply_tx })
            .ok()?;
        reply_rx.recv().ok().flatten()
    }

    fn is_random_access(&mut self, _source_id: u64) -> bool {
        let Some(tx) = self.bridge_tx.as_ref() else {
            return false;
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if tx
            .send(BridgeMsg::SourceIsRandomAccess { reply: reply_tx })
            .is_err()
        {
            return false;
        }
        reply_rx.recv().unwrap_or(false)
    }
}

struct SimpleStoreState {
    limiter: GovernorResourceLimiter,
    budget: CallBudget,
}

/// Shared background epoch ticker owned by a [`WasmSandbox`], stopped cleanly on [`Drop`] via
/// `Condvar` (zero sleep delay on shutdown and zero per-call ticker contention).
struct EpochTicker {
    stop_pair: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine, interval: Duration) -> Result<Self, PluginError> {
        let stop_pair = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_pair = Arc::clone(&stop_pair);
        let tick_interval = interval.max(Duration::from_millis(1));
        let handle = thread::Builder::new()
            .name(String::from("ads-wasm-epoch"))
            .spawn(move || {
                let (lock, cvar) = &*worker_pair;
                let mut stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*stopped {
                    let (next, _) = cvar
                        .wait_timeout(stopped, tick_interval)
                        .unwrap_or_else(PoisonError::into_inner);
                    stopped = next;
                    if !*stopped {
                        engine.increment_epoch();
                    }
                }
            })
            .map_err(PluginError::Io)?;
        Ok(Self {
            stop_pair,
            handle: Some(handle),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.stop_pair;
        {
            let mut stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Compiled `wasmtime` Component Model (`ads:plugin@1.2.0`) sandbox for a single plugin module.
pub struct WasmSandbox {
    plugin_id: String,
    kind: PluginKind,
    pool_kind: PoolKind,
    engine: Engine,
    component: Component,
    governor: Arc<MemoryGovernor>,
    config: WasmSandboxConfig,
    cfg_json: Mutex<Option<String>>,
    supervisor: Arc<Mutex<PluginSupervisor>>,
    _ticker: EpochTicker,
}

impl fmt::Debug for WasmSandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmSandbox")
            .field("plugin_id", &self.plugin_id)
            .field("kind", &self.kind)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WasmSandbox {
    /// Compiles a verified installed WASM component into a [`WasmSandbox`].
    pub fn from_verified(
        verified: &VerifiedInstalledModule,
        governor: Arc<MemoryGovernor>,
        config: WasmSandboxConfig,
    ) -> Result<Self, PluginError> {
        let bytes = std::fs::read(&verified.artifact_path)?;
        Self::from_bytes(
            verified.module.id.clone(),
            verified.module.kind,
            &bytes,
            governor,
            config,
        )
    }

    /// Compiles a verified installed WASM component into a [`WasmSandbox`] sharing an
    /// external [`PluginSupervisor`] (eliminating supervisor split-brain).
    pub fn from_verified_with_supervisor(
        verified: &VerifiedInstalledModule,
        governor: Arc<MemoryGovernor>,
        config: WasmSandboxConfig,
        supervisor: Arc<Mutex<PluginSupervisor>>,
    ) -> Result<Self, PluginError> {
        let bytes = std::fs::read(&verified.artifact_path)?;
        Self::from_bytes_with_supervisor(
            verified.module.id.clone(),
            verified.module.kind,
            &bytes,
            governor,
            config,
            supervisor,
        )
    }

    /// Compiles raw WASM component bytes (`ads:plugin@1.2.0`) into a [`WasmSandbox`].
    pub fn from_bytes(
        plugin_id: impl Into<String>,
        kind: PluginKind,
        wasm_bytes: &[u8],
        governor: Arc<MemoryGovernor>,
        config: WasmSandboxConfig,
    ) -> Result<Self, PluginError> {
        let plugin_id_str = plugin_id.into();
        let supervisor = Arc::new(Mutex::new(PluginSupervisor::new(
            plugin_id_str.clone(),
            kind,
            Arc::clone(&governor),
            config.max_consecutive_faults,
        )));
        Self::from_bytes_with_supervisor(
            plugin_id_str,
            kind,
            wasm_bytes,
            governor,
            config,
            supervisor,
        )
    }

    /// Compiles raw WASM component bytes (`ads:plugin@1.2.0`) into a [`WasmSandbox`]
    /// sharing an external [`PluginSupervisor`].
    pub fn from_bytes_with_supervisor(
        plugin_id: impl Into<String>,
        kind: PluginKind,
        wasm_bytes: &[u8],
        governor: Arc<MemoryGovernor>,
        config: WasmSandboxConfig,
        supervisor: Arc<Mutex<PluginSupervisor>>,
    ) -> Result<Self, PluginError> {
        let mut wt_cfg = Config::new();
        wt_cfg.wasm_component_model(true);
        wt_cfg.epoch_interruption(true);
        let engine = Engine::new(&wt_cfg).map_err(|err| PluginError::PluginInitFailed {
            status: 1,
            message: format!("wasmtime Engine init failed: {err}"),
        })?;
        let component = Component::from_binary(&engine, wasm_bytes).map_err(|err| {
            PluginError::PluginInitFailed {
                status: 1,
                message: format!("failed to compile WASM component: {err}"),
            }
        })?;
        let ticker = EpochTicker::start(engine.clone(), config.epoch_tick_interval)?;
        let plugin_id_str = plugin_id.into();
        Ok(Self {
            plugin_id: plugin_id_str,
            kind,
            pool_kind: pool_for_kind(kind),
            engine,
            component,
            governor,
            config,
            cfg_json: Mutex::new(None),
            supervisor,
            _ticker: ticker,
        })
    }

    /// Stores JSON configuration to pass to `lifecycle.configure` on each component instantiation.
    pub fn set_config_json(&self, cfg_json: impl Into<String>) {
        *self.cfg_json.lock().unwrap_or_else(PoisonError::into_inner) = Some(cfg_json.into());
    }

    /// Returns the current [`PluginState`] from the sandbox's [`PluginSupervisor`].
    #[must_use]
    pub fn supervisor_state(&self) -> PluginState {
        self.supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state()
    }

    /// Returns a [`PluginFaultSummary`] snapshot from the sandbox's [`PluginSupervisor`].
    #[must_use]
    pub fn fault_summary(&self) -> PluginFaultSummary {
        self.supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fault_summary()
    }

    /// Queries `extractor.capabilities` on an `extractor-plugin` component.
    pub fn extractor_capabilities(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorCapabilities, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        self.check_active()?;
        let res = self.with_local_cancel(sig, |local_cancel| {
            let (mut store, instance) = self.instantiate_extractor(None, local_cancel)?;
            let caps = instance
                .ads_plugin_extractor()
                .call_capabilities(&mut store)
                .map_err(map_wasm_trap)?
                .map_err(map_wit_extractor_err)?;
            Ok(RuntimeExtractorCapabilities {
                format_name: caps.format_name,
                supported_formats: caps.supported_formats,
                is_container: caps.is_container,
                supports_fast_scan: caps.supports_fast_scan,
                supports_structured_records: caps.supports_structured_records,
                supports_random_access_striping: caps.supports_random_access_striping,
                requires_random_access: caps.requires_random_access,
                supports_reveal_resolve: caps.supports_reveal_resolve,
                supports_ocr: false,
            })
        });
        self.finish_supervised(res, sig)
    }

    /// Invokes `extractor.probe` on an `extractor-plugin` component.
    pub fn probe(
        &self,
        info: &RuntimeProbeInfo,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        self.probe_with_cancel(info, cancel.map(CancelSignal::Flag))
    }

    pub(crate) fn probe_with_cancel(
        &self,
        info: &RuntimeProbeInfo,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<RuntimeExtractorTierScore, PluginError> {
        self.check_active()?;
        let res = self.with_local_cancel(cancel, |local_cancel| {
            let (mut store, instance) = self.instantiate_extractor(None, local_cancel)?;
            let wit_info = wit_extractor::ads::plugin::types::ProbeInfo {
                head: info.head.clone(),
                tail: info.tail.clone(),
                file_name: info.file_name.clone(),
                extension: info.extension.clone(),
                mime_hint: info.mime_hint.clone(),
                total_len: info.total_len,
            };
            let pr = instance
                .ads_plugin_extractor()
                .call_probe(&mut store, &wit_info)
                .map_err(map_wasm_trap)?
                .map_err(map_wit_extractor_err)?;
            Ok(RuntimeExtractorTierScore {
                supported: pr.supported,
                probe_match: if pr.supported {
                    if pr.confidence >= 80 {
                        RuntimeProbeMatch::Magic
                    } else {
                        RuntimeProbeMatch::ExtensionOnly
                    }
                } else {
                    RuntimeProbeMatch::None
                },
                confidence: pr.confidence,
                tier: WASM_PLUGIN_TIER,
                priority: 100,
            })
        });
        self.finish_supervised(res, cancel)
    }

    /// Invokes `extractor.open-stream` + `next-event` loop on an `extractor-plugin` component.
    #[allow(clippy::too_many_lines)]
    pub fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        self.extract_stream_with_cancel(source, ctx, sink, cancel.map(CancelSignal::Flag))
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn extract_stream_with_cancel<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'a>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        self.check_active()?;
        let mut children: BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>> = BTreeMap::new();
        let call_deadline = self.config.call_deadline;

        let res = self.run_with_bridge(
            source,
            cancel,
            |bridge_tx, local_cancel| {
                let (mut store, instance) =
                    self.instantiate_extractor(Some(bridge_tx.clone()), local_cancel)?;
                let wit_ctx = to_wit_extract_context(ctx);
                let handle = instance
                    .ads_plugin_extractor()
                    .call_open_stream(&mut store, 1, &wit_ctx)
                    .map_err(map_wasm_trap)?
                    .map_err(map_wit_extractor_err)?;

                let loop_res: Result<RuntimeExtractOutcome, WasmCallError> = (|| {
                    loop {
                        // Reset per-call deadline on each active event iteration (heartbeat).
                        store.data_mut().budget.reset(call_deadline);
                        let ev_opt = instance
                            .ads_plugin_extractor()
                            .call_next_event(&mut store, handle, WASM_CHUNK_PULL_BYTES)
                            .map_err(map_wasm_trap)?
                            .map_err(map_wit_extractor_err)?;
                        let Some(ev) = ev_opt else {
                            return Ok(RuntimeExtractOutcome::Completed {
                                estimated: false,
                                encoding: None,
                                detected_format: None,
                            });
                        };
                        match ev {
                            wit_extractor::ads::plugin::types::ExtractorEvent::Completed(out) => {
                                return Ok(RuntimeExtractOutcome::Completed {
                                    estimated: out.estimated,
                                    encoding: out.encoding,
                                    detected_format: out.detected_format,
                                });
                            }
                            wit_extractor::ads::plugin::types::ExtractorEvent::Escalate(esc) => {
                                let reason_code = map_wit_escalate_reason(&esc.reason);
                                let _ = bridge_tx.send(BridgeMsg::Escalate {
                                    reason_code,
                                    detail: esc.detail.clone(),
                                });
                                return Ok(RuntimeExtractOutcome::Escalate {
                                    reason_code,
                                    detail: esc.detail,
                                });
                            }
                            wit_extractor::ads::plugin::types::ExtractorEvent::Skipped(reason) => {
                                let reason_code = map_wit_skip_reason(&reason);
                                let _ = bridge_tx.send(BridgeMsg::Skipped { reason_code });
                                return Ok(RuntimeExtractOutcome::Skipped { reason_code });
                            }
                            other => {
                                let (ack_tx, ack_rx) = mpsc::sync_channel(1);
                                bridge_tx
                                    .send(BridgeMsg::ExtractorEvent {
                                        event: other,
                                        ack: ack_tx,
                                    })
                                    .map_err(|_| {
                                        WasmCallError::NonFault(
                                            PluginError::PluginInvocationFailed {
                                                status: 1,
                                                message: String::from("WASM event sink closed"),
                                            },
                                        )
                                    })?;
                                ack_rx.recv().map_err(|_| {
                                    WasmCallError::NonFault(PluginError::PluginInvocationFailed {
                                        status: 1,
                                        message: String::from("WASM event sink dropped"),
                                    })
                                })??;
                            }
                        }
                    }
                })();

                let _ = instance
                    .ads_plugin_extractor()
                    .call_close_stream(&mut store, handle);
                loop_res
            },
            |msg| match msg {
                BridgeMsg::ExtractorEvent { event, ack } => {
                    let res = apply_wasm_event(event, sink, &mut children);
                    let _ = ack.send(res);
                }
                BridgeMsg::Escalate {
                    reason_code,
                    detail,
                } => {
                    let _ = sink.escalate(reason_code, &detail);
                }
                BridgeMsg::Skipped { reason_code } => {
                    let _ = sink.skip(reason_code);
                }
                _ => {}
            },
        );

        for (_, child) in children {
            child.abort();
        }
        self.finish_supervised(res, cancel)
    }

    /// Invokes `extractor.resolve-locator-text` on an `extractor-plugin` component.
    pub fn resolve_locator_text(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        self.resolve_locator_text_with_cancel(source, segments, cancel.map(CancelSignal::Flag))
    }

    pub(crate) fn resolve_locator_text_with_cancel(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        segments: &[LocatorSegment],
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<Option<RuntimeResolvedLocatorText>, PluginError> {
        self.check_active()?;
        let wit_segs: Vec<_> = segments.iter().map(to_wit_locator_segment).collect();
        let res = self.run_with_bridge(
            source,
            cancel,
            |bridge_tx, local_cancel| {
                let (mut store, instance) =
                    self.instantiate_extractor(Some(bridge_tx), local_cancel)?;
                let opt = instance
                    .ads_plugin_extractor()
                    .call_resolve_locator_text(&mut store, 1, &wit_segs)
                    .map_err(map_wasm_trap)?
                    .map_err(map_wit_extractor_err)?;
                Ok(opt.map(|r| RuntimeResolvedLocatorText {
                    text: r.text,
                    format: r.format,
                    schema: r.schema,
                    table: r.table,
                    row_locator: r.row_locator,
                    column_name: r.column_name,
                    header_line: r.header_line,
                }))
            },
            |_| {},
        );
        self.finish_supervised(res, cancel)
    }

    /// Invokes pull-based `extractor.resolve-archive-entry` (`next-chunk` + `close-stream`).
    pub fn resolve_archive_entry<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), PluginError> {
        self.resolve_archive_entry_with_cancel(
            source,
            entry_path,
            child_stream,
            cancel.map(CancelSignal::Flag),
        )
    }

    pub(crate) fn resolve_archive_entry_with_cancel<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        entry_path: &str,
        mut child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), PluginError> {
        self.check_active()?;
        let entry_owned = entry_path.to_owned();
        let call_deadline = self.config.call_deadline;

        let res = self.run_with_bridge(
            source,
            cancel,
            |bridge_tx, local_cancel| {
                let (mut store, instance) =
                    self.instantiate_extractor(Some(bridge_tx.clone()), local_cancel)?;
                let handle_opt = instance
                    .ads_plugin_extractor()
                    .call_resolve_archive_entry(&mut store, 1, &entry_owned)
                    .map_err(map_wasm_trap)?
                    .map_err(map_wit_extractor_err)?;
                let Some(handle) = handle_opt else {
                    return Err(WasmCallError::NonFault(
                        PluginError::PluginInvocationFailed {
                            status: 1,
                            message: format!("archive entry '{entry_owned}' not found"),
                        },
                    ));
                };
                let pull_res: Result<(), WasmCallError> = (|| {
                    loop {
                        store.data_mut().budget.reset(call_deadline);
                        let chunk = instance
                            .ads_plugin_extractor()
                            .call_next_chunk(&mut store, handle, WASM_CHUNK_PULL_BYTES)
                            .map_err(map_wasm_trap)?
                            .map_err(map_wit_extractor_err)?;
                        let Some(bytes) = chunk else {
                            break;
                        };
                        if !bytes.is_empty() {
                            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
                            bridge_tx
                                .send(BridgeMsg::ArchiveChunk {
                                    data: bytes,
                                    ack: ack_tx,
                                })
                                .map_err(|_| {
                                    WasmCallError::NonFault(PluginError::PluginInvocationFailed {
                                        status: 1,
                                        message: String::from("archive entry sink closed"),
                                    })
                                })?;
                            ack_rx.recv().map_err(|_| {
                                WasmCallError::NonFault(PluginError::PluginInvocationFailed {
                                    status: 1,
                                    message: String::from("archive entry sink dropped"),
                                })
                            })??;
                        }
                    }
                    Ok(())
                })();
                let _ = instance
                    .ads_plugin_extractor()
                    .call_close_stream(&mut store, handle);
                pull_res
            },
            |msg| {
                if let BridgeMsg::ArchiveChunk { data, ack } = msg {
                    let _ = ack.send(child_stream.write(&data).map_err(WasmCallError::NonFault));
                }
            },
        );
        match res {
            Ok(()) => {
                child_stream.finish()?;
                self.finish_supervised(Ok(()), cancel)
            }
            Err(err) => {
                child_stream.abort();
                self.finish_supervised(Err(err), cancel)
            }
        }
    }

    /// Invokes `validator.validate-batch` on a `validator-plugin` component.
    pub fn validate_batch(
        &self,
        detector_key: &str,
        candidates: &[&[u8]],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Verdict>, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        self.check_active()?;
        let wit_candidates: Vec<_> = candidates
            .iter()
            .map(|b| wit_validator::ads::plugin::types::Candidate {
                detector_key: detector_key.to_owned(),
                bytes: (*b).to_vec(),
            })
            .collect();

        let res = self.with_local_cancel(sig, |local_cancel| {
            let mut store = self.new_simple_store(local_cancel);
            let linker = Linker::new(&self.engine);
            let instance =
                wit_validator::ValidatorPlugin::instantiate(&mut store, &self.component, &linker)
                    .map_err(map_wasm_trap)?;
            if let Some(cfg) = self.current_cfg_json() {
                instance
                    .ads_plugin_lifecycle()
                    .call_configure(&mut store, &cfg)
                    .map_err(map_wasm_trap)?
                    .map_err(|e| {
                        WasmCallError::Fault(PluginError::PluginInitFailed {
                            status: i32::try_from(e.code).unwrap_or(1),
                            message: e.message,
                        })
                    })?;
            }
            let verdicts = instance
                .ads_plugin_validator()
                .call_validate_batch(&mut store, &wit_candidates)
                .map_err(map_wasm_trap)?
                .map_err(|e| {
                    WasmCallError::Fault(PluginError::PluginInvocationFailed {
                        status: i32::try_from(e.code).unwrap_or(1),
                        message: e.message,
                    })
                })?;
            if verdicts.len() != candidates.len() {
                return Err(WasmCallError::Fault(PluginError::PluginInvocationFailed {
                    status: 1,
                    message: format!(
                        "WASM validate_batch verdict count mismatch: expected {}, got {}",
                        candidates.len(),
                        verdicts.len()
                    ),
                }));
            }
            Ok(verdicts
                .into_iter()
                .map(|v| match v {
                    wit_validator::ads::plugin::types::Verdict::Pass => Verdict::Pass,
                    wit_validator::ads::plugin::types::Verdict::Fail => Verdict::Fail,
                    wit_validator::ads::plugin::types::Verdict::Unknown => Verdict::Unknown,
                })
                .collect())
        });
        self.finish_supervised(res, sig)
    }

    /// Invokes `analyzer.analyze-batch` on an `analyzer-plugin` component.
    pub fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        self.check_active()?;
        let wit_chunks: Vec<_> = chunks
            .iter()
            .map(|c| wit_analyzer::ads::plugin::types::ChunkBatch {
                chunk_id: c.chunk_id,
                data: c.data.clone(),
                field_name: c.field_name.clone(),
            })
            .collect();

        let res = self.with_local_cancel(sig, |local_cancel| {
            let mut store = self.new_simple_store(local_cancel);
            let linker = Linker::new(&self.engine);
            let instance =
                wit_analyzer::AnalyzerPlugin::instantiate(&mut store, &self.component, &linker)
                    .map_err(map_wasm_trap)?;
            if let Some(cfg) = self.current_cfg_json() {
                instance
                    .ads_plugin_lifecycle()
                    .call_configure(&mut store, &cfg)
                    .map_err(map_wasm_trap)?
                    .map_err(|e| {
                        WasmCallError::Fault(PluginError::PluginInitFailed {
                            status: i32::try_from(e.code).unwrap_or(1),
                            message: e.message,
                        })
                    })?;
            }
            let findings = instance
                .ads_plugin_analyzer()
                .call_analyze_batch(&mut store, &wit_chunks)
                .map_err(map_wasm_trap)?
                .map_err(|e| {
                    WasmCallError::Fault(PluginError::PluginInvocationFailed {
                        status: i32::try_from(e.code).unwrap_or(1),
                        message: e.message,
                    })
                })?;
            Ok(findings
                .into_iter()
                .map(|f| RuntimeSpanFinding {
                    chunk_id: f.chunk_id,
                    detector_key: f.detector_key,
                    start: f.start,
                    end: f.end,
                    confidence_bp: f.confidence_bp,
                    external_llr: f.external_llr,
                    signal_flags: 0,
                })
                .collect())
        });
        self.finish_supervised(res, sig)
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn check_active(&self) -> Result<(), PluginError> {
        if self.supervisor_state() == PluginState::DisabledFaulted {
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!(
                    "WASM plugin '{}' is DisabledFaulted and bypassed",
                    self.plugin_id
                ),
            });
        }
        Ok(())
    }

    fn finish_supervised<T>(
        &self,
        res: Result<T, WasmCallError>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<T, PluginError> {
        match res {
            Ok(v) => {
                self.supervisor
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_success();
                Ok(v)
            }
            Err(WasmCallError::Fault(err)) => {
                if !cancel.is_some_and(CancelSignal::is_cancelled) {
                    let mut sup = self
                        .supervisor
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if sup.state() != PluginState::DisabledFaulted {
                        sup.record_fault(err.to_string());
                    }
                }
                Err(err)
            }
            Err(WasmCallError::NonFault(err)) => Err(err),
        }
    }

    fn current_cfg_json(&self) -> Option<String> {
        self.cfg_json
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn new_simple_store(&self, local_cancel: Option<Arc<AtomicBool>>) -> Store<SimpleStoreState> {
        let state = SimpleStoreState {
            limiter: GovernorResourceLimiter::new(
                Arc::clone(&self.governor),
                self.pool_kind,
                self.config.max_memory_bytes,
                self.config.max_table_elements,
            ),
            budget: CallBudget::new(self.config.call_deadline, local_cancel),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|ctx| {
            if ctx.data().budget.is_expired_or_cancelled() {
                return Err(wasmtime::Error::msg(
                    "WASM execution deadline or cancellation exceeded",
                ));
            }
            Ok(UpdateDeadline::Continue(1))
        });
        store
    }

    fn instantiate_extractor(
        &self,
        bridge_tx: Option<mpsc::SyncSender<BridgeMsg>>,
        local_cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(Store<ExtractorStoreState>, wit_extractor::ExtractorPlugin), WasmCallError> {
        let state = ExtractorStoreState {
            limiter: GovernorResourceLimiter::new(
                Arc::clone(&self.governor),
                self.pool_kind,
                self.config.max_memory_bytes,
                self.config.max_table_elements,
            ),
            budget: CallBudget::new(self.config.call_deadline, local_cancel),
            bridge_tx,
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|ctx| {
            if ctx.data().budget.is_expired_or_cancelled() {
                return Err(wasmtime::Error::msg(
                    "WASM execution deadline or cancellation exceeded",
                ));
            }
            Ok(UpdateDeadline::Continue(1))
        });

        let mut linker = Linker::new(&self.engine);
        wit_extractor::ads::plugin::host_source::add_to_linker(&mut linker, |s| s)
            .map_err(map_wasm_trap)?;
        let instance =
            wit_extractor::ExtractorPlugin::instantiate(&mut store, &self.component, &linker)
                .map_err(map_wasm_trap)?;
        if let Some(cfg) = self.current_cfg_json() {
            instance
                .ads_plugin_lifecycle()
                .call_configure(&mut store, &cfg)
                .map_err(map_wasm_trap)?
                .map_err(map_wit_extractor_err)?;
        }
        Ok((store, instance))
    }

    /// Runs `f` directly on the calling thread when `cancel` is `None` (zero extra thread / zero
    /// sleep overhead). When `cancel` is `Some`, mirrors it into an owned `Arc<AtomicBool>` polled
    /// by a lightweight `Condvar` watcher so sibling calls on the shared `Engine` are never affected.
    fn with_local_cancel<T, F>(
        &self,
        cancel: Option<CancelSignal<'_>>,
        f: F,
    ) -> Result<T, WasmCallError>
    where
        F: FnOnce(Option<Arc<AtomicBool>>) -> Result<T, WasmCallError>,
    {
        let Some(ext_cancel) = cancel else {
            return f(None);
        };
        let local_cancel = Arc::new(AtomicBool::new(ext_cancel.is_cancelled()));
        let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
        let poll_interval = self
            .config
            .epoch_tick_interval
            .max(Duration::from_millis(1));

        thread::scope(|scope| {
            let mirror = Arc::clone(&local_cancel);
            let watcher_pair = Arc::clone(&done_pair);
            let watcher = scope.spawn(move || {
                let (lock, cvar) = &*watcher_pair;
                let mut finished = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*finished {
                    if ext_cancel.is_cancelled() {
                        mirror.store(true, Ordering::Relaxed);
                        break;
                    }
                    let (next, _) = cvar
                        .wait_timeout(finished, poll_interval)
                        .unwrap_or_else(PoisonError::into_inner);
                    finished = next;
                }
            });
            let res = f(Some(local_cancel));
            {
                let (lock, cvar) = &*done_pair;
                let mut finished = lock.lock().unwrap_or_else(PoisonError::into_inner);
                *finished = true;
                cvar.notify_all();
            }
            let _ = watcher.join();
            res
        })
    }

    fn run_with_bridge<T, F, OnEvent>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        cancel: Option<CancelSignal<'_>>,
        wasm_fn: F,
        mut on_event: OnEvent,
    ) -> Result<T, WasmCallError>
    where
        T: Send,
        F: FnOnce(mpsc::SyncSender<BridgeMsg>, Option<Arc<AtomicBool>>) -> Result<T, WasmCallError>
            + Send,
        OnEvent: FnMut(BridgeMsg),
    {
        let (bridge_tx, bridge_rx) = mpsc::sync_channel::<BridgeMsg>(16);
        let local_cancel = cancel.map(|c| Arc::new(AtomicBool::new(c.is_cancelled())));
        let poll_interval = self
            .config
            .epoch_tick_interval
            .max(Duration::from_millis(1));

        thread::scope(|scope| {
            let wasm_cancel = local_cancel.clone();
            let handle = scope.spawn(move || wasm_fn(bridge_tx, wasm_cancel));

            loop {
                if let (Some(ext), Some(loc)) = (cancel, local_cancel.as_ref())
                    && ext.is_cancelled()
                {
                    loc.store(true, Ordering::Relaxed);
                }
                match bridge_rx.recv_timeout(poll_interval) {
                    Ok(msg) => match msg {
                        BridgeMsg::SourceTotalLen { reply } => {
                            let _ = reply.send(source.total_len());
                        }
                        BridgeMsg::SourceIsRandomAccess { reply } => {
                            let _ = reply.send(source.is_random_access());
                        }
                        BridgeMsg::SourceRead { max_bytes, reply } => {
                            let cap = usize::try_from(max_bytes)
                                .unwrap_or(64 * 1024)
                                .min(256 * 1024);
                            let mut buf = vec![0u8; cap];
                            let res = match source.read(&mut buf) {
                                Ok(0) => Ok(None),
                                Ok(n) => {
                                    buf.truncate(n);
                                    Ok(Some(buf))
                                }
                                Err(e) => Err(e.to_string()),
                            };
                            let _ = reply.send(res);
                        }
                        BridgeMsg::SourceReadAt {
                            offset,
                            max_bytes,
                            reply,
                        } => {
                            let cap = usize::try_from(max_bytes)
                                .unwrap_or(64 * 1024)
                                .min(256 * 1024);
                            let mut buf = vec![0u8; cap];
                            let res = match source.read_at(offset, &mut buf) {
                                Ok(0) => Ok(None),
                                Ok(n) => {
                                    buf.truncate(n);
                                    Ok(Some(buf))
                                }
                                Err(e) => Err(e.to_string()),
                            };
                            let _ = reply.send(res);
                        }
                        other => on_event(other),
                    },
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if handle.is_finished() {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }

            while let Ok(msg) = bridge_rx.try_recv() {
                on_event(msg);
            }
            handle.join().unwrap_or_else(|_| {
                Err(WasmCallError::Fault(PluginError::PluginInvocationFailed {
                    status: 255,
                    message: String::from("WASM execution thread panicked"),
                }))
            })
        })
    }
}

/// Registers a [`WasmSandbox`] (`validator-plugin`) inside [`PluginValidatorDispatcher`].
pub fn register_wasm_validator(
    dispatcher: &mut PluginValidatorDispatcher,
    sandbox: Arc<WasmSandbox>,
    supervisor: PluginSupervisor,
    quota_bytes: u64,
) {
    dispatcher.register_plugin(
        supervisor,
        quota_bytes,
        move |_plugin_id, detector_key, candidates, _lease| {
            sandbox
                .validate_batch(detector_key, candidates, None)
                .map_err(crate::adapters::map_plugin_error_to_supervisor)
        },
    );
}

/// Registers a [`LoadedNativePlugin`] (`Validator`) inside [`PluginValidatorDispatcher`].
pub fn register_native_validator(
    dispatcher: &mut PluginValidatorDispatcher,
    plugin: Arc<LoadedNativePlugin>,
    supervisor: PluginSupervisor,
    quota_bytes: u64,
) {
    dispatcher.register_plugin(
        supervisor,
        quota_bytes,
        move |_plugin_id, detector_key, candidates, _lease| {
            plugin
                .validate_batch(detector_key, candidates)
                .map_err(crate::adapters::map_plugin_error_to_supervisor)
        },
    );
}

// ---------------------------------------------------------------------------
// Stream dispatch & WIT DTO conversions
// ---------------------------------------------------------------------------

fn map_wit_skip_reason(reason: &str) -> u32 {
    match reason
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "encrypted" => ADS_SKIP_REASON_ENCRYPTED,
        "binary_unsupported" => ADS_SKIP_REASON_BINARY_UNSUPPORTED,
        "pre_scan_filtered" => ADS_SKIP_REASON_PRE_SCAN_FILTERED,
        "unchanged_incremental" => ADS_SKIP_REASON_UNCHANGED_INCREMENTAL,
        "escalation_unavailable" => ADS_SKIP_REASON_ESCALATION_UNAVAILABLE,
        _ => ADS_SKIP_REASON_NONE,
    }
}

fn map_wit_escalate_reason(reason: &str) -> u32 {
    match reason
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "none" => ADS_ESCALATE_REASON_NONE,
        "encrypted" => ADS_ESCALATE_REASON_ENCRYPTED,
        "unsupported_filter" => ADS_ESCALATE_REASON_UNSUPPORTED_FILTER,
        "unmappable_font" => ADS_ESCALATE_REASON_UNMAPPABLE_FONT,
        "scanned_image_only" => ADS_ESCALATE_REASON_SCANNED_IMAGE_ONLY,
        "xfa_form" => ADS_ESCALATE_REASON_XFA_FORM,
        "complex_layout" => ADS_ESCALATE_REASON_COMPLEX_LAYOUT,
        "corrupt_structure" => ADS_ESCALATE_REASON_CORRUPT_STRUCTURE,
        _ => ADS_ESCALATE_REASON_FORMAT_SPECIFIC,
    }
}

fn apply_wasm_event<'a>(
    ev: wit_extractor::ads::plugin::types::ExtractorEvent,
    sink: &mut dyn RuntimeExtractorSink<'a>,
    children: &mut BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>>,
) -> Result<(), WasmCallError> {
    use wit_extractor::ads::plugin::types::ExtractorEvent;
    match ev {
        ExtractorEvent::Chunk(c) => {
            let text = String::from_utf8(c.data).map_err(|_| {
                WasmCallError::Fault(PluginError::PluginInvocationFailed {
                    status: 1,
                    message: String::from("WASM extractor emitted invalid UTF-8 chunk"),
                })
            })?;
            let omap = c.offset_map.map(from_wit_offset_map);
            sink.emit_chunk(&text, c.base_offset, c.encoding.as_deref(), omap.as_ref())
                .map_err(WasmCallError::NonFault)
        }
        ExtractorEvent::LocatorPush(seg) => sink
            .push_locator(from_wit_locator_segment(seg))
            .map_err(WasmCallError::NonFault),
        ExtractorEvent::LocatorPop => {
            sink.pop_locator();
            Ok(())
        }
        ExtractorEvent::ChildOpen(open) => {
            if children.contains_key(&open.child_id) {
                return Err(WasmCallError::Fault(PluginError::PluginInvocationFailed {
                    status: 1,
                    message: format!("duplicate WASM child_id {}", open.child_id),
                }));
            }
            let loc = from_wit_locator_segment(open.meta.locator);
            let child = sink
                .open_child_stream(
                    &open.meta.entry_path,
                    open.meta.known_len,
                    Some(loc),
                    open.meta.mime_hint.as_deref(),
                )
                .map_err(WasmCallError::NonFault)?;
            children.insert(open.child_id, child);
            Ok(())
        }
        ExtractorEvent::ChildChunk(chunk) => match children.get_mut(&chunk.child_id) {
            Some(child) => child.write(&chunk.data).map_err(WasmCallError::NonFault),
            None => Err(WasmCallError::Fault(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!("unknown WASM child_id {}", chunk.child_id),
            })),
        },
        ExtractorEvent::ChildFinish(child_id) => match children.remove(&child_id) {
            Some(child) => child.finish().map_err(WasmCallError::NonFault),
            None => Err(WasmCallError::Fault(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!("unknown WASM child_id {child_id}"),
            })),
        },
        ExtractorEvent::ChildAbort(abort) => {
            if let Some(child) = children.remove(&abort.child_id) {
                child.abort();
            }
            Ok(())
        }
        ExtractorEvent::RecordBatch(fields) => {
            let converted: Vec<RuntimeRecordField> = fields
                .into_iter()
                .map(|f| RuntimeRecordField {
                    name: f.name,
                    value: f.value,
                    locator_segments: f
                        .locator_segments
                        .into_iter()
                        .map(from_wit_locator_segment)
                        .collect(),
                    offset_map: f.offset_map.map(from_wit_offset_map),
                })
                .collect();
            sink.emit_record_batch(&converted)
                .map_err(WasmCallError::NonFault)
        }
        ExtractorEvent::Progress(p) => sink
            .emit_progress(&RuntimeProgressInfo {
                scanned_bytes_delta: p.scanned_bytes_delta,
                structural_unit: p.structural_unit,
                current: p.current,
                total: p.total,
            })
            .map_err(WasmCallError::NonFault),
        ExtractorEvent::Completed(_) | ExtractorEvent::Escalate(_) | ExtractorEvent::Skipped(_) => {
            Ok(())
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn map_wasm_trap(err: wasmtime::Error) -> WasmCallError {
    WasmCallError::Fault(PluginError::PluginInvocationFailed {
        status: 12,
        message: format!("WASM trap/execution error: {err}"),
    })
}

fn map_wit_extractor_err(err: wit_extractor::ads::plugin::types::PluginError) -> WasmCallError {
    WasmCallError::Fault(PluginError::PluginInvocationFailed {
        status: i32::try_from(err.code).unwrap_or(1),
        message: err.message,
    })
}

fn to_wit_extract_context(
    ctx: &RuntimeExtractContext,
) -> wit_extractor::ads::plugin::types::ExtractContext {
    use wit_extractor::ads::plugin::types::{
        AntiBombLimits, ExtractContext, FastScanParams, ReadPlanDto,
    };
    let RuntimeAntiBombLimits {
        max_depth,
        current_depth,
        max_entries,
        max_expanded_bytes,
        min_ratio_check_bytes,
        max_expansion_ratio,
    } = ctx.limits;
    ExtractContext {
        file_name: ctx.file_name.clone(),
        extension: ctx.extension.clone(),
        mime_hint: ctx.mime_hint.clone(),
        read_plan: match ctx.read_plan {
            RuntimeReadPlan::Full => ReadPlanDto::Full,
            RuntimeReadPlan::FastScan {
                seed,
                num_windows,
                window_size,
            } => ReadPlanDto::FastScan(FastScanParams {
                seed,
                num_windows,
                window_size,
            }),
        },
        limits: AntiBombLimits {
            max_depth,
            current_depth,
            max_entries,
            max_expanded_bytes,
            min_ratio_check_bytes,
            max_expansion_ratio,
        },
        max_cpu_threads: ctx.max_cpu_threads,
    }
}

fn from_wit_offset_map(m: wit_extractor::ads::plugin::types::OffsetMap) -> RuntimeOffsetMap {
    use wit_extractor::ads::plugin::types::OffsetMap;
    match m {
        OffsetMap::Identity(id) => RuntimeOffsetMap::Identity {
            raw_start: id.raw_start,
            len: id.len,
        },
        OffsetMap::Runs(r) => RuntimeOffsetMap::Runs {
            raw_start: r.raw_start,
            raw_end: r.raw_end,
            utf8_len: r.utf8_len,
            runs: r
                .runs
                .into_iter()
                .map(|e| RuntimeOffsetRun {
                    utf8_start: e.utf8_start,
                    utf8_end: e.utf8_end,
                    raw_start: e.raw_start,
                    raw_unit_len: e.raw_unit_len,
                    utf8_unit_len: e.utf8_unit_len,
                })
                .collect(),
        },
    }
}

fn from_wit_locator_segment(
    seg: wit_extractor::ads::plugin::types::LocatorSegmentDto,
) -> LocatorSegment {
    use wit_extractor::ads::plugin::types::LocatorSegmentDto;
    match seg {
        LocatorSegmentDto::FileByteRange(r) => LocatorSegment::FileByteRange {
            start: r.start,
            end: r.end,
        },
        LocatorSegmentDto::ArchiveEntry(path) => LocatorSegment::ArchiveEntry { path },
        LocatorSegmentDto::DocumentPage(page) => LocatorSegment::DocumentPage { page },
        LocatorSegmentDto::SpreadsheetCell(c) => LocatorSegment::SpreadsheetCell {
            sheet: c.sheet,
            row: c.row,
            col: c.col,
        },
        LocatorSegmentDto::DbCell(c) => {
            let mut pk_hash = [0u8; 16];
            let n = c.pk_hash.len().min(16);
            pk_hash[..n].copy_from_slice(&c.pk_hash[..n]);
            LocatorSegment::DbCell {
                table: c.table,
                pk_hash,
                column: c.column,
            }
        }
        LocatorSegmentDto::JsonPath(path) => LocatorSegment::JsonPath { path },
        LocatorSegmentDto::DbRecord(r) => LocatorSegment::DbRecord {
            schema: r.schema,
            table: r.table,
            row_locator: r.row_locator,
            column: r.column,
            byte_range: r.byte_range.map(|b| (b.start, b.end)),
        },
    }
}

fn to_wit_locator_segment(
    seg: &LocatorSegment,
) -> wit_extractor::ads::plugin::types::LocatorSegmentDto {
    use wit_extractor::ads::plugin::types::{
        DbCellDto, DbRecordDto, FileByteRangeDto, LocatorSegmentDto, SpreadsheetCellDto,
    };
    match seg {
        LocatorSegment::FileByteRange { start, end } | LocatorSegment::Utf8Span { start, end } => {
            LocatorSegmentDto::FileByteRange(FileByteRangeDto {
                start: *start,
                end: *end,
            })
        }
        LocatorSegment::ArchiveEntry { path } => LocatorSegmentDto::ArchiveEntry(path.clone()),
        LocatorSegment::DocumentPage { page } => LocatorSegmentDto::DocumentPage(*page),
        LocatorSegment::SpreadsheetCell { sheet, row, col } => {
            LocatorSegmentDto::SpreadsheetCell(SpreadsheetCellDto {
                sheet: sheet.clone(),
                row: *row,
                col: *col,
            })
        }
        LocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => LocatorSegmentDto::DbCell(DbCellDto {
            table: table.clone(),
            pk_hash: pk_hash.to_vec(),
            column: column.clone(),
        }),
        LocatorSegment::JsonPath { path } => LocatorSegmentDto::JsonPath(path.clone()),
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            byte_range,
        } => LocatorSegmentDto::DbRecord(DbRecordDto {
            schema: schema.clone(),
            table: table.clone(),
            row_locator: row_locator.clone(),
            column: column.clone(),
            byte_range: byte_range.map(|(start, end)| FileByteRangeDto { start, end }),
        }),
    }
}

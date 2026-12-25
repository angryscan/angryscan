//! Bounded pool of isolated single-threaded `ads-plugin-host` worker processes with active
//! heartbeat deadlines, `MemoryGovernor` bulk-buffer leases, host-side `read_at` read-ahead
//! caching, `zeroize` PII hygiene, and `PluginSupervisor` fault tracking.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ads_mem::{BufferLease, MemoryGovernor, MemoryProfile, PoolKind};
use ads_plugin::{
    ADS_ERR_CANCELLED, ADS_SPAN_SIGNAL_BOOST_ONLY, DEFAULT_FRAME_DEADLINE_MS,
    DEFAULT_MAX_CONSECUTIVE_FAULTS, DEFAULT_MAX_FRAME_PAYLOAD_BYTES, FrameStatus, IpcFault,
    PluginError, PluginKind, PluginState, PluginSupervisor, ShmFrameCodec, pool_for_kind,
};
use ads_types::{LocatorSegment, PluginFaultSummary};
use ads_validate::Verdict;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, Zeroizing};

use crate::oop::protocol::{
    MAX_OOP_BULK_CHUNK_BYTES, RpcAnalyzeBatchReqRef, RpcAnalyzeBatchResp, RpcBeginExportReq,
    RpcCapsResp, RpcCbCancelledResp, RpcCbChildIdReq, RpcCbChildWriteReq, RpcCbEmitChunkReq,
    RpcCbEmitProgressReq, RpcCbEmitRecordBatchMultiReq, RpcCbEmitRecordBatchReq, RpcCbEscalateReq,
    RpcCbOpenChildReq, RpcCbOpenChildResp, RpcCbPushLocatorReq, RpcCbReadAtReq, RpcCbReadReq,
    RpcCbReadRespRef, RpcCbSkipReq, RpcErrorBody, RpcExportBatchItem, RpcExportSinkWriteReq,
    RpcExtractReq, RpcExtractResp, RpcInitReq, RpcInitResp, RpcOp, RpcPacketRef, RpcProbeReqRef,
    RpcProbeResp, RpcResolveArchiveEntryReq, RpcResolveLocatorReq, RpcResolveLocatorResp,
    RpcValidateBatchReqRef, RpcValidateBatchResp, RpcWriteDistinctReqRef,
    RpcWriteExportBatchReqRef, RpcWriteFindingReqRef, RpcWriteObjectReq, decode_rpc_body,
    decode_rpc_packet_borrowed,
};
use crate::oop::shm::{ShmChannel, scrub_and_reset_scratch};
use crate::types::{
    CancelSignal, RuntimeChildStream, RuntimeChunkInput, RuntimeExportDistinct,
    RuntimeExportFinding, RuntimeExportObject, RuntimeExportSink, RuntimeExtractContext,
    RuntimeExtractOutcome, RuntimeExtractorCapabilities, RuntimeExtractorSink,
    RuntimeExtractorSource, RuntimeExtractorTierScore, RuntimeProbeInfo,
    RuntimeResolvedLocatorText, RuntimeSpanFinding,
};
use crate::verify::VerifiedInstalledModule;

/// Default maximum number of out-of-process `ads-plugin-host` worker processes per plugin pool.
pub const DEFAULT_MAX_OOP_WORKERS: usize = 4;

/// Computes the effective worker pool size: `min(effective_cpu_threads, max_oop_workers)`,
/// forced to `1` under [`MemoryProfile::Quiet`] and [`MemoryProfile::EmbeddedUdf`].
#[must_use]
pub fn effective_pool_size(
    effective_cpu_threads: usize,
    max_oop_workers: usize,
    profile: MemoryProfile,
) -> usize {
    let profile_cap = match profile {
        MemoryProfile::Quiet | MemoryProfile::EmbeddedUdf { .. } => 1,
        _ => max_oop_workers.max(1),
    };
    effective_cpu_threads.max(1).min(profile_cap)
}

/// Resolves the `ads-plugin-host` executable strictly in order:
/// 1. `ADS_PLUGIN_HOST_PATH` environment variable
/// 2. Sibling `ads-plugin-host` (`.exe` on Windows) next to `std::env::current_exe()`
/// 3. `CARGO_BIN_EXE_ads-plugin-host` environment variable (integration tests)
/// 4. Cargo test profile directory (`target/<profile>/ads-plugin-host`) strictly when
///    `std::env::current_exe()` resides in `target/<profile>/deps/` or
///    `target/<profile>/build/<pkg>/<hash>/out/` (never walking to `target/` or above)
pub fn resolve_plugin_host_binary() -> Result<PathBuf, PluginError> {
    if let Some(env_path) = std::env::var_os("ADS_PLUGIN_HOST_PATH")
        && !env_path.is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }

    let bin_name = if cfg!(windows) {
        "ads-plugin-host.exe"
    } else {
        "ads-plugin-host"
    };

    if let Ok(current) = std::env::current_exe()
        && let Some(dir) = current.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }

    if let Some(cargo_bin) = std::env::var_os("CARGO_BIN_EXE_ads-plugin-host")
        && !cargo_bin.is_empty()
    {
        return Ok(PathBuf::from(cargo_bin));
    }

    if let Ok(current) = std::env::current_exe()
        && let Some(profile_dir) = cargo_test_profile_dir(&current)
    {
        let candidate = profile_dir.join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(PluginError::PluginInitFailed {
        status: 1,
        message: format!(
            "unable to locate '{bin_name}' via ADS_PLUGIN_HOST_PATH, sibling current_exe(), or CARGO_BIN_EXE_ads-plugin-host"
        ),
    })
}

/// Returns `target/<profile>` strictly when `exe` is a Cargo test binary inside
/// `target/<profile>/deps/<bin>` or `target/<profile>/build/<pkg>/<hash>/out/<bin>`.
/// Never returns `target/` itself or any directory outside a Cargo `target/` tree.
fn cargo_test_profile_dir(exe: &Path) -> Option<&Path> {
    let dir = exe.parent()?;
    let dir_name = dir.file_name()?;
    let profile_dir = if dir_name == "deps" {
        dir.parent()?
    } else if dir_name == "out" {
        let hash_dir = dir.parent()?;
        let pkg_dir = hash_dir.parent()?;
        let build_dir = pkg_dir.parent()?;
        if build_dir.file_name()? != "build" {
            return None;
        }
        build_dir.parent()?
    } else {
        return None;
    };
    let target_dir = profile_dir.parent()?;
    (target_dir.file_name()? == "target").then_some(profile_dir)
}

/// Configuration for [`OutOfProcessPool`] / [`NativeOutOfProcessRuntime`].
#[derive(Debug, Clone)]
pub struct OutOfProcessPoolConfig {
    /// Available CPU threads (`min(effective_cpu_threads, max_oop_workers)`).
    pub effective_cpu_threads: usize,
    /// Upper bound on concurrent `ads-plugin-host` workers (default `4`).
    pub max_oop_workers: usize,
    /// Active memory profile (`Quiet` and `EmbeddedUdf` force pool size = `1`).
    pub memory_profile: MemoryProfile,
    /// Active heartbeat frame deadline (default `5000 ms`).
    pub frame_deadline: Duration,
    /// Optional worker initialization (`RpcOp::Init`) deadline. When `None`, inherits `frame_deadline`.
    pub init_deadline: Option<Duration>,
    /// Maximum SHM frame payload size (default `4 MiB`).
    pub max_frame_payload_bytes: u32,
    /// Consecutive fault threshold before [`PluginState::DisabledFaulted`] (default `3`).
    pub max_consecutive_faults: u32,
    /// Optional OS memory limit (`RLIMIT_AS`/`RLIMIT_DATA`/Job Object) passed to child workers.
    /// Forced to `None` for [`PluginKind::Analyzer`] so ORT/mmap does not fail with `ENOMEM`.
    pub child_memory_limit_bytes: Option<u64>,
    /// Optional OS CPU time limit (`RLIMIT_CPU` in seconds on Unix) passed to child workers.
    pub child_cpu_limit_secs: Option<u64>,
    /// Optional explicit path override for `ads-plugin-host` (defaults to [`resolve_plugin_host_binary`]).
    pub host_binary_override: Option<PathBuf>,
}

impl OutOfProcessPoolConfig {
    /// Normalizes OOP pool settings for `kind`.
    ///
    /// For [`PluginKind::Analyzer`], enforces `max_oop_workers = 1` (never multiplying a heavy
    /// ML model across workers) and disables `child_memory_limit_bytes` (`RLIMIT_AS` on Linux)
    /// while preserving `child_cpu_limit_secs` (`RLIMIT_CPU`) and `frame_deadline` kill-on-hang.
    #[must_use]
    pub const fn for_kind(mut self, kind: PluginKind) -> Self {
        if matches!(kind, PluginKind::Analyzer) {
            self.max_oop_workers = 1;
            self.child_memory_limit_bytes = None;
        }
        self
    }
}

impl Default for OutOfProcessPoolConfig {
    fn default() -> Self {
        Self {
            effective_cpu_threads: std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get),
            max_oop_workers: DEFAULT_MAX_OOP_WORKERS,
            memory_profile: MemoryProfile::Balanced,
            frame_deadline: Duration::from_millis(DEFAULT_FRAME_DEADLINE_MS),
            init_deadline: None,
            max_frame_payload_bytes: DEFAULT_MAX_FRAME_PAYLOAD_BYTES,
            max_consecutive_faults: DEFAULT_MAX_CONSECUTIVE_FAULTS,
            child_memory_limit_bytes: None,
            child_cpu_limit_secs: None,
            host_binary_override: None,
        }
    }
}

/// Alias matching design/task terminology.
pub type NativeOutOfProcessRuntime = OutOfProcessPool;

struct OopWorker {
    child: Child,
    channel: ShmChannel,
    rx_buf: Zeroizing<Vec<u8>>,
    cb_read_buf: Zeroizing<Vec<u8>>,
    #[cfg(windows)]
    _job: crate::oop::containment::WindowsJobGuard,
}

impl OopWorker {
    fn terminate(mut self) {
        scrub_and_reset_scratch(&mut self.rx_buf);
        scrub_and_reset_scratch(&mut self.cb_read_buf);
        self.channel.close();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn shutdown_gracefully(mut self, timeout: Duration) {
        scrub_and_reset_scratch(&mut self.rx_buf);
        scrub_and_reset_scratch(&mut self.cb_read_buf);
        if self
            .channel
            .send_rpc_with_cancel(
                FrameStatus::Ok,
                0,
                0,
                RpcOp::Shutdown,
                &(),
                Some(timeout),
                None,
            )
            .is_ok()
        {
            let _ = self
                .channel
                .with_recv_frame(Some(timeout), None, |_| Ok(()));
        }
        self.channel.close();
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(100) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SpawnJob {
    cmd: Command,
    reply: mpsc::SyncSender<std::io::Result<Child>>,
}

struct PoolSlots {
    idle: VecDeque<Option<OopWorker>>,
}

/// Bounded pool of isolated single-threaded `ads-plugin-host` worker processes.
pub struct OutOfProcessPool {
    plugin_id: String,
    kind: PluginKind,
    pool_kind: PoolKind,
    library_path: PathBuf,
    module_dir: PathBuf,
    cfg_json: Vec<u8>,
    host_binary: PathBuf,
    frame_deadline: Duration,
    init_deadline: Duration,
    max_frame_payload_bytes: u32,
    child_memory_limit_bytes: Option<u64>,
    child_cpu_limit_secs: Option<u64>,
    pool_size: usize,
    governor: Arc<MemoryGovernor>,
    supervisor: Arc<Mutex<PluginSupervisor>>,
    slots: Mutex<PoolSlots>,
    slot_available: Condvar,
    next_call_id: AtomicU64,
    spawned_workers: AtomicU64,
    // Dedicated spawner thread keeps Linux `PR_SET_PDEATHSIG(SIGKILL)` bound to the pool's
    // lifetime rather than ephemeral caller threads.
    spawner_tx: Mutex<Option<mpsc::Sender<SpawnJob>>>,
    spawner_handle: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for OutOfProcessPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutOfProcessPool")
            .field("plugin_id", &self.plugin_id)
            .field("kind", &self.kind)
            .field("pool_size", &self.pool_size)
            .field("frame_deadline", &self.frame_deadline)
            .field("init_deadline", &self.init_deadline)
            .finish_non_exhaustive()
    }
}

impl Drop for OutOfProcessPool {
    fn drop(&mut self) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(slot) = slots.idle.pop_front() {
            if let Some(worker) = slot {
                worker.shutdown_gracefully(Duration::from_millis(100));
            }
        }
        drop(slots);
        self.spawner_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = self
            .spawner_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

impl OutOfProcessPool {
    /// Creates an out-of-process worker pool from a runtime-verified installed module.
    pub fn from_verified(
        verified: &VerifiedInstalledModule,
        cfg_json: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        config: OutOfProcessPoolConfig,
    ) -> Result<Self, PluginError> {
        Self::new(
            verified.module.id.clone(),
            verified.module.kind,
            verified.artifact_path.clone(),
            verified.module_dir.clone(),
            cfg_json,
            governor,
            config,
        )
    }

    /// Creates an out-of-process worker pool from a runtime-verified installed module,
    /// sharing an external [`PluginSupervisor`] (eliminating supervisor split-brain).
    pub fn from_verified_with_supervisor(
        verified: &VerifiedInstalledModule,
        cfg_json: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        config: OutOfProcessPoolConfig,
        supervisor: Arc<Mutex<PluginSupervisor>>,
    ) -> Result<Self, PluginError> {
        Self::new_with_supervisor(
            verified.module.id.clone(),
            verified.module.kind,
            verified.artifact_path.clone(),
            verified.module_dir.clone(),
            cfg_json,
            governor,
            config,
            supervisor,
        )
    }

    /// Creates a new out-of-process worker pool for a native `ADS_ABI_V1` library.
    pub fn new(
        plugin_id: impl Into<String>,
        kind: PluginKind,
        library_path: PathBuf,
        module_dir: PathBuf,
        cfg_json: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        config: OutOfProcessPoolConfig,
    ) -> Result<Self, PluginError> {
        let plugin_id_str = plugin_id.into();
        let supervisor = Arc::new(Mutex::new(PluginSupervisor::new(
            plugin_id_str.clone(),
            kind,
            Arc::clone(&governor),
            config.max_consecutive_faults,
        )));
        Self::new_with_supervisor(
            plugin_id_str,
            kind,
            library_path,
            module_dir,
            cfg_json,
            governor,
            config,
            supervisor,
        )
    }

    /// Creates a new out-of-process worker pool sharing an external [`PluginSupervisor`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_supervisor(
        plugin_id: impl Into<String>,
        kind: PluginKind,
        library_path: PathBuf,
        module_dir: PathBuf,
        cfg_json: Vec<u8>,
        governor: Arc<MemoryGovernor>,
        config: OutOfProcessPoolConfig,
        supervisor: Arc<Mutex<PluginSupervisor>>,
    ) -> Result<Self, PluginError> {
        let config = config.for_kind(kind);
        let host_binary = match config.host_binary_override {
            Some(path) => path,
            None => resolve_plugin_host_binary()?,
        };
        let pool_size = effective_pool_size(
            config.effective_cpu_threads,
            config.max_oop_workers,
            config.memory_profile,
        );
        let plugin_id_str = plugin_id.into();
        let mut idle = VecDeque::with_capacity(pool_size);
        for _ in 0..pool_size {
            idle.push_back(None);
        }

        let (spawner_tx, spawner_rx) = mpsc::channel::<SpawnJob>();
        let spawner_handle = thread::Builder::new()
            .name(format!("ads-oop-spawner-{plugin_id_str}"))
            .spawn(move || {
                while let Ok(mut job) = spawner_rx.recv() {
                    let res = job.cmd.spawn();
                    let _ = job.reply.send(res);
                }
            })
            .map_err(PluginError::Io)?;

        let effective_init_deadline = config.init_deadline.unwrap_or(config.frame_deadline);

        Ok(Self {
            plugin_id: plugin_id_str,
            kind,
            pool_kind: pool_for_kind(kind),
            library_path,
            module_dir,
            cfg_json,
            host_binary,
            frame_deadline: config.frame_deadline,
            init_deadline: effective_init_deadline,
            max_frame_payload_bytes: config.max_frame_payload_bytes,
            child_memory_limit_bytes: config.child_memory_limit_bytes,
            child_cpu_limit_secs: config.child_cpu_limit_secs,
            pool_size,
            governor,
            supervisor,
            slots: Mutex::new(PoolSlots { idle }),
            slot_available: Condvar::new(),
            next_call_id: AtomicU64::new(1),
            spawned_workers: AtomicU64::new(0),
            spawner_tx: Mutex::new(Some(spawner_tx)),
            spawner_handle: Mutex::new(Some(spawner_handle)),
        })
    }

    /// Returns the configured worker pool size.
    #[must_use]
    pub const fn pool_size(&self) -> usize {
        self.pool_size
    }

    /// Returns the effective active heartbeat frame deadline.
    #[must_use]
    pub const fn frame_deadline(&self) -> Duration {
        self.frame_deadline
    }

    /// Returns the effective worker initialization (`RpcOp::Init`) deadline.
    #[must_use]
    pub const fn init_deadline(&self) -> Duration {
        self.init_deadline
    }

    /// Returns the total number of `ads-plugin-host` worker processes spawned by this pool.
    #[must_use]
    pub fn spawned_worker_count(&self) -> u64 {
        self.spawned_workers.load(Ordering::Relaxed)
    }

    /// Returns the effective child OS memory limit (`None` for [`PluginKind::Analyzer`]).
    #[must_use]
    pub const fn child_memory_limit_bytes(&self) -> Option<u64> {
        self.child_memory_limit_bytes
    }

    /// Returns the effective child OS CPU time limit in seconds (`RLIMIT_CPU` on Unix).
    #[must_use]
    pub const fn child_cpu_limit_secs(&self) -> Option<u64> {
        self.child_cpu_limit_secs
    }

    /// Returns the current [`PluginState`] from the pool's [`PluginSupervisor`].
    #[must_use]
    pub fn supervisor_state(&self) -> PluginState {
        self.supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state()
    }

    /// Returns a [`PluginFaultSummary`] snapshot from the pool's [`PluginSupervisor`].
    #[must_use]
    pub fn fault_summary(&self) -> PluginFaultSummary {
        self.supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fault_summary()
    }

    /// Eagerly spawns and initializes an isolated worker (`dlopen` + `init()`), returning the
    /// worker to the idle pool on success.
    pub fn warmup(&self) -> Result<(), PluginError> {
        let _guard = self.checkout_worker(None)?;
        Ok(())
    }

    /// Queries v1.2 `get_capabilities`.
    pub fn extractor_capabilities(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<RuntimeExtractorCapabilities>, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        let mut guard = self.checkout_worker(sig)?;
        let call_id = self.next_call_id();
        let res = self.run_simple_rpc::<(), RpcCapsResp>(
            &mut guard,
            call_id,
            RpcOp::GetCapabilities,
            &(),
            sig,
        );
        self.finish_worker_call(guard, res, sig)
            .map(|r| r.capabilities)
    }

    /// Invokes `probe`.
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
        let mut guard = self.checkout_worker(cancel)?;
        let call_id = self.next_call_id();
        let req = RpcProbeReqRef { info };
        let res = self.run_simple_rpc::<RpcProbeReqRef<'_>, RpcProbeResp>(
            &mut guard,
            call_id,
            RpcOp::Probe,
            &req,
            cancel,
        );
        self.finish_worker_call(guard, res, cancel)
            .map(|r| RuntimeExtractorTierScore {
                supported: r.supported,
                probe_match: r.probe_match,
                confidence: r.confidence,
                tier: r.tier,
                priority: r.priority,
            })
    }

    /// Invokes `extract_stream_v2` with bidirectional v1.2 callbacks and active heartbeat deadline.
    pub fn extract_stream(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        self.extract_stream_with_cancel(source, ctx, sink, cancel.map(CancelSignal::Flag))
    }

    pub(crate) fn extract_stream_with_cancel<'a>(
        &self,
        source: &mut dyn RuntimeExtractorSource,
        ctx: &RuntimeExtractContext,
        sink: &mut dyn RuntimeExtractorSink<'a>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<RuntimeExtractOutcome, PluginError> {
        let mut guard = self.checkout_worker(cancel)?;
        let call_id = self.next_call_id();
        let req = RpcExtractReq {
            total_len: source.total_len(),
            is_random_access: source.is_random_access(),
            ctx: ctx.clone(),
        };

        let mut cache = ReadAheadCache::new(Arc::clone(&self.governor), self.pool_kind);
        let mut children: BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>> = BTreeMap::new();
        let mut next_child_id: u64 = 1;
        let mut host_cancelled = false;
        let mut handler = ExtractRpcHandler {
            pool: self,
            source,
            cache: &mut cache,
            sink,
            children: &mut children,
            next_child_id: &mut next_child_id,
            cancel,
        };

        let res = self.run_callback_rpc::<RpcExtractReq, RpcExtractResp, _>(
            &mut guard,
            call_id,
            RpcOp::ExtractStreamV2,
            &req,
            &mut host_cancelled,
            &mut handler,
        );

        // Abort any leaked child streams if extraction errored or timed out.
        for (_, child) in children {
            child.abort();
        }
        drop(cache);

        self.finish_worker_call_with_cancel_state(guard, res, cancel, host_cancelled)
            .map(|r| r.outcome)
    }

    /// Invokes v1.2 `resolve_locator_text`.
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
        let mut guard = self.checkout_worker(cancel)?;
        let call_id = self.next_call_id();
        let req = RpcResolveLocatorReq {
            total_len: source.total_len(),
            is_random_access: source.is_random_access(),
            segments: segments.to_vec(),
        };
        let mut cache = ReadAheadCache::new(Arc::clone(&self.governor), self.pool_kind);
        let mut host_cancelled = false;
        let mut handler = SourceOnlyRpcHandler {
            pool: self,
            source,
            cache: &mut cache,
            cancel,
        };
        let res = self.run_callback_rpc::<RpcResolveLocatorReq, RpcResolveLocatorResp, _>(
            &mut guard,
            call_id,
            RpcOp::ResolveLocatorText,
            &req,
            &mut host_cancelled,
            &mut handler,
        );
        drop(cache);
        self.finish_worker_call_with_cancel_state(guard, res, cancel, host_cancelled)
            .map(|mut r| r.resolved.take())
    }

    /// Invokes v1.2 `resolve_archive_entry` streaming the entry into `child_stream`.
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
        child_stream: Box<dyn RuntimeChildStream + 'a>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), PluginError> {
        let mut guard = self.checkout_worker(cancel)?;
        let call_id = self.next_call_id();
        let child_id = 1u64;
        let req = RpcResolveArchiveEntryReq {
            total_len: source.total_len(),
            is_random_access: source.is_random_access(),
            entry_path: entry_path.to_owned(),
            child_id,
        };
        let mut cache = ReadAheadCache::new(Arc::clone(&self.governor), self.pool_kind);
        let mut children: BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>> = BTreeMap::new();
        children.insert(child_id, child_stream);
        let mut host_cancelled = false;
        let mut handler = ArchiveResolveRpcHandler {
            pool: self,
            source,
            cache: &mut cache,
            children: &mut children,
            cancel,
        };

        let res = self.run_callback_rpc::<RpcResolveArchiveEntryReq, (), _>(
            &mut guard,
            call_id,
            RpcOp::ResolveArchiveEntry,
            &req,
            &mut host_cancelled,
            &mut handler,
        );
        for (_, child) in children {
            child.abort();
        }
        drop(cache);
        self.finish_worker_call_with_cancel_state(guard, res, cancel, host_cancelled)
    }

    /// Invokes `validate_batch` on an out-of-process `Validator` plugin.
    pub fn validate_batch(
        &self,
        detector_key: &str,
        candidates: &[&[u8]],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Verdict>, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        let mut guard = self.checkout_worker(sig)?;
        let call_id = self.next_call_id();
        let req = RpcValidateBatchReqRef {
            detector_key,
            candidates,
        };
        let res = self
            .run_simple_rpc::<RpcValidateBatchReqRef<'_>, RpcValidateBatchResp>(
                &mut guard,
                call_id,
                RpcOp::ValidateBatch,
                &req,
                sig,
            )
            .and_then(|resp| {
                if resp.verdicts.len() != candidates.len() {
                    return Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                        "validate_batch verdict count mismatch: expected {}, got {}",
                        candidates.len(),
                        resp.verdicts.len()
                    ))));
                }
                resp.verdicts
                    .into_iter()
                    .map(|b| match b {
                        0 => Ok(Verdict::Fail),
                        1 => Ok(Verdict::Pass),
                        2 => Ok(Verdict::Unknown),
                        other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                            "invalid validate_batch verdict byte {other}"
                        )))),
                    })
                    .collect::<Result<Vec<Verdict>, RpcCallError>>()
            });
        self.finish_worker_call(guard, res, sig)
    }

    /// Invokes `analyze_batch` on an out-of-process `Analyzer` plugin.
    pub fn analyze_batch(
        &self,
        chunks: &[RuntimeChunkInput],
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<RuntimeSpanFinding>, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        let mut guard = self.checkout_worker(sig)?;
        let call_id = self.next_call_id();
        let req = RpcAnalyzeBatchReqRef { chunks };
        let res = self.run_simple_rpc::<RpcAnalyzeBatchReqRef<'_>, RpcAnalyzeBatchResp>(
            &mut guard,
            call_id,
            RpcOp::AnalyzeBatch,
            &req,
            sig,
        );
        self.finish_worker_call(guard, res, sig).map(|mut r| {
            for f in &mut r.findings {
                f.signal_flags &= ADS_SPAN_SIGNAL_BOOST_ONLY;
            }
            r.findings
        })
    }

    /// Starts an out-of-process export session (`begin_export_v2`), holding a dedicated worker
    /// until `finish()` or `abort()` / `Drop`.
    pub fn begin_export<'a>(
        &'a self,
        meta_json: &[u8],
        mut sink: Box<dyn RuntimeExportSink + 'a>,
        cancel: Option<&'a AtomicBool>,
    ) -> Result<OutOfProcessExportSession<'a>, PluginError> {
        let sig = cancel.map(CancelSignal::Flag);
        let mut guard = self.checkout_worker(sig)?;
        let call_id = self.next_call_id();
        let req = RpcBeginExportReq {
            meta_json: meta_json.to_vec(),
        };
        let mut host_cancelled = false;
        let res = {
            let mut handler = ExportRpcHandler {
                pool: self,
                sink: &mut *sink,
                cancel: sig,
            };
            self.run_callback_rpc::<RpcBeginExportReq, (), _>(
                &mut guard,
                call_id,
                RpcOp::BeginExportV2,
                &req,
                &mut host_cancelled,
                &mut handler,
            )
        };
        match res {
            Ok(()) => {
                let half_max_frame = ((self.max_frame_payload_bytes as usize) / 2).max(1);
                let max_batch_bytes = MAX_OOP_BULK_CHUNK_BYTES.min(half_max_frame);
                Ok(OutOfProcessExportSession {
                    pool: self,
                    guard: Some(guard),
                    sink,
                    cancel,
                    max_batch_bytes,
                    pending: BufferedExportItems::new(),
                    finished: false,
                })
            }
            Err(err) => {
                let err =
                    self.handle_rpc_failure_with_cancel_state(guard, err, sig, host_cancelled);
                Err(err)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Internal pool & RPC machinery
    // -----------------------------------------------------------------------

    fn next_call_id(&self) -> u64 {
        self.next_call_id.fetch_add(1, Ordering::Relaxed)
    }

    fn checkout_worker(
        &self,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<WorkerGuard<'_>, PluginError> {
        if self.supervisor_state() == PluginState::DisabledFaulted {
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: format!(
                    "plugin '{}' is DisabledFaulted and bypassed",
                    self.plugin_id
                ),
            });
        }

        // Queue wait: NEVER starts `frame_deadline`! Only checks `cancel`.
        let worker_opt = {
            let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if cancel.is_some_and(CancelSignal::is_cancelled) {
                    return Err(PluginError::PluginInvocationFailed {
                        status: ADS_ERR_CANCELLED,
                        message: String::from("cancelled while waiting for OOP worker"),
                    });
                }
                if let Some(slot) = slots.idle.pop_front() {
                    break slot;
                }
                let (next_slots, _) = self
                    .slot_available
                    .wait_timeout(slots, Duration::from_millis(25))
                    .unwrap_or_else(PoisonError::into_inner);
                slots = next_slots;
            }
        };

        let mut guard = WorkerGuard {
            pool: self,
            worker: worker_opt,
        };

        if guard.worker.is_none() {
            match self.spawn_and_init_worker(cancel) {
                Ok(w) => guard.worker = Some(w),
                Err(err) => {
                    if !cancel.is_some_and(CancelSignal::is_cancelled) {
                        self.record_supervisor_fault(&err);
                    }
                    return Err(err);
                }
            }
        }

        if let Some(w) = guard.worker.as_ref() {
            w.channel.reset_call_cancelled();
        }

        Ok(guard)
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_and_init_worker(
        &self,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<OopWorker, PluginError> {
        let codec = ShmFrameCodec::new(
            self.max_frame_payload_bytes,
            self.frame_deadline.max(self.init_deadline),
        );
        let (mut channel, child_args, post_spawn) = ShmChannel::create_host(codec)?;

        let mut cmd = Command::new(&self.host_binary);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let inherit_fds = [
                child_args.shm_fd,
                child_args.h2c_notify_read_fd,
                child_args.c2h_notify_write_fd,
            ];
            cmd.arg("--shm-fd")
                .arg(child_args.shm_fd.to_string())
                .arg("--h2c-fd")
                .arg(child_args.h2c_notify_read_fd.to_string())
                .arg("--c2h-fd")
                .arg(child_args.c2h_notify_write_fd.to_string())
                .arg("--ppid")
                .arg(std::process::id().to_string());
            // SAFETY: Async-signal-safe `fcntl(F_GETFD/F_SETFD)` clearing `FD_CLOEXEC` strictly on
            // this worker's 3 descriptors so no other worker's fds leak across `exec`.
            #[allow(unsafe_code)]
            unsafe {
                cmd.pre_exec(move || {
                    for fd in inherit_fds {
                        crate::oop::shm::clear_cloexec(fd)?;
                    }
                    Ok(())
                });
            }
        }
        #[cfg(windows)]
        {
            cmd.arg("--shm-name").arg(&child_args.mapping_name);
        }
        if let Some(limit) = self.child_memory_limit_bytes {
            cmd.arg("--mem-limit").arg(limit.to_string());
        }
        if let Some(secs) = self.child_cpu_limit_secs {
            cmd.arg("--cpu-limit").arg(secs.to_string());
        }
        cmd.arg("--max-frame-bytes")
            .arg(self.max_frame_payload_bytes.to_string());

        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        {
            let tx_guard = self
                .spawner_tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(tx) = tx_guard.as_ref() else {
                return Err(PluginError::PluginInitFailed {
                    status: 1,
                    message: String::from("OOP pool spawner thread stopped"),
                });
            };
            tx.send(SpawnJob {
                cmd,
                reply: reply_tx,
            })
            .map_err(|_| PluginError::PluginInitFailed {
                status: 1,
                message: String::from("OOP pool spawner channel closed"),
            })?;
        }
        let mut child = reply_rx
            .recv()
            .map_err(|_| PluginError::PluginInitFailed {
                status: 1,
                message: String::from("OOP pool spawner thread terminated"),
            })?
            .map_err(|err| PluginError::PluginInitFailed {
                status: 1,
                message: format!(
                    "failed to spawn ads-plugin-host '{}': {err}",
                    self.host_binary.display()
                ),
            })?;
        // Close child-side pipe ends in parent immediately after spawn so EOF works on crash.
        drop(post_spawn);
        self.spawned_workers.fetch_add(1, Ordering::Relaxed);

        #[cfg(windows)]
        let job = {
            use std::os::windows::io::AsRawHandle;
            match crate::oop::containment::WindowsJobGuard::assign_child(
                child.as_raw_handle(),
                self.child_memory_limit_bytes,
            ) {
                Ok(j) => j,
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PluginError::Io(err));
                }
            }
        };

        // Send `RpcOp::Init` with active deadline.
        let init_req = RpcInitReq {
            library_path: self.library_path.to_string_lossy().into_owned(),
            module_dir: self.module_dir.to_string_lossy().into_owned(),
            kind: self.kind,
            cfg_json: self.cfg_json.clone(),
        };
        let call_id = self.next_call_id();
        let init_outcome: Result<RpcInitResp, RpcCallError> = (|| {
            channel
                .send_rpc_with_cancel(
                    FrameStatus::Ok,
                    call_id,
                    0,
                    RpcOp::Init,
                    &init_req,
                    Some(self.init_deadline),
                    cancel,
                )
                .map_err(RpcCallError::Ipc)?;
            let mut rx_buf = Zeroizing::new(Vec::new());
            let frame = channel
                .recv_frame_into(&mut rx_buf, Some(self.init_deadline), cancel)
                .map_err(RpcCallError::Ipc)?;
            let res = (|| {
                let pkt = decode_rpc_packet_borrowed(frame.payload).map_err(RpcCallError::Ipc)?;
                if pkt.call_id != call_id {
                    return Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                        "RPC call_id mismatch: expected {call_id}, got {}",
                        pkt.call_id
                    ))));
                }
                match pkt.op {
                    RpcOp::ResponseOk => decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc),
                    RpcOp::ResponseErr => {
                        let err: RpcErrorBody =
                            decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                        Err(RpcCallError::Plugin(PluginError::PluginInitFailed {
                            status: err.status,
                            message: err.message,
                        }))
                    }
                    other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                        "unexpected Init response op {other:?}"
                    )))),
                }
            })();
            scrub_and_reset_scratch(&mut rx_buf);
            res
        })();

        match init_outcome {
            Ok(_resp) => Ok(OopWorker {
                child,
                channel,
                rx_buf: Zeroizing::new(Vec::new()),
                cb_read_buf: Zeroizing::new(Vec::new()),
                #[cfg(windows)]
                _job: job,
            }),
            Err(err) => {
                channel.close();
                let _ = child.kill();
                let _ = child.wait();
                Err(match err {
                    RpcCallError::Ipc(f) => PluginError::Ipc(f),
                    RpcCallError::Plugin(p) => p,
                })
            }
        }
    }

    fn run_simple_rpc<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        guard: &mut WorkerGuard<'_>,
        call_id: u64,
        op: RpcOp,
        req: &Req,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<Resp, RpcCallError> {
        let mut host_cancelled = false;
        let mut handler = SimpleRpcHandler { cancel };
        self.run_callback_rpc(guard, call_id, op, req, &mut host_cancelled, &mut handler)
    }

    fn run_callback_rpc<Req, Resp, H>(
        &self,
        guard: &mut WorkerGuard<'_>,
        call_id: u64,
        op: RpcOp,
        req: &Req,
        host_cancelled_out: &mut bool,
        handler: &mut H,
    ) -> Result<Resp, RpcCallError>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
        H: RpcCallbackHandler,
    {
        let worker = guard.worker.as_mut().ok_or_else(|| {
            RpcCallError::Ipc(IpcFault::TruncatedOrTimedOutFrame(String::from(
                "missing worker instance",
            )))
        })?;

        let observed_cancel = std::cell::Cell::new(*host_cancelled_out);
        if handler.is_cancelled() {
            observed_cancel.set(true);
            worker.channel.set_call_cancelled();
        }

        let send_res = {
            let probe = || {
                let c = handler.is_cancelled();
                if c {
                    observed_cancel.set(true);
                }
                c
            };
            worker.channel.send_rpc_with_probe(
                FrameStatus::Ok,
                call_id,
                0,
                op,
                req,
                Some(self.frame_deadline),
                Some(&probe),
            )
        };
        *host_cancelled_out |= observed_cancel.get();
        send_res.map_err(RpcCallError::Ipc)?;

        // Active heartbeat clock starts strictly now (on active execution, never on queue wait!).
        let mut last_activity = Instant::now();
        loop {
            let elapsed = last_activity.elapsed();
            if elapsed >= self.frame_deadline {
                *host_cancelled_out |= handler.is_cancelled();
                return Err(RpcCallError::Ipc(IpcFault::TruncatedOrTimedOutFrame(
                    format!(
                        "active RPC heartbeat exceeded deadline {}ms",
                        self.frame_deadline.as_millis()
                    ),
                )));
            }
            let remaining = self.frame_deadline.saturating_sub(elapsed);
            let frame_res = {
                let probe = || {
                    let c = handler.is_cancelled();
                    if c {
                        observed_cancel.set(true);
                    }
                    c
                };
                worker.channel.recv_frame_into_with_probe(
                    &mut worker.rx_buf,
                    Some(remaining),
                    Some(&probe),
                )
            };
            *host_cancelled_out |= observed_cancel.get();
            let frame = frame_res.map_err(RpcCallError::Ipc)?;

            let step = (|| -> Result<Option<Result<Resp, RpcCallError>>, RpcCallError> {
                let pkt = decode_rpc_packet_borrowed(frame.payload).map_err(RpcCallError::Ipc)?;
                if pkt.call_id != call_id {
                    return Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                        "RPC call_id mismatch: expected {call_id}, got {}",
                        pkt.call_id
                    ))));
                }
                match pkt.op {
                    RpcOp::ResponseOk => {
                        Ok(Some(decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)))
                    }
                    RpcOp::ResponseErr => {
                        let err: RpcErrorBody =
                            decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                        Ok(Some(Err(RpcCallError::Plugin(
                            PluginError::PluginInvocationFailed {
                                status: err.status,
                                message: err.message,
                            },
                        ))))
                    }
                    _ => {
                        handler.on_callback(&pkt, &mut worker.channel, &mut worker.cb_read_buf)?;
                        if handler.is_cancelled() {
                            observed_cancel.set(true);
                            worker.channel.set_call_cancelled();
                        }
                        Ok(None)
                    }
                }
            })();
            scrub_and_reset_scratch(&mut worker.rx_buf);
            *host_cancelled_out |= observed_cancel.get();

            if let Some(done) = step? {
                return done;
            }
            // Reset heartbeat on every valid callback exchange!
            last_activity = Instant::now();
        }
    }

    fn finish_worker_call<T>(
        &self,
        guard: WorkerGuard<'_>,
        res: Result<T, RpcCallError>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<T, PluginError> {
        self.finish_worker_call_with_cancel_state(guard, res, cancel, false)
    }

    fn finish_worker_call_with_cancel_state<T>(
        &self,
        guard: WorkerGuard<'_>,
        res: Result<T, RpcCallError>,
        cancel: Option<CancelSignal<'_>>,
        host_cancelled: bool,
    ) -> Result<T, PluginError> {
        match res {
            Ok(val) => {
                self.supervisor
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_success();
                drop(guard);
                Ok(val)
            }
            Err(err) => {
                Err(self.handle_rpc_failure_with_cancel_state(guard, err, cancel, host_cancelled))
            }
        }
    }

    fn handle_rpc_failure_with_cancel_state(
        &self,
        mut guard: WorkerGuard<'_>,
        err: RpcCallError,
        cancel: Option<CancelSignal<'_>>,
        host_cancelled: bool,
    ) -> PluginError {
        // Strictly trust host-side cancellation state; NEVER read `ShmHeader::call_cancelled`
        // (which resides in writable shared memory mapped into the untrusted child process).
        let was_cancelled = host_cancelled || cancel.is_some_and(CancelSignal::is_cancelled);
        match err {
            RpcCallError::Plugin(plugin_err) => {
                // Application-level plugin error: worker process is still healthy.
                drop(guard);
                plugin_err
            }
            RpcCallError::Ipc(fault) => {
                // Kill + reap worker so no zombie or stuck process lingers.
                if let Some(worker) = guard.worker.take() {
                    worker.terminate();
                }
                drop(guard);
                if !was_cancelled {
                    let mut sup = self
                        .supervisor
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if sup.state() != PluginState::DisabledFaulted {
                        sup.record_ipc_fault(&fault);
                    }
                }
                PluginError::Ipc(fault)
            }
        }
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

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn dispatch_extract_callback<'a>(
        &self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
        source: &mut dyn RuntimeExtractorSource,
        cache: &mut ReadAheadCache,
        sink: &mut dyn RuntimeExtractorSink<'a>,
        children: &mut BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>>,
        next_child_id: &mut u64,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), RpcCallError> {
        match pkt.op {
            RpcOp::CbRead | RpcOp::CbReadAt => {
                self.dispatch_source_only_callback(pkt, ch, cb_read_buf, source, cache, cancel)
            }
            RpcOp::CbEmitChunkV2 => {
                let req: RpcCbEmitChunkReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let lease_res = self
                    .governor
                    .try_acquire_lease(self.pool_kind, req.text.len() as u64)
                    .map_err(|e| RpcCallError::Plugin(PluginError::QuotaExceeded(e)));
                let cb_res = match lease_res {
                    Ok(_l) => sink.emit_chunk(
                        &req.text,
                        req.base_offset,
                        req.encoding.as_deref(),
                        req.offset_map.as_ref(),
                    ),
                    Err(RpcCallError::Plugin(e)) => Err(e),
                    Err(RpcCallError::Ipc(f)) => return Err(RpcCallError::Ipc(f)),
                };
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbPushLocatorV2 => {
                let req: RpcCbPushLocatorReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cb_res = sink.push_locator(req.segment);
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbPopLocator => {
                sink.pop_locator();
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_ok(ch, pkt, &(), self.frame_deadline, cancel)
            }
            RpcOp::CbOpenChildStreamV2 => {
                let req: RpcCbOpenChildReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let open_res = sink.open_child_stream(
                    &req.entry_path,
                    req.known_len,
                    req.locator,
                    req.mime_hint.as_deref(),
                );
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                match open_res {
                    Ok(child) => {
                        let cid = *next_child_id;
                        *next_child_id = next_child_id.saturating_add(1);
                        children.insert(cid, child);
                        send_cb_ok(
                            ch,
                            pkt,
                            &RpcCbOpenChildResp { child_id: cid },
                            self.frame_deadline,
                            cancel,
                        )
                    }
                    Err(err) => send_cb_err(ch, pkt, &err, self.frame_deadline, cancel),
                }
            }
            RpcOp::CbChildWrite | RpcOp::CbChildFinish | RpcOp::CbChildAbort => {
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                self.dispatch_child_callback(pkt, ch, children, cancel)
            }
            RpcOp::CbEmitRecordBatchV2 => {
                let req: RpcCbEmitRecordBatchReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cb_res = sink.emit_record_batch(&req.fields);
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbEmitRecordBatchMulti => {
                let req: RpcCbEmitRecordBatchMultiReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let mut cb_res = Ok(());
                for row in &req.rows {
                    if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                        ch.set_call_cancelled();
                        cb_res = Err(PluginError::PluginInvocationFailed {
                            status: ADS_ERR_CANCELLED,
                            message: String::from("extraction cancelled"),
                        });
                        break;
                    }
                    if let Err(err) = sink.emit_record_batch(row) {
                        cb_res = Err(err);
                        break;
                    }
                }
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbEmitProgress => {
                let req: RpcCbEmitProgressReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cb_res = sink.emit_progress(&req.progress);
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbEscalate => {
                let req: RpcCbEscalateReq = decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cb_res = sink.escalate(req.reason_code, &req.detail);
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbSkip => {
                let req: RpcCbSkipReq = decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cb_res = sink.skip(req.reason_code);
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbCheckCancelled => {
                let cancelled =
                    sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled);
                if cancelled {
                    ch.set_call_cancelled();
                }
                send_cb_ok(
                    ch,
                    pkt,
                    &RpcCbCancelledResp { cancelled },
                    self.frame_deadline,
                    cancel,
                )
            }
            other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                "unexpected extract callback op {other:?}"
            )))),
        }
    }

    fn dispatch_source_only_callback(
        &self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
        source: &mut dyn RuntimeExtractorSource,
        cache: &mut ReadAheadCache,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), RpcCallError> {
        match pkt.op {
            RpcOp::CbRead => {
                let req: RpcCbReadReq = decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cap = usize::try_from(req.max_bytes)
                    .unwrap_or(MAX_OOP_BULK_CHUNK_BYTES)
                    .min(MAX_OOP_BULK_CHUNK_BYTES);
                let _lease = match self.governor.try_acquire_lease(self.pool_kind, cap as u64) {
                    Ok(l) => l,
                    Err(e) => {
                        return send_cb_err(
                            ch,
                            pkt,
                            &PluginError::QuotaExceeded(e),
                            self.frame_deadline,
                            cancel,
                        );
                    }
                };
                scrub_and_reset_scratch(cb_read_buf);
                cb_read_buf.resize(cap, 0);
                let read_res = source.read(&mut cb_read_buf[..cap]);
                let send_res = match read_res {
                    Ok(n) => {
                        let n = n.min(cap);
                        send_cb_ok(
                            ch,
                            pkt,
                            &RpcCbReadRespRef {
                                data: &cb_read_buf[..n],
                            },
                            self.frame_deadline,
                            cancel,
                        )
                    }
                    Err(err) => send_cb_err(ch, pkt, &err, self.frame_deadline, cancel),
                };
                // Explicitly zeroize the full `cap` slice BEFORE `.clear()` so no read residue lingers.
                cb_read_buf[..cap].zeroize();
                scrub_and_reset_scratch(cb_read_buf);
                send_res
            }
            RpcOp::CbReadAt => {
                let req: RpcCbReadAtReq = decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let cap = usize::try_from(req.max_bytes)
                    .unwrap_or(MAX_OOP_BULK_CHUNK_BYTES)
                    .min(MAX_OOP_BULK_CHUNK_BYTES);
                match cache.read_at(source, req.offset, cap) {
                    Ok(data) => send_cb_ok(
                        ch,
                        pkt,
                        &RpcCbReadRespRef { data },
                        self.frame_deadline,
                        cancel,
                    ),
                    Err(err) => send_cb_err(ch, pkt, &err, self.frame_deadline, cancel),
                }
            }
            other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                "unexpected source callback op {other:?}"
            )))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_archive_resolve_callback<'a>(
        &self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
        source: &mut dyn RuntimeExtractorSource,
        cache: &mut ReadAheadCache,
        children: &mut BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), RpcCallError> {
        match pkt.op {
            RpcOp::CbRead | RpcOp::CbReadAt => {
                self.dispatch_source_only_callback(pkt, ch, cb_read_buf, source, cache, cancel)
            }
            RpcOp::CbChildWrite | RpcOp::CbChildFinish | RpcOp::CbChildAbort => {
                self.dispatch_child_callback(pkt, ch, children, cancel)
            }
            other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                "unexpected resolve_archive_entry callback op {other:?}"
            )))),
        }
    }

    fn dispatch_child_callback<'a>(
        &self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        children: &mut BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>>,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), RpcCallError> {
        match pkt.op {
            RpcOp::CbChildWrite => {
                let req: RpcCbChildWriteReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let _lease = match self
                    .governor
                    .try_acquire_lease(self.pool_kind, req.data.len() as u64)
                {
                    Ok(l) => l,
                    Err(e) => {
                        return send_cb_err(
                            ch,
                            pkt,
                            &PluginError::QuotaExceeded(e),
                            self.frame_deadline,
                            cancel,
                        );
                    }
                };
                let res = match children.get_mut(&req.child_id) {
                    Some(child) => child.write(&req.data),
                    None => Err(PluginError::PluginInvocationFailed {
                        status: 1,
                        message: format!("unknown child_id {}", req.child_id),
                    }),
                };
                send_cb_unit_result(ch, pkt, res, self.frame_deadline, cancel)
            }
            RpcOp::CbChildFinish => {
                let req: RpcCbChildIdReq = decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let res = match children.remove(&req.child_id) {
                    Some(child) => child.finish(),
                    None => Err(PluginError::PluginInvocationFailed {
                        status: 1,
                        message: format!("unknown child_id {}", req.child_id),
                    }),
                };
                send_cb_unit_result(ch, pkt, res, self.frame_deadline, cancel)
            }
            RpcOp::CbChildAbort => {
                let req: RpcCbChildIdReq = decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                if let Some(child) = children.remove(&req.child_id) {
                    child.abort();
                }
                send_cb_ok(ch, pkt, &(), self.frame_deadline, cancel)
            }
            other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                "unexpected child callback op {other:?}"
            )))),
        }
    }

    fn dispatch_export_callback(
        &self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        sink: &mut dyn RuntimeExportSink,
        cancel: Option<CancelSignal<'_>>,
    ) -> Result<(), RpcCallError> {
        match pkt.op {
            RpcOp::CbExportSinkWrite => {
                let req: RpcExportSinkWriteReq =
                    decode_rpc_body(pkt.body).map_err(RpcCallError::Ipc)?;
                let _lease = match self
                    .governor
                    .try_acquire_lease(self.pool_kind, req.data.len() as u64)
                {
                    Ok(l) => l,
                    Err(e) => {
                        if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                            ch.set_call_cancelled();
                        }
                        return send_cb_err(
                            ch,
                            pkt,
                            &PluginError::QuotaExceeded(e),
                            self.frame_deadline,
                            cancel,
                        );
                    }
                };
                let cb_res = sink.write(&req.data);
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbExportSinkFlush => {
                let cb_res = sink.flush();
                if sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled) {
                    ch.set_call_cancelled();
                }
                send_cb_unit_result(ch, pkt, cb_res, self.frame_deadline, cancel)
            }
            RpcOp::CbExportCheckCancelled => {
                let cancelled =
                    sink.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled);
                if cancelled {
                    ch.set_call_cancelled();
                }
                send_cb_ok(
                    ch,
                    pkt,
                    &RpcCbCancelledResp { cancelled },
                    self.frame_deadline,
                    cancel,
                )
            }
            other => Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
                "unexpected export callback op {other:?}"
            )))),
        }
    }
}

struct BufferedExportItems {
    items: Vec<RpcExportBatchItem>,
    approx_bytes: usize,
}

impl BufferedExportItems {
    const fn new() -> Self {
        Self {
            items: Vec::new(),
            approx_bytes: 0,
        }
    }

    fn clear_and_zeroize(&mut self) {
        for item in &mut self.items {
            item.zeroize_sensitive();
        }
        self.items.clear();
        self.approx_bytes = 0;
    }
}

impl Drop for BufferedExportItems {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

fn estimate_export_item_wire_bytes(item: &RpcExportBatchItem) -> usize {
    let opt_len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    match item {
        RpcExportBatchItem::Object(obj) => 192usize
            .saturating_add(obj.source_uri.len())
            .saturating_add(opt_len(&obj.format))
            .saturating_add(opt_len(&obj.skip_reason))
            .saturating_add(opt_len(&obj.error_message)),
        RpcExportBatchItem::Finding(f) => 288usize
            .saturating_add(f.source_uri.len())
            .saturating_add(opt_len(&f.format))
            .saturating_add(f.detector_key.len())
            .saturating_add(f.detector_name.len())
            .saturating_add(f.category.len())
            .saturating_add(opt_len(&f.jurisdiction))
            .saturating_add(f.masked_preview.len())
            .saturating_add(f.locator.len())
            .saturating_add(opt_len(&f.sanitized_context))
            .saturating_add(opt_len(&f.raw_value))
            .saturating_add(opt_len(&f.value_hmac)),
        RpcExportBatchItem::Distinct(d) => 208usize
            .saturating_add(d.detector_key.len())
            .saturating_add(d.detector_name.len())
            .saturating_add(d.category.len())
            .saturating_add(d.masked_preview.len())
            .saturating_add(opt_len(&d.raw_value))
            .saturating_add(opt_len(&d.value_hmac)),
    }
}

/// Active out-of-process export session holding a checked-out worker slot until `finish()` or `abort()`.
pub struct OutOfProcessExportSession<'a> {
    pool: &'a OutOfProcessPool,
    guard: Option<WorkerGuard<'a>>,
    sink: Box<dyn RuntimeExportSink + 'a>,
    cancel: Option<&'a AtomicBool>,
    max_batch_bytes: usize,
    pending: BufferedExportItems,
    finished: bool,
}

impl fmt::Debug for OutOfProcessExportSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutOfProcessExportSession")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl OutOfProcessExportSession<'_> {
    /// Buffers or flushes `WriteObjectV2` to the isolated worker.
    pub fn write_object(&mut self, obj: &RuntimeExportObject) -> Result<(), PluginError> {
        self.write_object_owned(obj.clone())
    }

    /// Buffers or flushes an owned [`RuntimeExportObject`] without cloning.
    pub fn write_object_owned(&mut self, obj: RuntimeExportObject) -> Result<(), PluginError> {
        self.enqueue_export_item(RpcExportBatchItem::Object(obj))
    }

    /// Buffers or flushes `WriteFindingV2` to the isolated worker.
    pub fn write_finding(&mut self, finding: &RuntimeExportFinding) -> Result<(), PluginError> {
        self.write_finding_owned(finding.clone())
    }

    /// Buffers or flushes an owned [`RuntimeExportFinding`] without cloning.
    pub fn write_finding_owned(
        &mut self,
        finding: RuntimeExportFinding,
    ) -> Result<(), PluginError> {
        self.enqueue_export_item(RpcExportBatchItem::Finding(finding))
    }

    /// Buffers or flushes `WriteDistinctV2` to the isolated worker.
    pub fn write_distinct(&mut self, distinct: &RuntimeExportDistinct) -> Result<(), PluginError> {
        self.write_distinct_owned(distinct.clone())
    }

    /// Buffers or flushes an owned [`RuntimeExportDistinct`] without cloning.
    pub fn write_distinct_owned(
        &mut self,
        distinct: RuntimeExportDistinct,
    ) -> Result<(), PluginError> {
        self.enqueue_export_item(RpcExportBatchItem::Distinct(distinct))
    }

    fn enqueue_export_item(&mut self, mut item: RpcExportBatchItem) -> Result<(), PluginError> {
        if self.finished || self.guard.is_none() {
            item.zeroize_sensitive();
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: String::from("OOP export session already closed"),
            });
        }

        let item_est = estimate_export_item_wire_bytes(&item);
        if !self.pending.items.is_empty()
            && self.pending.approx_bytes.saturating_add(item_est) > self.max_batch_bytes
            && let Err(err) = self.flush_pending_batch()
        {
            item.zeroize_sensitive();
            return Err(err);
        }

        if item_est > self.max_batch_bytes {
            let res = match &item {
                RpcExportBatchItem::Object(obj) => self.call_session_rpc(
                    RpcOp::WriteObjectV2,
                    &RpcWriteObjectReq {
                        object: obj.clone(),
                    },
                ),
                RpcExportBatchItem::Finding(finding) => {
                    self.call_session_rpc(RpcOp::WriteFindingV2, &RpcWriteFindingReqRef { finding })
                }
                RpcExportBatchItem::Distinct(distinct) => self
                    .call_session_rpc(RpcOp::WriteDistinctV2, &RpcWriteDistinctReqRef { distinct }),
            };
            item.zeroize_sensitive();
            return res;
        }

        self.pending.items.push(item);
        self.pending.approx_bytes = self.pending.approx_bytes.saturating_add(item_est);
        if self.pending.approx_bytes >= self.max_batch_bytes {
            self.flush_pending_batch()?;
        }
        Ok(())
    }

    fn send_export_items_slice(&mut self, items: &[RpcExportBatchItem]) -> Result<(), PluginError> {
        if items.is_empty() {
            return Ok(());
        }
        match self.call_session_rpc(
            RpcOp::WriteExportBatch,
            &RpcWriteExportBatchReqRef { items },
        ) {
            Ok(()) => Ok(()),
            Err(PluginError::Ipc(IpcFault::OversizedFrame { .. })) if items.len() > 1 => {
                let mid = items.len() / 2;
                self.send_export_items_slice(&items[..mid])?;
                self.send_export_items_slice(&items[mid..])
            }
            Err(err) => Err(err),
        }
    }

    fn flush_pending_batch(&mut self) -> Result<(), PluginError> {
        if self.pending.items.is_empty() {
            return Ok(());
        }
        let mut drained = std::mem::replace(&mut self.pending, BufferedExportItems::new());
        let res = self.send_export_items_slice(&drained.items);
        drained.clear_and_zeroize();
        res
    }

    /// Flushes any buffered export items, sends `FinishExport`, and returns the worker to the pool.
    pub fn finish(mut self) -> Result<(), PluginError> {
        self.flush_pending_batch()?;
        self.finished = true;
        let Some(mut guard) = self.guard.take() else {
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: String::from("OOP export session already closed"),
            });
        };
        let call_id = self.pool.next_call_id();
        let sig = self.cancel.map(CancelSignal::Flag);
        let mut host_cancelled = false;
        let res = {
            let mut handler = ExportRpcHandler {
                pool: self.pool,
                sink: &mut *self.sink,
                cancel: sig,
            };
            self.pool.run_callback_rpc::<(), (), _>(
                &mut guard,
                call_id,
                RpcOp::FinishExport,
                &(),
                &mut host_cancelled,
                &mut handler,
            )
        };
        match res {
            Ok(()) => {
                self.pool
                    .supervisor
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_success();
                drop(guard);
                Ok(())
            }
            Err(err) => {
                Err(self
                    .pool
                    .handle_rpc_failure_with_cancel_state(guard, err, sig, host_cancelled))
            }
        }
    }

    /// Sends `AbortExport` and returns the worker to the pool.
    pub fn abort(mut self) {
        self.abort_inner();
    }

    fn abort_inner(&mut self) {
        // Zeroize and drop any buffered export items WITHOUT flushing on `abort()` / `Drop`.
        self.pending.clear_and_zeroize();
        if self.finished {
            return;
        }
        self.finished = true;
        let Some(mut guard) = self.guard.take() else {
            return;
        };
        // Reset `call_cancelled` and send `AbortExport` with `cancel = None` so `abort_export`
        // still runs on the plugin even when the export was cancelled, allowing cleanup.
        if let Some(w) = guard.worker.as_ref() {
            w.channel.reset_call_cancelled();
        }
        let call_id = self.pool.next_call_id();
        let mut host_cancelled = false;
        let res = {
            let mut handler = ExportAbortRpcHandler {
                pool: self.pool,
                sink: &mut *self.sink,
            };
            self.pool.run_callback_rpc::<(), (), _>(
                &mut guard,
                call_id,
                RpcOp::AbortExport,
                &(),
                &mut host_cancelled,
                &mut handler,
            )
        };
        if let Err(err) = res {
            let _ = self.pool.handle_rpc_failure_with_cancel_state(
                guard,
                err,
                self.cancel.map(CancelSignal::Flag),
                self.sink.is_cancelled(),
            );
        }
    }

    fn call_session_rpc<Req: Serialize>(
        &mut self,
        op: RpcOp,
        req: &Req,
    ) -> Result<(), PluginError> {
        let Some(mut guard) = self.guard.take() else {
            return Err(PluginError::PluginInvocationFailed {
                status: 1,
                message: String::from("OOP export session already closed"),
            });
        };
        let call_id = self.pool.next_call_id();
        let sig = self.cancel.map(CancelSignal::Flag);
        let mut host_cancelled = false;
        let res = {
            let mut handler = ExportRpcHandler {
                pool: self.pool,
                sink: &mut *self.sink,
                cancel: sig,
            };
            self.pool.run_callback_rpc::<Req, (), _>(
                &mut guard,
                call_id,
                op,
                req,
                &mut host_cancelled,
                &mut handler,
            )
        };
        match res {
            Ok(()) => {
                self.guard = Some(guard);
                Ok(())
            }
            Err(RpcCallError::Plugin(plugin_err)) => {
                // Keep `guard` attached to this session so `abort()` / `Drop` sends `AbortExport`
                // and exits `handle_export_session` before the worker returns to the pool.
                self.guard = Some(guard);
                Err(plugin_err)
            }
            Err(RpcCallError::Ipc(fault @ IpcFault::OversizedFrame { .. })) => {
                // Local pre-transmit payload cap rejection: no bytes were written to SHM, so
                // `guard` remains usable for batch splitting or clean `AbortExport` cleanup.
                self.guard = Some(guard);
                Err(PluginError::Ipc(fault))
            }
            Err(err @ RpcCallError::Ipc(_)) => {
                self.finished = true;
                Err(self
                    .pool
                    .handle_rpc_failure_with_cancel_state(guard, err, sig, host_cancelled))
            }
        }
    }
}

impl Drop for OutOfProcessExportSession<'_> {
    fn drop(&mut self) {
        self.abort_inner();
    }
}

enum RpcCallError {
    Ipc(IpcFault),
    Plugin(PluginError),
}

trait RpcCallbackHandler {
    fn is_cancelled(&self) -> bool;
    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError>;
}

struct SimpleRpcHandler<'a> {
    cancel: Option<CancelSignal<'a>>,
}

impl RpcCallbackHandler for SimpleRpcHandler<'_> {
    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(CancelSignal::is_cancelled)
    }

    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        _ch: &mut ShmChannel,
        _cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError> {
        Err(RpcCallError::Ipc(IpcFault::CorruptFrame(format!(
            "unexpected callback {:?} during simple RPC",
            pkt.op
        ))))
    }
}

struct ExtractRpcHandler<'a, 'b> {
    pool: &'b OutOfProcessPool,
    source: &'b mut dyn RuntimeExtractorSource,
    cache: &'b mut ReadAheadCache,
    sink: &'b mut dyn RuntimeExtractorSink<'a>,
    children: &'b mut BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>>,
    next_child_id: &'b mut u64,
    cancel: Option<CancelSignal<'b>>,
}

impl RpcCallbackHandler for ExtractRpcHandler<'_, '_> {
    fn is_cancelled(&self) -> bool {
        self.sink.is_cancelled() || self.cancel.is_some_and(CancelSignal::is_cancelled)
    }

    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError> {
        self.pool.dispatch_extract_callback(
            pkt,
            ch,
            cb_read_buf,
            self.source,
            self.cache,
            self.sink,
            self.children,
            self.next_child_id,
            self.cancel,
        )
    }
}

struct SourceOnlyRpcHandler<'a> {
    pool: &'a OutOfProcessPool,
    source: &'a mut dyn RuntimeExtractorSource,
    cache: &'a mut ReadAheadCache,
    cancel: Option<CancelSignal<'a>>,
}

impl RpcCallbackHandler for SourceOnlyRpcHandler<'_> {
    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(CancelSignal::is_cancelled)
    }

    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError> {
        self.pool.dispatch_source_only_callback(
            pkt,
            ch,
            cb_read_buf,
            self.source,
            self.cache,
            self.cancel,
        )
    }
}

struct ArchiveResolveRpcHandler<'a, 'b> {
    pool: &'b OutOfProcessPool,
    source: &'b mut dyn RuntimeExtractorSource,
    cache: &'b mut ReadAheadCache,
    children: &'b mut BTreeMap<u64, Box<dyn RuntimeChildStream + 'a>>,
    cancel: Option<CancelSignal<'b>>,
}

impl RpcCallbackHandler for ArchiveResolveRpcHandler<'_, '_> {
    fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(CancelSignal::is_cancelled)
    }

    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError> {
        self.pool.dispatch_archive_resolve_callback(
            pkt,
            ch,
            cb_read_buf,
            self.source,
            self.cache,
            self.children,
            self.cancel,
        )
    }
}

struct ExportRpcHandler<'a> {
    pool: &'a OutOfProcessPool,
    sink: &'a mut dyn RuntimeExportSink,
    cancel: Option<CancelSignal<'a>>,
}

impl RpcCallbackHandler for ExportRpcHandler<'_> {
    fn is_cancelled(&self) -> bool {
        self.sink.is_cancelled() || self.cancel.is_some_and(CancelSignal::is_cancelled)
    }

    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        _cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError> {
        self.pool
            .dispatch_export_callback(pkt, ch, self.sink, self.cancel)
    }
}

struct ExportAbortRpcHandler<'a> {
    pool: &'a OutOfProcessPool,
    sink: &'a mut dyn RuntimeExportSink,
}

impl RpcCallbackHandler for ExportAbortRpcHandler<'_> {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn on_callback(
        &mut self,
        pkt: &RpcPacketRef<'_>,
        ch: &mut ShmChannel,
        _cb_read_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), RpcCallError> {
        self.pool.dispatch_export_callback(pkt, ch, self.sink, None)
    }
}

struct WorkerGuard<'a> {
    pool: &'a OutOfProcessPool,
    worker: Option<OopWorker>,
}

impl Drop for WorkerGuard<'_> {
    fn drop(&mut self) {
        let mut slots = self
            .pool
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        slots.idle.push_back(self.worker.take());
        self.pool.slot_available.notify_one();
    }
}

/// Host-side bounded read-ahead cache (`<= 256 KiB`) for `read_at` callbacks, holding its
/// `MemoryGovernor` [`BufferLease`] for as long as the cached window lives and automatically
/// zeroizing on drop to avoid PII residue.
struct ReadAheadCache {
    governor: Arc<MemoryGovernor>,
    pool: PoolKind,
    window_start: u64,
    window: Zeroizing<Vec<u8>>,
    lease: Option<BufferLease>,
}

impl ReadAheadCache {
    fn new(governor: Arc<MemoryGovernor>, pool: PoolKind) -> Self {
        Self {
            governor,
            pool,
            window_start: 0,
            window: Zeroizing::new(Vec::new()),
            lease: None,
        }
    }

    fn read_at(
        &mut self,
        source: &mut dyn RuntimeExtractorSource,
        offset: u64,
        max_bytes: usize,
    ) -> Result<&[u8], PluginError> {
        let cap = max_bytes.min(MAX_OOP_BULK_CHUNK_BYTES);
        if cap == 0 {
            return Ok(&[]);
        }

        let window_end = self.window_start.saturating_add(self.window.len() as u64);
        if !self.window.is_empty() && offset >= self.window_start && offset < window_end {
            let rel = usize::try_from(offset - self.window_start).unwrap_or(0);
            let avail = self.window.len().saturating_sub(rel);
            let take = avail.min(cap);
            return Ok(&self.window[rel..rel + take]);
        }

        // Scrub prior window & release lease before acquiring the new lease.
        scrub_and_reset_scratch(&mut self.window);
        self.lease = None;

        // Try full 256 KiB read-ahead window first; fall back to exact `cap` if pool quota is tight.
        let (fetch_len, lease) = if let Ok(l) = self
            .governor
            .try_acquire_lease(self.pool, MAX_OOP_BULK_CHUNK_BYTES as u64)
        {
            (MAX_OOP_BULK_CHUNK_BYTES, l)
        } else {
            let l = self.governor.try_acquire_lease(self.pool, cap as u64)?;
            (cap, l)
        };

        self.window.resize(fetch_len, 0);
        match source.read_at(offset, &mut self.window[..fetch_len]) {
            Ok(n) => {
                let n = n.min(fetch_len);
                if n < fetch_len {
                    self.window[n..fetch_len].zeroize();
                }
                self.window.truncate(n);
                self.window_start = offset;
                self.lease = Some(lease);
                let take = self.window.len().min(cap);
                Ok(&self.window[..take])
            }
            Err(err) => {
                self.window[..fetch_len].zeroize();
                scrub_and_reset_scratch(&mut self.window);
                Err(err)
            }
        }
    }
}

fn send_cb_ok<T: Serialize>(
    ch: &mut ShmChannel,
    pkt: &RpcPacketRef<'_>,
    val: &T,
    deadline: Duration,
    cancel: Option<CancelSignal<'_>>,
) -> Result<(), RpcCallError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        ch.set_call_cancelled();
    }
    ch.send_rpc_with_cancel(
        FrameStatus::Ok,
        pkt.call_id,
        pkt.stream_id,
        RpcOp::CbResponseOk,
        val,
        Some(deadline),
        cancel,
    )
    .map_err(RpcCallError::Ipc)?;
    Ok(())
}

fn send_cb_err(
    ch: &mut ShmChannel,
    pkt: &RpcPacketRef<'_>,
    err: &PluginError,
    deadline: Duration,
    cancel: Option<CancelSignal<'_>>,
) -> Result<(), RpcCallError> {
    if cancel.is_some_and(CancelSignal::is_cancelled) {
        ch.set_call_cancelled();
    }
    let status = match err {
        PluginError::PluginInitFailed { status, .. }
        | PluginError::PluginInvocationFailed { status, .. } => *status,
        PluginError::QuotaExceeded(_) => 12,
        _ => 1,
    };
    let body = RpcErrorBody {
        status,
        message: err.to_string(),
    };
    ch.send_rpc_with_cancel(
        FrameStatus::ErrPlugin,
        pkt.call_id,
        pkt.stream_id,
        RpcOp::CbResponseErr,
        &body,
        Some(deadline),
        cancel,
    )
    .map_err(RpcCallError::Ipc)?;
    Ok(())
}

fn send_cb_unit_result(
    ch: &mut ShmChannel,
    pkt: &RpcPacketRef<'_>,
    res: Result<(), PluginError>,
    deadline: Duration,
    cancel: Option<CancelSignal<'_>>,
) -> Result<(), RpcCallError> {
    match res {
        Ok(()) => send_cb_ok(ch, pkt, &(), deadline, cancel),
        Err(err) => send_cb_err(ch, pkt, &err, deadline, cancel),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn inject_mock_validator_worker(
        pool: &OutOfProcessPool,
        verdicts_to_return: Vec<u8>,
    ) -> JoinHandle<()> {
        let codec = ShmFrameCodec::new(pool.max_frame_payload_bytes, pool.frame_deadline);
        let (host_ch, child_args, post_spawn) =
            ShmChannel::create_host(codec).expect("create host shm channel");
        let mut child_ch = ShmChannel::attach_child(
            &child_args,
            ShmFrameCodec::new(pool.max_frame_payload_bytes, pool.frame_deadline),
        )
        .expect("attach child shm channel");
        // `child_ch` now owns the child pipe fds in-process; prevent `post_spawn` double-close.
        std::mem::forget(post_spawn);

        let dummy_child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy sleep child");

        {
            let mut slots = pool.slots.lock().unwrap_or_else(PoisonError::into_inner);
            slots.idle.clear();
            slots.idle.push_back(Some(OopWorker {
                child: dummy_child,
                channel: host_ch,
                rx_buf: Zeroizing::new(Vec::new()),
                cb_read_buf: Zeroizing::new(Vec::new()),
            }));
        }

        thread::spawn(move || {
            use crate::oop::protocol::encode_rpc;
            let frame = child_ch
                .recv_frame(Some(Duration::from_secs(2)), None)
                .expect("mock worker recv request");
            let pkt = decode_rpc_packet_borrowed(&frame.payload).expect("decode rpc packet");
            assert_eq!(pkt.op, RpcOp::ValidateBatch);
            let resp = RpcValidateBatchResp {
                verdicts: verdicts_to_return,
            };
            let payload =
                encode_rpc(pkt.call_id, pkt.stream_id, RpcOp::ResponseOk, &resp).expect("encode");
            child_ch
                .send_frame(
                    FrameStatus::Ok,
                    &payload,
                    Some(Duration::from_secs(2)),
                    None,
                )
                .expect("mock worker send response");
        })
    }

    #[test]
    fn oop_validate_batch_corrupt_length_and_byte_kills_worker_and_records_ipc_fault() {
        let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
        let cfg = OutOfProcessPoolConfig {
            effective_cpu_threads: 1,
            max_oop_workers: 1,
            host_binary_override: Some(PathBuf::from("/nonexistent-unused")),
            ..OutOfProcessPoolConfig::default()
        };
        let pool = OutOfProcessPool::new(
            "test.val.corrupt",
            PluginKind::Validator,
            PathBuf::from("/unused.so"),
            PathBuf::from("/tmp"),
            Vec::new(),
            governor,
            cfg,
        )
        .expect("create pool");

        // 1. Verdict count mismatch (1 verdict for 2 candidates) -> CorruptFrame + worker killed + fault 1
        let t1 = inject_mock_validator_worker(&pool, vec![1]);
        let err1 = pool
            .validate_batch("ru.inn", &[b"A", b"B"], None)
            .expect_err("verdict length mismatch must fail");
        t1.join().expect("mock worker 1 join");
        assert!(
            matches!(err1, PluginError::Ipc(IpcFault::CorruptFrame(_))),
            "expected CorruptFrame, got {err1:?}"
        );
        assert_eq!(pool.fault_summary().fault_count, 1);
        assert!(
            pool.slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .idle
                .front()
                .is_some_and(Option::is_none),
            "corrupt worker must be terminated, not returned to idle"
        );

        // 2. Invalid verdict byte (99) -> CorruptFrame + worker killed + fault 2
        let t2 = inject_mock_validator_worker(&pool, vec![99, 1]);
        let err2 = pool
            .validate_batch("ru.inn", &[b"A", b"B"], None)
            .expect_err("invalid verdict byte must fail");
        t2.join().expect("mock worker 2 join");
        assert!(
            matches!(err2, PluginError::Ipc(IpcFault::CorruptFrame(_))),
            "expected CorruptFrame, got {err2:?}"
        );
        assert_eq!(pool.fault_summary().fault_count, 2);
        assert_eq!(pool.supervisor_state(), PluginState::Active);

        // 3. Third corrupt response -> DisabledFaulted
        let t3 = inject_mock_validator_worker(&pool, vec![0, 1, 2]);
        let err3 = pool
            .validate_batch("ru.inn", &[b"A", b"B"], None)
            .expect_err("third corrupt verdict response must fail");
        t3.join().expect("mock worker 3 join");
        assert!(matches!(err3, PluginError::Ipc(IpcFault::CorruptFrame(_))));
        assert_eq!(pool.fault_summary().fault_count, 3);
        assert_eq!(pool.supervisor_state(), PluginState::DisabledFaulted);
    }

    #[test]
    fn cargo_test_profile_dir_only_matches_cargo_test_layouts() {
        assert_eq!(
            cargo_test_profile_dir(Path::new("/repo/target/debug/deps/integration-123")),
            Some(Path::new("/repo/target/debug"))
        );
        assert_eq!(
            cargo_test_profile_dir(Path::new(
                "/repo/target/debug/build/ads-app/2c110e1a/out/integration-2c110e1a"
            )),
            Some(Path::new("/repo/target/debug"))
        );
        assert_eq!(
            cargo_test_profile_dir(Path::new("/opt/angryscan/bin/angryscan")),
            None
        );
        assert_eq!(
            cargo_test_profile_dir(Path::new("/tmp/run/deps/angryscan")),
            None
        );
        assert_eq!(
            cargo_test_profile_dir(Path::new("/repo/target/debug/angryscan")),
            None
        );
        assert_eq!(
            cargo_test_profile_dir(Path::new("/repo/target/angryscan")),
            None
        );
    }

    #[test]
    fn host_never_trusts_worker_spoofed_call_cancelled_in_shm_header() {
        let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
        let cfg = OutOfProcessPoolConfig {
            effective_cpu_threads: 1,
            max_oop_workers: 1,
            host_binary_override: Some(PathBuf::from("/nonexistent-unused")),
            ..OutOfProcessPoolConfig::default()
        };
        let pool = OutOfProcessPool::new(
            "test.val.spoof_cancel",
            PluginKind::Validator,
            PathBuf::from("/unused.so"),
            PathBuf::from("/tmp"),
            Vec::new(),
            governor,
            cfg,
        )
        .expect("create pool");

        let codec = ShmFrameCodec::new(pool.max_frame_payload_bytes, pool.frame_deadline);
        let (host_ch, child_args, post_spawn) =
            ShmChannel::create_host(codec).expect("create host shm channel");
        let mut child_ch = ShmChannel::attach_child(&child_args, codec).expect("attach child");
        std::mem::forget(post_spawn);

        let dummy_child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy sleep child");
        {
            let mut slots = pool.slots.lock().unwrap_or_else(PoisonError::into_inner);
            slots.idle.clear();
            slots.idle.push_back(Some(OopWorker {
                child: dummy_child,
                channel: host_ch,
                rx_buf: Zeroizing::new(Vec::new()),
                cb_read_buf: Zeroizing::new(Vec::new()),
            }));
        }

        let t = thread::spawn(move || {
            let _ = child_ch
                .recv_frame(Some(Duration::from_secs(2)), None)
                .expect("recv ValidateBatch");
            // Simulate malicious child writing `call_cancelled = 1` at offset 16 of `ShmHeader`
            // and closing channel without replying, attempting to evade `PluginSupervisor` fault.
            let child_arc = Arc::new(Mutex::new(child_ch));
            let cancel_view = ShmChannel::cancel_handle(&child_arc);
            assert!(!cancel_view.is_cancelled());
            child_arc
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close();
        });

        let err = pool
            .validate_batch("ru.inn", &[b"A"], None)
            .expect_err("closed worker channel must fail");
        t.join().expect("join mock worker");
        assert!(matches!(err, PluginError::Ipc(_)));
        assert_eq!(
            pool.fault_summary().fault_count,
            1,
            "host must record supervisor fault when host did not initiate cancel"
        );
    }
}

//! Reactive scan session coordinator (`ScanSession`) with `pause`/`resume`/`cancel`/`wait`
//! and pull + push telemetry (`ScanProgressSnapshot` + `ScanEvent` without busy-loop).

mod events;
mod sink;
mod spec;
mod types;

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ads_config::ScanLoadProfile;
use ads_detect::AnalyzerBackend;
use ads_export::{
    ExportFormat, ExportFormatSelector, ExportGroupBy, ExporterRegistry, PostScanExportOptions,
    StreamingExportSink, XLSX_MAX_ROWS_PER_SHEET,
};
use ads_extract::{AttemptObserver, ExtractorRegistry};
use ads_flow::{ContextStorePolicy, DataSource, PipelineConfig, PipelineError, ScanPipeline};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryProfile};
use ads_reveal::KeyLookup;
use ads_sink::{
    IncrementalBaseline, ResultSink, ScanLifecycleState, ScanProgressSnapshot, ScanSummary,
    TelemetryTracker,
};
use ads_types::{IncludeRawValues, ReadPlan, Severity};
use ads_validate::CustomValidator;
use crossbeam_channel::{Receiver, Sender, bounded};

use crate::allowlist_index::CompiledAllowlist;
use crate::error::AppError;
use crate::fingerprint::{
    ActiveValidatorFingerprintMeta, collect_active_analyzer_fingerprint_meta,
    compute_profile_plan_fingerprint_with_plugins, detector_manifest_from_plan,
};
use crate::view::{OpenedScan, workspace_store_allowlist_loader};
use crate::workspace::Workspace;

use events::{
    ELAPSED_MS_PENDING, EVENT_CHANNEL_CAPACITY, EventSubscribers, ObserverArgs, elapsed_ms_since,
    run_event_observer,
};
use sink::{CoordinatedSink, StoreCreateParams, build_sinks};
use spec::{
    StartScanSpecArgs, index_entry_from_meta, persist_start_scan_metadata,
    resolve_resume_runtime_overrides, resolve_resume_source, resolve_retry_errored_source,
    resolve_scan_source_with_spec, resolve_start_run_options, validate_optional_display_name,
    validate_retryable_spec_source,
};
pub use spec::{apply_job_options_to_start_options, prepare_scan_from_job};
pub(crate) use spec::{labels_from_spec, read_plan_for_profile};
use types::DEFAULT_EVENT_TICK_INTERVAL;

pub use types::{
    EMA_ALPHA, IncrementalMode, ResumeScanOptions, ScanEvent, ScanOutputTarget, ScanRunOutcome,
    ScanSource, ScanTraySummary, StallTimeoutOverride, StartScanOptions,
};

/// Active reactive scan session running [`ScanPipeline`] on a dedicated coordinator OS thread.
///
/// # Lifecycle
///
/// Before deleting a persisted scan via [`crate::ScanView::delete_scan`] (especially on Windows),
/// callers must drop the [`ScanSession`] and all [`OpenedScan`] handles referencing that scan so
/// open file handles and `scan.lock` do not prevent directory removal.
pub struct ScanSession {
    scan_ulid: Option<String>,
    scan_dir: Option<PathBuf>,
    store: Option<Arc<ads_store::ScanStore>>,
    workspace_store: ads_config::WorkspaceStore,
    targets: Vec<String>,
    started_instant: Instant,
    finished_elapsed_ms: Arc<AtomicU64>,
    epoch: u32,
    telemetry: Arc<TelemetryTracker>,
    cancel_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    events: Arc<Mutex<EventSubscribers>>,
    observer_wake: Option<Sender<()>>,
    coordinator: Option<JoinHandle<Result<ScanRunOutcome, AppError>>>,
    observer: Option<JoinHandle<()>>,
}

impl Drop for ScanSession {
    fn drop(&mut self) {
        if self.coordinator.is_some() {
            if !self.cancel_flag.load(Ordering::Acquire) {
                if self.scan_ulid.is_some() {
                    self.pause_flag.store(true, Ordering::Release);
                } else {
                    self.cancel_flag.store(true, Ordering::Release);
                }
            }
            if let Some(wake_tx) = self.observer_wake.take() {
                let _ = wake_tx.try_send(());
            }
            if let Some(handle) = self.coordinator.take() {
                let _ = handle.join();
            }
            if let Some(observer) = self.observer.take() {
                let _ = observer.join();
            }
        }
    }
}

impl fmt::Debug for ScanSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanSession")
            .field("scan_ulid", &self.scan_ulid)
            .field("scan_dir", &self.scan_dir)
            .field(
                "cancel_requested",
                &self.cancel_flag.load(Ordering::Relaxed),
            )
            .field("pause_requested", &self.pause_flag.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ScanSession {
    /// Returns the scan ULID when persisted in `ScanStore`, or `None` for streaming-only scans.
    #[must_use]
    pub fn scan_ulid(&self) -> Option<&str> {
        self.scan_ulid.as_deref()
    }

    /// Returns the scan directory (`<workspace>/scans/<scan_ulid>/`) when backed by `ScanStore`.
    #[must_use]
    pub fn scan_dir(&self) -> Option<&PathBuf> {
        self.scan_dir.as_ref()
    }

    /// Returns a live read-only [`OpenedScan`] handle sharing this session's active `ScanStore`,
    /// or `None` for streaming-only scans (`ScanOutputTarget::Streaming`).
    ///
    /// Callers should drop all [`OpenedScan`] handles and the [`ScanSession`] before calling
    /// [`crate::ScanView::delete_scan`] for this scan (especially on Windows).
    #[must_use]
    pub fn live_scan(&self) -> Option<OpenedScan> {
        let scan_ulid = self.scan_ulid.as_ref()?;
        let store = self.store.as_ref()?;
        Some(OpenedScan::new(
            scan_ulid.clone(),
            self.targets.clone(),
            Arc::clone(store),
            Some(workspace_store_allowlist_loader(
                self.workspace_store.clone(),
            )),
        ))
    }

    #[must_use]
    pub(crate) fn elapsed_ms(&self) -> u64 {
        let finished = self.finished_elapsed_ms.load(Ordering::Acquire);
        if finished == ELAPSED_MS_PENDING {
            elapsed_ms_since(self.started_instant)
        } else {
            finished
        }
    }

    #[must_use]
    pub(crate) fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns a privacy-safe aggregated [`ScanTraySummary`] suitable for system tray tooltips
    /// and OS notifications.
    ///
    /// # Notes
    ///
    /// - For streaming-only scans (`ScanOutputTarget::Streaming`, where no `ScanStore` is attached),
    ///   `affected_objects` and `total_findings` are always `0`.
    /// - Between the coordinator sending its terminal event and the observer thread updating
    ///   `EventSubscribers`, there is a brief microsecond window where [`Self::is_finished`] may
    ///   already return `true` while `tray_summary().state` is still `Running` or `Resumed`.
    #[must_use]
    pub fn tray_summary(&self) -> ScanTraySummary {
        let (state, bytes_per_sec, files_per_sec, eta_secs) = {
            let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
            let state = match &guard.terminal_event {
                Some(ScanEvent::Completed { .. }) => ScanLifecycleState::Completed,
                Some(ScanEvent::Paused { epoch, .. }) => {
                    ScanLifecycleState::Paused { epoch: *epoch }
                }
                Some(ScanEvent::Cancelled { .. }) => ScanLifecycleState::Cancelled,
                Some(ScanEvent::Failed { .. }) => ScanLifecycleState::Failed,
                _ if self.epoch() > 0 => ScanLifecycleState::Resumed {
                    epoch: self.epoch(),
                },
                _ => ScanLifecycleState::Running,
            };
            (
                state,
                guard.last_bytes_per_sec,
                guard.last_files_per_sec,
                guard.last_eta_secs,
            )
        };
        let snapshot = self.telemetry.snapshot();
        let (affected_objects, total_findings) = self.store.as_ref().map_or((0, 0), |store| {
            let summary = store.scan_summary();
            (summary.affected_objects, summary.total_occurrences)
        });
        let elapsed_ms = self.elapsed_ms();
        ScanTraySummary::from_snapshot_with_throughput(
            self.scan_ulid.clone(),
            state,
            &snapshot,
            affected_objects,
            total_findings,
            elapsed_ms,
            bytes_per_sec,
            files_per_sec,
            eta_secs,
        )
    }

    /// Pull API returning an up-to-date [`ScanProgressSnapshot`] directly from [`TelemetryTracker`].
    #[must_use]
    pub fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.telemetry.snapshot()
    }

    /// Push API subscribing to bounded [`ScanEvent`] notifications without busy-looping.
    ///
    /// Immediately replays `Started` (and the terminal event if the session has already finished).
    #[must_use]
    pub fn subscribe_events(&self) -> Receiver<ScanEvent> {
        let (tx, rx) = bounded(EVENT_CHANNEL_CAPACITY);
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(started) = &guard.started_event {
            let _ = tx.try_send(started.clone());
        }
        if let Some(terminal) = &guard.terminal_event {
            let _ = tx.try_send(terminal.clone());
        } else {
            guard.senders.push(tx);
        }
        rx
    }

    /// Requests cooperative graceful pause (`pause_signal = true`).
    ///
    /// Call [`Self::wait`] to await the pipeline reaching [`ScanLifecycleState::Paused`],
    /// syncing the WAL, and updating `scans/index.json`.
    pub fn pause(&self) {
        self.pause_flag.store(true, Ordering::Release);
    }

    /// Requests cooperative cancellation (`cancel = true`).
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Release);
    }

    /// Returns `true` if the coordinator thread has finished execution.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.coordinator
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    /// Detaches the session so coordinator and observer threads continue running in the
    /// background without cancelling when [`ScanSession`] is dropped.
    pub fn detach(mut self) {
        self.coordinator = None;
        self.observer = None;
        self.observer_wake = None;
    }

    /// Waits for the coordinator thread (and event observer) to complete and returns [`ScanRunOutcome`].
    pub fn wait(mut self) -> Result<ScanRunOutcome, AppError> {
        let coord_res = match self.coordinator.take() {
            Some(handle) => handle.join().map_err(|_| AppError::CoordinatorPanicked)?,
            None => {
                return Err(AppError::InvalidInput(String::from(
                    "ScanSession::wait called more than once",
                )));
            }
        };
        self.observer_wake = None;
        if let Some(observer) = self.observer.take() {
            let _ = observer.join();
        }
        coord_res
    }
}

fn build_governor(
    workspace: &Workspace,
    memory_override: Option<MemoryProfile>,
    anti_bomb_override: Option<AntiBombLimits>,
) -> (MemoryProfile, Arc<MemoryGovernor>) {
    let memory_profile =
        memory_override.unwrap_or_else(|| workspace.config().memory_profile.to_memory_profile());
    let base = MemoryGovernor::from_system(memory_profile);
    let governor = match anti_bomb_override {
        Some(limits) => Arc::new(base.with_anti_bomb_limits(limits)),
        None => Arc::new(base),
    };
    (memory_profile, governor)
}

struct RuntimeScanOverrides {
    analyzer_backends: Vec<Arc<dyn AnalyzerBackend>>,
    custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
    extractor_registry: Option<Arc<ExtractorRegistry>>,
    attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
}

impl RuntimeScanOverrides {
    fn resolve(
        workspace: &Workspace,
        analyzer_backends: Option<Vec<Arc<dyn AnalyzerBackend>>>,
        custom_validator: Option<Arc<dyn CustomValidator + Send + Sync>>,
        extractor_registry: Option<Arc<ExtractorRegistry>>,
        attempt_observer: Option<Arc<dyn AttemptObserver + Send + Sync>>,
    ) -> Self {
        Self {
            analyzer_backends: analyzer_backends
                .unwrap_or_else(|| workspace.analyzer_backends().to_vec()),
            custom_validator: custom_validator.or_else(|| workspace.custom_validator().cloned()),
            extractor_registry: extractor_registry
                .or_else(|| workspace.extractor_registry().cloned()),
            attempt_observer: attempt_observer.or_else(|| workspace.attempt_observer().cloned()),
        }
    }
}

fn resolve_thread_counts_for_cores(
    plan: ads_mem::MemoryPlan,
    load_profile: Option<ScanLoadProfile>,
    io_threads_override: Option<usize>,
    cpu_threads_override: Option<usize>,
    available_cores: usize,
) -> (usize, usize) {
    let cores = available_cores.max(1);
    let (default_io, default_cpu) = match load_profile {
        None | Some(ScanLoadProfile::Normal) => (plan.io_threads, plan.cpu_threads),
        Some(ScanLoadProfile::Background) => (1, cores.clamp(1, 2)),
        Some(ScanLoadProfile::Max) => (plan.io_threads.max(cores), plan.cpu_threads.max(cores)),
    };
    (
        io_threads_override.unwrap_or(default_io),
        cpu_threads_override.unwrap_or(default_cpu),
    )
}

fn resolve_thread_counts(
    governor: &MemoryGovernor,
    load_profile: Option<ScanLoadProfile>,
    io_threads_override: Option<usize>,
    cpu_threads_override: Option<usize>,
) -> (usize, usize) {
    let available_cores =
        std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    resolve_thread_counts_for_cores(
        *governor.plan(),
        load_profile,
        io_threads_override,
        cpu_threads_override,
        available_cores,
    )
}

fn apply_ocr_override(
    overrides: &mut RuntimeScanOverrides,
    ocr_enabled: Option<bool>,
) -> Result<(), AppError> {
    match ocr_enabled {
        None => Ok(()),
        Some(false) => {
            let filtered = match overrides.extractor_registry.as_deref() {
                Some(existing) => existing.without_ocr_extractors(),
                None => ExtractorRegistry::with_builtin_extractors().without_ocr_extractors(),
            };
            overrides.extractor_registry = Some(Arc::new(filtered));
            Ok(())
        }
        Some(true) => {
            let has_ocr = match (
                overrides.extractor_registry.as_deref(),
                overrides.attempt_observer.as_deref(),
            ) {
                (Some(reg), Some(obs)) => reg.has_active_ocr_extractor(obs),
                (Some(reg), None) => reg.has_ocr_extractor(),
                (None, Some(obs)) => {
                    ExtractorRegistry::with_builtin_extractors().has_active_ocr_extractor(obs)
                }
                (None, None) => ExtractorRegistry::with_builtin_extractors().has_ocr_extractor(),
            };
            if !has_ocr {
                return Err(AppError::PluginNotFound {
                    id: String::from("ocr"),
                });
            }
            Ok(())
        }
    }
}

fn detector_manifest_has_pack_detectors(manifest: &[ads_store::DetectorManifestEntry]) -> bool {
    manifest.iter().any(|entry| {
        entry.jurisdiction.is_some()
            || !matches!(
                entry.category.as_str(),
                "user_signature" | "user_regex" | "user_dictionary"
            )
    })
}

fn allowed_pack_ids_for_spec(
    spec: &ads_config::ScanSpec,
    detector_manifest: &[ads_store::DetectorManifestEntry],
) -> Option<BTreeSet<String>> {
    if !spec.packs_snapshot.is_empty() {
        return Some(spec.packs_snapshot.iter().map(|p| p.id.clone()).collect());
    }
    if !detector_manifest_has_pack_detectors(detector_manifest) {
        return Some(BTreeSet::new());
    }
    None
}

fn collect_errored_uris_from_store(store: &ads_store::ScanStore) -> Vec<(String, u64)> {
    let snapshot = store.live_index_snapshot();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, seg) in snapshot.iter_segments() {
        if let Some(bm) = seg.by_status.get(&ads_sink::ObjectStatus::Errored) {
            for local_row in bm {
                if let Some(row) = seg.row(local_row as usize)
                    && seen.insert(row.uri.to_owned())
                {
                    out.push((row.uri.to_owned(), row.size));
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_pipeline_config(
    memory_profile: MemoryProfile,
    governor: &MemoryGovernor,
    load_profile: Option<ScanLoadProfile>,
    scan_profile: ads_detect::ScanProfile,
    read_plan: ReadPlan,
    include_raw_bool: bool,
    context_radius: Option<usize>,
    object_stall_timeout: Option<Duration>,
    master_key: [u8; 32],
    pause_flag: &Arc<AtomicBool>,
    epoch: u32,
    resume_state: Option<ads_sink::ResumeState>,
    retry_errors: bool,
    plan_fingerprint: [u8; 32],
    incremental_baseline: Option<IncrementalBaseline>,
    io_threads_override: Option<usize>,
    cpu_threads_override: Option<usize>,
    object_telemetry_path: Option<PathBuf>,
    overrides: RuntimeScanOverrides,
) -> (PipelineConfig, Option<Arc<ExtractorRegistry>>) {
    let include_raw_values = if include_raw_bool {
        IncludeRawValues::Enabled
    } else {
        IncludeRawValues::Disabled
    };
    let context_store_policy = match context_radius {
        Some(radius_chars) => ContextStorePolicy::SanitizedAllFindings { radius_chars },
        None => ContextStorePolicy::Off,
    };
    let (io_threads, cpu_threads) = resolve_thread_counts(
        governor,
        load_profile,
        io_threads_override,
        cpu_threads_override,
    );
    let cfg = PipelineConfig {
        io_threads,
        cpu_threads,
        memory_profile,
        scan_profile,
        read_plan,
        include_raw_values,
        context_store_policy,
        master_key,
        anti_bomb_limits: governor.quota_guard().limits(),
        object_stall_timeout,
        pause_signal: Some(Arc::clone(pause_flag)),
        epoch,
        resume_state,
        retry_errors,
        plan_fingerprint,
        incremental_baseline,
        analyzer_backends: overrides.analyzer_backends,
        custom_validator: overrides.custom_validator,
        attempt_observer: overrides.attempt_observer,
        object_telemetry_path,
        ..PipelineConfig::default()
    };
    (cfg, overrides.extractor_registry)
}

/// Starts a new scan session in a background coordinator thread using the active [`Workspace`] state.
#[allow(clippy::too_many_lines)]
pub fn start_scan(
    workspace: &Workspace,
    source: ScanSource,
    mut options: StartScanOptions,
) -> Result<ScanSession, AppError> {
    let active_key = workspace.try_active_key()?;
    validate_optional_display_name("display_name", options.display_name.as_deref())?;

    let retry_parent_ulid = options.retry_errored_from_scan.take();
    match (&retry_parent_ulid, &source) {
        (Some(_), ScanSource::RetryErrored) => {}
        (Some(_), _) => {
            return Err(AppError::InvalidInput(String::from(
                "retry_errored_from_scan is mutually exclusive with a manual ScanSource; pass ScanSource::RetryErrored",
            )));
        }
        (None, ScanSource::RetryErrored) => {
            return Err(AppError::InvalidInput(String::from(
                "ScanSource::RetryErrored requires options.retry_errored_from_scan to be set",
            )));
        }
        (None, _) => {}
    }

    let has_store = !matches!(options.output, ScanOutputTarget::Streaming { .. });
    let has_session_custom_validator_override = options.custom_validator.is_some();
    let mut overrides = RuntimeScanOverrides::resolve(
        workspace,
        options.analyzer_backends.take(),
        options.custom_validator.take(),
        options.extractor_registry.take(),
        options.attempt_observer.take(),
    );
    let active_analyzer_fp = collect_active_analyzer_fingerprint_meta(&overrides.analyzer_backends);
    let active_validator_fp: &[ActiveValidatorFingerprintMeta] =
        if has_session_custom_validator_override {
            &[]
        } else {
            workspace.active_validators()
        };

    let (
        plan_state,
        resolved_source,
        effective_disabled_packs,
        effective_ocr_enabled,
        effective_load_profile,
        retry_of_scan_ulid,
        retry_parent_spec,
    ) = if let Some(parent_ulid) = retry_parent_ulid {
        let parent_dir = workspace.scan_dir(&parent_ulid)?;
        let parent_spec = workspace
            .store()
            .try_load_scan_spec(&parent_ulid)?
            .ok_or_else(|| {
                AppError::InvalidInput(format!(
                    "cannot retry errored objects from scan '{parent_ulid}': missing scan_spec.json"
                ))
            })?;
        validate_retryable_spec_source(&parent_ulid, &parent_spec.source)?;
        let parent_store = ads_store::ScanStore::open_readonly(&parent_dir)?;
        let errored_items = collect_errored_uris_from_store(&parent_store);
        if errored_items.is_empty() {
            return Err(AppError::InvalidInput(format!(
                "cannot retry errored objects from scan '{parent_ulid}': no errored objects to retry"
            )));
        }

        let effective_disabled_packs = if options.disabled_packs.is_empty() {
            parent_spec.disabled_packs.clone()
        } else {
            options.disabled_packs.clone()
        };
        let effective_ocr_enabled = options.ocr_enabled.or(parent_spec.ocr_enabled);
        let effective_load_profile = options.load_profile.or(parent_spec.load_profile);
        let parent_meta = parent_store.meta();
        let allowed_pack_ids =
            allowed_pack_ids_for_spec(&parent_spec, &parent_meta.detector_manifest);

        let plan_state = workspace.build_per_scan_plan_state(
            Some(parent_spec.profile_snapshot.clone()),
            &effective_disabled_packs,
            allowed_pack_ids.as_ref(),
            &active_analyzer_fp,
            active_validator_fp,
        )?;
        let resolved_source =
            resolve_retry_errored_source(workspace, &parent_ulid, &parent_spec, &errored_items)?;
        (
            plan_state,
            resolved_source,
            effective_disabled_packs,
            effective_ocr_enabled,
            effective_load_profile,
            Some(parent_ulid),
            Some(parent_spec),
        )
    } else {
        let effective_disabled_packs = options.disabled_packs.clone();
        let effective_ocr_enabled = options.ocr_enabled;
        let effective_load_profile = options.load_profile;
        let plan_state = if let Some(ref selector) = options.profile_selector {
            let profile = workspace.store().load_profile(selector)?;
            workspace.build_per_scan_plan_state(
                Some(profile),
                &effective_disabled_packs,
                None,
                &active_analyzer_fp,
                active_validator_fp,
            )?
        } else if effective_disabled_packs.is_empty() {
            workspace.plan_state()
        } else {
            workspace.build_per_scan_plan_state(
                None,
                &effective_disabled_packs,
                None,
                &active_analyzer_fp,
                active_validator_fp,
            )?
        };
        let allowlist_ignored_paths = if options.ignore_allowlist {
            Vec::new()
        } else {
            workspace.store().load_allowlist()?.ignored_paths
        };
        let resolved_source =
            resolve_scan_source_with_spec(workspace, source, has_store, &allowlist_ignored_paths)?;
        (
            plan_state,
            resolved_source,
            effective_disabled_packs,
            effective_ocr_enabled,
            effective_load_profile,
            None,
            None,
        )
    };

    apply_ocr_override(&mut overrides, effective_ocr_enabled)?;

    let auto_export = build_auto_export_spec(
        workspace,
        &plan_state.packs,
        has_store,
        options.export_format.take(),
        options.export_out.take(),
        options.export_include_value_hmac,
        options.ignore_allowlist,
    )?;
    let plan = Arc::clone(&plan_state.plan);
    let profile = &plan_state.materialized_profile;
    let active_analyzers_store: Vec<ads_store::ActiveAnalyzerMeta> = active_analyzer_fp
        .iter()
        .map(|meta| ads_store::ActiveAnalyzerMeta {
            plugin_id: meta.plugin_id.clone(),
            version: meta.version.clone(),
            config_sha256: meta.config_sha256.clone(),
            companion_digest_sha256: meta.companion_digest_sha256.clone(),
        })
        .collect();
    let plan_fingerprint = compute_profile_plan_fingerprint_with_plugins(
        &plan,
        &plan_state.plan_options,
        profile,
        &active_analyzer_fp,
        active_validator_fp,
    );

    let (memory_profile, governor) =
        build_governor(workspace, options.memory_profile, options.anti_bomb_limits);
    let (read_plan, include_raw_bool, context_radius, object_stall_timeout) =
        resolve_start_run_options(&options, retry_parent_spec.as_ref(), profile);
    let effective_stall_timeout_override = match options.object_stall_timeout {
        StallTimeoutOverride::Inherit
            if retry_parent_spec
                .as_ref()
                .and_then(|s| s.object_stall_timeout_secs)
                == Some(0) =>
        {
            StallTimeoutOverride::Disable
        }
        other => other,
    };

    let incremental_baseline = resolve_incremental_baseline(
        workspace,
        &options.incremental,
        plan_fingerprint,
        active_key.key_id(),
    )?;
    let boxed_source = resolved_source.source;
    let target_labels = resolved_source.target_labels;
    let spec_source = resolved_source.spec_source;

    let telemetry = Arc::new(TelemetryTracker::new());
    let master_key = &active_key;
    let (store, streaming_sink) = build_sinks(
        workspace,
        options.output,
        &plan,
        &plan_state.packs,
        &governor,
        &telemetry,
        StoreCreateParams {
            scan_ulid: options.scan_ulid,
            started_at_ns: now_unix_ns(),
            key_id: *master_key.key_id(),
            plan_fingerprint,
            read_plan,
            scan_profile_id: profile.id.clone(),
            include_raw_bool,
            distinct_spill_threshold_bytes: options.distinct_spill_threshold_bytes,
            detector_manifest: detector_manifest_from_plan(&plan),
            untrusted_packs_allowed: plan_state.untrusted_packs_allowed,
            untrusted_pack_ids: plan_state.untrusted_pack_ids.clone(),
            targets: target_labels.clone(),
            job_id: options.job_id.clone(),
            trigger: options.trigger.clone(),
            active_analyzers: active_analyzers_store,
            active_engines: crate::workspace::active_engine_metas_from_plan(&plan),
            display_name: options.display_name,
            retry_of_scan_ulid,
        },
    )?;

    if let Some(ref s) = store {
        persist_start_scan_metadata(
            workspace,
            s,
            StartScanSpecArgs {
                spec_source,
                plan_state: &plan_state,
                read_plan,
                include_raw_values: include_raw_bool,
                store_context_radius: context_radius,
                object_stall_timeout_override: effective_stall_timeout_override,
                object_stall_timeout,
                job_id: options.job_id,
                trigger: options.trigger,
                target_labels: target_labels.clone(),
                disabled_packs: effective_disabled_packs,
                ocr_enabled: effective_ocr_enabled,
                load_profile: effective_load_profile,
            },
        )?;
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let pause_flag = Arc::new(AtomicBool::new(false));
    let (pipeline_config, extractor_registry) = build_pipeline_config(
        memory_profile,
        &governor,
        effective_load_profile,
        plan_state.scan_profile,
        read_plan,
        include_raw_bool,
        context_radius,
        object_stall_timeout,
        *master_key.as_bytes(),
        &pause_flag,
        0,
        None,
        false,
        plan_fingerprint,
        incremental_baseline,
        options.io_threads,
        options.cpu_threads,
        options.object_telemetry_path,
        overrides,
    );

    Ok(spawn_session(SpawnSessionArgs {
        workspace_store: workspace.store().clone(),
        source: boxed_source,
        target_labels,
        plan,
        extractor_registry,
        governor,
        telemetry,
        store,
        streaming_sink,
        pipeline_config,
        cancel_flag,
        pause_flag,
        tick_interval: normalize_tick_interval(options.event_tick_interval),
        auto_export,
    }))
}

/// Reopens an existing `Paused` (or interrupted) scan and launches a resumed [`ScanSession`].
///
/// Memory sizing uses `options.memory_profile` when explicitly provided, otherwise falling back
/// to the current host's `workspace.config().memory_profile` (never a stale host snapshot from
/// `scan_spec.json`).
#[allow(clippy::too_many_lines)]
pub fn resume_scan(
    workspace: &Workspace,
    scan_ulid: &str,
    mut options: ResumeScanOptions,
) -> Result<ScanSession, AppError> {
    let active_key = workspace.try_active_key()?;
    let scan_dir = workspace.scan_dir(scan_ulid)?;
    let pre_meta = ads_store::ScanMeta::read(&scan_dir)?;
    let scan_spec = workspace.store().try_load_scan_spec(scan_ulid)?;

    let has_session_custom_validator_override = options.custom_validator.is_some();
    let has_explicit_extractor_registry = options.extractor_registry.is_some();
    let mut overrides = RuntimeScanOverrides::resolve(
        workspace,
        options.analyzer_backends.take(),
        options.custom_validator.take(),
        options.extractor_registry.take(),
        options.attempt_observer.take(),
    );
    let active_analyzer_fp = collect_active_analyzer_fingerprint_meta(&overrides.analyzer_backends);
    let active_validator_fp: &[ActiveValidatorFingerprintMeta] =
        if has_session_custom_validator_override {
            &[]
        } else {
            workspace.active_validators()
        };

    let (plan_state, effective_load_profile) = if let Some(ref spec) = scan_spec {
        let allowed_pack_ids = allowed_pack_ids_for_spec(spec, &pre_meta.detector_manifest);
        let rebuilt = workspace.build_per_scan_plan_state(
            Some(spec.profile_snapshot.clone()),
            &spec.disabled_packs,
            allowed_pack_ids.as_ref(),
            &active_analyzer_fp,
            active_validator_fp,
        )?;
        let effective_ocr = options.ocr_enabled.or(spec.ocr_enabled);
        if options.ocr_enabled.is_some() || !has_explicit_extractor_registry {
            apply_ocr_override(&mut overrides, effective_ocr)?;
        }
        (rebuilt, options.load_profile.or(spec.load_profile))
    } else {
        if options.ocr_enabled.is_some() || !has_explicit_extractor_registry {
            apply_ocr_override(&mut overrides, options.ocr_enabled)?;
        }
        (workspace.plan_state(), options.load_profile)
    };

    let auto_export = build_auto_export_spec(
        workspace,
        &plan_state.packs,
        true,
        options.export_format.take(),
        options.export_out.take(),
        options.export_include_value_hmac,
        options.ignore_allowlist,
    )?;
    let plan = Arc::clone(&plan_state.plan);
    let profile = &plan_state.materialized_profile;
    let effective_plan_fingerprint = compute_profile_plan_fingerprint_with_plugins(
        &plan,
        &plan_state.plan_options,
        profile,
        &active_analyzer_fp,
        active_validator_fp,
    );

    if pre_meta.plan_fingerprint != effective_plan_fingerprint {
        return Err(AppError::InvalidInput(format!(
            "cannot resume scan '{scan_ulid}': workspace plan fingerprint changed since pause"
        )));
    }

    let master_key = if pre_meta.key_id == *active_key.key_id() {
        active_key
    } else if let Some(key) = workspace.key_registry().lookup_key(&pre_meta.key_id) {
        key
    } else if !workspace.is_unlocked() {
        return Err(AppError::Config(ads_config::ConfigError::MissingPassphrase));
    } else {
        return Err(AppError::InvalidInput(format!(
            "master key for scan '{scan_ulid}' is not available in workspace KeyStore"
        )));
    };

    let stored_labels = workspace
        .store()
        .get_scan(scan_ulid)?
        .map(|e| e.targets)
        .unwrap_or_default();
    let has_explicit_source_override = options.custom_source.is_some()
        || options.fs_discovery_override.is_some()
        || options.targets_override.is_some();
    let (boxed_source, effective_labels) = if !has_explicit_source_override
        && let Some(ref parent_ulid) = pre_meta.retry_of_scan_ulid
    {
        let parent_dir = workspace.scan_dir(parent_ulid)?;
        let parent_spec = workspace
            .store()
            .try_load_scan_spec(parent_ulid)?
            .ok_or_else(|| {
                AppError::InvalidInput(format!(
                    "cannot resume retry scan '{scan_ulid}': parent scan '{parent_ulid}' missing scan_spec.json"
                ))
            })?;
        validate_retryable_spec_source(parent_ulid, &parent_spec.source)?;
        let parent_store = ads_store::ScanStore::open_readonly(&parent_dir)?;
        let errored_items = collect_errored_uris_from_store(&parent_store);
        if errored_items.is_empty() {
            return Err(AppError::InvalidInput(format!(
                "cannot resume retry scan '{scan_ulid}': parent scan '{parent_ulid}' has no errored objects"
            )));
        }
        let resolved =
            resolve_retry_errored_source(workspace, parent_ulid, &parent_spec, &errored_items)?;
        let labels = if !stored_labels.is_empty() {
            stored_labels
        } else if !pre_meta.targets.is_empty() {
            pre_meta.targets.clone()
        } else {
            resolved.target_labels
        };
        (resolved.source, labels)
    } else {
        resolve_resume_source(
            workspace,
            scan_ulid,
            &mut options,
            scan_spec.as_ref(),
            stored_labels,
            &pre_meta.targets,
        )?
    };

    let (memory_profile, governor) =
        build_governor(workspace, options.memory_profile, options.anti_bomb_limits);

    let telemetry = Arc::new(TelemetryTracker::new());
    let store = Arc::new(ads_store::ScanStore::open_for_resume_with_telemetry(
        &scan_dir,
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    )?);

    let meta = store.meta();
    workspace
        .store()
        .upsert_scan(index_entry_from_meta(&meta, effective_labels.clone()))?;

    let resume_state = store.export_resume_state();
    let epoch = store.epoch();
    let (context_radius, object_stall_timeout) =
        resolve_resume_runtime_overrides(&options, scan_spec.as_ref(), profile);

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let pause_flag = Arc::new(AtomicBool::new(false));
    let (pipeline_config, extractor_registry) = build_pipeline_config(
        memory_profile,
        &governor,
        effective_load_profile,
        plan_state.scan_profile,
        meta.read_plan,
        meta.include_raw_values,
        context_radius,
        object_stall_timeout,
        *master_key.as_bytes(),
        &pause_flag,
        epoch,
        Some(resume_state),
        options.retry_errors,
        meta.plan_fingerprint,
        None,
        options.io_threads,
        options.cpu_threads,
        options.object_telemetry_path,
        overrides,
    );

    Ok(spawn_session(SpawnSessionArgs {
        workspace_store: workspace.store().clone(),
        source: boxed_source,
        target_labels: effective_labels,
        plan,
        extractor_registry,
        governor,
        telemetry,
        store: Some(store),
        streaming_sink: None,
        pipeline_config,
        cancel_flag,
        pause_flag,
        tick_interval: normalize_tick_interval(options.event_tick_interval),
        auto_export,
    }))
}

struct AutoExportSpec {
    format: String,
    out_path: PathBuf,
    include_value_hmac: bool,
    ignore_allowlist: bool,
    workspace_store: ads_config::WorkspaceStore,
    exporter_registry: Arc<ExporterRegistry>,
    localizer: ads_config::Localizer,
    shared_packs: Arc<Vec<Arc<ads_pack::Pack>>>,
}

struct SpawnSessionArgs {
    workspace_store: ads_config::WorkspaceStore,
    source: Box<dyn DataSource + Send>,
    target_labels: Vec<String>,
    plan: Arc<ads_detect::DetectionPlan>,
    extractor_registry: Option<Arc<ExtractorRegistry>>,
    governor: Arc<MemoryGovernor>,
    telemetry: Arc<TelemetryTracker>,
    store: Option<Arc<ads_store::ScanStore>>,
    streaming_sink: Option<Arc<StreamingExportSink>>,
    pipeline_config: PipelineConfig,
    cancel_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    tick_interval: Duration,
    auto_export: Option<AutoExportSpec>,
}

#[allow(clippy::too_many_lines)]
fn spawn_session(args: SpawnSessionArgs) -> ScanSession {
    let scan_ulid = args.store.as_ref().map(|s| s.meta().scan_ulid);
    let scan_dir = args.store.as_ref().map(|s| s.scan_dir().to_path_buf());
    let session_store = args.store.clone();
    let session_workspace_store = args.workspace_store.clone();
    let session_targets = args
        .target_labels
        .iter()
        .map(|label| ads_types::sanitize_uri(label).into_owned())
        .collect();
    let started_instant = Instant::now();
    let finished_elapsed_ms = Arc::new(AtomicU64::new(ELAPSED_MS_PENDING));
    let epoch = args.pipeline_config.epoch;

    let started = ScanEvent::Started {
        scan_ulid: scan_ulid.clone(),
        epoch,
    };
    let events = Arc::new(Mutex::new(EventSubscribers {
        started_event: Some(started),
        terminal_event: None,
        senders: Vec::new(),
        started_instant,
        finished_elapsed_ms: Arc::clone(&finished_elapsed_ms),
        last_bytes_per_sec: 0.0,
        last_files_per_sec: 0.0,
        last_eta_secs: None,
    }));

    let (done_tx, done_rx) = bounded::<ScanEvent>(1);
    let (wake_tx, wake_rx) = bounded::<()>(1);

    let observer_events = Arc::clone(&events);
    let observer_telemetry = Arc::clone(&args.telemetry);
    let observer_store = args.store.clone();
    let observer_scan_ulid = scan_ulid.clone();
    let initial_generation = observer_store
        .as_deref()
        .map_or(0, |s| s.live_index_snapshot().generation);
    let tick_interval = args.tick_interval;
    let session_telemetry = Arc::clone(&args.telemetry);
    let session_cancel_flag = Arc::clone(&args.cancel_flag);
    let session_pause_flag = Arc::clone(&args.pause_flag);

    let observer = thread::spawn(move || {
        run_event_observer(ObserverArgs {
            scan_ulid: observer_scan_ulid,
            done_rx: &done_rx,
            wake_rx: &wake_rx,
            initial_generation,
            tick_interval,
            telemetry: &observer_telemetry,
            store: observer_store.as_deref(),
            events: &observer_events,
        });
    });

    let coord_scan_ulid = scan_ulid.clone();

    let coordinator = thread::spawn(move || {
        let outcome = run_coordinator(args);
        let terminal_event = match &outcome {
            Ok(res) => match res.final_state {
                ScanLifecycleState::Paused { epoch } => ScanEvent::Paused {
                    scan_ulid: coord_scan_ulid,
                    epoch,
                },
                _ => ScanEvent::Completed {
                    scan_ulid: coord_scan_ulid,
                    summary: res.summary.clone(),
                },
            },
            Err(AppError::Pipeline(PipelineError::Cancelled)) => ScanEvent::Cancelled {
                scan_ulid: coord_scan_ulid,
            },
            Err(err) => ScanEvent::Failed {
                scan_ulid: coord_scan_ulid,
                error: crate::sanitize::sanitize_error_or_detail_text(&err.to_string()),
            },
        };
        let _ = done_tx.send(terminal_event);
        outcome
    });

    ScanSession {
        scan_ulid,
        scan_dir,
        store: session_store,
        workspace_store: session_workspace_store,
        targets: session_targets,
        started_instant,
        finished_elapsed_ms,
        epoch,
        telemetry: session_telemetry,
        cancel_flag: session_cancel_flag,
        pause_flag: session_pause_flag,
        events,
        observer_wake: Some(wake_tx),
        coordinator: Some(coordinator),
        observer: Some(observer),
    }
}

fn run_coordinator(args: SpawnSessionArgs) -> Result<ScanRunOutcome, AppError> {
    let registry = args
        .extractor_registry
        .unwrap_or_else(|| Arc::new(ExtractorRegistry::with_builtin_extractors()));
    let coord = Arc::new(CoordinatedSink::new(
        args.store.clone(),
        args.streaming_sink.clone(),
        Arc::clone(&args.telemetry),
    ));
    let sink: Arc<dyn ResultSink> = Arc::clone(&coord) as Arc<dyn ResultSink>;

    let run_res = ScanPipeline::new(args.pipeline_config).run(
        args.source.as_ref(),
        Arc::clone(&args.plan),
        registry,
        Arc::clone(&args.governor),
        sink,
        Arc::clone(&args.telemetry),
        Arc::clone(&args.cancel_flag),
    );

    match run_res {
        Ok(report) => {
            let final_state = report.lifecycle_state;
            let (summary, distinct_values) = match finalize_successful_run(
                &coord,
                args.store.as_deref(),
                args.streaming_sink.as_deref(),
                &args.telemetry,
                final_state,
            ) {
                Ok(sum) => {
                    let distinct_values = args
                        .store
                        .as_deref()
                        .and_then(|s| s.distinct_stats().ok().map(|d| d.total_distinct_values));
                    coord.close();
                    if let Some(store) = &args.store {
                        let entry = index_entry_from_meta(&store.meta(), args.target_labels);
                        args.workspace_store.upsert_scan(entry)?;
                    }
                    if final_state == ScanLifecycleState::Completed
                        && let (Some(store), Some(auto_export)) = (&args.store, &args.auto_export)
                    {
                        run_auto_export(store, auto_export, &args.cancel_flag)?;
                    }
                    (sum, distinct_values)
                }
                Err(err) => {
                    if let Some(store) = &args.store {
                        if matches!(
                            store.meta().status,
                            ScanLifecycleState::Running | ScanLifecycleState::Resumed { .. }
                        ) {
                            let _ = store.record_state_transition(ScanLifecycleState::Failed);
                        }
                        let entry = index_entry_from_meta(&store.meta(), args.target_labels);
                        let _ = args.workspace_store.upsert_scan(entry);
                    }
                    coord.close();
                    return Err(err);
                }
            };

            let (max_severity, errored_objects) = if let Some(store) = &args.store {
                compute_store_max_severity_and_errors(store, &summary)
            } else {
                let (sev, errs) = coord.tracked_max_severity_and_errors();
                (sev, errs.max(summary.errored_objects))
            };

            let discovery_stats = args
                .store
                .as_ref()
                .and_then(|s| s.discovery_stats())
                .unwrap_or(summary.stats);

            Ok(ScanRunOutcome {
                scan_ulid: args.store.as_ref().map(|s| s.meta().scan_ulid),
                scan_dir: args.store.as_ref().map(|s| s.scan_dir().to_path_buf()),
                report,
                summary,
                discovery_stats,
                final_state,
                max_severity,
                errored_objects,
                distinct_values,
            })
        }
        Err(err) => {
            let terminal = if matches!(err, PipelineError::Cancelled) {
                ScanLifecycleState::Cancelled
            } else {
                ScanLifecycleState::Failed
            };
            let _ = coord.record_state_transition(terminal);
            if let Some(store) = &args.store {
                let entry = index_entry_from_meta(&store.meta(), args.target_labels);
                let _ = args.workspace_store.upsert_scan(entry);
            }
            coord.close();
            Err(AppError::Pipeline(err))
        }
    }
}

fn finalize_successful_run(
    coord: &CoordinatedSink,
    store: Option<&ads_store::ScanStore>,
    streaming_sink: Option<&StreamingExportSink>,
    telemetry: &TelemetryTracker,
    final_state: ScanLifecycleState,
) -> Result<ScanSummary, AppError> {
    if let ScanLifecycleState::Paused { .. } = final_state {
        // `ScanPipeline` already called `record_state_transition(Paused)` which
        // triggered `DiscoveryCheckpoint` before `index/manifest.json` persistence.
        coord.ensure_discovery_checkpoint()?;
        let stream_summary = match streaming_sink {
            Some(streaming) => Some(streaming.finalize()?),
            None => None,
        };
        Ok(store
            .map(ads_store::ScanStore::scan_summary)
            .or(stream_summary)
            .unwrap_or_else(|| {
                let mut summary = telemetry.snapshot().into_summary();
                summary.hybrid_gave_up_count = coord.hybrid_gave_up_count();
                summary
            }))
    } else {
        Ok(coord.finalize()?)
    }
}

trait SnapshotIntoSummary {
    fn into_summary(self) -> ScanSummary;
}

impl SnapshotIntoSummary for ScanProgressSnapshot {
    fn into_summary(self) -> ScanSummary {
        ScanSummary {
            stats: self.stats,
            byte_progress_ratio: self.byte_progress_ratio,
            ..ScanSummary::default()
        }
    }
}

fn compute_store_max_severity_and_errors(
    store: &ads_store::ScanStore,
    summary: &ScanSummary,
) -> (Option<Severity>, u64) {
    let snapshot = store.live_index_snapshot();
    let mut max_sev: Option<Severity> = None;
    for (_, seg) in snapshot.iter_segments() {
        for &sev in seg.max_severities.iter().flatten() {
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
        }
    }
    (max_sev, summary.errored_objects)
}

fn resolve_incremental_baseline(
    workspace: &Workspace,
    mode: &IncrementalMode,
    plan_fingerprint: [u8; 32],
    active_key_id: &[u8; 32],
) -> Result<Option<IncrementalBaseline>, AppError> {
    match mode {
        IncrementalMode::Off => Ok(None),
        IncrementalMode::Baseline(baseline) => Ok(Some(baseline.clone())),
        IncrementalMode::FromScan(scan_ulid) => {
            let scan_dir = workspace.scan_dir(scan_ulid)?;
            let store = ads_store::ScanStore::open_readonly(&scan_dir)?;
            Ok(Some(store.export_incremental_baseline()))
        }
        IncrementalMode::LatestCompleted => {
            for entry in workspace.store().list_scans()? {
                if entry.status != ScanLifecycleState::Completed {
                    continue;
                }
                let Ok(scan_dir) = workspace.scan_dir(&entry.scan_ulid) else {
                    continue;
                };
                let Ok(meta) = ads_store::ScanMeta::read(&scan_dir) else {
                    continue;
                };
                if meta.plan_fingerprint == plan_fingerprint && meta.key_id == *active_key_id {
                    let Ok(store) = ads_store::ScanStore::open_readonly(&scan_dir) else {
                        continue;
                    };
                    return Ok(Some(store.export_incremental_baseline()));
                }
            }
            Ok(None)
        }
    }
}

fn normalize_tick_interval(d: Duration) -> Duration {
    if d.is_zero() {
        DEFAULT_EVENT_TICK_INTERVAL
    } else {
        d
    }
}

fn build_auto_export_spec(
    workspace: &Workspace,
    shared_packs: &Arc<Vec<Arc<ads_pack::Pack>>>,
    has_store: bool,
    export_format: Option<String>,
    export_out: Option<PathBuf>,
    include_value_hmac: bool,
    ignore_allowlist: bool,
) -> Result<Option<AutoExportSpec>, AppError> {
    let (format, out_path) = match (export_format, export_out) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(AppError::InvalidInput(String::from(
                "auto-export requires both export_format and export_out (missing export_out)",
            )));
        }
        (None, Some(_)) => {
            return Err(AppError::InvalidInput(String::from(
                "auto-export requires both export_format and export_out (missing export_format)",
            )));
        }
        (Some(format), Some(out_path)) => (format, out_path),
    };

    if !has_store {
        return Err(AppError::InvalidInput(String::from(
            "auto-export requires a ScanStore output target (cannot be used with Streaming-only output)",
        )));
    }

    let selector = ExportFormatSelector::parse_or_plugin(&format);
    let registry = workspace.exporter_registry();
    if registry.get(selector.as_str()).is_none() {
        return Err(AppError::Export(
            ads_export::ExportError::UnsupportedExportFormat {
                format: selector.as_str().to_owned(),
                available: registry.available_formats(),
            },
        ));
    }

    Ok(Some(AutoExportSpec {
        format,
        out_path,
        include_value_hmac,
        ignore_allowlist,
        workspace_store: workspace.store().clone(),
        exporter_registry: Arc::clone(registry),
        localizer: (*workspace.localizer()).clone(),
        shared_packs: Arc::clone(shared_packs),
    }))
}

fn run_auto_export(
    store: &ads_store::ScanStore,
    spec: &AutoExportSpec,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<(), AppError> {
    let selector = ExportFormatSelector::parse_or_plugin(&spec.format);
    let post_format = match &selector {
        ExportFormatSelector::Builtin(builtin) => *builtin,
        ExportFormatSelector::Plugin(_) => ExportFormat::Jsonl,
    };
    let compiled_allowlist = if spec.ignore_allowlist {
        None
    } else {
        let cfg = spec.workspace_store.load_allowlist()?;
        if cfg.ignored_values.is_empty() {
            None
        } else {
            let compiled = CompiledAllowlist::for_key_id(&cfg, &store.meta().key_id);
            (!compiled.is_empty()).then_some(compiled)
        }
    };
    let suppress_pred = |hmac: &ads_types::Hmac256, det_key: Option<&str>| {
        compiled_allowlist
            .as_ref()
            .is_some_and(|compiled| compiled.matches(hmac, det_key))
    };
    let suppressed_value_predicate: Option<&ads_export::post_scan::SuppressedValuePredicate<'_>> =
        compiled_allowlist
            .as_ref()
            .map(|_| &suppress_pred as &ads_export::post_scan::SuppressedValuePredicate<'_>);
    let post_opts = PostScanExportOptions {
        format: post_format,
        group_by: ExportGroupBy::Occurrence,
        localizer: spec.localizer.clone(),
        packs: &[],
        shared_packs: spec.shared_packs.as_slice(),
        excel_bom: false,
        include_raw_values: store.meta().include_raw_values,
        include_value_hmac: spec.include_value_hmac,
        reveal_on_export: None,
        xlsx_max_rows_per_sheet: XLSX_MAX_ROWS_PER_SHEET,
        tool_version: String::from(env!("CARGO_PKG_VERSION")),
        cancel: Some(Arc::clone(cancel_flag)),
        suppressed_value_predicate,
    };
    let readonly = ads_store::ScanStore::open_readonly(store.scan_dir())?;
    spec.exporter_registry
        .export_to_path(&readonly, &selector, &spec.out_path, &post_opts)?;
    Ok(())
}

fn now_unix_ns() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    use ads_export::StreamExportFormat;
    use ads_flow::{DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
    use ads_mem::PoolError;
    use ads_sink::SinkError;
    use tempfile::TempDir;

    use super::*;

    struct FailOnFlushWriter;

    impl Write for FailOnFlushWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("simulated flush failure"))
        }
    }

    struct EmptyDataSource;

    impl DataSource for EmptyDataSource {
        fn source_id(&self) -> &'static str {
            "test-empty"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            Ok(())
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Err(DataSourceError::Io(String::from("no objects")))
        }
    }

    struct BreakDistinctDirDataSource {
        scan_dir: PathBuf,
    }

    impl DataSource for BreakDistinctDirDataSource {
        fn source_id(&self) -> &'static str {
            "test-break-distinct"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            // Make distinct/index.bin a directory so ScanStore::finalize fails while Running.
            std::fs::create_dir_all(self.scan_dir.join("distinct").join("index.bin"))
                .map_err(|e| DataSourceError::Io(e.to_string()))?;
            Ok(())
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Err(DataSourceError::Io(String::from("no objects")))
        }
    }

    struct WaitUntilCancelOrSignalSource {
        started_tx: crossbeam_channel::Sender<()>,
        release_rx: crossbeam_channel::Receiver<()>,
    }

    impl DataSource for WaitUntilCancelOrSignalSource {
        fn source_id(&self) -> &'static str {
            "test-wait"
        }

        fn discover(
            &self,
            cancel: &dyn Fn() -> bool,
            _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = self.started_tx.send(());
            loop {
                if cancel() {
                    return Err(DataSourceError::Cancelled);
                }
                if self.release_rx.try_recv().is_ok() {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Err(DataSourceError::Io(String::from("no objects")))
        }
    }

    fn open_test_workspace(dir: &Path) -> Workspace {
        let mut opts = crate::workspace::WorkspaceOpenOptions::portable(dir);
        opts.init_dirs = true;
        opts.keystore_backend = Some(Box::new(ads_reveal::InMemoryKeystoreBackend::new()));
        Workspace::open(opts).expect("open test workspace")
    }

    fn test_store_create_params(
        ws: &Workspace,
        plan_state: &crate::workspace::LoadedPlanState,
        scan_ulid: &str,
    ) -> StoreCreateParams {
        StoreCreateParams {
            scan_ulid: Some(String::from(scan_ulid)),
            started_at_ns: 1,
            key_id: *ws.try_active_key().expect("active key").key_id(),
            plan_fingerprint: plan_state.plan_fingerprint,
            read_plan: ReadPlan::Full,
            scan_profile_id: plan_state.profile.id.clone(),
            include_raw_bool: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: detector_manifest_from_plan(&plan_state.plan),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: Vec::new(),
            job_id: None,
            trigger: ads_sink::ScanTrigger::default(),
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        }
    }

    fn test_pipeline_config(
        ws: &Workspace,
        plan_state: &crate::workspace::LoadedPlanState,
        governor: &MemoryGovernor,
        pause_flag: &Arc<AtomicBool>,
    ) -> PipelineConfig {
        build_pipeline_config(
            MemoryProfile::Balanced,
            governor,
            None,
            plan_state.scan_profile,
            ReadPlan::Full,
            false,
            None,
            None,
            *ws.try_active_key().expect("active key").as_bytes(),
            pause_flag,
            0,
            None,
            false,
            plan_state.plan_fingerprint,
            None,
            Some(1),
            Some(1),
            None,
            RuntimeScanOverrides::resolve(ws, None, None, None, None),
        )
        .0
    }

    #[test]
    fn streaming_finalization_error_syncs_index_and_closes_sinks() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws"));
        let plan_state = ws.plan_state();
        let telemetry = Arc::new(TelemetryTracker::new());
        let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
        let scan_ulid = "01TESTFAILSTREAMFINALIZE00";
        let (store, streaming_sink) = build_sinks(
            &ws,
            ScanOutputTarget::StoreAndStreaming {
                format: StreamExportFormat::Jsonl,
                writer: Box::new(FailOnFlushWriter),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            &plan_state.plan,
            &plan_state.packs,
            &governor,
            &telemetry,
            test_store_create_params(&ws, &plan_state, scan_ulid),
        )
        .expect("build sinks");
        let store_ref = store.clone().expect("store");
        let stream_ref = streaming_sink.clone().expect("streaming");
        ws.store()
            .register_scan(index_entry_from_meta(
                &store_ref.meta(),
                vec![String::from("/tmp/a")],
            ))
            .expect("register scan");

        let pause_flag = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let pipeline_config = test_pipeline_config(&ws, &plan_state, &governor, &pause_flag);

        let res = run_coordinator(SpawnSessionArgs {
            workspace_store: ws.store().clone(),
            source: Box::new(EmptyDataSource),
            target_labels: vec![String::from("/tmp/a")],
            plan: Arc::clone(&plan_state.plan),
            extractor_registry: None,
            governor: Arc::clone(&governor),
            telemetry,
            store,
            streaming_sink,
            pipeline_config,
            cancel_flag,
            pause_flag,
            tick_interval: DEFAULT_EVENT_TICK_INTERVAL,
            auto_export: None,
        });
        assert!(res.is_err(), "expected streaming.finalize() error");

        let idx_entry = ws
            .store()
            .get_scan(scan_ulid)
            .expect("get_scan")
            .expect("entry exists");
        assert_ne!(
            idx_entry.status,
            ScanLifecycleState::Running,
            "scans/index.json must not remain Running on finalization error"
        );
        assert!(matches!(stream_ref.finalize(), Err(SinkError::Closed)));
        assert!(matches!(
            governor.try_acquire_lease(ads_mem::PoolKind::FindingsStream, 1),
            Err(PoolError::Closed)
        ));
    }

    #[test]
    fn store_finalization_error_transitions_failed_and_closes_sinks() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws"));
        let plan_state = ws.plan_state();
        let telemetry = Arc::new(TelemetryTracker::new());
        let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
        let scan_ulid = "01TESTFAILSTOREFINALIZE000";
        let (store, streaming_sink) = build_sinks(
            &ws,
            ScanOutputTarget::Store,
            &plan_state.plan,
            &plan_state.packs,
            &governor,
            &telemetry,
            test_store_create_params(&ws, &plan_state, scan_ulid),
        )
        .expect("build sinks");
        let store_ref = store.clone().expect("store");
        let scan_dir = store_ref.scan_dir().to_path_buf();
        ws.store()
            .register_scan(index_entry_from_meta(
                &store_ref.meta(),
                vec![String::from("/tmp/b")],
            ))
            .expect("register scan");

        let pause_flag = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let pipeline_config = test_pipeline_config(&ws, &plan_state, &governor, &pause_flag);

        let res = run_coordinator(SpawnSessionArgs {
            workspace_store: ws.store().clone(),
            source: Box::new(BreakDistinctDirDataSource { scan_dir }),
            target_labels: vec![String::from("/tmp/b")],
            plan: Arc::clone(&plan_state.plan),
            extractor_registry: None,
            governor: Arc::clone(&governor),
            telemetry,
            store,
            streaming_sink,
            pipeline_config,
            cancel_flag,
            pause_flag,
            tick_interval: DEFAULT_EVENT_TICK_INTERVAL,
            auto_export: None,
        });
        assert!(res.is_err(), "expected store.finalize() error");
        assert_eq!(store_ref.meta().status, ScanLifecycleState::Failed);

        let idx_entry = ws
            .store()
            .get_scan(scan_ulid)
            .expect("get_scan")
            .expect("entry exists");
        assert_eq!(idx_entry.status, ScanLifecycleState::Failed);
        assert!(matches!(
            governor.try_acquire_lease(ads_mem::PoolKind::FindingsStream, 1),
            Err(PoolError::Closed)
        ));
    }

    #[test]
    fn scan_session_drop_cancels_and_wakes_observer_and_detach_runs_to_completion() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws"));

        // 1. Dropping a live ScanStore-backed ScanSession gracefully pauses coordinator,
        //    wakes observer promptly, and emits Paused + Paused { epoch } in index.json.
        {
            let (started_tx, started_rx) = bounded(1);
            let (_release_tx, release_rx) = bounded(1);
            let session = start_scan(
                &ws,
                ScanSource::Custom {
                    source: Box::new(WaitUntilCancelOrSignalSource {
                        started_tx,
                        release_rx,
                    }),
                    targets: vec![String::from("/tmp/drop_test")],
                },
                StartScanOptions {
                    event_tick_interval: Duration::from_secs(60),
                    io_threads: Some(1),
                    cpu_threads: Some(1),
                    ..StartScanOptions::default()
                },
            )
            .expect("start scan");
            let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();
            let rx = session.subscribe_events();
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("started");

            let t0 = Instant::now();
            drop(session);
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_secs(3),
                "Drop took too long ({elapsed:?}), observer or coordinator leaked"
            );

            let terminal = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("terminal event");
            let events: Vec<ScanEvent> = std::iter::once(terminal).chain(rx.try_iter()).collect();
            assert!(
                events
                    .iter()
                    .any(|ev| matches!(ev, ScanEvent::Paused { .. })),
                "expected Paused event on Store Drop, got {events:?}"
            );

            let entry = ws
                .store()
                .get_scan(&scan_ulid)
                .expect("get_scan")
                .expect("entry exists");
            assert!(
                matches!(entry.status, ScanLifecycleState::Paused { .. }),
                "expected Paused status on Store Drop, got {:?}",
                entry.status
            );
        }

        // 2. detach() allows scan to run in background without cancelling/pausing on drop.
        {
            let (started_tx, started_rx) = bounded(1);
            let (release_tx, release_rx) = bounded(1);
            let session = start_scan(
                &ws,
                ScanSource::Custom {
                    source: Box::new(WaitUntilCancelOrSignalSource {
                        started_tx,
                        release_rx,
                    }),
                    targets: vec![String::from("/tmp/detach_test")],
                },
                StartScanOptions {
                    event_tick_interval: Duration::from_millis(20),
                    io_threads: Some(1),
                    cpu_threads: Some(1),
                    ..StartScanOptions::default()
                },
            )
            .expect("start detached scan");
            let rx = session.subscribe_events();
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("started");

            session.detach();
            release_tx.send(()).expect("release background scan");

            let deadline = Instant::now() + Duration::from_secs(5);
            let mut saw_completed = false;
            while Instant::now() < deadline {
                if let Ok(ev) = rx.recv_timeout(Duration::from_millis(100))
                    && matches!(ev, ScanEvent::Completed { .. })
                {
                    saw_completed = true;
                    break;
                }
            }
            assert!(
                saw_completed,
                "detached ScanSession must complete in background"
            );
        }
    }

    #[test]
    fn scan_session_explicit_cancel_before_drop_still_cancels_store_session() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws_cancel_drop"));
        let (started_tx, started_rx) = bounded(1);
        let (_release_tx, release_rx) = bounded(1);
        let session = start_scan(
            &ws,
            ScanSource::Custom {
                source: Box::new(WaitUntilCancelOrSignalSource {
                    started_tx,
                    release_rx,
                }),
                targets: vec![String::from("/tmp/drop_cancel_test")],
            },
            StartScanOptions {
                event_tick_interval: Duration::from_secs(60),
                io_threads: Some(1),
                cpu_threads: Some(1),
                ..StartScanOptions::default()
            },
        )
        .expect("start scan");
        let scan_ulid = session.scan_ulid().expect("scan_ulid").to_owned();
        let rx = session.subscribe_events();
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("started");

        session.cancel();
        drop(session);

        let terminal = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("terminal event");
        let events: Vec<ScanEvent> = std::iter::once(terminal).chain(rx.try_iter()).collect();
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, ScanEvent::Cancelled { .. })),
            "expected Cancelled event after explicit cancel() + Drop, got {events:?}"
        );

        let entry = ws
            .store()
            .get_scan(&scan_ulid)
            .expect("get_scan")
            .expect("entry exists");
        assert_eq!(entry.status, ScanLifecycleState::Cancelled);
    }

    #[test]
    fn scan_session_drop_streaming_cancels_and_wakes_observer() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws_stream_drop"));
        let (started_tx, started_rx) = bounded(1);
        let (_release_tx, release_rx) = bounded(1);

        let session = start_scan(
            &ws,
            ScanSource::Custom {
                source: Box::new(WaitUntilCancelOrSignalSource {
                    started_tx,
                    release_rx,
                }),
                targets: vec![String::from("/tmp/drop_streaming_test")],
            },
            StartScanOptions {
                output: ScanOutputTarget::Streaming {
                    format: StreamExportFormat::Jsonl,
                    writer: Box::new(Vec::new()),
                    excel_bom: false,
                    tool_version: None,
                    include_value_hmac: false,
                },
                event_tick_interval: Duration::from_secs(60),
                io_threads: Some(1),
                cpu_threads: Some(1),
                ..StartScanOptions::default()
            },
        )
        .expect("start streaming scan");
        assert!(session.scan_ulid().is_none());
        let rx = session.subscribe_events();
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("started");

        let t0 = Instant::now();
        drop(session);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "Streaming Drop took too long ({elapsed:?}), observer or coordinator leaked"
        );

        let terminal = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("terminal event");
        let events: Vec<ScanEvent> = std::iter::once(terminal).chain(rx.try_iter()).collect();
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, ScanEvent::Cancelled { scan_ulid: None })),
            "expected Cancelled event on Streaming Drop, got {events:?}"
        );
    }

    #[test]
    fn resume_scan_uses_override_or_current_host_workspace_memory_profile() {
        let tmp = TempDir::new().expect("tempdir");
        let ws_dir = tmp.path().join("ws_mem");
        let scan_root = tmp.path().join("corpus");
        std::fs::create_dir_all(&scan_root).expect("mkdir corpus");
        std::fs::write(scan_root.join("doc.txt"), "hello world\n").expect("write doc");

        // Start scan on a Quiet workspace.
        let ws_quiet = open_test_workspace(&ws_dir);
        let mut cfg = ws_quiet.store().load_or_default_config().expect("load cfg");
        cfg.memory_profile = ads_config::MemoryProfileSetting::Quiet;
        ws_quiet.store().save_config(&cfg).expect("save quiet cfg");
        drop(ws_quiet);

        let mut open_opts = crate::workspace::WorkspaceOpenOptions::portable(&ws_dir);
        open_opts.keystore_backend = Some(Box::new(ads_reveal::InMemoryKeystoreBackend::new()));
        let ws_quiet = Workspace::open(open_opts).expect("reopen quiet ws");
        assert_eq!(
            ws_quiet.config().memory_profile,
            ads_config::MemoryProfileSetting::Quiet
        );

        let session = start_scan(
            &ws_quiet,
            ScanSource::fs_paths(vec![scan_root]),
            StartScanOptions {
                io_threads: Some(1),
                cpu_threads: Some(1),
                ..StartScanOptions::default()
            },
        )
        .expect("start scan");
        session.pause();
        let paused = session.wait().expect("wait paused");
        let scan_ulid = paused.scan_ulid.expect("scan_ulid");
        let scan_dir = paused.scan_dir.expect("scan_dir");
        if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
            let mut meta = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
            meta.status = ScanLifecycleState::Paused { epoch: 0 };
            ads_store::ScanMeta::write_atomic(&scan_dir, &meta).expect("write paused meta");
        }
        let saved_key = ws_quiet.try_active_key().expect("active key");
        drop(ws_quiet);

        // Simulate resuming on a host/workspace configured with MaxServer memory_profile.
        cfg.memory_profile = ads_config::MemoryProfileSetting::MaxServer;
        ads_config::WorkspaceStore::portable(&ws_dir)
            .save_config(&cfg)
            .expect("save max_server cfg");
        let mut open_fast = crate::workspace::WorkspaceOpenOptions::portable(&ws_dir);
        open_fast.keystore_backend = Some(Box::new(ads_reveal::InMemoryKeystoreBackend::new()));
        let ws_fast = Workspace::open(open_fast).expect("open max_server ws");
        ws_fast.register_key(saved_key);

        // 1. Default ResumeScanOptions (memory_profile = None) uses current host's workspace.config().memory_profile (MaxServer).
        let (mem_default, _gov_default) =
            build_governor(&ws_fast, ResumeScanOptions::default().memory_profile, None);
        assert_eq!(mem_default, MemoryProfile::MaxServer);

        // 2. Explicit ResumeScanOptions { memory_profile: Some(Quiet), .. } overrides host config.
        let (mem_explicit, _gov_explicit) =
            build_governor(&ws_fast, Some(MemoryProfile::Quiet), None);
        assert_eq!(mem_explicit, MemoryProfile::Quiet);

        // 3. End-to-end resume_scan completes cleanly with current host profile.
        let resumed = resume_scan(
            &ws_fast,
            &scan_ulid,
            ResumeScanOptions {
                io_threads: Some(1),
                cpu_threads: Some(1),
                ..ResumeScanOptions::default()
            },
        )
        .expect("resume scan")
        .wait()
        .expect("wait resumed");
        assert_eq!(resumed.final_state, ScanLifecycleState::Completed);
    }

    #[test]
    fn scan_session_live_scan_epoch_and_elapsed_ms_contract() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws_live_meta"));
        let (started_tx, started_rx) = bounded(1);
        let (release_tx, release_rx) = bounded(1);

        let session = start_scan(
            &ws,
            ScanSource::Custom {
                source: Box::new(WaitUntilCancelOrSignalSource {
                    started_tx,
                    release_rx,
                }),
                targets: vec![String::from("/tmp/live_meta_target")],
            },
            StartScanOptions {
                io_threads: Some(1),
                cpu_threads: Some(1),
                event_tick_interval: Duration::from_millis(20),
                ..StartScanOptions::default()
            },
        )
        .expect("start store scan");
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("started");

        assert_eq!(session.epoch(), 0);
        let live = session.live_scan().expect("store session has live_scan");
        assert_eq!(Some(live.scan_ulid()), session.scan_ulid());
        assert_eq!(live.targets(), &[String::from("/tmp/live_meta_target")]);
        drop(live);

        let rx = session.subscribe_events();
        let before_finish_ms = session.elapsed_ms();
        release_tx.send(()).expect("release scan");

        // Wait for observer to publish terminal event and freeze elapsed_ms.
        let mut saw_completed = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(50))
                && matches!(ev, ScanEvent::Completed { .. })
            {
                saw_completed = true;
                break;
            }
        }
        assert!(
            saw_completed,
            "observer must emit Completed within deadline"
        );
        let frozen_ms = session.elapsed_ms();
        assert!(frozen_ms >= before_finish_ms);
        thread::sleep(Duration::from_millis(25));
        assert_eq!(
            session.elapsed_ms(),
            frozen_ms,
            "elapsed_ms must stay frozen after terminal event"
        );

        let outcome = session.wait().expect("wait completed");
        assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    }

    #[test]
    fn scan_session_live_scan_sanitizes_custom_uri_targets() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = open_test_workspace(&tmp.path().join("ws_live_sanitize"));
        let (started_tx, started_rx) = bounded(1);
        let (release_tx, release_rx) = bounded(1);

        let session = start_scan(
            &ws,
            ScanSource::Custom {
                source: Box::new(WaitUntilCancelOrSignalSource {
                    started_tx,
                    release_rx,
                }),
                targets: vec![String::from(
                    "postgres://alice:s3cr3t@db.corp:5432/prod?token=tok_123",
                )],
            },
            StartScanOptions {
                io_threads: Some(1),
                cpu_threads: Some(1),
                event_tick_interval: Duration::from_millis(20),
                ..StartScanOptions::default()
            },
        )
        .expect("start store scan");
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("started");

        let live = session.live_scan().expect("store session has live_scan");
        let expected = vec![String::from(
            "postgres://db.corp:5432/prod?token=[REDACTED]",
        )];
        assert_eq!(live.targets(), expected.as_slice());
        assert!(
            live.targets()
                .iter()
                .all(|t| !t.contains("s3cr3t") && !t.contains("tok_123"))
        );

        let overview = live.overview();
        assert_eq!(overview.targets, expected);
        assert!(
            overview
                .targets
                .iter()
                .all(|t| !t.contains("s3cr3t") && !t.contains("tok_123"))
        );
        drop(live);

        release_tx.send(()).expect("release scan");
        let outcome = session.wait().expect("wait completed");
        assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    }

    #[test]
    fn resolve_thread_counts_for_cores_applies_load_profile_and_explicit_override_precedence() {
        let plan =
            ads_mem::MemoryPlan::compute(MemoryProfile::Balanced, 16 * 1024 * 1024 * 1024, None, 8);
        // Normal / None uses MemoryGovernor plan defaults
        assert_eq!(
            resolve_thread_counts_for_cores(plan, None, None, None, 8),
            (plan.io_threads, plan.cpu_threads)
        );
        assert_eq!(
            resolve_thread_counts_for_cores(plan, Some(ScanLoadProfile::Normal), None, None, 8),
            (plan.io_threads, plan.cpu_threads)
        );
        // Background: io_threads = 1, cpu_threads in 1..=2
        assert_eq!(
            resolve_thread_counts_for_cores(plan, Some(ScanLoadProfile::Background), None, None, 8),
            (1, 2)
        );
        assert_eq!(
            resolve_thread_counts_for_cores(plan, Some(ScanLoadProfile::Background), None, None, 1),
            (1, 1)
        );
        // Max: uses full available_parallelism (at least plan defaults)
        assert_eq!(
            resolve_thread_counts_for_cores(plan, Some(ScanLoadProfile::Max), None, None, 8),
            (plan.io_threads.max(8), 8)
        );
        // Explicit io_threads / cpu_threads strictly override load_profile
        assert_eq!(
            resolve_thread_counts_for_cores(
                plan,
                Some(ScanLoadProfile::Background),
                Some(6),
                Some(4),
                8
            ),
            (6, 4)
        );
        assert_eq!(
            resolve_thread_counts_for_cores(plan, Some(ScanLoadProfile::Max), Some(2), Some(1), 8),
            (2, 1)
        );
    }

    #[test]
    fn detector_manifest_has_pack_detectors_treats_jurisdiction_as_pack_detector() {
        let make_entry =
            |category: &str, jurisdiction: Option<&str>| ads_store::DetectorManifestEntry {
                detector_id: ads_types::DetectorId(1),
                key: String::from("test.det"),
                category: String::from(category),
                severity: ads_types::Severity::Medium,
                jurisdiction: jurisdiction.map(String::from),
                normalizer: ads_types::Normalizer::default(),
                normalizer_version: 1,
            };

        assert!(!detector_manifest_has_pack_detectors(&[
            make_entry("user_signature", None),
            make_entry("user_regex", None),
            make_entry("user_dictionary", None),
        ]));
        assert!(detector_manifest_has_pack_detectors(&[make_entry(
            "user_signature",
            Some("RU")
        )]));
        assert!(detector_manifest_has_pack_detectors(&[make_entry(
            "pii", None
        )]));
    }
}

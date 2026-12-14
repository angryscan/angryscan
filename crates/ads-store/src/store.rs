//! `ScanStore` (`ResultSink` implementation, `open_for_resume`, and state exports).

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{MemoryGovernor, MemoryProfile, PoolKind};
use ads_sink::{
    CountBytes, DiscoveryStats, FindingRecord, GiantFileCheckpoint, IncrementalBaseline,
    ObjectScanSummary, ObjectStatus, ResultSink, ResumeState, ScanLifecycleState,
    ScanProgressSnapshot, ScanSummary, SinkError, SourceCheckpoint, TelemetryTracker,
    WorkerResultWriter, compute_byte_progress_ratio,
};
use ads_types::{Hmac256, PluginFaultSummary, SourceFingerprint};
use arc_swap::ArcSwap;
use fs4::fs_std::FileExt;

use crate::distinct::{
    DistinctIndexSummary, DistinctStreamError, DistinctValueStream, StoredDistinctValue,
    WorkerDistinctState, cleanup_runs_dir, iter_distinct_values_in_dir,
    lookup_distinct_value_in_dir, merge_runs_to_distinct, read_distinct_index,
    read_distinct_partition_in_dir, rebuild_all_runs_from_runtime,
    reconcile_distinct_and_runs_on_resume, sync_dir, verify_distinct_store_intact,
};
use crate::index::persist::{try_load_index_from_dir, try_update_manifest_wal_valid_len};
use crate::index::{IndexSnapshot, LiveIndexBuilder};
use crate::meta::{
    SCAN_META_SCHEMA_VERSION, ScanMeta, ScanStoreConfig, normalize_distinct_spill_threshold,
    now_unix_ns,
};
use crate::occ::{
    OccFrameRef, OccSegmentReader, OccSegmentWriter, build_decoder_dictionary,
    build_encoder_dictionary,
};
use crate::state::{
    PendingGiantEntry, RuntimeState, ScanLockGuard, StoreInner, merge_plugin_fault,
};
use crate::wal::{
    RemediationEvent, WalRecord, WalWriter, replay_wal_and_truncate, replay_wal_readonly,
};

pub use crate::worker::StoreWorkerWriter;

const READONLY_GOVERNOR_RAM_BYTES: u64 = 64 * 1024 * 1024;
const SUBDIRS: [&str; 5] = ["ledger", "occ", "runs", "distinct", "index"];

fn count_indexed_rows(records: &[WalRecord]) -> usize {
    let mut seen_objects = HashSet::new();
    let mut count = 0usize;
    for record in records {
        if let WalRecord::ObjectCheckpoint { summary, .. } = record
            && seen_objects.insert(summary.object_id)
            && summary.status.is_indexed()
        {
            count = count.saturating_add(1);
        }
    }
    count
}

struct ObjectAggregateCounts {
    affected_objects: u64,
    clean_objects: u64,
    skipped_objects: u64,
    errored_objects: u64,
    total_occurrences: u64,
    completed_scanned: CountBytes,
    skipped_during_scan: CountBytes,
    errored_during_scan: CountBytes,
}

fn collect_object_counts(runtime: &RuntimeState) -> ObjectAggregateCounts {
    let mut counts = ObjectAggregateCounts {
        affected_objects: 0,
        clean_objects: 0,
        skipped_objects: 0,
        errored_objects: 0,
        total_occurrences: 0,
        completed_scanned: CountBytes::ZERO,
        skipped_during_scan: CountBytes::ZERO,
        errored_during_scan: CountBytes::ZERO,
    };

    for object_id in runtime.completed_uri_to_id.values() {
        if let Some(summary) = runtime.completed_objects.get(object_id) {
            match summary.status {
                ObjectStatus::Affected => {
                    counts.affected_objects = counts.affected_objects.saturating_add(1);
                    counts.completed_scanned.add(summary.total_bytes);
                }
                ObjectStatus::Clean => {
                    counts.clean_objects = counts.clean_objects.saturating_add(1);
                    counts.completed_scanned.add(summary.total_bytes);
                }
                ObjectStatus::Skipped => {
                    counts.skipped_objects = counts.skipped_objects.saturating_add(1);
                    counts.skipped_during_scan.add(summary.total_bytes);
                }
                ObjectStatus::Errored => {
                    counts.errored_objects = counts.errored_objects.saturating_add(1);
                    counts.errored_during_scan.add(summary.total_bytes);
                }
            }
            counts.total_occurrences = counts
                .total_occurrences
                .saturating_add(summary.occurrence_count);
        }
    }

    counts
}

fn validate_scan_ulid(scan_ulid: &str) -> Result<(), SinkError> {
    if scan_ulid.is_empty() || scan_ulid.len() > 128 {
        return Err(SinkError::Io(String::from(
            "scan_ulid must be 1..=128 characters",
        )));
    }
    if !scan_ulid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(SinkError::Io(format!(
            "scan_ulid '{scan_ulid}' contains invalid characters; expected [A-Za-z0-9_-]"
        )));
    }
    let mut components = Path::new(scan_ulid).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SinkError::Io(format!(
            "scan_ulid '{scan_ulid}' must be a single normal path component"
        ))),
    }
}

/// Lock-free native scan store implementing [`ResultSink`].
#[derive(Debug, Clone)]
pub struct ScanStore {
    inner: Arc<StoreInner>,
}

fn acquire_and_validate_resume_lock(
    scan_dir: &Path,
) -> Result<(ScanLockGuard, ScanMeta, u32, ScanLifecycleState), SinkError> {
    if !scan_dir.is_dir() {
        return Err(SinkError::Io(format!(
            "scan directory does not exist: {}",
            scan_dir.display()
        )));
    }
    let lock_ulid = scan_dir
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("unknown");
    let scan_lock = ScanLockGuard::try_acquire(scan_dir, lock_ulid)?;

    let meta = ScanMeta::read(scan_dir)?;
    let new_epoch = meta
        .epoch
        .checked_add(1)
        .ok_or_else(|| SinkError::Io(String::from("store epoch overflow")))?;
    let resumed_state = ScanLifecycleState::Resumed { epoch: new_epoch };
    match meta.status {
        ScanLifecycleState::Completed | ScanLifecycleState::Cancelled => {
            return Err(SinkError::InvalidStateTransition {
                from: meta.status,
                to: resumed_state,
            });
        }
        ScanLifecycleState::Paused { .. }
        | ScanLifecycleState::Interrupted { .. }
        | ScanLifecycleState::Failed
        | ScanLifecycleState::Running
        | ScanLifecycleState::Resumed { .. } => {}
    }

    scan_lock.write_metadata(meta.started_at_ns, new_epoch)?;
    Ok((scan_lock, meta, new_epoch, resumed_state))
}

impl ScanStore {
    /// Creates a new scan store under `<root_dir>/scans/<scan_ulid>/` at `epoch = 0`.
    pub fn create(
        root_dir: impl AsRef<Path>,
        config: ScanStoreConfig,
        governor: Arc<MemoryGovernor>,
    ) -> Result<Self, SinkError> {
        Self::create_with_telemetry(
            root_dir,
            config,
            governor,
            Arc::new(TelemetryTracker::new()),
        )
    }

    /// Creates a new scan store sharing an existing [`TelemetryTracker`].
    pub fn create_with_telemetry(
        root_dir: impl AsRef<Path>,
        config: ScanStoreConfig,
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
    ) -> Result<Self, SinkError> {
        let scan_ulid = config
            .scan_ulid
            .unwrap_or_else(crate::meta::generate_scan_ulid);
        validate_scan_ulid(&scan_ulid)?;

        let scans_root = root_dir.as_ref().join("scans");
        fs::create_dir_all(&scans_root)?;
        let scan_dir = scans_root.join(&scan_ulid);
        fs::create_dir(&scan_dir)?;
        let scan_lock = ScanLockGuard::try_acquire(&scan_dir, &scan_ulid)?;
        scan_lock.write_metadata(config.started_at_ns, 0)?;
        for sub in SUBDIRS {
            fs::create_dir_all(scan_dir.join(sub))?;
        }

        let distinct_spill_threshold_bytes =
            normalize_distinct_spill_threshold(config.distinct_spill_threshold_bytes);

        let meta = ScanMeta {
            schema_version: SCAN_META_SCHEMA_VERSION,
            scan_ulid,
            started_at_ns: config.started_at_ns,
            finished_at_ns: None,
            status: ScanLifecycleState::Running,
            epoch: 0,
            key_id: config.key_id,
            plan_fingerprint: config.plan_fingerprint,
            read_plan: config.read_plan,
            scan_profile: config.scan_profile,
            include_raw_values: config.include_raw_values,
            detector_manifest: config.detector_manifest,
            distinct_spill_threshold_bytes,
            untrusted_packs_allowed: config.untrusted_packs_allowed,
            untrusted_pack_ids: config.untrusted_pack_ids,
            targets: config.targets,
            job_id: config.job_id,
            trigger: config.trigger,
        };
        ScanMeta::write_atomic(&scan_dir, &meta)?;

        let wal_path = scan_dir.join("ledger").join("wal.seg");
        let mut wal = WalWriter::create(&wal_path)?;
        wal.append(&WalRecord::StateTransition {
            state: ScanLifecycleState::Running,
            timestamp_ns: meta.started_at_ns,
        })?;
        wal.sync()?;

        let occ_dir = scan_dir.join("occ");
        let runs_dir = scan_dir.join("runs");
        let distinct_dir = scan_dir.join("distinct");
        let index_dir = scan_dir.join("index");
        let decoder_dict = build_decoder_dictionary();
        let occ_reader = OccSegmentReader::with_dictionary(&occ_dir, decoder_dict);

        let runtime = RuntimeState {
            live_index: Some(LiveIndexBuilder::new(&meta.detector_manifest)?),
            ..RuntimeState::default()
        };

        Ok(Self {
            inner: Arc::new(StoreInner {
                scan_dir,
                occ_dir,
                runs_dir,
                distinct_dir,
                index_dir,
                wal_path,
                readonly: false,
                loaded_index_from_disk: false,
                closed: AtomicBool::new(false),
                discard_seq: AtomicU64::new(0),
                run_seq: AtomicU64::new(0),
                distinct_spill_threshold_bytes,
                wal_truncated_bytes: 0,
                governor,
                telemetry,
                encoder_dict: build_encoder_dictionary(),
                occ_reader,
                live_index: ArcSwap::from_pointee(IndexSnapshot::empty()),
                meta: Mutex::new(meta),
                runtime: Mutex::new(runtime),
                wal: Some(Mutex::new(wal)),
                scan_lock: Mutex::new(Some(scan_lock)),
                index_io_lock: Mutex::new(()),
                active_distinct_buffers: Mutex::new(Vec::new()),
                blocking_acquire_waiters: AtomicUsize::new(0),
            }),
        })
    }

    /// Opens an existing scan directory in read-only mode (replays valid WAL prefix without truncating).
    pub fn open_readonly(scan_dir: impl AsRef<Path>) -> Result<Self, SinkError> {
        let scan_dir = scan_dir.as_ref().to_path_buf();
        let meta = ScanMeta::read(&scan_dir)?;
        let wal_path = scan_dir.join("ledger").join("wal.seg");
        let index_dir = scan_dir.join("index");
        let replay = replay_wal_readonly(&wal_path)?;

        let preloaded = try_load_index_from_dir(&index_dir, replay.valid_len);
        let (live_index_snap, loaded_index_from_disk) = match preloaded {
            Some(snap) if snap.total_rows as usize == count_indexed_rows(&replay.records) => {
                (snap, true)
            }
            _ => {
                let mut builder = LiveIndexBuilder::rebuild_from_wal_records(
                    &replay.records,
                    &meta.detector_manifest,
                )?;
                (builder.build_snapshot(), false)
            }
        };
        let runtime = RuntimeState::from_wal_records(replay.records);

        let occ_dir = scan_dir.join("occ");
        let runs_dir = scan_dir.join("runs");
        let distinct_dir = scan_dir.join("distinct");
        let distinct_spill_threshold_bytes =
            normalize_distinct_spill_threshold(meta.distinct_spill_threshold_bytes);
        let restored_discard_seq = runtime.restored_discard_seq();
        let decoder_dict = build_decoder_dictionary();
        let occ_reader = OccSegmentReader::with_dictionary(&occ_dir, decoder_dict);
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::EmbeddedUdf {
                explicit_budget_bytes: Some(READONLY_GOVERNOR_RAM_BYTES),
            },
            READONLY_GOVERNOR_RAM_BYTES,
            None,
            1,
        ));

        Ok(Self {
            inner: Arc::new(StoreInner {
                scan_dir,
                occ_dir,
                runs_dir,
                distinct_dir,
                index_dir,
                wal_path,
                readonly: true,
                loaded_index_from_disk,
                closed: AtomicBool::new(false),
                discard_seq: AtomicU64::new(restored_discard_seq),
                run_seq: AtomicU64::new(0),
                distinct_spill_threshold_bytes,
                wal_truncated_bytes: replay.truncated_bytes,
                governor,
                telemetry: Arc::new(TelemetryTracker::new()),
                encoder_dict: build_encoder_dictionary(),
                occ_reader,
                live_index: ArcSwap::from_pointee(live_index_snap),
                meta: Mutex::new(meta),
                runtime: Mutex::new(runtime),
                wal: None,
                scan_lock: Mutex::new(None),
                index_io_lock: Mutex::new(()),
                active_distinct_buffers: Mutex::new(Vec::new()),
                blocking_acquire_waiters: AtomicUsize::new(0),
            }),
        })
    }

    /// Opens an existing scan directory for resume: truncates corrupt WAL tail, increments `epoch`,
    /// writes `meta.json` + `StateTransition(Resumed { epoch })`, and restores staged `occ_refs`
    /// for cleanly paused giant files.
    pub fn open_for_resume(
        scan_dir: impl AsRef<Path>,
        governor: Arc<MemoryGovernor>,
    ) -> Result<Self, SinkError> {
        Self::open_for_resume_with_telemetry(scan_dir, governor, Arc::new(TelemetryTracker::new()))
    }

    /// Opens an existing scan directory for resume, sharing an existing [`TelemetryTracker`].
    pub fn open_for_resume_with_telemetry(
        scan_dir: impl AsRef<Path>,
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
    ) -> Result<Self, SinkError> {
        let scan_dir = scan_dir.as_ref().to_path_buf();
        let (scan_lock, mut meta, new_epoch, resumed_state) =
            acquire_and_validate_resume_lock(&scan_dir)?;
        let prev_epoch = meta.epoch;

        for sub in SUBDIRS {
            fs::create_dir_all(scan_dir.join(sub))?;
        }

        let wal_path = scan_dir.join("ledger").join("wal.seg");
        let replay = replay_wal_and_truncate(&wal_path)?;

        let occ_dir = scan_dir.join("occ");
        let runs_dir = scan_dir.join("runs");
        let distinct_dir = scan_dir.join("distinct");
        let index_dir = scan_dir.join("index");
        let decoder_dict = build_decoder_dictionary();
        let occ_reader = OccSegmentReader::with_dictionary(&occ_dir, decoder_dict);

        let preloaded = try_load_index_from_dir(&index_dir, replay.valid_len);
        let mut runtime = RuntimeState::from_wal_records(replay.records.clone());
        let (live_index_snap, builder, loaded_index_from_disk) = match preloaded {
            Some(snap) if snap.total_rows as usize == runtime.row_id_to_object_id.len() => {
                let b = LiveIndexBuilder::from_snapshot(&snap, &meta.detector_manifest)?;
                (snap, b, true)
            }
            _ => {
                let mut b = LiveIndexBuilder::rebuild_from_wal_records(
                    &replay.records,
                    &meta.detector_manifest,
                )?;
                let snap = b.build_snapshot();
                (snap, b, false)
            }
        };
        runtime.live_index = Some(builder);

        reconcile_distinct_and_runs_on_resume(
            prev_epoch,
            &runs_dir,
            &distinct_dir,
            &occ_reader,
            &replay.records,
            &runtime,
        )?;

        meta.epoch = new_epoch;
        meta.status = resumed_state;
        meta.finished_at_ns = None;
        ScanMeta::write_atomic(&scan_dir, &meta)?;

        let mut wal = WalWriter::open_append(&wal_path)?;
        wal.append(&WalRecord::StateTransition {
            state: resumed_state,
            timestamp_ns: now_unix_ns(),
        })?;
        wal.sync()?;

        let distinct_spill_threshold_bytes =
            normalize_distinct_spill_threshold(meta.distinct_spill_threshold_bytes);
        let restored_discard_seq = runtime.restored_discard_seq();

        Ok(Self {
            inner: Arc::new(StoreInner {
                scan_dir,
                occ_dir,
                runs_dir,
                distinct_dir,
                index_dir,
                wal_path,
                readonly: false,
                loaded_index_from_disk,
                closed: AtomicBool::new(false),
                discard_seq: AtomicU64::new(restored_discard_seq),
                run_seq: AtomicU64::new(0),
                distinct_spill_threshold_bytes,
                wal_truncated_bytes: replay.truncated_bytes,
                governor,
                telemetry,
                encoder_dict: build_encoder_dictionary(),
                occ_reader,
                live_index: ArcSwap::from_pointee(live_index_snap),
                meta: Mutex::new(meta),
                runtime: Mutex::new(runtime),
                wal: Some(Mutex::new(wal)),
                scan_lock: Mutex::new(Some(scan_lock)),
                index_io_lock: Mutex::new(()),
                active_distinct_buffers: Mutex::new(Vec::new()),
                blocking_acquire_waiters: AtomicUsize::new(0),
            }),
        })
    }

    /// Returns the path to `scans/<scan_ulid>/`.
    #[must_use]
    pub fn scan_dir(&self) -> &Path {
        &self.inner.scan_dir
    }

    pub(crate) fn distinct_dir(&self) -> &Path {
        &self.inner.distinct_dir
    }

    /// Returns a snapshot of `ScanMeta`.
    #[must_use]
    pub fn meta(&self) -> ScanMeta {
        self.inner
            .meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the current store epoch.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.inner
            .meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .epoch
    }

    /// Returns the shared [`TelemetryTracker`].
    #[must_use]
    pub fn telemetry(&self) -> &Arc<TelemetryTracker> {
        &self.inner.telemetry
    }

    /// Returns the backing [`MemoryGovernor`].
    #[must_use]
    pub fn governor(&self) -> &Arc<MemoryGovernor> {
        &self.inner.governor
    }

    /// Returns the number of corrupt/incomplete WAL trailing bytes detected on open.
    #[must_use]
    pub fn wal_truncated_bytes(&self) -> u64 {
        self.inner.wal_truncated_bytes
    }

    /// Reads all valid WAL records from `ledger/wal.seg`.
    pub fn wal_records(&self) -> Result<Vec<WalRecord>, SinkError> {
        Ok(replay_wal_readonly(&self.inner.wal_path)?.records)
    }

    /// Appends a [`WalRecord::RemediationEvent`] to `ledger/wal.seg`.
    pub fn record_remediation_event(
        &self,
        object_id: u64,
        source_uri: impl Into<String>,
        new_fingerprint: SourceFingerprint,
        replaced_count: u64,
        timestamp_ns: u64,
    ) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let source_uri = source_uri.into();
        let event = RemediationEvent {
            object_id,
            source_uri: source_uri.clone(),
            new_fingerprint: new_fingerprint.clone(),
            replaced_count,
            timestamp_ns,
        };
        let wal_record = WalRecord::RemediationEvent {
            object_id,
            source_uri,
            new_fingerprint,
            replaced_count,
            timestamp_ns,
        };

        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&wal_record)?;
        wal.sync()?;
        runtime.remediation_events.push(event);
        Ok(())
    }

    /// Appends a [`WalRecord::RemediationEvent`] to `ledger/wal.seg` under a cross-process
    /// `fs4` file lock without modifying `meta.json`, updating `index/manifest.json` only
    /// when its `wal_valid_len` matches the pre-append valid WAL prefix.
    pub fn append_remediation_event(
        scan_dir: impl AsRef<Path>,
        event: RemediationEvent,
    ) -> Result<(), SinkError> {
        let scan_dir = scan_dir.as_ref();
        let ledger_dir = scan_dir.join("ledger");
        if !ledger_dir.is_dir() {
            return Err(SinkError::Io(format!(
                "scan ledger directory does not exist: {}",
                ledger_dir.display()
            )));
        }
        let meta_path = scan_dir.join("meta.json");
        if !meta_path.is_file() {
            return Err(SinkError::Io(format!(
                "scan meta.json does not exist: {}",
                meta_path.display()
            )));
        }

        let lock_path = ledger_dir.join(".wal.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        FileExt::lock_exclusive(&lock_file)?;

        let result = (|| -> Result<(), SinkError> {
            let wal_path = ledger_dir.join("wal.seg");
            let replay = replay_wal_and_truncate(&wal_path)?;
            let prev_wal_valid_len = replay.valid_len;

            let new_wal_valid_len = {
                let mut wal = WalWriter::open_append(&wal_path)?;
                wal.append(&WalRecord::RemediationEvent {
                    object_id: event.object_id,
                    source_uri: event.source_uri,
                    new_fingerprint: event.new_fingerprint,
                    replaced_count: event.replaced_count,
                    timestamp_ns: event.timestamp_ns,
                })?;
                wal.sync()?;
                wal.valid_len()
            };

            try_update_manifest_wal_valid_len(
                &scan_dir.join("index"),
                prev_wal_valid_len,
                new_wal_valid_len,
            )?;
            Ok(())
        })();

        let _ = FileExt::unlock(&lock_file);
        drop(lock_file);
        result
    }

    /// Returns all replayed/recorded remediation events.
    #[must_use]
    pub fn remediation_events(&self) -> Vec<RemediationEvent> {
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remediation_events
            .clone()
    }

    /// Returns a complete [`ScanSummary`] for both live and `open_readonly` stores.
    #[must_use]
    pub fn scan_summary(&self) -> ScanSummary {
        let lifecycle_status = self.meta().status;
        let snapshot = self.inner.telemetry.snapshot();
        let runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let counts = collect_object_counts(&runtime);
        let plugin_faults: Vec<PluginFaultSummary> =
            runtime.plugin_faults.values().cloned().collect();

        let (stats, byte_progress_ratio) =
            if !self.inner.readonly && snapshot.stats != DiscoveryStats::default() {
                (snapshot.stats, snapshot.byte_progress_ratio)
            } else {
                let mut restored = runtime.discovery_stats.unwrap_or_else(|| DiscoveryStats {
                    discovery_finished: matches!(lifecycle_status, ScanLifecycleState::Completed),
                    ..DiscoveryStats::default()
                });
                if restored.completed_scanned.count < counts.completed_scanned.count {
                    restored.completed_scanned = counts.completed_scanned;
                }
                if restored.skipped_during_scan.count < counts.skipped_during_scan.count {
                    restored.skipped_during_scan = counts.skipped_during_scan;
                }
                if restored.errored_during_scan.count < counts.errored_during_scan.count {
                    restored.errored_during_scan = counts.errored_during_scan;
                }
                let terminal = restored
                    .completed_scanned
                    .saturating_add(restored.skipped_during_scan)
                    .saturating_add(restored.errored_during_scan);
                if restored.selected_for_scan.count < terminal.count {
                    restored.selected_for_scan = terminal;
                }
                let min_discovered = restored
                    .selected_for_scan
                    .saturating_add(restored.skipped_pre_scan);
                if restored.discovered_total.count < min_discovered.count {
                    restored.discovered_total = min_discovered;
                }
                let ratio = compute_byte_progress_ratio(&restored, &[]);
                (restored, ratio)
            };

        ScanSummary {
            stats,
            affected_objects: counts.affected_objects,
            clean_objects: counts.clean_objects,
            skipped_objects: counts.skipped_objects,
            errored_objects: counts.errored_objects,
            total_occurrences: counts.total_occurrences,
            plugin_faults,
            byte_progress_ratio,
        }
    }

    /// Returns the persisted [`DiscoveryStats`] snapshot from `WalRecord::DiscoveryCheckpoint`, if any.
    #[must_use]
    pub fn discovery_stats(&self) -> Option<DiscoveryStats> {
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery_stats
    }

    /// Returns deterministically aggregated [`PluginFaultSummary`] entries sorted by `plugin_id`.
    #[must_use]
    pub fn plugin_faults(&self) -> Vec<PluginFaultSummary> {
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .plugin_faults
            .values()
            .cloned()
            .collect()
    }

    /// Appends a [`WalRecord::DiscoveryCheckpoint`] to `ledger/wal.seg`.
    pub fn record_discovery_checkpoint(&self, stats: DiscoveryStats) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&WalRecord::DiscoveryCheckpoint { stats })?;
        runtime.discovery_stats = Some(stats);
        Ok(())
    }

    /// Reads all persisted findings for `object_id` across all epochs via `pread`/`seek_read`.
    pub fn read_object_findings(&self, object_id: u64) -> Result<Vec<FindingRecord>, SinkError> {
        let refs = self.object_occ_refs(object_id);
        self.read_findings_from_refs(object_id, &refs)
    }

    /// Reads findings for `object_id` from explicit `OccFrameRef`s across all epochs.
    pub fn read_findings_from_refs(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
    ) -> Result<Vec<FindingRecord>, SinkError> {
        self.inner.occ_reader.read_object_findings(object_id, refs)
    }

    /// Returns the `OccFrameRef` list recorded (or currently staged) for `object_id`.
    #[must_use]
    pub fn object_occ_refs(&self, object_id: u64) -> Vec<OccFrameRef> {
        let runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(committed) = runtime.object_occ_refs.get(&object_id) {
            return committed.clone();
        }
        runtime
            .staged_occ_refs
            .get(&object_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns the committed [`ObjectScanSummary`] for `object_id`, if present.
    #[must_use]
    pub fn object_summary(&self, object_id: u64) -> Option<ObjectScanSummary> {
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .completed_objects
            .get(&object_id)
            .cloned()
    }

    /// Exports crash-safe [`ResumeState`] for `ads-flow`.
    #[must_use]
    pub fn export_resume_state(&self) -> ResumeState {
        let meta = self.meta();
        let runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        runtime.build_resume_state(&meta)
    }

    /// Exports [`IncrementalBaseline`] from completed object checkpoints.
    #[must_use]
    pub fn export_incremental_baseline(&self) -> IncrementalBaseline {
        let meta = self.meta();
        let runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        runtime.build_incremental_baseline(&meta)
    }

    /// Flushes all active workers' in-memory distinct-value buffers to `runs/`.
    pub fn flush_all_distinct_runs(&self) -> Result<(), SinkError> {
        self.inner.flush_all_distinct_runs()
    }

    /// Returns the dense `RowId` (`u32`) assigned to an indexed `object_id`, or `None` for `Clean`/absent objects.
    #[must_use]
    pub fn object_row_id(&self, object_id: u64) -> Option<u32> {
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .object_row_ids
            .get(&object_id)
            .copied()
    }

    /// Returns the `object_id` corresponding to a dense `RowId` (`u32`), if present.
    #[must_use]
    pub fn row_id_to_object_id(&self, row_id: u32) -> Option<u64> {
        let idx = usize::try_from(row_id).ok()?;
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .row_id_to_object_id
            .get(idx)
            .copied()
    }

    /// Returns the number of indexed objects (`Affected | Skipped | Errored`) assigned dense `RowId`s.
    #[must_use]
    pub fn indexed_object_count(&self) -> u32 {
        let len = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .row_id_to_object_id
            .len();
        u32::try_from(len).unwrap_or(u32::MAX)
    }

    /// Returns a lock-free point-in-time snapshot of the live segmented index ([`IndexSnapshot`]) via `ArcSwap`.
    #[must_use]
    pub fn live_index_snapshot(&self) -> arc_swap::Guard<Arc<IndexSnapshot>> {
        self.inner.live_index.load()
    }

    /// Publishes any pending buffered tail / `DirRegistry` updates to `ArcSwap` immediately.
    pub fn publish_live_snapshot(&self) {
        self.inner.publish_live_snapshot(false);
    }

    /// Returns `true` if `index/` was validated and loaded directly from disk on open without WAL rebuild.
    #[must_use]
    pub fn loaded_index_from_disk(&self) -> bool {
        self.inner.loaded_index_from_disk
    }

    /// Looks up all [`StoredDistinctValue`] entries for `value_hmac` by reading only its target partition.
    pub fn lookup_distinct_value(
        &self,
        value_hmac: &Hmac256,
    ) -> Result<Vec<StoredDistinctValue>, SinkError> {
        lookup_distinct_value_in_dir(&self.inner.distinct_dir, value_hmac)
    }

    /// Reads all [`StoredDistinctValue`] entries from a single partition `0..64`.
    pub fn read_distinct_partition(
        &self,
        partition: usize,
    ) -> Result<Vec<StoredDistinctValue>, SinkError> {
        read_distinct_partition_in_dir(&self.inner.distinct_dir, partition)
    }

    /// Iterates all [`StoredDistinctValue`] entries across all 64 `distinct/p{00..63}.seg` partitions.
    pub fn iter_distinct_values(&self) -> Result<Vec<StoredDistinctValue>, SinkError> {
        iter_distinct_values_in_dir(&self.inner.distinct_dir)
    }

    /// Streams [`StoredDistinctValue`] entries across all 64 `distinct/p{00..63}.seg` partitions
    /// in O(1) RAM, returning [`DistinctStreamError::NotFinalized`] when the scan is not completed
    /// or any partition file is absent.
    pub fn iter_distinct_values_streaming(
        &self,
    ) -> Result<DistinctValueStream, DistinctStreamError> {
        if self.meta().status != ScanLifecycleState::Completed {
            return Err(DistinctStreamError::NotFinalized);
        }
        DistinctValueStream::open(&self.inner.distinct_dir)
    }

    /// Reads summary metadata from `distinct/index.bin`.
    pub fn distinct_stats(&self) -> Result<DistinctIndexSummary, SinkError> {
        read_distinct_index(&self.inner.distinct_dir)
    }

    /// Records a scan lifecycle state transition with an explicit nanosecond timestamp.
    pub fn record_state_transition_at(
        &self,
        state: ScanLifecycleState,
        timestamp_ns: u64,
    ) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;

        if matches!(state, ScanLifecycleState::Paused { .. }) {
            self.flush_all_distinct_runs()?;
            sync_dir(&self.inner.runs_dir);
        }

        {
            let mut runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            wal.append(&WalRecord::StateTransition {
                state,
                timestamp_ns,
            })?;
            wal.sync()?;

            if let ScanLifecycleState::Paused {
                epoch: paused_epoch,
            } = state
            {
                runtime.promote_paused_giant(paused_epoch);
            } else if matches!(state, ScanLifecycleState::Completed) {
                runtime.saw_completed_in_wal = true;
            }
        }

        let should_write_meta = matches!(
            state,
            ScanLifecycleState::Paused { .. }
                | ScanLifecycleState::Interrupted { .. }
                | ScanLifecycleState::Completed
                | ScanLifecycleState::Cancelled
                | ScanLifecycleState::Failed
        );
        let mut meta = self
            .inner
            .meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        meta.status = state;
        match state {
            ScanLifecycleState::Completed
            | ScanLifecycleState::Cancelled
            | ScanLifecycleState::Failed => {
                meta.finished_at_ns = Some(timestamp_ns);
            }
            ScanLifecycleState::Running
            | ScanLifecycleState::Paused { .. }
            | ScanLifecycleState::Interrupted { .. }
            | ScanLifecycleState::Resumed { .. } => {
                meta.finished_at_ns = None;
            }
        }
        if should_write_meta {
            ScanMeta::write_atomic(&self.inner.scan_dir, &meta)?;
        }
        drop(meta);

        if matches!(state, ScanLifecycleState::Paused { .. }) {
            self.inner.publish_and_persist_index()?;
        }

        Ok(())
    }
}

impl ResultSink for ScanStore {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let _ = self.inner.ensure_writable()?;
        let worker_id_u16 = u16::try_from(worker_id)
            .map_err(|_| SinkError::Io(format!("worker_id {worker_id} exceeds u16::MAX")))?;
        let epoch = self.epoch();
        let segment = OccSegmentWriter::new(
            &self.inner.occ_dir,
            epoch,
            worker_id_u16,
            &self.inner.encoder_dict,
        )?;
        let distinct = Arc::new(Mutex::new(WorkerDistinctState::new(epoch, worker_id_u16)));
        self.inner.register_distinct_buffer(&distinct);
        Ok(Box::new(StoreWorkerWriter {
            inner: Arc::clone(&self.inner),
            segment,
            staged: Vec::new(),
            staged_bytes: 0,
            distinct,
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&WalRecord::PluginFault {
            fault: fault.clone(),
        })?;
        merge_plugin_fault(&mut runtime.plugin_faults, &fault);
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.inner.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        self.flush_all_distinct_runs()?;
        {
            let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            wal.sync()?;
        }

        let (committed_object_count, saw_completed) = {
            let runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (
                runtime.object_checkpoint_count,
                runtime.saw_completed_in_wal,
            )
        };

        let intact = verify_distinct_store_intact(&self.inner.distinct_dir);
        if let Some((_summary, distinct_committed_count)) = intact
            && distinct_committed_count == committed_object_count
        {
            cleanup_runs_dir(&self.inner.runs_dir)?;
        } else {
            let index_exists = self.inner.distinct_dir.join("index.bin").exists();
            let current_epoch = self.epoch();
            let object_lookup: HashMap<u64, (u32, u64)> = {
                let runtime = self
                    .inner
                    .runtime
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if index_exists || saw_completed {
                    rebuild_all_runs_from_runtime(
                        current_epoch,
                        &self.inner.runs_dir,
                        &self.inner.occ_reader,
                        &runtime,
                    )?;
                }
                runtime
                    .object_row_ids
                    .iter()
                    .map(|(&object_id, &row_id)| {
                        (object_id, (row_id, runtime.committed_generation(object_id)))
                    })
                    .collect()
            };
            let _ = merge_runs_to_distinct(
                &self.inner.runs_dir,
                &self.inner.distinct_dir,
                &object_lookup,
                committed_object_count,
            )?;
        }

        let current_status = self.meta().status;
        if matches!(
            current_status,
            ScanLifecycleState::Running | ScanLifecycleState::Resumed { .. }
        ) {
            self.record_state_transition(ScanLifecycleState::Completed)?;
        }
        self.inner.publish_and_persist_index()?;

        let snapshot = self.inner.telemetry.snapshot();
        let runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let counts = collect_object_counts(&runtime);

        Ok(ScanSummary {
            stats: snapshot.stats,
            affected_objects: counts.affected_objects,
            clean_objects: counts.clean_objects,
            skipped_objects: counts.skipped_objects,
            errored_objects: counts.errored_objects,
            total_occurrences: counts.total_occurrences,
            plugin_faults: runtime.plugin_faults.values().cloned().collect(),
            byte_progress_ratio: snapshot.byte_progress_ratio,
        })
    }

    fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        if let Some(wal_mutex) = &self.inner.wal {
            let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = wal.sync();
        }
        self.inner.governor.close_pool(PoolKind::FindingsStream);
        let lock = self
            .inner
            .scan_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(lock);
    }

    fn record_giant_file_checkpoint(
        &self,
        checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let recorded_epoch = self.epoch();
        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let occ_refs = runtime
            .staged_occ_refs
            .get(&checkpoint.object_id)
            .cloned()
            .unwrap_or_default();
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&WalRecord::GiantFileCheckpoint {
            checkpoint: checkpoint.clone(),
            occ_refs: occ_refs.clone(),
        })?;
        wal.sync()?;
        runtime.pending_giant.insert(
            checkpoint.source_uri.clone(),
            PendingGiantEntry {
                recorded_epoch,
                checkpoint: checkpoint.clone(),
                occ_refs,
            },
        );
        runtime.next_object_id = runtime
            .next_object_id
            .max(checkpoint.object_id.saturating_add(1));
        Ok(())
    }

    fn record_source_checkpoint(&self, checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&WalRecord::SourceCheckpoint {
            object_id: checkpoint.object_id,
            source_uri: checkpoint.source_uri.clone(),
            epoch: checkpoint.epoch,
            cursor: checkpoint.cursor.clone(),
        })?;
        wal.sync()?;
        runtime.next_object_id = runtime
            .next_object_id
            .max(checkpoint.object_id.saturating_add(1));
        runtime
            .source_checkpoints
            .insert(checkpoint.source_uri.clone(), checkpoint.clone());
        Ok(())
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let next_gen = runtime.discard_generation(object_id).saturating_add(1);
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&WalRecord::ObjectDiscarded {
            object_id,
            generation: next_gen,
        })?;
        runtime.staged_occ_refs.remove(&object_id);
        runtime.discard_generations.insert(object_id, next_gen);
        self.inner.discard_seq.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.record_state_transition_at(state, now_unix_ns())
    }
}

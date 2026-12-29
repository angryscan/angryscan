//! `ScanStore` (`ResultSink` implementation, `open_for_resume`, and state exports).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::ops::ControlFlow;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use ads_mem::{MemoryGovernor, MemoryProfile, PoolKind};
use ads_sink::{
    BaselineObjectEntry, DiscoveryStats, FindingRecord, GiantFileCheckpoint, IncrementalBaseline,
    ObjectScanSummary, ResultSink, ResumeState, ScanLifecycleState, ScanProgressSnapshot,
    ScanSummary, SinkError, SourceCheckpoint, TelemetryTracker, WorkerResultWriter,
};
use ads_types::{Hmac256, PluginFaultSummary, SourceFingerprint, sanitize_uri};
use arc_swap::ArcSwap;
use fs4::fs_std::FileExt;

use crate::distinct::{
    DistinctIndexSummary, DistinctStreamError, DistinctValueStream, StoredDistinctValue,
    WorkerDistinctState, cleanup_runs_dir, iter_distinct_values_in_dir,
    lookup_distinct_value_in_dir, merge_runs_to_distinct, read_distinct_index,
    read_distinct_partition_in_dir, rebuild_all_runs_from_runtime,
    reconcile_distinct_and_runs_on_resume, sync_dir, verify_distinct_store_intact,
};
use crate::index::persist::{
    PersistedStoreSummary, load_snapshot_from_manifest, read_manifest_from_dir,
    read_remediations_from_dir, try_load_index_from_dir, try_update_manifest_after_remediation,
    verify_object_dir_file, write_remediations_atomic,
};
use crate::index::{IndexSnapshot, LiveIndexBuilder, SEGMENT_CAPACITY};
use crate::meta::{
    SCAN_META_SCHEMA_VERSION, ScanMeta, ScanStoreConfig, normalize_distinct_spill_threshold,
    now_unix_ns,
};
use crate::occ::{
    OccFrameRef, OccReadSession, OccSegmentReader, OccSegmentWriter, build_decoder_dictionary,
    build_encoder_dictionary,
};
use crate::state::{
    PendingGiantEntry, RuntimeState, ScanLockGuard, SourceCheckpointEntry, StoreInner,
    build_scan_summary_from_runtime, collect_object_counts, merge_plugin_fault,
};
use crate::wal::{
    RemediationEvent, WalRecord, WalRecordRef, WalWriter,
    for_each_deduped_object_checkpoint_in_wal, replay_wal_readonly, stream_wal_and_truncate,
    stream_wal_readonly, stream_wal_until, verify_wal_tail_at,
};

pub use crate::worker::StoreWorkerWriter;

const READONLY_GOVERNOR_RAM_BYTES: u64 = 64 * 1024 * 1024;
const SUBDIRS: [&str; 5] = ["ledger", "occ", "runs", "distinct", "index"];

pub(crate) fn sanitize_uri_in_place(uri: &mut String) {
    if let Cow::Owned(sanitized) = sanitize_uri(uri) {
        *uri = sanitized;
    }
}

fn try_open_readonly_lazy(
    index_dir: &Path,
    wal_path: &Path,
) -> Option<(
    IndexSnapshot,
    PersistedStoreSummary,
    BTreeMap<u64, u64>,
    u64,
)> {
    let manifest = read_manifest_from_dir(index_dir)?;
    let object_dir_crc = manifest.object_dir_crc32c?;
    let persisted_summary = manifest.persisted_summary.clone()?;
    let expected_non_clean = persisted_summary
        .scan_summary
        .affected_objects
        .saturating_add(persisted_summary.scan_summary.skipped_objects)
        .saturating_add(persisted_summary.scan_summary.errored_objects);
    if expected_non_clean > u64::from(manifest.total_rows) {
        return None;
    }
    let skipped_sum: u64 = persisted_summary
        .scan_summary
        .skipped_by_reason
        .values()
        .copied()
        .fold(0u64, u64::saturating_add);
    if skipped_sum != persisted_summary.scan_summary.skipped_objects {
        return None;
    }
    if !verify_wal_tail_at(
        wal_path,
        manifest.wal_valid_len,
        manifest.last_frame_offset,
        manifest.last_frame_crc32c,
    ) {
        return None;
    }
    if !verify_object_dir_file(
        &index_dir.join("object_dir.bin"),
        manifest.total_rows,
        object_dir_crc,
    ) {
        return None;
    }
    let remediation_counts = match read_remediations_from_dir(index_dir) {
        Some(counts) => {
            let sum: u64 = counts.values().copied().fold(0u64, u64::saturating_add);
            if sum != persisted_summary.remediation_count {
                return None;
            }
            counts
        }
        None if persisted_summary.remediation_count == 0 => BTreeMap::new(),
        None => return None,
    };
    let snap = load_snapshot_from_manifest(index_dir, &manifest)?;
    Some((
        snap,
        persisted_summary,
        remediation_counts,
        manifest.wal_valid_len,
    ))
}

fn export_lazy_resume_state(wal_path: &Path, wal_valid_len: u64, meta: &ScanMeta) -> ResumeState {
    let mut completed_uris = BTreeMap::new();
    let mut indexed_object_ids = HashSet::new();
    let mut committed_giant: BTreeMap<String, GiantFileCheckpoint> = BTreeMap::new();
    let mut pending_giant: BTreeMap<String, (u32, GiantFileCheckpoint)> = BTreeMap::new();
    let mut source_checkpoints: BTreeMap<String, SourceCheckpoint> = BTreeMap::new();
    let mut next_object_id = 0u64;
    let mut current_epoch = 0u32;

    let _ = stream_wal_readonly(wal_path, Some(wal_valid_len), |record, _offset, _crc| {
        match record {
            WalRecord::ObjectCheckpoint { summary, .. } => {
                committed_giant.remove(&summary.uri);
                pending_giant.remove(&summary.uri);
                source_checkpoints.remove(&summary.uri);
                next_object_id = next_object_id.max(summary.object_id.saturating_add(1));
                if summary.status.is_indexed() {
                    indexed_object_ids.insert(summary.object_id);
                    completed_uris.insert(summary.uri, summary.status);
                } else if !indexed_object_ids.contains(&summary.object_id) {
                    completed_uris.insert(summary.uri, summary.status);
                }
            }
            WalRecord::GiantFileCheckpoint { checkpoint, .. } => {
                pending_giant.insert(checkpoint.source_uri.clone(), (current_epoch, checkpoint));
            }
            WalRecord::StateTransition {
                state:
                    ScanLifecycleState::Paused {
                        epoch: paused_epoch,
                    },
                ..
            } => {
                let drained = std::mem::take(&mut pending_giant);
                for (uri, (recorded_epoch, cp)) in drained {
                    if recorded_epoch == paused_epoch {
                        committed_giant.insert(uri, cp);
                    } else {
                        pending_giant.insert(uri, (recorded_epoch, cp));
                    }
                }
            }
            WalRecord::StateTransition {
                state: ScanLifecycleState::Resumed { epoch: new_epoch },
                ..
            } => {
                pending_giant.clear();
                current_epoch = new_epoch;
            }
            WalRecord::ObjectDiscarded { object_id, .. } => {
                source_checkpoints.retain(|_, cp| cp.object_id != object_id);
            }
            WalRecord::SourceCheckpoint {
                object_id,
                source_uri,
                epoch,
                cursor,
                scanned_bytes,
                row_count,
                occurrence_count,
                detector_ids,
                max_severity,
                has_unverified_findings,
                ..
            } => {
                next_object_id = next_object_id.max(object_id.saturating_add(1));
                source_checkpoints.insert(
                    source_uri.clone(),
                    SourceCheckpoint {
                        object_id,
                        source_uri,
                        epoch,
                        cursor,
                        scanned_bytes,
                        row_count,
                        occurrence_count,
                        detector_ids,
                        max_severity,
                        has_unverified_findings,
                    },
                );
            }
            WalRecord::DiscoveryCheckpoint { .. }
            | WalRecord::PluginFault { .. }
            | WalRecord::StateTransition { .. }
            | WalRecord::RemediationEvent { .. }
            | WalRecord::EngineMetrics { .. } => {}
        }
        Ok(())
    });

    for cp in committed_giant.values() {
        next_object_id = next_object_id.max(cp.object_id.saturating_add(1));
    }

    ResumeState {
        epoch: meta.epoch,
        plan_fingerprint: meta.plan_fingerprint,
        completed_uris,
        giant_checkpoints: committed_giant,
        source_checkpoints,
        next_object_id,
    }
}

fn find_clean_object_summary_in_wal(
    wal_path: &Path,
    max_len: Option<u64>,
    target_object_id: u64,
) -> Option<ObjectScanSummary> {
    let mut found = None;
    let _ = stream_wal_until(wal_path, max_len, |record, _, _| {
        if let WalRecord::ObjectCheckpoint { summary, .. } = record
            && summary.object_id == target_object_id
        {
            found = Some(summary);
            return Ok(ControlFlow::Break(()));
        }
        Ok(ControlFlow::Continue(()))
    });
    found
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
    pub(crate) inner: Arc<StoreInner>,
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

fn load_or_rebuild_resume_index(
    index_dir: &Path,
    wal_valid_len: u64,
    expected_rows: usize,
    wal_records: &[WalRecord],
    detector_manifest: &[crate::meta::DetectorManifestEntry],
) -> Result<(IndexSnapshot, LiveIndexBuilder, bool), SinkError> {
    match try_load_index_from_dir(index_dir, wal_valid_len) {
        Some(snap) if snap.total_rows as usize == expected_rows => {
            let b = LiveIndexBuilder::from_snapshot(&snap, detector_manifest)?;
            Ok((snap, b, true))
        }
        _ => {
            let mut b = LiveIndexBuilder::rebuild_from_wal_records(wal_records, detector_manifest)?;
            let snap = b.build_snapshot();
            Ok((snap, b, false))
        }
    }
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
        let mut targets = config.targets;
        for target in &mut targets {
            sanitize_uri_in_place(target);
        }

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
            targets,
            job_id: config.job_id,
            trigger: config.trigger,
            active_analyzers: config.active_analyzers,
            active_engines: config.active_engines,
            display_name: config.display_name,
            retry_of_scan_ulid: config.retry_of_scan_ulid,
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

        let wal_valid_len = wal.valid_len();
        Ok(Self {
            inner: Arc::new(StoreInner {
                scan_dir,
                occ_dir,
                runs_dir,
                distinct_dir,
                index_dir,
                wal_path,
                epoch: 0,
                readonly: false,
                lazy_readonly: false,
                loaded_index_from_disk: false,
                closed: AtomicBool::new(false),
                discard_seq: AtomicU64::new(0),
                run_seq: AtomicU64::new(0),
                distinct_spill_threshold_bytes,
                wal_valid_len,
                wal_truncated_bytes: 0,
                persisted_summary: None,
                lazy_remediation_counts: BTreeMap::new(),
                has_remediations: AtomicBool::new(false),
                governor,
                telemetry,
                encoder_dict: build_encoder_dictionary(),
                occ_reader,
                lazy_object_dir: OnceLock::new(),
                wal_read_file: OnceLock::new(),
                live_index: ArcSwap::from_pointee(IndexSnapshot::empty()),
                meta: Mutex::new(meta),
                runtime: Mutex::new(runtime),
                wal: Some(Mutex::new(wal)),
                scan_lock: Mutex::new(Some(scan_lock)),
                publish_lock: Mutex::new(()),
                index_io_lock: Mutex::new(()),
                active_distinct_buffers: Mutex::new(Vec::new()),
                blocking_acquire_waiters: AtomicUsize::new(0),
            }),
        })
    }

    /// Opens an existing scan directory in read-only mode (O(1) lazy load when `index/` + WAL tail match,
    /// falling back to streaming WAL replay without truncating on any mismatch).
    #[allow(clippy::too_many_lines)]
    pub fn open_readonly(scan_dir: impl AsRef<Path>) -> Result<Self, SinkError> {
        let scan_dir = scan_dir.as_ref().to_path_buf();
        let meta = ScanMeta::read(&scan_dir)?;
        let wal_path = scan_dir.join("ledger").join("wal.seg");
        let index_dir = scan_dir.join("index");

        let (
            live_index_snap,
            runtime,
            loaded_index_from_disk,
            lazy_readonly,
            wal_valid_len,
            wal_truncated_bytes,
            persisted_summary,
            lazy_remediation_counts,
        ) = if let Some((snap, persisted, remediation_counts, valid_len)) =
            try_open_readonly_lazy(&index_dir, &wal_path)
        {
            (
                snap,
                RuntimeState::default(),
                true,
                true,
                valid_len,
                0,
                Some(persisted),
                remediation_counts,
            )
        } else {
            let mut runtime = RuntimeState::default();
            let mut builder = LiveIndexBuilder::new(&meta.detector_manifest)?;
            let mut seen_indexed_objects = HashSet::new();
            let mut current_epoch = 0u32;
            let summary = stream_wal_readonly(&wal_path, None, |record, frame_offset, _crc| {
                builder.apply_wal_record(&record, &mut seen_indexed_objects)?;
                runtime.apply_wal_record_at(record, frame_offset, &mut current_epoch);
                Ok(())
            })?;
            runtime.finalize_wal_replay();
            (
                builder.build_snapshot(),
                runtime,
                false,
                false,
                summary.valid_len,
                summary.truncated_bytes,
                None,
                BTreeMap::new(),
            )
        };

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

        let has_remediations = if lazy_readonly {
            !lazy_remediation_counts.is_empty()
        } else {
            !runtime.remediation_counts.is_empty()
        };
        let meta_epoch = meta.epoch;
        Ok(Self {
            inner: Arc::new(StoreInner {
                scan_dir,
                occ_dir,
                runs_dir,
                distinct_dir,
                index_dir,
                wal_path,
                epoch: meta_epoch,
                readonly: true,
                lazy_readonly,
                loaded_index_from_disk,
                closed: AtomicBool::new(false),
                discard_seq: AtomicU64::new(restored_discard_seq),
                run_seq: AtomicU64::new(0),
                distinct_spill_threshold_bytes,
                wal_valid_len,
                wal_truncated_bytes,
                persisted_summary,
                lazy_remediation_counts,
                has_remediations: AtomicBool::new(has_remediations),
                governor,
                telemetry: Arc::new(TelemetryTracker::new()),
                encoder_dict: build_encoder_dictionary(),
                occ_reader,
                lazy_object_dir: OnceLock::new(),
                wal_read_file: OnceLock::new(),
                live_index: ArcSwap::from_pointee(live_index_snap),
                meta: Mutex::new(meta),
                runtime: Mutex::new(runtime),
                wal: None,
                scan_lock: Mutex::new(None),
                publish_lock: Mutex::new(()),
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
        let mut runtime = RuntimeState::default();
        let mut wal_records = Vec::new();
        let mut current_epoch = 0u32;
        let stream_summary = stream_wal_and_truncate(&wal_path, |record, frame_offset, _crc| {
            runtime.apply_wal_record_at(record.clone(), frame_offset, &mut current_epoch);
            wal_records.push(record);
            Ok(())
        })?;
        runtime.finalize_wal_replay();

        let occ_dir = scan_dir.join("occ");
        let runs_dir = scan_dir.join("runs");
        let distinct_dir = scan_dir.join("distinct");
        let index_dir = scan_dir.join("index");
        let decoder_dict = build_decoder_dictionary();
        let occ_reader = OccSegmentReader::with_dictionary(&occ_dir, decoder_dict);

        let (live_index_snap, builder, loaded_index_from_disk) = load_or_rebuild_resume_index(
            &index_dir,
            stream_summary.valid_len,
            runtime.row_id_to_object_id.len(),
            &wal_records,
            &meta.detector_manifest,
        )?;
        runtime.live_index = Some(builder);

        reconcile_distinct_and_runs_on_resume(
            prev_epoch,
            &runs_dir,
            &distinct_dir,
            &occ_reader,
            &wal_records,
            &runtime,
        )?;

        meta.epoch = new_epoch;
        meta.status = resumed_state;
        meta.finished_at_ns = None;
        ScanMeta::write_atomic(&scan_dir, &meta)?;

        let mut wal = WalWriter::open_append_with_tail(
            &wal_path,
            stream_summary.last_frame_offset,
            stream_summary.last_frame_crc32c,
        )?;
        wal.append(&WalRecord::StateTransition {
            state: resumed_state,
            timestamp_ns: now_unix_ns(),
        })?;
        wal.sync()?;
        let wal_valid_len = wal.valid_len();

        let distinct_spill_threshold_bytes =
            normalize_distinct_spill_threshold(meta.distinct_spill_threshold_bytes);
        let restored_discard_seq = runtime.restored_discard_seq();

        let has_remediations = !runtime.remediation_counts.is_empty();
        Ok(Self {
            inner: Arc::new(StoreInner {
                scan_dir,
                occ_dir,
                runs_dir,
                distinct_dir,
                index_dir,
                wal_path,
                epoch: new_epoch,
                readonly: false,
                lazy_readonly: false,
                loaded_index_from_disk,
                closed: AtomicBool::new(false),
                discard_seq: AtomicU64::new(restored_discard_seq),
                run_seq: AtomicU64::new(0),
                distinct_spill_threshold_bytes,
                wal_valid_len,
                wal_truncated_bytes: stream_summary.truncated_bytes,
                persisted_summary: None,
                lazy_remediation_counts: BTreeMap::new(),
                has_remediations: AtomicBool::new(has_remediations),
                governor,
                telemetry,
                encoder_dict: build_encoder_dictionary(),
                occ_reader,
                lazy_object_dir: OnceLock::new(),
                wal_read_file: OnceLock::new(),
                live_index: ArcSwap::from_pointee(live_index_snap),
                meta: Mutex::new(meta),
                runtime: Mutex::new(runtime),
                wal: Some(Mutex::new(wal)),
                scan_lock: Mutex::new(Some(scan_lock)),
                publish_lock: Mutex::new(()),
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

    /// Returns a [`crate::ScanTriageStore`] handle for this scan's `triage.json`.
    #[must_use]
    pub fn triage_store(&self) -> crate::triage::ScanTriageStore {
        crate::triage::ScanTriageStore::new(&self.inner.scan_dir)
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
        self.inner.epoch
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
        self.record_remediation_event_full(RemediationEvent {
            object_id,
            source_uri: source_uri.into(),
            new_fingerprint,
            replaced_count,
            timestamp_ns,
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        })
    }

    /// Appends a full [`RemediationEvent`] (including enriched M3.6 audit fields) to
    /// `ledger/wal.seg` and atomically updates `index/remediations.json`.
    pub fn record_remediation_event_full(
        &self,
        mut event: RemediationEvent,
    ) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        sanitize_uri_in_place(&mut event.source_uri);

        // Lock ordering matches `publish_and_persist_index`: `index_io_lock` -> `runtime` -> `wal`,
        // preventing stale `index/remediations.json` overwrites under concurrent remediation writes.
        let _io_guard = self
            .inner
            .index_io_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let counts_snapshot = {
            let mut runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            wal.append_ref(&WalRecordRef::RemediationEvent {
                object_id: event.object_id,
                source_uri: &event.source_uri,
                new_fingerprint: &event.new_fingerprint,
                replaced_count: event.replaced_count,
                timestamp_ns: event.timestamp_ns,
                mode: event.mode.as_deref(),
                detector_keys: event.detector_keys.as_slice(),
                value_hmac_count: event.value_hmac_count,
                excluded_count: event.excluded_count,
                backup_created: event.backup_created,
                signatures_stripped: event.signatures_stripped,
            })?;
            wal.sync()?;
            let entry = runtime
                .remediation_counts
                .entry(event.object_id)
                .or_insert(0);
            *entry = entry.saturating_add(1);
            runtime.remediation_events.push(event);
            self.inner.has_remediations.store(true, Ordering::Release);
            runtime.remediation_counts.clone()
        };

        if self.inner.index_dir.is_dir() {
            write_remediations_atomic(&self.inner.index_dir, &counts_snapshot)?;
        }
        Ok(())
    }

    /// Returns the number of persisted remediation events recorded for `object_id` in O(1).
    #[must_use]
    pub fn object_remediation_count(&self, object_id: u64) -> u64 {
        if !self.inner.has_remediations.load(Ordering::Acquire) {
            return 0;
        }
        if self.inner.lazy_readonly {
            return self
                .inner
                .lazy_remediation_counts
                .get(&object_id)
                .copied()
                .unwrap_or(0);
        }
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remediation_counts
            .get(&object_id)
            .copied()
            .unwrap_or(0)
    }

    /// Returns a point-in-time snapshot of persisted remediation counts keyed by `object_id`.
    ///
    /// Lock-free when no remediation events have been recorded for this scan; otherwise acquires
    /// `runtime` at most once so callers scanning many rows avoid per-row locking.
    #[must_use]
    pub fn remediation_counts_snapshot(&self) -> BTreeMap<u64, u64> {
        if !self.inner.has_remediations.load(Ordering::Acquire) {
            return BTreeMap::new();
        }
        if self.inner.lazy_readonly {
            return self.inner.lazy_remediation_counts.clone();
        }
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remediation_counts
            .clone()
    }

    /// Appends a [`WalRecord::RemediationEvent`] to `ledger/wal.seg` under a cross-process
    /// `fs4` file lock without modifying `meta.json`, updating `index/remediations.json` and
    /// `index/manifest.json` only when its `wal_valid_len` matches the pre-append valid WAL prefix.
    pub fn append_remediation_event(
        scan_dir: impl AsRef<Path>,
        mut event: RemediationEvent,
    ) -> Result<(), SinkError> {
        sanitize_uri_in_place(&mut event.source_uri);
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
            let meta = ScanMeta::read(scan_dir)?;
            let _scan_lock = ScanLockGuard::try_acquire(scan_dir, &meta.scan_ulid)?;
            let wal_path = ledger_dir.join("wal.seg");
            let mut remediation_counts: BTreeMap<u64, u64> = BTreeMap::new();
            let stream_summary = stream_wal_and_truncate(&wal_path, |record, _, _| {
                if let WalRecord::RemediationEvent { object_id, .. } = record {
                    let entry = remediation_counts.entry(object_id).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                Ok(())
            })?;
            let prev_wal_valid_len = stream_summary.valid_len;

            let (new_wal_valid_len, new_last_frame_offset, new_last_frame_crc32c) = {
                let mut wal = WalWriter::open_append_with_tail(
                    &wal_path,
                    stream_summary.last_frame_offset,
                    stream_summary.last_frame_crc32c,
                )?;
                wal.append_ref(&WalRecordRef::RemediationEvent {
                    object_id: event.object_id,
                    source_uri: &event.source_uri,
                    new_fingerprint: &event.new_fingerprint,
                    replaced_count: event.replaced_count,
                    timestamp_ns: event.timestamp_ns,
                    mode: event.mode.as_deref(),
                    detector_keys: event.detector_keys.as_slice(),
                    value_hmac_count: event.value_hmac_count,
                    excluded_count: event.excluded_count,
                    backup_created: event.backup_created,
                    signatures_stripped: event.signatures_stripped,
                })?;
                wal.sync()?;
                (
                    wal.valid_len(),
                    wal.last_frame_offset(),
                    wal.last_frame_crc32c(),
                )
            };

            let entry = remediation_counts.entry(event.object_id).or_insert(0);
            *entry = entry.saturating_add(1);

            let index_dir = scan_dir.join("index");
            if index_dir.is_dir() {
                write_remediations_atomic(&index_dir, &remediation_counts)?;
            }
            try_update_manifest_after_remediation(
                &index_dir,
                prev_wal_valid_len,
                stream_summary.last_frame_offset,
                stream_summary.last_frame_crc32c,
                new_wal_valid_len,
                new_last_frame_offset,
                new_last_frame_crc32c,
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
        if self.inner.lazy_readonly {
            let count = self
                .inner
                .persisted_summary
                .as_ref()
                .map_or(0, |summary| summary.remediation_count);
            if count == 0 {
                return Vec::new();
            }
            let mut events = Vec::new();
            let _ = stream_wal_readonly(
                &self.inner.wal_path,
                Some(self.inner.wal_valid_len),
                |record, _, _| {
                    if let WalRecord::RemediationEvent {
                        object_id,
                        source_uri,
                        new_fingerprint,
                        replaced_count,
                        timestamp_ns,
                        mode,
                        detector_keys,
                        value_hmac_count,
                        excluded_count,
                        backup_created,
                        signatures_stripped,
                    } = record
                    {
                        events.push(RemediationEvent {
                            object_id,
                            source_uri,
                            new_fingerprint,
                            replaced_count,
                            timestamp_ns,
                            mode,
                            detector_keys,
                            value_hmac_count,
                            excluded_count,
                            backup_created,
                            signatures_stripped,
                        });
                    }
                    Ok(())
                },
            );
            return events;
        }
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
        if self.inner.lazy_readonly
            && let Some(persisted) = &self.inner.persisted_summary
        {
            return persisted.scan_summary.clone();
        }
        let lifecycle_status = self.meta().status;
        let snapshot = self.inner.telemetry.snapshot();
        let runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        build_scan_summary_from_runtime(lifecycle_status, &snapshot, &runtime, !self.inner.readonly)
    }

    /// Returns the persisted [`DiscoveryStats`] snapshot from `WalRecord::DiscoveryCheckpoint`, if any.
    #[must_use]
    pub fn discovery_stats(&self) -> Option<DiscoveryStats> {
        if self.inner.lazy_readonly
            && let Some(persisted) = &self.inner.persisted_summary
        {
            return persisted.discovery_stats;
        }
        self.inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery_stats
    }

    /// Returns deterministically aggregated [`PluginFaultSummary`] entries sorted by `plugin_id`.
    #[must_use]
    pub fn plugin_faults(&self) -> Vec<PluginFaultSummary> {
        if self.inner.lazy_readonly
            && let Some(persisted) = &self.inner.persisted_summary
        {
            return persisted.plugin_faults.clone();
        }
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

    /// Opens a reusable [`OccReadSession`] amortizing `zstd` decompression and read-only file handles.
    pub fn occ_read_session(&self) -> Result<OccReadSession<'_>, SinkError> {
        OccReadSession::new_with_store(
            &self.inner.occ_reader,
            Some(self),
            self.inner.lazy_readonly,
            self.inner.epoch,
        )
    }

    pub(crate) fn lookup_lazy_clean_object_summary(
        &self,
        object_id: u64,
    ) -> Option<ObjectScanSummary> {
        let has_clean = self
            .inner
            .persisted_summary
            .as_ref()
            .is_some_and(|summary| summary.scan_summary.clean_objects > 0);
        if !has_clean {
            return None;
        }
        find_clean_object_summary_in_wal(
            &self.inner.wal_path,
            Some(self.inner.wal_valid_len),
            object_id,
        )
    }

    fn lookup_lazy_paused_giant_occ_refs(&self, object_id: u64) -> Vec<OccFrameRef> {
        if let Some(wal_offset) = self
            .inner
            .persisted_summary
            .as_ref()
            .and_then(|summary| summary.paused_giant_offsets.get(&object_id).copied())
            && wal_offset < self.inner.wal_valid_len
            && let Ok((
                WalRecord::GiantFileCheckpoint {
                    checkpoint,
                    occ_refs,
                },
                _,
                _,
            )) = self.inner.read_wal_record_cached(wal_offset)
            && checkpoint.object_id == object_id
        {
            return occ_refs;
        }
        Vec::new()
    }

    /// Returns the committed [`ObjectScanSummary`] (if present) and recorded/staged [`OccFrameRef`]s
    /// for `object_id`, reading the WAL checkpoint frame at most once in `lazy_readonly` mode.
    #[must_use]
    pub fn object_checkpoint_with_refs(
        &self,
        object_id: u64,
    ) -> (Option<ObjectScanSummary>, Vec<OccFrameRef>) {
        if self.inner.lazy_readonly {
            if let Ok(Some(wal_offset)) = self.inner.lookup_lazy_object_wal_offset(object_id) {
                if let Ok((WalRecord::ObjectCheckpoint { summary, occ_refs }, _, _)) =
                    self.inner.read_wal_record_cached(wal_offset)
                    && summary.object_id == object_id
                {
                    return (Some(summary), occ_refs);
                }
                return (None, self.lookup_lazy_paused_giant_occ_refs(object_id));
            }
            let occ_refs = self.lookup_lazy_paused_giant_occ_refs(object_id);
            let summary = self.lookup_lazy_clean_object_summary(object_id);
            return (summary, occ_refs);
        }

        let max_len;
        let occ_refs;
        {
            let runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            occ_refs = if let Some(committed) = runtime.object_occ_refs.get(&object_id) {
                committed.clone()
            } else {
                runtime
                    .staged_occ_refs
                    .get(&object_id)
                    .cloned()
                    .unwrap_or_default()
            };
            if let Some(summary) = runtime.completed_objects.get(&object_id) {
                return (Some(summary.clone()), occ_refs);
            }
            if runtime.clean_counts.count == 0 || object_id >= runtime.next_object_id {
                return (None, occ_refs);
            }
            max_len = if let Some(wal_mutex) = &self.inner.wal {
                let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = wal.sync();
                Some(wal.valid_len())
            } else {
                Some(self.inner.wal_valid_len)
            };
        }
        let summary = find_clean_object_summary_in_wal(&self.inner.wal_path, max_len, object_id);
        (summary, occ_refs)
    }

    /// Returns the `OccFrameRef` list recorded (or currently staged) for `object_id`.
    #[must_use]
    pub fn object_occ_refs(&self, object_id: u64) -> Vec<OccFrameRef> {
        if self.inner.lazy_readonly {
            if let Ok(Some(wal_offset)) = self.inner.lookup_lazy_object_wal_offset(object_id)
                && let Ok((WalRecord::ObjectCheckpoint { summary, occ_refs }, _, _)) =
                    self.inner.read_wal_record_cached(wal_offset)
                && summary.object_id == object_id
            {
                return occ_refs;
            }
            return self.lookup_lazy_paused_giant_occ_refs(object_id);
        }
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
        if self.inner.lazy_readonly {
            if let Ok(Some(wal_offset)) = self.inner.lookup_lazy_object_wal_offset(object_id) {
                if let Ok((WalRecord::ObjectCheckpoint { summary, .. }, _, _)) =
                    self.inner.read_wal_record_cached(wal_offset)
                    && summary.object_id == object_id
                {
                    return Some(summary);
                }
                return None;
            }
            return self.lookup_lazy_clean_object_summary(object_id);
        }

        let max_len = {
            let runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(summary) = runtime.completed_objects.get(&object_id) {
                return Some(summary.clone());
            }
            if runtime.clean_counts.count == 0 || object_id >= runtime.next_object_id {
                return None;
            }
            if let Some(wal_mutex) = &self.inner.wal {
                let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = wal.sync();
                Some(wal.valid_len())
            } else {
                Some(self.inner.wal_valid_len)
            }
        };
        find_clean_object_summary_in_wal(&self.inner.wal_path, max_len, object_id)
    }

    /// Streams deduplicated [`ObjectScanSummary`] checkpoints from `ledger/wal.seg` in
    /// deterministic ascending `object_id` order up to the synchronized `wal_valid_len`
    /// boundary.
    ///
    /// Keeps only a compact `(object_id, wal_offset)` index in memory and reads each full
    /// checkpoint frame on demand from a single open file handle.
    pub fn for_each_object_checkpoint<F, E>(&self, f: F) -> Result<(), E>
    where
        F: FnMut(ObjectScanSummary) -> Result<(), E>,
        E: From<SinkError>,
    {
        let wal_valid_len = {
            let _runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(wal_mutex) = &self.inner.wal {
                let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                wal.sync()?;
                wal.valid_len()
            } else {
                self.inner.wal_valid_len
            }
        };

        let (wal_file, cached_len) = self.inner.get_wal_read_file()?;
        let file_len = match cached_len {
            Some(len) => len,
            None => wal_file.metadata().map_err(SinkError::from)?.len(),
        };
        for_each_deduped_object_checkpoint_in_wal(
            wal_file,
            file_len,
            &self.inner.wal_path,
            wal_valid_len,
            f,
        )
    }

    /// Exports crash-safe [`ResumeState`] for `ads-flow`.
    #[must_use]
    pub fn export_resume_state(&self) -> ResumeState {
        let meta = self.meta();
        if self.inner.lazy_readonly {
            return export_lazy_resume_state(&self.inner.wal_path, self.inner.wal_valid_len, &meta);
        }

        let (mut resume, max_len, has_clean) = {
            let runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let max_len = if let Some(wal_mutex) = &self.inner.wal {
                let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = wal.sync();
                Some(wal.valid_len())
            } else {
                Some(self.inner.wal_valid_len)
            };
            (
                runtime.build_resume_state(&meta),
                max_len,
                runtime.clean_counts.count > 0,
            )
        };

        if has_clean {
            let _ = stream_wal_readonly(&self.inner.wal_path, max_len, |record, _, _| {
                if let WalRecord::ObjectCheckpoint { summary, .. } = record
                    && !summary.status.is_indexed()
                {
                    resume
                        .completed_uris
                        .entry(summary.uri)
                        .or_insert(summary.status);
                }
                Ok(())
            });
        }
        resume
    }

    /// Exports [`IncrementalBaseline`] from completed object checkpoints.
    #[must_use]
    pub fn export_incremental_baseline(&self) -> IncrementalBaseline {
        let meta = self.meta();
        let max_len = {
            let _runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(wal_mutex) = &self.inner.wal {
                let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = wal.sync();
                Some(wal.valid_len())
            } else {
                Some(self.inner.wal_valid_len)
            }
        };

        let mut entries = BTreeMap::new();
        let mut indexed_object_ids = HashSet::new();
        let _ = stream_wal_readonly(&self.inner.wal_path, max_len, |record, _, _| {
            if let WalRecord::ObjectCheckpoint { summary, .. } = record {
                let should_record = if summary.status.is_indexed() {
                    indexed_object_ids.insert(summary.object_id);
                    true
                } else {
                    !indexed_object_ids.contains(&summary.object_id)
                };
                if should_record {
                    if let Some(fp) = summary.source_fingerprint {
                        entries.insert(
                            summary.uri,
                            BaselineObjectEntry {
                                source_fingerprint: fp,
                                object_flags: summary.object_flags,
                                status: summary.status,
                            },
                        );
                    } else {
                        entries.remove(&summary.uri);
                    }
                }
            }
            Ok(())
        });

        IncrementalBaseline {
            plan_fingerprint: meta.plan_fingerprint,
            baseline_started_at_ns: meta.started_at_ns,
            entries,
        }
    }

    /// Flushes all active workers' in-memory distinct-value buffers to `runs/`.
    pub fn flush_all_distinct_runs(&self) -> Result<(), SinkError> {
        self.inner.flush_all_distinct_runs()
    }

    /// Returns the dense `RowId` (`u32`) assigned to an indexed `object_id`, or `None` for `Clean`/absent objects.
    #[must_use]
    pub fn object_row_id(&self, object_id: u64) -> Option<u32> {
        if self.inner.lazy_readonly {
            let snap = self.inner.live_index.load();
            for (_seg_idx, seg) in snap.iter_segments() {
                if let Some(local_idx) = seg.object_ids.iter().position(|&id| id == object_id) {
                    let local_u32 = u32::try_from(local_idx).ok()?;
                    return Some(seg.global_row_id(local_u32));
                }
            }
            return None;
        }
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
        if self.inner.lazy_readonly {
            let snap = self.inner.live_index.load();
            let seg_idx = idx / SEGMENT_CAPACITY;
            let local_row = idx % SEGMENT_CAPACITY;
            return snap.segment(seg_idx)?.object_ids.get(local_row).copied();
        }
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
        if self.inner.lazy_readonly {
            return self.inner.live_index.load().total_rows;
        }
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
        wal.append_ref(&WalRecordRef::PluginFault { fault: &fault })?;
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
            skipped_by_reason: counts.skipped_by_reason,
            errored_objects: counts.errored_objects,
            total_occurrences: counts.total_occurrences,
            plugin_faults: runtime.plugin_faults.values().cloned().collect(),
            byte_progress_ratio: snapshot.byte_progress_ratio,
            hybrid_gave_up_count: runtime.hybrid_gave_up_count,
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
        let mut checkpoint = checkpoint.clone();
        sanitize_uri_in_place(&mut checkpoint.source_uri);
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
        wal.append_ref(&WalRecordRef::GiantFileCheckpoint {
            checkpoint: &checkpoint,
            occ_refs: &occ_refs,
        })?;
        wal.sync()?;
        let wal_offset = wal.last_frame_offset();
        let object_id = checkpoint.object_id;
        runtime.pending_giant.insert(
            checkpoint.source_uri.clone(),
            PendingGiantEntry {
                recorded_epoch,
                checkpoint,
                occ_refs,
                wal_offset,
            },
        );
        runtime.next_object_id = runtime.next_object_id.max(object_id.saturating_add(1));
        Ok(())
    }

    fn record_source_checkpoint(&self, checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        let mut checkpoint = checkpoint.clone();
        sanitize_uri_in_place(&mut checkpoint.source_uri);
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
        wal.append_ref(&WalRecordRef::SourceCheckpoint {
            object_id: checkpoint.object_id,
            source_uri: &checkpoint.source_uri,
            epoch: checkpoint.epoch,
            cursor: &checkpoint.cursor,
            scanned_bytes: checkpoint.scanned_bytes,
            row_count: checkpoint.row_count,
            occurrence_count: checkpoint.occurrence_count,
            detector_ids: &checkpoint.detector_ids,
            max_severity: checkpoint.max_severity,
            has_unverified_findings: checkpoint.has_unverified_findings,
            occ_refs: &occ_refs,
        })?;
        wal.sync()?;
        runtime.next_object_id = runtime
            .next_object_id
            .max(checkpoint.object_id.saturating_add(1));
        runtime.source_checkpoints.insert(
            checkpoint.source_uri.clone(),
            SourceCheckpointEntry {
                checkpoint,
                occ_refs,
            },
        );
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
        runtime
            .source_checkpoints
            .retain(|_, entry| entry.checkpoint.object_id != object_id);
        runtime.discard_generations.insert(object_id, next_gen);
        self.inner.discard_seq.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.record_state_transition_at(state, now_unix_ns())
    }

    fn report_hybrid_gave_up(&self, delta: u64) -> Result<(), SinkError> {
        let wal_mutex = self.inner.ensure_writable()?;
        if delta == 0 {
            return Ok(());
        }
        let mut runtime = self
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.append(&WalRecord::EngineMetrics {
            hybrid_gave_up_delta: delta,
        })?;
        runtime.hybrid_gave_up_count = runtime.hybrid_gave_up_count.saturating_add(delta);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_sink::ObjectStatus;
    use ads_types::ReadPlan;
    use tempfile::TempDir;

    #[test]
    fn for_each_object_checkpoint_deduplicates_orders_and_respects_wal_valid_len() {
        let dir = TempDir::new().unwrap();
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            1,
        ));
        let cfg = ScanStoreConfig {
            scan_ulid: Some(String::from("01JTESTWALVALIDLEN0000001")),
            started_at_ns: 1_750_000_000_000,
            key_id: [0x11; 32],
            plan_fingerprint: [0x22; 32],
            read_plan: ReadPlan::Full,
            scan_profile: String::from("default"),
            include_raw_values: false,
            distinct_spill_threshold_bytes: crate::meta::DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
            detector_manifest: Vec::new(),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: Vec::new(),
            job_id: None,
            trigger: ads_sink::ScanTrigger::default(),
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        };
        let store = ScanStore::create(dir.path(), cfg, governor).unwrap();
        let scan_dir = store.scan_dir().to_path_buf();

        let make_summary = |object_id: u64, uri: &str, status: ObjectStatus| ObjectScanSummary {
            object_id,
            uri: String::from(uri),
            status,
            total_bytes: 100,
            scanned_bytes: 100,
            occurrence_count: 0,
            distinct_value_count: 0,
            max_severity: None,
            format: Some(String::from("text")),
            encoding: Some(String::from("utf-8")),
            source_id: None,
            source_fingerprint: None,
            object_flags: ads_types::ObjectFlags::NONE,
            estimated: false,
            error_kind: None,
            error_message: None,
            skip_reason: None,
            detector_ids: Vec::new(),
        };

        let mut writer = store.open_worker_writer(0).unwrap();
        writer
            .emit_batch(ads_sink::FindingBatch {
                findings: Vec::new(),
                object_summaries: vec![
                    make_summary(5, "file:///five.txt", ObjectStatus::Clean),
                    make_summary(2, "file:///two_old.txt", ObjectStatus::Clean),
                    make_summary(2, "file:///two_new.txt", ObjectStatus::Clean),
                ],
                plugin_faults: Vec::new(),
                batch_bytes: None,
            })
            .unwrap();
        writer.flush().unwrap();
        drop(writer);
        store.finalize().unwrap();
        drop(store);

        // Open readonly (lazy_readonly locks `wal_valid_len` to the committed WAL prefix).
        let ro = ScanStore::open_readonly(&scan_dir).unwrap();

        // Append an extra checkpoint frame directly to wal.seg AFTER `ro` captured `wal_valid_len`.
        let wal_path = scan_dir.join("ledger").join("wal.seg");
        let mut extra_wal = WalWriter::open_append(&wal_path).unwrap();
        extra_wal
            .append(&WalRecord::ObjectCheckpoint {
                summary: make_summary(99, "file:///after_valid_len.txt", ObjectStatus::Clean),
                occ_refs: Vec::new(),
            })
            .unwrap();
        extra_wal.sync().unwrap();

        let mut seen: Vec<(u64, String)> = Vec::new();
        ro.for_each_object_checkpoint::<_, SinkError>(|summary| {
            seen.push((summary.object_id, summary.uri));
            Ok(())
        })
        .unwrap();

        assert_eq!(
            seen,
            vec![
                (2, String::from("file:///two_new.txt")),
                (5, String::from("file:///five.txt")),
            ],
            "must deduplicate by object_id, sort ascending, and stop at wal_valid_len"
        );
    }

    #[test]
    fn scan_store_remains_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ScanStore>();
    }

    fn make_unit_test_store(dir: &Path, ulid: &str) -> ScanStore {
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            1,
        ));
        let cfg = ScanStoreConfig {
            scan_ulid: Some(String::from(ulid)),
            started_at_ns: 1_750_000_000_000,
            key_id: [0x11; 32],
            plan_fingerprint: [0x22; 32],
            read_plan: ReadPlan::Full,
            scan_profile: String::from("default"),
            include_raw_values: false,
            distinct_spill_threshold_bytes: crate::meta::DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
            detector_manifest: Vec::new(),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: Vec::new(),
            job_id: None,
            trigger: ads_sink::ScanTrigger::default(),
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        };
        ScanStore::create(dir, cfg, governor).unwrap()
    }

    #[test]
    fn occ_read_session_never_caches_stale_file_len_on_live_writer_and_handles_paused_giant() {
        use ads_sink::FindingBatch;
        use ads_types::{
            DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, NORMALIZER_VERSION_V1,
            Normalizer, Severity,
        };

        let dir = TempDir::new().unwrap();
        let store = make_unit_test_store(dir.path(), "01JTESTSESSIONLIVE0000001");
        let scan_dir = store.scan_dir().to_path_buf();

        let make_rec = |object_id: u64, tag: u8| FindingRecord {
            object_id,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: Hmac256([tag; 32]),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::file_byte_range("file:///live.txt", 0, 4),
            confidence_bp: 9000,
            detector_key: String::from("pii.email"),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: None,
            sanitized_context: None,
        };

        let mut writer = store.open_worker_writer(0).unwrap();
        let mut s1 = ObjectScanSummary::new(10, "file:///obj10.txt", ObjectStatus::Affected);
        s1.total_bytes = 64;
        s1.scanned_bytes = 64;
        s1.occurrence_count = 1;
        writer
            .emit_batch(FindingBatch::new(
                vec![make_rec(10, 0x10)],
                vec![s1.clone()],
                Vec::new(),
            ))
            .unwrap();

        // Open session while store is still live and read obj 10 (populates session file_cache for (0, 0)).
        let mut live_session = store.occ_read_session().unwrap();
        let (sum10, refs10) = live_session.object_checkpoint_with_refs(10);
        assert_eq!(sum10, Some(s1.clone()));
        let mut out = Vec::new();
        live_session
            .read_findings_into(10, &refs10, &mut out)
            .unwrap();
        assert_eq!(out.len(), 1);

        // Append a second frame on the same live (epoch=0, worker=0) segment + a giant paused file.
        let mut s2 = ObjectScanSummary::new(70_000, "file:///obj70k.txt", ObjectStatus::Affected);
        s2.total_bytes = 128;
        s2.scanned_bytes = 128;
        s2.occurrence_count = 1;
        writer
            .emit_batch(FindingBatch::new(
                vec![make_rec(70_000, 0x20), make_rec(5_000_000_000, 0x30)],
                vec![s2.clone()],
                Vec::new(),
            ))
            .unwrap();
        writer.flush().unwrap();
        drop(writer);

        // Existing live_session MUST observe the newly grown active segment length!
        let (sum70k, refs70k) = live_session.object_checkpoint_with_refs(70_000);
        assert_eq!(sum70k, Some(s2.clone()));
        live_session
            .read_findings_into(70_000, &refs70k, &mut out)
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].value_hmac, Hmac256([0x20; 32]));
        drop(live_session);

        // Record paused giant checkpoint for `5_000_000_000` (> u32::MAX to test 64-bit CBOR probe!).
        let giant_id = 5_000_000_000u64;
        store
            .record_giant_file_checkpoint(&GiantFileCheckpoint {
                object_id: giant_id,
                source_uri: String::from("file:///giant.bin"),
                source_fingerprint: None,
                watermark_byte: 4096,
                total_bytes: 8192,
                findings_count: 1,
                epoch: 0,
                has_unverified_findings: false,
            })
            .unwrap();
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .unwrap();
        store.close();
        drop(store);

        let ro = ScanStore::open_readonly(&scan_dir).unwrap();
        assert!(ro.loaded_index_from_disk());
        let (g_sum, g_refs) = ro.object_checkpoint_with_refs(giant_id);
        assert!(g_sum.is_none());
        assert_ne!(g_refs.len(), 0);

        let mut ro_session = ro.occ_read_session().unwrap();
        assert_eq!(ro_session.object_checkpoint_with_refs(10).0, Some(s1));
        assert_eq!(ro_session.object_checkpoint_with_refs(70_000).0, Some(s2));
        let (gs2, gr2) = ro_session.object_checkpoint_with_refs(giant_id);
        assert!(gs2.is_none());
        assert_eq!(gr2, g_refs);
        ro_session
            .read_findings_into(giant_id, &gr2, &mut out)
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].value_hmac, Hmac256([0x30; 32]));
    }

    #[test]
    fn install_snapshot_monotonic_rejects_stale_generation() {
        let dir = TempDir::new().unwrap();
        let store = make_unit_test_store(dir.path(), "01JTESTMONOSNAP0000000001");

        let mut newer = IndexSnapshot::empty();
        newer.generation = 5;
        newer.total_rows = 10;
        store.inner.install_snapshot_monotonic(Arc::new(newer));
        assert_eq!(store.live_index_snapshot().generation, 5);
        assert_eq!(store.live_index_snapshot().total_rows, 10);

        let mut stale = IndexSnapshot::empty();
        stale.generation = 3;
        stale.total_rows = 2;
        store.inner.install_snapshot_monotonic(Arc::new(stale));
        assert_eq!(store.live_index_snapshot().generation, 5);
        assert_eq!(store.live_index_snapshot().total_rows, 10);

        let mut next = IndexSnapshot::empty();
        next.generation = 6;
        next.total_rows = 12;
        store.inner.install_snapshot_monotonic(Arc::new(next));
        assert_eq!(store.live_index_snapshot().generation, 6);
        assert_eq!(store.live_index_snapshot().total_rows, 12);
    }
}

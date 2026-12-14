//! Internal runtime state, WAL replay state machine, and shared store core.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_mem::{MemoryGovernor, PoolError};
use ads_sink::{
    BaselineObjectEntry, DiscoveryStats, GiantFileCheckpoint, IncrementalBaseline,
    ObjectScanSummary, ResumeState, ScanLifecycleState, SinkError, SourceCheckpoint,
    TelemetryTracker,
};
use ads_types::PluginFaultSummary;
use arc_swap::ArcSwap;
use fs4::fs_std::FileExt;
use zstd::dict::EncoderDictionary;

use crate::distinct::WorkerDistinctState;
use crate::index::persist::save_index_to_dir;
use crate::index::{IndexSnapshot, LiveIndexBuilder};
use crate::meta::ScanMeta;
use crate::occ::{OccFrameRef, OccSegmentReader};
use crate::wal::{RemediationEvent, WalRecord, WalWriter};

#[derive(Debug, Clone)]
pub(crate) struct PendingGiantEntry {
    pub(crate) recorded_epoch: u32,
    pub(crate) checkpoint: GiantFileCheckpoint,
    pub(crate) occ_refs: Vec<OccFrameRef>,
}

#[derive(Debug, Default)]
pub(crate) struct RuntimeState {
    pub(crate) completed_objects: BTreeMap<u64, ObjectScanSummary>,
    pub(crate) completed_uri_to_id: BTreeMap<String, u64>,
    pub(crate) object_occ_refs: BTreeMap<u64, Vec<OccFrameRef>>,
    pub(crate) committed_giant: BTreeMap<String, (GiantFileCheckpoint, Vec<OccFrameRef>)>,
    pub(crate) pending_giant: BTreeMap<String, PendingGiantEntry>,
    pub(crate) source_checkpoints: BTreeMap<String, SourceCheckpoint>,
    pub(crate) staged_occ_refs: HashMap<u64, Vec<OccFrameRef>>,
    pub(crate) discard_generations: HashMap<u64, u64>,
    pub(crate) committed_generations: HashMap<u64, u64>,
    pub(crate) object_row_ids: BTreeMap<u64, u32>,
    pub(crate) row_id_to_object_id: Vec<u64>,
    pub(crate) plugin_faults: BTreeMap<String, PluginFaultSummary>,
    pub(crate) remediation_events: Vec<RemediationEvent>,
    pub(crate) discovery_stats: Option<DiscoveryStats>,
    pub(crate) next_object_id: u64,
    pub(crate) object_checkpoint_count: u64,
    pub(crate) saw_completed_in_wal: bool,
    pub(crate) live_index: Option<LiveIndexBuilder>,
}

impl RuntimeState {
    pub(crate) fn from_wal_records(records: Vec<WalRecord>) -> Self {
        let mut state = Self::default();
        let mut current_epoch = 0u32;

        for record in records {
            state.apply_wal_record(record, &mut current_epoch);
        }

        // Unpaused giant checkpoints in the latest epoch are uncommitted on crash.
        state.pending_giant.clear();

        for (cp, refs) in state.committed_giant.values() {
            state.next_object_id = state.next_object_id.max(cp.object_id.saturating_add(1));
            state.staged_occ_refs.insert(cp.object_id, refs.clone());
        }

        state
    }

    fn apply_wal_record(&mut self, record: WalRecord, current_epoch: &mut u32) {
        match record {
            WalRecord::ObjectCheckpoint { summary, occ_refs } => {
                self.committed_giant.remove(&summary.uri);
                self.pending_giant.remove(&summary.uri);
                self.next_object_id = self.next_object_id.max(summary.object_id.saturating_add(1));
                if !self.completed_objects.contains_key(&summary.object_id) {
                    self.assign_row_id(&summary);
                }
                let valid_gen = self.discard_generation(summary.object_id);
                self.committed_generations
                    .insert(summary.object_id, valid_gen);
                self.completed_uri_to_id
                    .insert(summary.uri.clone(), summary.object_id);
                self.object_occ_refs.insert(summary.object_id, occ_refs);
                self.completed_objects.insert(summary.object_id, summary);
                self.object_checkpoint_count = self.object_checkpoint_count.saturating_add(1);
            }
            WalRecord::GiantFileCheckpoint {
                checkpoint,
                occ_refs,
            } => {
                self.pending_giant.insert(
                    checkpoint.source_uri.clone(),
                    PendingGiantEntry {
                        recorded_epoch: *current_epoch,
                        checkpoint,
                        occ_refs,
                    },
                );
            }
            WalRecord::DiscoveryCheckpoint { stats } => {
                self.discovery_stats = Some(stats);
            }
            WalRecord::PluginFault { fault } => {
                merge_plugin_fault(&mut self.plugin_faults, &fault);
            }
            WalRecord::StateTransition {
                state: lifecycle, ..
            } => match lifecycle {
                ScanLifecycleState::Paused {
                    epoch: paused_epoch,
                } => {
                    self.promote_paused_giant(paused_epoch);
                }
                ScanLifecycleState::Resumed { epoch: new_epoch } => {
                    // Any giant checkpoint from the prior epoch that never reached `Paused`
                    // belongs to a crashed epoch and must be rolled back.
                    self.pending_giant.clear();
                    *current_epoch = new_epoch;
                }
                ScanLifecycleState::Completed => {
                    self.saw_completed_in_wal = true;
                }
                ScanLifecycleState::Running
                | ScanLifecycleState::Interrupted { .. }
                | ScanLifecycleState::Cancelled
                | ScanLifecycleState::Failed => {}
            },
            WalRecord::RemediationEvent {
                object_id,
                source_uri,
                new_fingerprint,
                replaced_count,
                timestamp_ns,
            } => {
                self.remediation_events.push(RemediationEvent {
                    object_id,
                    source_uri,
                    new_fingerprint,
                    replaced_count,
                    timestamp_ns,
                });
            }
            WalRecord::ObjectDiscarded {
                object_id,
                generation,
            } => {
                let entry = self.discard_generations.entry(object_id).or_insert(0);
                *entry = (*entry).max(generation);
            }
            WalRecord::SourceCheckpoint {
                object_id,
                source_uri,
                epoch,
                cursor,
            } => {
                self.next_object_id = self.next_object_id.max(object_id.saturating_add(1));
                self.source_checkpoints.insert(
                    source_uri.clone(),
                    SourceCheckpoint {
                        object_id,
                        source_uri,
                        epoch,
                        cursor,
                    },
                );
            }
        }
    }

    pub(crate) fn promote_paused_giant(&mut self, paused_epoch: u32) {
        let pending = std::mem::take(&mut self.pending_giant);
        for (uri, entry) in pending {
            if entry.recorded_epoch == paused_epoch {
                self.committed_giant
                    .insert(uri, (entry.checkpoint, entry.occ_refs));
            } else {
                self.pending_giant.insert(uri, entry);
            }
        }
    }

    pub(crate) fn discard_generation(&self, object_id: u64) -> u64 {
        self.discard_generations
            .get(&object_id)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn committed_generation(&self, object_id: u64) -> u64 {
        self.committed_generations
            .get(&object_id)
            .copied()
            .unwrap_or_else(|| self.discard_generation(object_id))
    }

    pub(crate) fn restored_discard_seq(&self) -> u64 {
        self.discard_generations
            .values()
            .copied()
            .fold(0u64, u64::saturating_add)
    }

    pub(crate) fn assign_row_id(&mut self, summary: &ObjectScanSummary) {
        if summary.status.is_indexed()
            && !self.object_row_ids.contains_key(&summary.object_id)
            && let Ok(row_id) = u32::try_from(self.row_id_to_object_id.len())
        {
            self.object_row_ids.insert(summary.object_id, row_id);
            self.row_id_to_object_id.push(summary.object_id);
        }
    }

    pub(crate) fn register_frame_checked(
        &mut self,
        frame_ref: OccFrameRef,
        object_gens: &[(u64, u64)],
    ) {
        for &(object_id, seen_gen) in object_gens {
            if seen_gen == self.discard_generation(object_id) {
                self.staged_occ_refs
                    .entry(object_id)
                    .or_default()
                    .push(frame_ref);
            }
        }
    }

    pub(crate) fn validate_commit_object(
        &self,
        summary: &ObjectScanSummary,
    ) -> Result<(), SinkError> {
        if !self.completed_objects.contains_key(&summary.object_id)
            && let Some(builder) = self.live_index.as_ref()
        {
            builder.validate_push_object(summary)?;
        }
        Ok(())
    }

    pub(crate) fn commit_object_with_refs(
        &mut self,
        summary: ObjectScanSummary,
        occ_refs: Vec<OccFrameRef>,
    ) -> Result<bool, SinkError> {
        let is_new_object = !self.completed_objects.contains_key(&summary.object_id);
        let should_publish = if is_new_object {
            if let Some(builder) = self.live_index.as_mut() {
                builder.push_object(&summary)?
            } else {
                false
            }
        } else {
            false
        };
        if is_new_object {
            self.assign_row_id(&summary);
        }
        self.staged_occ_refs.remove(&summary.object_id);
        self.committed_giant.remove(&summary.uri);
        self.pending_giant.remove(&summary.uri);
        self.next_object_id = self.next_object_id.max(summary.object_id.saturating_add(1));
        let valid_gen = self.discard_generation(summary.object_id);
        self.committed_generations
            .insert(summary.object_id, valid_gen);
        self.completed_uri_to_id
            .insert(summary.uri.clone(), summary.object_id);
        self.object_occ_refs.insert(summary.object_id, occ_refs);
        self.completed_objects.insert(summary.object_id, summary);
        self.object_checkpoint_count = self.object_checkpoint_count.saturating_add(1);
        Ok(should_publish)
    }

    pub(crate) fn build_resume_state(&self, meta: &ScanMeta) -> ResumeState {
        let mut completed_uris = BTreeMap::new();
        for (uri, object_id) in &self.completed_uri_to_id {
            if let Some(summary) = self.completed_objects.get(object_id) {
                completed_uris.insert(uri.clone(), summary.status);
            }
        }

        let mut giant_checkpoints = BTreeMap::new();
        let mut next_object_id = self.next_object_id;
        for (uri, (cp, _)) in &self.committed_giant {
            giant_checkpoints.insert(uri.clone(), cp.clone());
            next_object_id = next_object_id.max(cp.object_id.saturating_add(1));
        }
        for (uri, entry) in &self.pending_giant {
            giant_checkpoints.insert(uri.clone(), entry.checkpoint.clone());
            next_object_id = next_object_id.max(entry.checkpoint.object_id.saturating_add(1));
        }

        ResumeState {
            epoch: meta.epoch,
            plan_fingerprint: meta.plan_fingerprint,
            completed_uris,
            giant_checkpoints,
            source_checkpoints: self.source_checkpoints.clone(),
            next_object_id,
        }
    }

    pub(crate) fn build_incremental_baseline(&self, meta: &ScanMeta) -> IncrementalBaseline {
        let mut entries = BTreeMap::new();
        for (uri, object_id) in &self.completed_uri_to_id {
            if let Some(summary) = self.completed_objects.get(object_id)
                && let Some(fp) = &summary.source_fingerprint
            {
                entries.insert(
                    uri.clone(),
                    BaselineObjectEntry {
                        source_fingerprint: fp.clone(),
                        object_flags: summary.object_flags,
                        status: summary.status,
                    },
                );
            }
        }

        IncrementalBaseline {
            plan_fingerprint: meta.plan_fingerprint,
            baseline_started_at_ns: meta.started_at_ns,
            entries,
        }
    }
}

pub(crate) fn merge_plugin_fault(
    map: &mut BTreeMap<String, PluginFaultSummary>,
    fault: &PluginFaultSummary,
) {
    if let Some(existing) = map.get_mut(&fault.plugin_id) {
        existing.fault_count = existing.fault_count.saturating_add(fault.fault_count);
        existing.disabled_faulted |= fault.disabled_faulted;
        if let Some(err) = &fault.last_error {
            existing.last_error = Some(err.clone());
        }
    } else {
        map.insert(fault.plugin_id.clone(), fault.clone());
    }
}

pub(crate) fn map_pool_error(err: &PoolError) -> SinkError {
    match *err {
        PoolError::ExceedsPoolCapacity {
            requested_bytes,
            capacity_bytes,
        } => SinkError::BatchExceedsPoolCapacity {
            batch_bytes: requested_bytes,
            pool_capacity_bytes: capacity_bytes,
        },
        PoolError::PoolExhausted {
            requested_bytes,
            available_bytes,
            ..
        } => SinkError::BackpressureFull {
            batch_bytes: requested_bytes,
            available_bytes,
        },
        PoolError::Closed
        | PoolError::InvalidAlignment { .. }
        | PoolError::TimedOut { .. }
        | PoolError::AllocationFailed { .. } => SinkError::Closed,
    }
}

#[derive(Debug)]
pub(crate) struct ScanLockGuard {
    file: File,
}

impl ScanLockGuard {
    pub(crate) fn try_acquire(scan_dir: &Path, scan_ulid: &str) -> Result<Self, SinkError> {
        let lock_path = scan_dir.join("scan.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(true) => Ok(Self { file }),
            Ok(false) => Err(SinkError::ScanAlreadyActive {
                scan_ulid: scan_ulid.to_owned(),
            }),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                Err(SinkError::ScanAlreadyActive {
                    scan_ulid: scan_ulid.to_owned(),
                })
            }
            Err(err) => Err(SinkError::Io(err.to_string())),
        }
    }

    pub(crate) fn write_metadata(&self, started_at_ns: u64, epoch: u32) -> Result<(), SinkError> {
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("unknown"));
        let payload = serde_json::json!({
            "pid": std::process::id(),
            "hostname": hostname,
            "started_at_ns": started_at_ns,
            "epoch": epoch,
        });
        let bytes =
            serde_json::to_vec_pretty(&payload).map_err(|err| SinkError::Io(err.to_string()))?;
        let mut file = &self.file;
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }
}

impl Drop for ScanLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

pub(crate) struct StoreInner {
    pub(crate) scan_dir: PathBuf,
    pub(crate) occ_dir: PathBuf,
    pub(crate) runs_dir: PathBuf,
    pub(crate) distinct_dir: PathBuf,
    pub(crate) index_dir: PathBuf,
    pub(crate) wal_path: PathBuf,
    pub(crate) readonly: bool,
    pub(crate) loaded_index_from_disk: bool,
    pub(crate) closed: AtomicBool,
    pub(crate) discard_seq: AtomicU64,
    pub(crate) run_seq: AtomicU64,
    pub(crate) distinct_spill_threshold_bytes: usize,
    pub(crate) wal_truncated_bytes: u64,
    pub(crate) governor: Arc<MemoryGovernor>,
    pub(crate) telemetry: Arc<TelemetryTracker>,
    pub(crate) encoder_dict: Arc<EncoderDictionary<'static>>,
    pub(crate) occ_reader: OccSegmentReader,
    pub(crate) live_index: ArcSwap<IndexSnapshot>,
    pub(crate) meta: Mutex<ScanMeta>,
    pub(crate) runtime: Mutex<RuntimeState>,
    pub(crate) wal: Option<Mutex<WalWriter>>,
    pub(crate) scan_lock: Mutex<Option<ScanLockGuard>>,
    pub(crate) index_io_lock: Mutex<()>,
    pub(crate) active_distinct_buffers: Mutex<Vec<Arc<Mutex<WorkerDistinctState>>>>,
    pub(crate) blocking_acquire_waiters: AtomicUsize,
}

impl std::fmt::Debug for StoreInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreInner")
            .field("scan_dir", &self.scan_dir)
            .field("readonly", &self.readonly)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .field("wal_truncated_bytes", &self.wal_truncated_bytes)
            .finish_non_exhaustive()
    }
}

impl StoreInner {
    pub(crate) fn ensure_writable(&self) -> Result<&Mutex<WalWriter>, SinkError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SinkError::Closed);
        }
        self.wal
            .as_ref()
            .ok_or_else(|| SinkError::Io(String::from("store opened in read-only mode")))
    }

    pub(crate) fn next_run_seq(&self) -> u64 {
        self.run_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn register_distinct_buffer(&self, buf: &Arc<Mutex<WorkerDistinctState>>) {
        let mut guard = self
            .active_distinct_buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|arc| {
            Arc::strong_count(arc) > 1
                || !arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
        });
        guard.push(Arc::clone(buf));
    }

    pub(crate) fn flush_all_distinct_runs(&self) -> Result<(), SinkError> {
        let _ = self.ensure_writable()?;
        let active: Vec<Arc<Mutex<WorkerDistinctState>>> = {
            let guard = self
                .active_distinct_buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        for buf_arc in active {
            let mut buf = buf_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.spill_all(self)?;
        }
        let mut guard = self
            .active_distinct_buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|arc| {
            Arc::strong_count(arc) > 1
                || !arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
        });
        Ok(())
    }

    pub(crate) fn publish_live_snapshot(&self, force: bool) {
        let prev = {
            let mut runtime = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(builder) = runtime.live_index.as_mut()
                && (force || builder.is_dirty())
            {
                let snap = Arc::new(builder.build_snapshot());
                Some(self.live_index.swap(snap))
            } else {
                None
            }
        };
        drop(prev);
    }

    pub(crate) fn publish_and_persist_index(&self) -> Result<(), SinkError> {
        let wal_mutex = self.ensure_writable()?;
        let _io_guard = self
            .index_io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (snap, wal_valid_len, prev) = {
            let mut runtime = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let wal = wal_mutex
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let wal_valid_len = wal.valid_len();

            let (snap, prev) = if let Some(builder) = runtime.live_index.as_mut() {
                if builder.is_dirty() || self.live_index.load().generation == 0 {
                    let s = Arc::new(builder.build_snapshot());
                    let old = self.live_index.swap(Arc::clone(&s));
                    (s, Some(old))
                } else {
                    (self.live_index.load_full(), None)
                }
            } else {
                (self.live_index.load_full(), None)
            };
            (snap, wal_valid_len, prev)
        };
        drop(prev);

        save_index_to_dir(&self.index_dir, &snap, wal_valid_len)
    }
}

//! Internal runtime state, WAL replay state machine, and shared store core.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use ads_mem::{MemoryGovernor, PoolError};
use ads_sink::{
    CountBytes, DiscoveryStats, GiantFileCheckpoint, ObjectScanSummary, ObjectStatus, ResumeState,
    ScanLifecycleState, ScanProgressSnapshot, ScanSummary, SinkError, SkipReason, SourceCheckpoint,
    TelemetryTracker, compute_byte_progress_ratio,
};
use ads_types::PluginFaultSummary;
use arc_swap::ArcSwap;
use fs4::fs_std::FileExt;
use zstd::dict::EncoderDictionary;

use crate::distinct::{WorkerDistinctState, read_distinct_index};
use crate::index::persist::{PersistedStoreSummary, lookup_object_wal_offset, save_index_to_dir};
use crate::index::{IndexSnapshot, LiveIndexBuilder};
use crate::meta::ScanMeta;
use crate::occ::{OccFrameRef, OccSegmentReader};
use crate::wal::{RemediationEvent, WalRecord, WalWriter, read_wal_record_at_from_file};

#[derive(Debug, Clone)]
pub(crate) struct PendingGiantEntry {
    pub(crate) recorded_epoch: u32,
    pub(crate) checkpoint: GiantFileCheckpoint,
    pub(crate) occ_refs: Vec<OccFrameRef>,
    pub(crate) wal_offset: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct CommittedGiantEntry {
    pub(crate) checkpoint: GiantFileCheckpoint,
    pub(crate) occ_refs: Vec<OccFrameRef>,
    pub(crate) wal_offset: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct SourceCheckpointEntry {
    pub(crate) checkpoint: SourceCheckpoint,
    pub(crate) occ_refs: Vec<OccFrameRef>,
}

#[derive(Debug, Default)]
pub(crate) struct RuntimeState {
    pub(crate) completed_objects: BTreeMap<u64, ObjectScanSummary>,
    pub(crate) completed_uri_to_id: BTreeMap<String, u64>,
    pub(crate) object_occ_refs: BTreeMap<u64, Vec<OccFrameRef>>,
    pub(crate) object_wal_offsets: BTreeMap<u64, u64>,
    pub(crate) clean_counts: CountBytes,
    pub(crate) committed_giant: BTreeMap<String, CommittedGiantEntry>,
    pub(crate) pending_giant: BTreeMap<String, PendingGiantEntry>,
    pub(crate) source_checkpoints: BTreeMap<String, SourceCheckpointEntry>,
    pub(crate) staged_occ_refs: HashMap<u64, Vec<OccFrameRef>>,
    pub(crate) discard_generations: HashMap<u64, u64>,
    pub(crate) committed_generations: HashMap<u64, u64>,
    pub(crate) object_row_ids: BTreeMap<u64, u32>,
    pub(crate) row_id_to_object_id: Vec<u64>,
    pub(crate) plugin_faults: BTreeMap<String, PluginFaultSummary>,
    pub(crate) remediation_events: Vec<RemediationEvent>,
    pub(crate) remediation_counts: BTreeMap<u64, u64>,
    pub(crate) discovery_stats: Option<DiscoveryStats>,
    pub(crate) next_object_id: u64,
    pub(crate) object_checkpoint_count: u64,
    pub(crate) saw_completed_in_wal: bool,
    pub(crate) hybrid_gave_up_count: u64,
    pub(crate) live_index: Option<LiveIndexBuilder>,
}

impl RuntimeState {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn apply_wal_record_at(
        &mut self,
        record: WalRecord,
        frame_offset: u64,
        current_epoch: &mut u32,
    ) {
        match record {
            WalRecord::ObjectCheckpoint { summary, occ_refs } => {
                self.apply_object_checkpoint_at(summary, occ_refs, frame_offset);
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
                        wal_offset: frame_offset,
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
                mode,
                detector_keys,
                value_hmac_count,
                excluded_count,
                backup_created,
                signatures_stripped,
            } => {
                let entry = self.remediation_counts.entry(object_id).or_insert(0);
                *entry = entry.saturating_add(1);
                self.remediation_events.push(RemediationEvent {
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
            WalRecord::ObjectDiscarded {
                object_id,
                generation,
            } => {
                let entry = self.discard_generations.entry(object_id).or_insert(0);
                *entry = (*entry).max(generation);
                self.source_checkpoints
                    .retain(|_, cp_entry| cp_entry.checkpoint.object_id != object_id);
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
                occ_refs,
            } => {
                self.next_object_id = self.next_object_id.max(object_id.saturating_add(1));
                self.source_checkpoints.insert(
                    source_uri.clone(),
                    SourceCheckpointEntry {
                        checkpoint: SourceCheckpoint {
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
                        occ_refs,
                    },
                );
            }
            WalRecord::EngineMetrics {
                hybrid_gave_up_delta,
            } => {
                self.hybrid_gave_up_count = self
                    .hybrid_gave_up_count
                    .saturating_add(hybrid_gave_up_delta);
            }
        }
    }

    fn apply_object_checkpoint_at(
        &mut self,
        summary: ObjectScanSummary,
        occ_refs: Vec<OccFrameRef>,
        frame_offset: u64,
    ) {
        self.staged_occ_refs.remove(&summary.object_id);
        self.committed_giant.remove(&summary.uri);
        self.pending_giant.remove(&summary.uri);
        self.source_checkpoints.remove(&summary.uri);
        self.next_object_id = self.next_object_id.max(summary.object_id.saturating_add(1));
        self.object_checkpoint_count = self.object_checkpoint_count.saturating_add(1);
        if summary.status.is_indexed() {
            if !self.completed_objects.contains_key(&summary.object_id) {
                self.assign_row_id(&summary);
            }
            let valid_gen = self.discard_generation(summary.object_id);
            self.committed_generations
                .insert(summary.object_id, valid_gen);
            self.completed_uri_to_id
                .insert(summary.uri.clone(), summary.object_id);
            self.object_occ_refs.insert(summary.object_id, occ_refs);
            self.object_wal_offsets
                .insert(summary.object_id, frame_offset);
            self.completed_objects.insert(summary.object_id, summary);
        } else if !self.completed_objects.contains_key(&summary.object_id) {
            self.completed_uri_to_id.remove(&summary.uri);
            self.clean_counts.add(summary.total_bytes);
        }
    }

    pub(crate) fn finalize_wal_replay(&mut self) {
        // Unpaused giant checkpoints in the latest epoch are uncommitted on crash.
        self.pending_giant.clear();

        for entry in self.committed_giant.values() {
            self.next_object_id = self
                .next_object_id
                .max(entry.checkpoint.object_id.saturating_add(1));
            self.staged_occ_refs
                .insert(entry.checkpoint.object_id, entry.occ_refs.clone());
        }

        for entry in self.source_checkpoints.values() {
            self.next_object_id = self
                .next_object_id
                .max(entry.checkpoint.object_id.saturating_add(1));
            if !entry.occ_refs.is_empty() {
                self.staged_occ_refs
                    .entry(entry.checkpoint.object_id)
                    .or_insert_with(|| entry.occ_refs.clone());
            }
        }
    }

    pub(crate) fn promote_paused_giant(&mut self, paused_epoch: u32) {
        let pending = std::mem::take(&mut self.pending_giant);
        for (uri, entry) in pending {
            if entry.recorded_epoch == paused_epoch {
                self.committed_giant.insert(
                    uri,
                    CommittedGiantEntry {
                        checkpoint: entry.checkpoint,
                        occ_refs: entry.occ_refs,
                        wal_offset: entry.wal_offset,
                    },
                );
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

    pub(crate) fn validate_commit_batch(
        &self,
        summaries: &[ObjectScanSummary],
    ) -> Result<(), SinkError> {
        if summaries.is_empty() {
            return Ok(());
        }
        let Some(builder) = self.live_index.as_ref() else {
            return Ok(());
        };
        if summaries.len() == 1 {
            let summary = &summaries[0];
            if !summary.status.is_indexed()
                || self.completed_objects.contains_key(&summary.object_id)
            {
                return Ok(());
            }
            return builder.validate_push_object(summary);
        }
        let mut seen_ids = std::collections::HashSet::with_capacity(summaries.len());
        let new_indexed = summaries.iter().filter(|summary| {
            summary.status.is_indexed()
                && !self.completed_objects.contains_key(&summary.object_id)
                && seen_ids.insert(summary.object_id)
        });
        builder.validate_push_batch(new_indexed)
    }

    #[cfg(test)]
    pub(crate) fn commit_object_with_refs(
        &mut self,
        summary: ObjectScanSummary,
        occ_refs: Vec<OccFrameRef>,
        wal_offset: u64,
    ) -> Result<bool, SinkError> {
        self.commit_object_inner(summary, occ_refs, wal_offset, false)
    }

    pub(crate) fn commit_object_with_refs_validated(
        &mut self,
        summary: ObjectScanSummary,
        occ_refs: Vec<OccFrameRef>,
        wal_offset: u64,
    ) -> Result<bool, SinkError> {
        self.commit_object_inner(summary, occ_refs, wal_offset, true)
    }

    fn commit_object_inner(
        &mut self,
        summary: ObjectScanSummary,
        occ_refs: Vec<OccFrameRef>,
        wal_offset: u64,
        already_validated: bool,
    ) -> Result<bool, SinkError> {
        self.staged_occ_refs.remove(&summary.object_id);
        self.committed_giant.remove(&summary.uri);
        self.pending_giant.remove(&summary.uri);
        self.source_checkpoints.remove(&summary.uri);
        self.next_object_id = self.next_object_id.max(summary.object_id.saturating_add(1));
        self.object_checkpoint_count = self.object_checkpoint_count.saturating_add(1);

        if summary.status.is_indexed() {
            let is_new_object = !self.completed_objects.contains_key(&summary.object_id);
            let should_publish = is_new_object
                && match self.live_index.as_mut() {
                    Some(builder) if already_validated => {
                        builder.push_object_validated(&summary)?
                    }
                    Some(builder) => builder.push_object(&summary)?,
                    None => false,
                };
            if is_new_object {
                self.assign_row_id(&summary);
            }
            let valid_gen = self.discard_generation(summary.object_id);
            self.committed_generations
                .insert(summary.object_id, valid_gen);
            self.completed_uri_to_id
                .insert(summary.uri.clone(), summary.object_id);
            self.object_occ_refs.insert(summary.object_id, occ_refs);
            self.object_wal_offsets
                .insert(summary.object_id, wal_offset);
            self.completed_objects.insert(summary.object_id, summary);
            Ok(should_publish)
        } else if !self.completed_objects.contains_key(&summary.object_id) {
            self.completed_uri_to_id.remove(&summary.uri);
            self.clean_counts.add(summary.total_bytes);
            match self.live_index.as_mut() {
                Some(builder) if already_validated => builder.push_object_validated(&summary),
                Some(builder) => builder.push_object(&summary),
                None => Ok(false),
            }
        } else {
            Ok(false)
        }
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
        for (uri, entry) in &self.committed_giant {
            giant_checkpoints.insert(uri.clone(), entry.checkpoint.clone());
            next_object_id = next_object_id.max(entry.checkpoint.object_id.saturating_add(1));
        }
        for (uri, entry) in &self.pending_giant {
            giant_checkpoints.insert(uri.clone(), entry.checkpoint.clone());
            next_object_id = next_object_id.max(entry.checkpoint.object_id.saturating_add(1));
        }

        let mut source_checkpoints = BTreeMap::new();
        for (uri, entry) in &self.source_checkpoints {
            source_checkpoints.insert(uri.clone(), entry.checkpoint.clone());
            next_object_id = next_object_id.max(entry.checkpoint.object_id.saturating_add(1));
        }

        ResumeState {
            epoch: meta.epoch,
            plan_fingerprint: meta.plan_fingerprint,
            completed_uris,
            giant_checkpoints,
            source_checkpoints,
            next_object_id,
        }
    }
}

pub(crate) struct ObjectAggregateCounts {
    pub(crate) affected_objects: u64,
    pub(crate) clean_objects: u64,
    pub(crate) skipped_objects: u64,
    pub(crate) skipped_by_reason: BTreeMap<String, u64>,
    pub(crate) errored_objects: u64,
    pub(crate) total_occurrences: u64,
    pub(crate) completed_scanned: CountBytes,
    pub(crate) skipped_during_scan: CountBytes,
    pub(crate) errored_during_scan: CountBytes,
}

pub(crate) fn collect_object_counts(runtime: &RuntimeState) -> ObjectAggregateCounts {
    let mut counts = ObjectAggregateCounts {
        affected_objects: 0,
        clean_objects: runtime.clean_counts.count,
        skipped_objects: 0,
        skipped_by_reason: BTreeMap::new(),
        errored_objects: 0,
        total_occurrences: 0,
        completed_scanned: runtime.clean_counts,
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
                    let code = summary
                        .skip_reason
                        .as_ref()
                        .map_or_else(|| String::from("unknown"), SkipReason::reason_code);
                    let entry = counts.skipped_by_reason.entry(code).or_insert(0);
                    *entry = entry.saturating_add(1);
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

pub(crate) fn build_scan_summary_from_runtime(
    lifecycle_status: ScanLifecycleState,
    snapshot: &ScanProgressSnapshot,
    runtime: &RuntimeState,
    prefer_telemetry_if_non_default: bool,
) -> ScanSummary {
    let counts = collect_object_counts(runtime);
    let plugin_faults: Vec<PluginFaultSummary> = runtime.plugin_faults.values().cloned().collect();

    let (stats, byte_progress_ratio) =
        if prefer_telemetry_if_non_default && snapshot.stats != DiscoveryStats::default() {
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
        skipped_by_reason: counts.skipped_by_reason,
        errored_objects: counts.errored_objects,
        total_occurrences: counts.total_occurrences,
        plugin_faults,
        byte_progress_ratio,
        hybrid_gave_up_count: runtime.hybrid_gave_up_count,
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
    pub(crate) epoch: u32,
    pub(crate) readonly: bool,
    pub(crate) lazy_readonly: bool,
    pub(crate) loaded_index_from_disk: bool,
    pub(crate) closed: AtomicBool,
    pub(crate) discard_seq: AtomicU64,
    pub(crate) run_seq: AtomicU64,
    pub(crate) distinct_spill_threshold_bytes: usize,
    pub(crate) wal_valid_len: u64,
    pub(crate) wal_truncated_bytes: u64,
    pub(crate) persisted_summary: Option<PersistedStoreSummary>,
    pub(crate) lazy_remediation_counts: BTreeMap<u64, u64>,
    pub(crate) has_remediations: AtomicBool,
    pub(crate) governor: Arc<MemoryGovernor>,
    pub(crate) telemetry: Arc<TelemetryTracker>,
    pub(crate) encoder_dict: Arc<EncoderDictionary<'static>>,
    pub(crate) occ_reader: OccSegmentReader,
    pub(crate) lazy_object_dir: OnceLock<(File, u64)>,
    pub(crate) wal_read_file: OnceLock<(File, Option<u64>)>,
    pub(crate) live_index: ArcSwap<IndexSnapshot>,
    pub(crate) meta: Mutex<ScanMeta>,
    pub(crate) runtime: Mutex<RuntimeState>,
    pub(crate) wal: Option<Mutex<WalWriter>>,
    pub(crate) scan_lock: Mutex<Option<ScanLockGuard>>,
    pub(crate) publish_lock: Mutex<()>,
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
    pub(crate) fn get_lazy_object_dir(&self) -> Result<&(File, u64), SinkError> {
        if let Some(cached) = self.lazy_object_dir.get() {
            return Ok(cached);
        }
        let file = File::open(self.index_dir.join("object_dir.bin"))?;
        let len = file.metadata()?.len();
        let _ = self.lazy_object_dir.set((file, len));
        Ok(self
            .lazy_object_dir
            .get()
            .expect("lazy_object_dir initialized"))
    }

    pub(crate) fn get_wal_read_file(&self) -> Result<(&File, Option<u64>), SinkError> {
        if let Some((file, cached_len)) = self.wal_read_file.get() {
            return Ok((file, *cached_len));
        }
        let file = File::open(&self.wal_path)?;
        let sealed_len = if self.readonly {
            Some(file.metadata()?.len().min(self.wal_valid_len))
        } else {
            None
        };
        let _ = self.wal_read_file.set((file, sealed_len));
        let (file, cached_len) = self.wal_read_file.get().expect("wal_read_file initialized");
        Ok((file, *cached_len))
    }

    pub(crate) fn lookup_lazy_object_wal_offset(
        &self,
        object_id: u64,
    ) -> Result<Option<u64>, SinkError> {
        let &(ref file, len) = self.get_lazy_object_dir()?;
        lookup_object_wal_offset(file, len, object_id)
    }

    pub(crate) fn read_wal_record_cached(
        &self,
        offset: u64,
    ) -> Result<(WalRecord, u64, u32), SinkError> {
        let (file, cached_len) = self.get_wal_read_file()?;
        let file_len = match cached_len {
            Some(len) => len,
            None => file.metadata()?.len(),
        };
        read_wal_record_at_from_file(file, file_len, offset)
    }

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

    pub(crate) fn install_snapshot_monotonic(&self, snap: Arc<IndexSnapshot>) {
        let prev = {
            let _pub_guard = self
                .publish_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.live_index.load().generation < snap.generation {
                Some(self.live_index.swap(snap))
            } else {
                None
            }
        };
        drop(prev);
    }

    pub(crate) fn publish_live_snapshot(&self, force: bool) {
        let maybe_snap = {
            let mut runtime = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(builder) = runtime.live_index.as_mut()
                && (force || builder.is_dirty())
            {
                Some(Arc::new(builder.build_snapshot()))
            } else {
                None
            }
        };
        if let Some(snap) = maybe_snap {
            self.install_snapshot_monotonic(snap);
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn publish_and_persist_index(&self) -> Result<(), SinkError> {
        let wal_mutex = self.ensure_writable()?;
        let _io_guard = self
            .index_io_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lifecycle_status = self
            .meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status;
        let total_distinct_values = if matches!(lifecycle_status, ScanLifecycleState::Completed) {
            read_distinct_index(&self.distinct_dir)
                .ok()
                .map(|summary| summary.total_distinct_values)
        } else {
            None
        };

        let (
            snap,
            newly_built,
            wal_valid_len,
            last_frame_offset,
            last_frame_crc32c,
            object_wal_offsets,
            remediation_counts,
            persisted_summary,
        ) = {
            let mut runtime = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (wal_valid_len, last_frame_offset, last_frame_crc32c) = {
                let wal = wal_mutex
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    wal.valid_len(),
                    wal.last_frame_offset(),
                    wal.last_frame_crc32c(),
                )
            };

            let (snap, newly_built) = if let Some(builder) = runtime.live_index.as_mut() {
                let published_gen = self.live_index.load().generation;
                if builder.is_dirty()
                    || builder.current_generation() == 0
                    || published_gen < builder.current_generation()
                {
                    let s = Arc::new(builder.build_snapshot());
                    (Arc::clone(&s), Some(s))
                } else {
                    (self.live_index.load_full(), None)
                }
            } else {
                (self.live_index.load_full(), None)
            };

            let default_snapshot = ScanProgressSnapshot::default();
            let scan_summary = build_scan_summary_from_runtime(
                lifecycle_status,
                &default_snapshot,
                &runtime,
                false,
            );
            let paused_giant_offsets = runtime
                .committed_giant
                .values()
                .map(|entry| (entry.checkpoint.object_id, entry.wal_offset))
                .collect();
            let persisted_summary = PersistedStoreSummary {
                discovery_stats: runtime.discovery_stats,
                total_distinct_values,
                plugin_faults: scan_summary.plugin_faults.clone(),
                remediation_count: u64::try_from(runtime.remediation_events.len())
                    .unwrap_or(u64::MAX),
                skipped_by_reason: scan_summary.skipped_by_reason.clone(),
                scan_summary,
                paused_giant_offsets,
            };
            let object_wal_offsets = runtime.object_wal_offsets.clone();
            let remediation_counts = runtime.remediation_counts.clone();
            (
                snap,
                newly_built,
                wal_valid_len,
                last_frame_offset,
                last_frame_crc32c,
                object_wal_offsets,
                remediation_counts,
                persisted_summary,
            )
        };
        if let Some(new_snap) = newly_built {
            self.install_snapshot_monotonic(new_snap);
        }

        save_index_to_dir(
            &self.index_dir,
            &snap,
            wal_valid_len,
            last_frame_offset,
            last_frame_crc32c,
            &object_wal_offsets,
            &remediation_counts,
            persisted_summary,
        )
    }
}

#[cfg(test)]
mod tests {
    use ads_sink::{ObjectScanSummary, ObjectStatus};
    use ads_types::{DetectorId, Severity};

    use super::*;

    #[test]
    fn clean_objects_are_not_retained_in_runtime_state_collections() {
        let mut runtime = RuntimeState {
            live_index: Some(LiveIndexBuilder::new(&[]).expect("builder")),
            ..RuntimeState::default()
        };

        for id in 1..=1_000u64 {
            let mut clean = ObjectScanSummary::new(
                id,
                format!("file:///clean/dir/file_{id}.txt"),
                ObjectStatus::Clean,
            );
            clean.total_bytes = 128;
            clean.scanned_bytes = 128;
            let _ = runtime
                .commit_object_with_refs(clean, Vec::new(), id * 100)
                .expect("commit clean");
        }

        let mut affected =
            ObjectScanSummary::new(1_001, "file:///dirty/hit.txt", ObjectStatus::Affected);
        affected.total_bytes = 256;
        affected.scanned_bytes = 256;
        affected.detector_ids = vec![DetectorId(0)];
        affected.max_severity = Some(Severity::High);
        affected.occurrence_count = 1;
        let _ = runtime
            .commit_object_with_refs(affected, Vec::new(), 999_999)
            .expect("commit affected");

        assert_eq!(runtime.completed_objects.len(), 1);
        assert_eq!(runtime.completed_uri_to_id.len(), 1);
        assert_eq!(runtime.object_occ_refs.len(), 1);
        assert_eq!(runtime.object_wal_offsets.len(), 1);
        assert_eq!(runtime.object_wal_offsets.get(&1_001), Some(&999_999));
        assert_eq!(runtime.committed_generations.len(), 1);
        assert_eq!(runtime.object_row_ids.len(), 1);
        assert_eq!(runtime.row_id_to_object_id.len(), 1);
        assert_eq!(runtime.clean_counts.count, 1_000);
        assert_eq!(runtime.clean_counts.bytes, 128_000);
        assert_eq!(runtime.object_checkpoint_count, 1_001);
        assert_eq!(runtime.next_object_id, 1_002);
    }
}

//! Internal runtime state, WAL replay state machine, and shared store core.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ads_mem::{MemoryGovernor, PoolError};
use ads_sink::{
    BaselineObjectEntry, DiscoveryStats, GiantFileCheckpoint, IncrementalBaseline,
    ObjectScanSummary, ResumeState, ScanLifecycleState, SinkError, TelemetryTracker,
};
use ads_types::PluginFaultSummary;
use zstd::dict::EncoderDictionary;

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
    pub(crate) staged_occ_refs: HashMap<u64, Vec<OccFrameRef>>,
    pub(crate) discard_generations: HashMap<u64, u64>,
    pub(crate) plugin_faults: BTreeMap<String, PluginFaultSummary>,
    pub(crate) remediation_events: Vec<RemediationEvent>,
    pub(crate) discovery_stats: Option<DiscoveryStats>,
    pub(crate) next_object_id: u64,
}

impl RuntimeState {
    pub(crate) fn from_wal_records(records: Vec<WalRecord>) -> Self {
        let mut state = Self::default();
        let mut current_epoch = 0u32;

        for record in records {
            match record {
                WalRecord::ObjectCheckpoint { summary, occ_refs } => {
                    state.committed_giant.remove(&summary.uri);
                    state.pending_giant.remove(&summary.uri);
                    state.next_object_id = state
                        .next_object_id
                        .max(summary.object_id.saturating_add(1));
                    state
                        .completed_uri_to_id
                        .insert(summary.uri.clone(), summary.object_id);
                    state.object_occ_refs.insert(summary.object_id, occ_refs);
                    state.completed_objects.insert(summary.object_id, summary);
                }
                WalRecord::GiantFileCheckpoint {
                    checkpoint,
                    occ_refs,
                } => {
                    state.pending_giant.insert(
                        checkpoint.source_uri.clone(),
                        PendingGiantEntry {
                            recorded_epoch: current_epoch,
                            checkpoint,
                            occ_refs,
                        },
                    );
                }
                WalRecord::DiscoveryCheckpoint { stats } => {
                    state.discovery_stats = Some(stats);
                }
                WalRecord::PluginFault { fault } => {
                    merge_plugin_fault(&mut state.plugin_faults, &fault);
                }
                WalRecord::StateTransition { state: lifecycle, .. } => match lifecycle {
                    ScanLifecycleState::Paused { epoch: paused_epoch } => {
                        state.promote_paused_giant(paused_epoch);
                    }
                    ScanLifecycleState::Resumed { epoch: new_epoch } => {
                        // Any giant checkpoint from the prior epoch that never reached `Paused`
                        // belongs to a crashed epoch and must be rolled back.
                        state.pending_giant.clear();
                        current_epoch = new_epoch;
                    }
                    ScanLifecycleState::Running
                    | ScanLifecycleState::Completed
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
                    state.remediation_events.push(RemediationEvent {
                        object_id,
                        source_uri,
                        new_fingerprint,
                        replaced_count,
                        timestamp_ns,
                    });
                }
            }
        }

        // Unpaused giant checkpoints in the latest epoch are uncommitted on crash.
        state.pending_giant.clear();

        for (cp, refs) in state.committed_giant.values() {
            state.next_object_id = state.next_object_id.max(cp.object_id.saturating_add(1));
            state.staged_occ_refs.insert(cp.object_id, refs.clone());
        }

        state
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

    pub(crate) fn commit_object_with_refs(
        &mut self,
        summary: ObjectScanSummary,
        occ_refs: Vec<OccFrameRef>,
    ) {
        self.staged_occ_refs.remove(&summary.object_id);
        self.committed_giant.remove(&summary.uri);
        self.pending_giant.remove(&summary.uri);
        self.next_object_id = self
            .next_object_id
            .max(summary.object_id.saturating_add(1));
        self.completed_uri_to_id
            .insert(summary.uri.clone(), summary.object_id);
        self.object_occ_refs.insert(summary.object_id, occ_refs);
        self.completed_objects.insert(summary.object_id, summary);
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

pub(crate) struct StoreInner {
    pub(crate) scan_dir: PathBuf,
    pub(crate) occ_dir: PathBuf,
    pub(crate) wal_path: PathBuf,
    pub(crate) readonly: bool,
    pub(crate) closed: AtomicBool,
    pub(crate) discard_seq: AtomicU64,
    pub(crate) wal_truncated_bytes: u64,
    pub(crate) governor: Arc<MemoryGovernor>,
    pub(crate) telemetry: Arc<TelemetryTracker>,
    pub(crate) encoder_dict: Arc<EncoderDictionary<'static>>,
    pub(crate) occ_reader: OccSegmentReader,
    pub(crate) meta: Mutex<ScanMeta>,
    pub(crate) runtime: Mutex<RuntimeState>,
    pub(crate) wal: Option<Mutex<WalWriter>>,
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
}

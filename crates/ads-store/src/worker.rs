//! Per-worker writer handle (`StoreWorkerWriter`) buffering `occ` frames and committing WAL checkpoints.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};

use ads_mem::{BufferLease, PoolKind};
use ads_sink::{FindingBatch, FindingRecord, SinkError, WorkerResultWriter};

use crate::occ::{OCC_TARGET_FRAME_BYTES, OccSegmentWriter, estimate_record_uncompressed_bytes};
use crate::state::{StoreInner, map_pool_error, merge_plugin_fault};
use crate::wal::WalRecord;

/// Per-worker writer handle writing `occ_e{epoch}_w{tid}.seg` frames and WAL checkpoints.
#[derive(Debug)]
pub struct StoreWorkerWriter {
    pub(crate) inner: Arc<StoreInner>,
    pub(crate) segment: OccSegmentWriter,
    pub(crate) staged: Vec<(FindingRecord, u64)>,
    pub(crate) staged_bytes: usize,
}

impl StoreWorkerWriter {
    fn acquire_lease(&self, bytes: u64, blocking: bool) -> Result<BufferLease, SinkError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(SinkError::Closed);
        }
        let result = if blocking {
            self.inner
                .governor
                .acquire_lease(PoolKind::FindingsStream, bytes)
        } else {
            self.inner
                .governor
                .try_acquire_lease(PoolKind::FindingsStream, bytes)
        };
        result.map_err(|err| map_pool_error(&err))
    }

    fn flush_occ_buffer(&mut self) -> Result<(), SinkError> {
        if self.staged.is_empty() {
            return Ok(());
        }

        let staged = std::mem::take(&mut self.staged);
        self.staged_bytes = 0;

        let needs_discard_check = self.inner.discard_seq.load(Ordering::Acquire) != 0
            || staged.iter().any(|(_, seen_gen)| *seen_gen != 0);

        let (filtered, id_gens): (Vec<FindingRecord>, Vec<(u64, u64)>) = if needs_discard_check {
            let runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut filtered = Vec::with_capacity(staged.len());
            let mut seen_ids: HashMap<u64, u64> = HashMap::new();
            for (rec, seen_gen) in staged {
                if seen_gen == runtime.discard_generation(rec.object_id) {
                    seen_ids.entry(rec.object_id).or_insert(seen_gen);
                    filtered.push(rec);
                }
            }
            (filtered, seen_ids.into_iter().collect())
        } else {
            let mut filtered = Vec::with_capacity(staged.len());
            let mut ids = Vec::with_capacity(staged.len());
            for (rec, seen_gen) in staged {
                ids.push((rec.object_id, seen_gen));
                filtered.push(rec);
            }
            ids.sort_unstable_by_key(|&(id, _)| id);
            ids.dedup_by_key(|pair| pair.0);
            (filtered, ids)
        };

        if let Some((frame_ref, _)) = self.segment.write_frame(&filtered)? {
            let mut runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            runtime.register_frame_checked(frame_ref, &id_gens);
        }
        Ok(())
    }

    fn apply_batch(&mut self, batch: FindingBatch, lease: BufferLease) -> Result<(), SinkError> {
        let _ = self.inner.ensure_writable()?;

        if !batch.findings.is_empty() {
            let generations: Option<HashMap<u64, u64>> =
                if self.inner.discard_seq.load(Ordering::Acquire) == 0 {
                    None
                } else {
                    let mut unique_ids = Vec::with_capacity(batch.findings.len());
                    for rec in &batch.findings {
                        unique_ids.push(rec.object_id);
                    }
                    unique_ids.sort_unstable();
                    unique_ids.dedup();

                    let runtime = self
                        .inner
                        .runtime
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    Some(
                        unique_ids
                            .into_iter()
                            .map(|id| (id, runtime.discard_generation(id)))
                            .collect(),
                    )
                };

            for rec in batch.findings {
                let approx = estimate_record_uncompressed_bytes(&rec);
                let seen_gen = generations
                    .as_ref()
                    .and_then(|map| map.get(&rec.object_id).copied())
                    .unwrap_or(0);
                self.staged.push((rec, seen_gen));
                self.staged_bytes = self.staged_bytes.saturating_add(approx);
                if self.staged_bytes >= OCC_TARGET_FRAME_BYTES {
                    self.flush_occ_buffer()?;
                }
            }
        }

        let has_summaries = !batch.object_summaries.is_empty();
        if has_summaries {
            self.flush_occ_buffer()?;
        }

        if has_summaries || !batch.plugin_faults.is_empty() {
            let wal_mutex = self.inner.ensure_writable()?;
            let mut runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);

            for summary in batch.object_summaries {
                let occ_refs = runtime
                    .staged_occ_refs
                    .get(&summary.object_id)
                    .cloned()
                    .unwrap_or_default();
                wal.append(&WalRecord::ObjectCheckpoint {
                    summary: summary.clone(),
                    occ_refs: occ_refs.clone(),
                })?;
                runtime.commit_object_with_refs(summary, occ_refs);
            }

            for fault in batch.plugin_faults {
                wal.append(&WalRecord::PluginFault {
                    fault: fault.clone(),
                })?;
                merge_plugin_fault(&mut runtime.plugin_faults, &fault);
            }
        }

        drop(lease);
        Ok(())
    }
}

impl WorkerResultWriter for StoreWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        let _ = self.inner.ensure_writable()?;
        let lease = self.acquire_lease(batch.byte_size(), false)?;
        self.apply_batch(batch, lease)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        let _ = self.inner.ensure_writable()?;
        let lease = self.acquire_lease(batch.byte_size(), true)?;
        self.apply_batch(batch, lease)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        let _ = self.inner.ensure_writable()?;
        self.flush_occ_buffer()?;
        self.segment.sync()?;
        let wal_mutex = self.inner.ensure_writable()?;
        let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.sync()
    }
}

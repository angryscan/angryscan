//! Per-worker writer handle (`StoreWorkerWriter`) buffering `occ` frames and committing WAL checkpoints.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{BufferLease, PoolError, PoolKind};
use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, SinkError, WorkerResultWriter};
use ads_types::{Hmac256, PluginFaultSummary};

use crate::distinct::WorkerDistinctState;
use crate::occ::{OCC_TARGET_FRAME_BYTES, OccSegmentWriter, estimate_record_uncompressed_bytes};
use crate::state::{StoreInner, map_pool_error, merge_plugin_fault};
use crate::store::sanitize_uri_in_place;
use crate::wal::WalRecord;

/// Per-worker writer handle writing `occ_e{epoch}_w{tid}.seg` frames and WAL checkpoints.
#[derive(Debug)]
pub struct StoreWorkerWriter {
    pub(crate) inner: Arc<StoreInner>,
    pub(crate) segment: OccSegmentWriter,
    pub(crate) staged: Vec<(FindingRecord, u64)>,
    pub(crate) staged_bytes: usize,
    pub(crate) distinct: Arc<Mutex<WorkerDistinctState>>,
}

struct BlockingWaiterGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> BlockingWaiterGuard<'a> {
    fn acquire(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self { counter }
    }
}

impl Drop for BlockingWaiterGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

impl StoreWorkerWriter {
    fn acquire_lease(&mut self, bytes: u64, blocking: bool) -> Result<BufferLease, SinkError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(SinkError::Closed);
        }
        match self
            .inner
            .governor
            .try_acquire_lease(PoolKind::FindingsStream, bytes)
        {
            Ok(lease) => return Ok(lease),
            Err(PoolError::PoolExhausted { .. }) => {}
            Err(err) => return Err(map_pool_error(&err)),
        }

        if !blocking {
            self.flush_distinct_buffer()?;
            match self
                .inner
                .governor
                .try_acquire_lease(PoolKind::FindingsStream, bytes)
            {
                Ok(lease) => return Ok(lease),
                Err(PoolError::PoolExhausted { .. }) => {}
                Err(err) => return Err(map_pool_error(&err)),
            }

            self.inner.flush_all_distinct_runs()?;
            return self
                .inner
                .governor
                .try_acquire_lease(PoolKind::FindingsStream, bytes)
                .map_err(|err| map_pool_error(&err));
        }

        // Register waiter BEFORE flushing so concurrent workers in `account_or_spill`
        // spill immediately instead of re-acquiring FindingsStream distinct leases.
        let _waiter = BlockingWaiterGuard::acquire(&self.inner.blocking_acquire_waiters);
        self.inner.flush_all_distinct_runs()?;
        match self
            .inner
            .governor
            .try_acquire_lease(PoolKind::FindingsStream, bytes)
        {
            Ok(lease) => Ok(lease),
            Err(PoolError::PoolExhausted { .. }) => self
                .inner
                .governor
                .acquire_lease(PoolKind::FindingsStream, bytes)
                .map_err(|err| map_pool_error(&err)),
            Err(err) => Err(map_pool_error(&err)),
        }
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

    fn flush_distinct_buffer(&mut self) -> Result<(), SinkError> {
        let mut distinct = self.distinct.lock().unwrap_or_else(PoisonError::into_inner);
        distinct.spill_all(&self.inner)
    }

    fn commit_single_summary(&self, mut summary: ObjectScanSummary) -> Result<bool, SinkError> {
        sanitize_uri_in_place(&mut summary.uri);
        loop {
            let (snap_refs, snap_gen) = {
                let wal_mutex = self.inner.ensure_writable()?;
                let mut runtime = self
                    .inner
                    .runtime
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let staged_refs = runtime
                    .staged_occ_refs
                    .get(&summary.object_id)
                    .cloned()
                    .unwrap_or_default();
                let has_prior_epoch = staged_refs.iter().any(|r| r.epoch < self.inner.epoch);
                if !has_prior_epoch {
                    let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                    runtime.validate_commit_object(&summary)?;
                    wal.append(&WalRecord::ObjectCheckpoint {
                        summary: summary.clone(),
                        occ_refs: staged_refs.clone(),
                    })?;
                    let wal_offset = wal.last_frame_offset();
                    return runtime.commit_object_with_refs(summary, staged_refs, wal_offset);
                }
                let disc_gen = runtime.discard_generation(summary.object_id);
                (staged_refs, disc_gen)
            };

            // Phase 2: Stream all occ_refs across prior and current epochs outside locks
            // to compute the exact distinct value count without double-counting shared values.
            let mut unique_hmacs: HashSet<Hmac256> = HashSet::new();
            self.inner
                .occ_reader
                .for_each_object_hmac(summary.object_id, &snap_refs, |hmac| {
                    unique_hmacs.insert(hmac);
                })?;
            let exact_distinct = u64::try_from(unique_hmacs.len()).unwrap_or(u64::MAX);

            // Phase 3: Re-acquire locks and verify staged state did not change mid-recount.
            let wal_mutex = self.inner.ensure_writable()?;
            let mut runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let current_generation = runtime.discard_generation(summary.object_id);
            if current_generation != snap_gen {
                return Err(SinkError::Io(format!(
                    "object {} discard generation changed during commit ({snap_gen} -> {current_generation})",
                    summary.object_id
                )));
            }
            let current_ref_count = runtime
                .staged_occ_refs
                .get(&summary.object_id)
                .map_or(0, Vec::len);
            if current_ref_count != snap_refs.len() {
                continue;
            }
            let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            summary.distinct_value_count = exact_distinct;
            runtime.validate_commit_object(&summary)?;
            wal.append(&WalRecord::ObjectCheckpoint {
                summary: summary.clone(),
                occ_refs: snap_refs.clone(),
            })?;
            let wal_offset = wal.last_frame_offset();
            return runtime.commit_object_with_refs(summary, snap_refs, wal_offset);
        }
    }

    fn commit_summaries_and_faults(
        &self,
        object_summaries: Vec<ObjectScanSummary>,
        plugin_faults: Vec<PluginFaultSummary>,
    ) -> Result<(), SinkError> {
        let mut should_publish = false;
        for summary in object_summaries {
            should_publish |= self.commit_single_summary(summary)?;
        }

        let prev_snapshot = if !plugin_faults.is_empty() || should_publish {
            let wal_mutex = self.inner.ensure_writable()?;
            let mut runtime = self
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !plugin_faults.is_empty() {
                let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                for fault in plugin_faults {
                    wal.append(&WalRecord::PluginFault {
                        fault: fault.clone(),
                    })?;
                    merge_plugin_fault(&mut runtime.plugin_faults, &fault);
                }
            }
            if should_publish {
                runtime.live_index.as_mut().map(|builder| {
                    self.inner
                        .live_index
                        .swap(Arc::new(builder.build_snapshot()))
                })
            } else {
                None
            }
        } else {
            None
        };

        drop(prev_snapshot);
        Ok(())
    }

    fn apply_batch(
        &mut self,
        mut batch: FindingBatch,
        lease: BufferLease,
    ) -> Result<(), SinkError> {
        let _ = self.inner.ensure_writable()?;
        let has_findings = !batch.findings.is_empty();

        if has_findings {
            for rec in &mut batch.findings {
                sanitize_uri_in_place(&mut rec.locator.source_uri);
            }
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

            let threshold = self.inner.distinct_spill_threshold_bytes.max(1);
            {
                let mut distinct = self.distinct.lock().unwrap_or_else(PoisonError::into_inner);
                for rec in &batch.findings {
                    let seen_gen = generations
                        .as_ref()
                        .and_then(|map| map.get(&rec.object_id).copied())
                        .unwrap_or(0);
                    distinct.record(rec, seen_gen);
                    if distinct.estimated_bytes() >= threshold {
                        distinct.spill_all(&self.inner)?;
                    }
                }
            }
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
            self.commit_summaries_and_faults(batch.object_summaries, batch.plugin_faults)?;
        }

        drop(lease);
        if has_findings {
            let mut distinct = self.distinct.lock().unwrap_or_else(PoisonError::into_inner);
            distinct.account_or_spill(&self.inner)?;
        }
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
        self.flush_distinct_buffer()?;
        self.segment.sync()?;
        let wal_mutex = self.inner.ensure_writable()?;
        let wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
        wal.sync()
    }
}

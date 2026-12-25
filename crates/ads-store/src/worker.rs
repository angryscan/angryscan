//! Per-worker writer handle (`StoreWorkerWriter`) buffering `occ` frames and committing WAL checkpoints.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{BufferLease, PoolError, PoolKind};
use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, SinkError, WorkerResultWriter};
use ads_types::{Hmac256, PluginFaultSummary};
use tempfile::TempDir;

use crate::distinct::{DISTINCT_PARTITIONS, WorkerDistinctState, distinct_partition};
use crate::index::IndexSnapshot;
use crate::occ::{
    OCC_TARGET_FRAME_BYTES, OccFrameRef, OccSegmentReader, OccSegmentWriter,
    estimate_record_uncompressed_bytes,
};
use crate::state::{RuntimeState, StoreInner, map_pool_error, merge_plugin_fault};
use crate::store::sanitize_uri_in_place;
use crate::wal::{WalRecordRef, WalWriter};

/// Estimated in-memory bytes per `Hmac256` entry inside `HashSet<Hmac256>` (32B key + table overhead).
const RECOUNT_HMAC_ENTRY_BYTES: usize = 64;
/// Bounded per-partition write buffer size when spilling exact distinct recount (`64 * 4 KiB = 256 KiB` max).
const RECOUNT_PARTITION_BUF_BYTES: usize = 4096;
/// Maximum retries when concurrent staging mutates `staged_occ_refs` during recount.
const MAX_COMMIT_RECOUNT_RETRIES: usize = 16;

/// Computes the exact distinct `Hmac256` count for `object_id` across `refs`.
///
/// Uses an in-memory `HashSet<Hmac256>` up to `spill_threshold_bytes`; when exceeded,
/// partitions accumulated and subsequent digests into 64 temporary files inside a private
/// `TempDir` under `spill_parent_dir` (auto-removed on drop) and deduplicates each partition
/// sequentially.
pub(crate) fn count_exact_distinct_hmacs(
    occ_reader: &OccSegmentReader,
    object_id: u64,
    refs: &[OccFrameRef],
    spill_parent_dir: &Path,
    spill_threshold_bytes: usize,
) -> Result<u64, SinkError> {
    let max_in_memory_entries = (spill_threshold_bytes / RECOUNT_HMAC_ENTRY_BYTES).max(1);
    let mut in_memory: HashSet<Hmac256> = HashSet::new();
    let mut spilled: Option<(TempDir, Vec<Option<BufWriter<File>>>)> = None;

    let write_to_partition = |dir: &Path,
                              writers: &mut [Option<BufWriter<File>>],
                              hmac: &Hmac256|
     -> Result<(), SinkError> {
        let part = distinct_partition(hmac);
        if writers[part].is_none() {
            let path = dir.join(format!("p{part:02}.bin"));
            let file = File::create(path)?;
            writers[part] = Some(BufWriter::with_capacity(RECOUNT_PARTITION_BUF_BYTES, file));
        }
        let writer = writers[part]
            .as_mut()
            .expect("partition writer initialized");
        writer.write_all(hmac.as_bytes())?;
        Ok(())
    };

    occ_reader.try_for_each_object_hmac(object_id, refs, |hmac| {
        if let Some((ref temp_dir, ref mut writers)) = spilled {
            return write_to_partition(temp_dir.path(), writers, &hmac);
        }
        in_memory.insert(hmac);
        if in_memory.len() >= max_in_memory_entries {
            fs::create_dir_all(spill_parent_dir)?;
            let temp_dir = tempfile::Builder::new()
                .prefix("distinct-recount-")
                .tempdir_in(spill_parent_dir)?;
            let mut writers: Vec<Option<BufWriter<File>>> =
                (0..DISTINCT_PARTITIONS).map(|_| None).collect();
            for existing in in_memory.drain() {
                write_to_partition(temp_dir.path(), &mut writers, &existing)?;
            }
            in_memory.shrink_to_fit();
            spilled = Some((temp_dir, writers));
        }
        Ok(())
    })?;

    let Some((temp_dir, mut writers)) = spilled else {
        return Ok(u64::try_from(in_memory.len()).unwrap_or(u64::MAX));
    };

    let mut active_partitions = Vec::new();
    for (part, slot) in writers.iter_mut().enumerate() {
        if let Some(mut writer) = slot.take() {
            writer.flush()?;
            drop(writer);
            active_partitions.push(part);
        }
    }
    drop(writers);

    let mut total_distinct = 0u64;
    let mut chunk = [0u8; 32];
    for part in active_partitions {
        let path = temp_dir.path().join(format!("p{part:02}.bin"));
        let file = File::open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len % 32 != 0 {
            return Err(SinkError::Io(format!(
                "corrupt distinct recount partition {} (len {file_len} not multiple of 32)",
                path.display()
            )));
        }
        let record_count = file_len / 32;
        let mut reader = BufReader::new(file);
        let mut part_set: HashSet<Hmac256> = HashSet::new();
        for _ in 0..record_count {
            reader.read_exact(&mut chunk)?;
            part_set.insert(Hmac256(chunk));
        }
        total_distinct =
            total_distinct.saturating_add(u64::try_from(part_set.len()).unwrap_or(u64::MAX));
    }

    drop(temp_dir);
    Ok(total_distinct)
}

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
            let mut ids: Vec<(u64, u64)> = Vec::new();
            for (rec, seen_gen) in staged {
                if ids.last().map(|pair| pair.0) != Some(rec.object_id) {
                    ids.push((rec.object_id, seen_gen));
                }
                filtered.push(rec);
            }
            if ids.len() > 1 {
                ids.sort_unstable_by_key(|&(id, _)| id);
                ids.dedup_by_key(|pair| pair.0);
            }
            (filtered, ids)
        };

        if let Some(frame_ref) = self.segment.write_frame_ref_only(&filtered)? {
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

    fn commit_batch_locked(
        runtime: &mut RuntimeState,
        wal_mutex: &Mutex<WalWriter>,
        object_summaries: Vec<ObjectScanSummary>,
        mut snap_refs_by_idx: HashMap<usize, Vec<OccFrameRef>>,
        plugin_faults: Vec<PluginFaultSummary>,
    ) -> Result<Option<Arc<IndexSnapshot>>, SinkError> {
        let should_publish = {
            let mut wal = wal_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            runtime.validate_commit_batch(&object_summaries)?;
            let mut publish = false;
            for (idx, summary) in object_summaries.into_iter().enumerate() {
                let recounted_refs = snap_refs_by_idx.remove(&idx);
                let occ_refs_slice: &[OccFrameRef] = match recounted_refs.as_deref() {
                    Some(refs) => refs,
                    None => runtime
                        .staged_occ_refs
                        .get(&summary.object_id)
                        .map_or(&[], Vec::as_slice),
                };
                wal.append_ref(&WalRecordRef::ObjectCheckpoint {
                    summary: &summary,
                    occ_refs: occ_refs_slice,
                })?;
                let wal_offset = wal.last_frame_offset();
                let staged_refs = match recounted_refs {
                    Some(refs) => {
                        runtime.staged_occ_refs.remove(&summary.object_id);
                        refs
                    }
                    None => runtime
                        .staged_occ_refs
                        .remove(&summary.object_id)
                        .unwrap_or_default(),
                };
                publish |=
                    runtime.commit_object_with_refs_validated(summary, staged_refs, wal_offset)?;
            }
            for fault in plugin_faults {
                wal.append_ref(&WalRecordRef::PluginFault { fault: &fault })?;
                merge_plugin_fault(&mut runtime.plugin_faults, &fault);
            }
            publish
        };
        // `wal` lock is already released before `build_snapshot()`.
        let snapshot_to_publish = if should_publish {
            runtime
                .live_index
                .as_mut()
                .map(|builder| Arc::new(builder.build_snapshot()))
        } else {
            None
        };
        Ok(snapshot_to_publish)
    }

    fn commit_summaries_and_faults(
        &self,
        mut object_summaries: Vec<ObjectScanSummary>,
        plugin_faults: Vec<PluginFaultSummary>,
    ) -> Result<(), SinkError> {
        for summary in &mut object_summaries {
            sanitize_uri_in_place(&mut summary.uri);
        }

        let snapshot_to_publish = 'retry: {
            let mut attempts = 0usize;
            loop {
                // Phase 1: Snapshot resumed summaries that need cross-epoch exact distinct recount.
                let resumed_snapshots: Vec<(usize, u64, Vec<OccFrameRef>, u64)> = {
                    let wal_mutex = self.inner.ensure_writable()?;
                    let mut runtime = self
                        .inner
                        .runtime
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);

                    let mut resumed = Vec::new();
                    for (idx, summary) in object_summaries.iter().enumerate() {
                        if let Some(staged_refs) = runtime.staged_occ_refs.get(&summary.object_id)
                            && staged_refs.iter().any(|r| r.epoch < self.inner.epoch)
                        {
                            resumed.push((
                                idx,
                                summary.object_id,
                                staged_refs.clone(),
                                runtime.discard_generation(summary.object_id),
                            ));
                        }
                    }

                    if resumed.is_empty() {
                        // Fast path: no cross-epoch recount needed; validate all summaries
                        // cumulatively and commit atomically under one critical section.
                        break 'retry Self::commit_batch_locked(
                            &mut runtime,
                            wal_mutex,
                            object_summaries,
                            HashMap::new(),
                            plugin_faults,
                        )?;
                    }

                    resumed
                };

                // Phase 2: Stream all occ_refs across prior and current epochs outside locks
                // with bounded memory (spilling into 64 hash-partitioned temp files if needed).
                let mut recounted: Vec<(usize, u64, u64, Vec<OccFrameRef>, u64)> =
                    Vec::with_capacity(resumed_snapshots.len());
                for (idx, object_id, snap_refs, snap_gen) in resumed_snapshots {
                    let exact_distinct = count_exact_distinct_hmacs(
                        &self.inner.occ_reader,
                        object_id,
                        &snap_refs,
                        &self.inner.runs_dir,
                        self.inner.distinct_spill_threshold_bytes,
                    )?;
                    recounted.push((idx, object_id, exact_distinct, snap_refs, snap_gen));
                }

                // Phase 3: Re-acquire locks, verify snapshot consistency, validate cumulatively,
                // and commit summaries + plugin faults atomically.
                let wal_mutex = self.inner.ensure_writable()?;
                let mut runtime = self
                    .inner
                    .runtime
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);

                let mut need_retry = false;
                for &(_, object_id, _, ref snap_refs, snap_gen) in &recounted {
                    let current_generation = runtime.discard_generation(object_id);
                    if current_generation != snap_gen {
                        return Err(SinkError::Io(format!(
                            "object {object_id} discard generation changed during commit ({snap_gen} -> {current_generation})"
                        )));
                    }
                    let current_ref_count =
                        runtime.staged_occ_refs.get(&object_id).map_or(0, Vec::len);
                    if current_ref_count != snap_refs.len() {
                        need_retry = true;
                        break;
                    }
                }
                if need_retry {
                    attempts += 1;
                    if attempts >= MAX_COMMIT_RECOUNT_RETRIES {
                        return Err(SinkError::Io(format!(
                            "exceeded max commit recount retries ({MAX_COMMIT_RECOUNT_RETRIES}) due to concurrent staging"
                        )));
                    }
                    continue;
                }

                let mut snap_refs_by_idx: HashMap<usize, Vec<OccFrameRef>> =
                    HashMap::with_capacity(recounted.len());
                for (idx, _, exact_distinct, snap_refs, _) in recounted {
                    object_summaries[idx].distinct_value_count = exact_distinct;
                    snap_refs_by_idx.insert(idx, snap_refs);
                }

                break 'retry Self::commit_batch_locked(
                    &mut runtime,
                    wal_mutex,
                    object_summaries,
                    snap_refs_by_idx,
                    plugin_faults,
                )?;
            }
        };

        if let Some(snap) = snapshot_to_publish {
            self.inner.install_snapshot_monotonic(snap);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_sink::{ObjectStatus, ResultSink};
    use ads_types::{DetectorId, ReadPlan, Severity};
    use tempfile::TempDir;

    use crate::meta::{DetectorManifestEntry, ScanStoreConfig};
    use crate::store::ScanStore;

    fn test_governor() -> Arc<MemoryGovernor> {
        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 64 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 64 * 1024 * 1024,
            total_budget_bytes: 16 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 2 * 1024 * 1024,
                chunk_slab_arena: 4 * 1024 * 1024,
                container_state: 4 * 1024 * 1024,
                findings_stream: 4 * 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 4,
        };
        Arc::new(MemoryGovernor::from_plan(plan))
    }

    #[test]
    fn commit_summaries_and_faults_is_atomic_when_second_summary_invalid() {
        let tmp = TempDir::new().expect("tempdir");
        let scan_dir = tmp.path().join("scan");
        let cfg = ScanStoreConfig {
            scan_ulid: Some(String::from("01TESTATOMIC00000000000000")),
            scan_profile: String::from("default"),
            plan_fingerprint: [0x11; 32],
            read_plan: ReadPlan::Full,
            targets: vec![String::from("file:///tmp")],
            detector_manifest: vec![DetectorManifestEntry {
                detector_id: DetectorId(0),
                key: String::from("ru.inn.10"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: None,
                normalizer: ads_types::Normalizer::DigitsOnly,
                normalizer_version: 1,
            }],
            ..ScanStoreConfig::default()
        };

        let store = ScanStore::create(&scan_dir, cfg, test_governor()).expect("create store");
        let mut writer = store.open_worker_writer(0).expect("open writer");

        // Fill live_index format_dict to its maximum capacity (65535 entries) so any new
        // format string fails `validate_push_object`.
        {
            let mut runtime = store
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let builder = runtime.live_index.as_mut().expect("live_index");
            for i in 0..usize::from(u16::MAX) {
                let _ = builder.format_dict_intern_for_test(&format!("fmt-{i}"));
            }
        }

        let mut s1 = ObjectScanSummary::new(1, "file:///valid.txt", ObjectStatus::Affected);
        s1.total_bytes = 100;
        s1.scanned_bytes = 100;
        s1.occurrence_count = 1;
        s1.distinct_value_count = 1;
        s1.format = None; // valid (does not intern a new format)

        let mut s2 = ObjectScanSummary::new(2, "file:///invalid.bin", ObjectStatus::Affected);
        s2.total_bytes = 200;
        s2.scanned_bytes = 200;
        s2.occurrence_count = 1;
        s2.distinct_value_count = 1;
        s2.format = Some(String::from("overflow-format")); // exceeds 65535 StringDict cap

        let fault = PluginFaultSummary {
            plugin_id: String::from("test-plugin"),
            fault_count: 1,
            disabled_faulted: false,
            last_error: Some(String::from("boom")),
        };

        let err = writer
            .emit_batch(FindingBatch::new(Vec::new(), vec![s1, s2], vec![fault]))
            .expect_err("second summary must fail validation");
        assert!(
            err.to_string().contains("StringDict"),
            "unexpected error: {err}"
        );

        // Atomicity check: neither summary 1 nor the plugin fault may be committed.
        assert!(
            store.object_summary(1).is_none(),
            "first summary must NOT be committed when second summary fails"
        );
        assert!(
            store.object_summary(2).is_none(),
            "second summary must NOT be committed"
        );
        let runtime = store
            .inner
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(
            runtime.plugin_faults.is_empty(),
            "plugin faults must NOT be committed when batch fails"
        );
    }

    #[test]
    fn commit_summaries_and_faults_validates_cumulatively_across_batch_and_leaves_wal_clean() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg = ScanStoreConfig {
            scan_ulid: Some(String::from("01TESTCUMULATIVE0000000000")),
            scan_profile: String::from("default"),
            plan_fingerprint: [0x22; 32],
            read_plan: ReadPlan::Full,
            targets: vec![String::from("file:///tmp")],
            detector_manifest: vec![DetectorManifestEntry {
                detector_id: DetectorId(0),
                key: String::from("ru.inn.10"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: None,
                normalizer: ads_types::Normalizer::DigitsOnly,
                normalizer_version: 1,
            }],
            ..ScanStoreConfig::default()
        };

        let store = ScanStore::create(tmp.path(), cfg, test_governor()).expect("create store");
        let scan_dir = store.scan_dir().to_path_buf();

        // Fill format_dict to u16::MAX - 1 (65534 entries): 1 slot left!
        // Each individual summary with a new format would pass single-object validation,
        // but 2 summaries with 2 distinct new formats must fail cumulative batch validation
        // BEFORE any WAL record is appended.
        {
            let mut runtime = store
                .inner
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let builder = runtime.live_index.as_mut().expect("live_index");
            for i in 0..(usize::from(u16::MAX) - 1) {
                let _ = builder.format_dict_intern_for_test(&format!("fmt-{i}"));
            }
        }

        let wal_len_before = fs::metadata(&store.inner.wal_path).expect("wal meta").len();

        let mut writer = store.open_worker_writer(0).expect("open writer");
        let mut s1 = ObjectScanSummary::new(1, "file:///first.txt", ObjectStatus::Affected);
        s1.total_bytes = 100;
        s1.scanned_bytes = 100;
        s1.occurrence_count = 1;
        s1.distinct_value_count = 1;
        s1.format = Some(String::from("new-fmt-1"));

        let mut s2 = ObjectScanSummary::new(2, "file:///second.txt", ObjectStatus::Affected);
        s2.total_bytes = 200;
        s2.scanned_bytes = 200;
        s2.occurrence_count = 1;
        s2.distinct_value_count = 1;
        s2.format = Some(String::from("new-fmt-2"));

        let fault = PluginFaultSummary {
            plugin_id: String::from("test-plugin"),
            fault_count: 1,
            disabled_faulted: false,
            last_error: Some(String::from("boom")),
        };

        let err = writer
            .emit_batch(FindingBatch::new(Vec::new(), vec![s1, s2], vec![fault]))
            .expect_err("cumulative batch overflow must fail");
        assert!(
            err.to_string().contains("StringDict"),
            "unexpected error: {err}"
        );

        let wal_len_after = fs::metadata(&store.inner.wal_path).expect("wal meta").len();
        assert_eq!(
            wal_len_after, wal_len_before,
            "WAL must not receive any ObjectCheckpoint or PluginFault when cumulative validation fails"
        );
        assert!(store.object_summary(1).is_none());
        assert!(store.object_summary(2).is_none());

        // Reopen store to confirm WAL replay is clean and unaffected.
        drop(writer);
        drop(store);
        let reopened = ScanStore::open_for_resume(&scan_dir, test_governor()).expect("reopen");
        assert!(reopened.object_summary(1).is_none());
        assert!(reopened.object_summary(2).is_none());
    }
}

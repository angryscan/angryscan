//! Bounded 64-partition external spill-merge for `DistinctValue` (`HMAC-256`)
//! and `RoaringBitmap` `RowId` segment storage (`runs/` -> `distinct/p{00..63}.seg`).

mod merge;
mod runs;
mod segment;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::iter::FusedIterator;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use ads_mem::{BufferLease, PoolError, PoolKind};
use ads_sink::{FindingRecord, SinkError};
use ads_types::{DetectorId, Hmac256, MaskedPreview, Severity};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::state::{StoreInner, map_pool_error};

pub use merge::MAX_MERGE_FAN_IN;
pub(crate) use merge::merge_runs_to_distinct;
pub(crate) use runs::{
    RunReader, cleanup_runs_dir, parse_run_filename, read_and_crc, rebuild_all_runs_from_runtime,
    reconcile_distinct_and_runs_on_resume, write_and_crc, write_run_file,
};
pub(crate) use segment::{
    DistinctPartitionStream, iter_distinct_values_in_dir, lookup_distinct_value_in_dir,
    read_distinct_index, read_distinct_partition_in_dir, verify_distinct_store_intact,
};

/// Number of hash partitions for external `DistinctValue` spill-merge (`0..64`).
pub const DISTINCT_PARTITIONS: usize = 64;

/// Error returned when opening a streaming distinct-value iterator on [`crate::ScanStore`].
#[derive(Debug)]
pub enum DistinctStreamError {
    /// The scan is not finalized (e.g. `Running`/`Paused` or missing `distinct/p{00..63}.seg`).
    NotFinalized,
    /// Underlying sink or store I/O error.
    Sink(SinkError),
}

impl fmt::Display for DistinctStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFinalized => {
                f.write_str("distinct values are not finalized (scan is not completed)")
            }
            Self::Sink(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for DistinctStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotFinalized => None,
            Self::Sink(err) => Some(err),
        }
    }
}

impl From<SinkError> for DistinctStreamError {
    fn from(err: SinkError) -> Self {
        Self::Sink(err)
    }
}

/// Streaming O(1)-RAM iterator across all 64 `distinct/p{00..63}.seg` partitions in order.
#[derive(Debug)]
pub struct DistinctValueStream {
    distinct_dir: PathBuf,
    next_partition: usize,
    current_stream: Option<DistinctPartitionStream>,
    finished: bool,
}

impl DistinctValueStream {
    pub(crate) fn open(distinct_dir: &Path) -> Result<Self, DistinctStreamError> {
        for partition in 0..DISTINCT_PARTITIONS {
            let path = distinct_dir.join(format!("p{partition:02}.seg"));
            if !path.is_file() {
                return Err(DistinctStreamError::NotFinalized);
            }
        }
        Ok(Self {
            distinct_dir: distinct_dir.to_path_buf(),
            next_partition: 0,
            current_stream: None,
            finished: false,
        })
    }
}

impl Iterator for DistinctValueStream {
    type Item = Result<StoredDistinctValue, SinkError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            if let Some(stream) = self.current_stream.as_mut() {
                match stream.next_entry() {
                    Ok(Some(value)) => return Some(Ok(value)),
                    Ok(None) => {
                        self.current_stream = None;
                    }
                    Err(err) => {
                        self.current_stream = None;
                        self.finished = true;
                        return Some(Err(err));
                    }
                }
            }
            if self.next_partition >= DISTINCT_PARTITIONS {
                self.finished = true;
                return None;
            }
            let partition = self.next_partition;
            self.next_partition += 1;
            match DistinctPartitionStream::open(&self.distinct_dir, partition) {
                Ok(stream) => {
                    self.current_stream = Some(stream);
                }
                Err(err) => {
                    self.finished = true;
                    return Some(Err(err));
                }
            }
        }
    }
}

impl FusedIterator for DistinctValueStream {}

/// Maximum permitted string field length (`detector_key` / `masked_preview`) in distinct binary files (`1 MiB`).
pub(crate) const MAX_DISTINCT_STRING_BYTES: u32 = 1024 * 1024;

/// Computes the partition index (`0..64`) for `value_hmac` using `hmac[0] & 0x3F`.
#[must_use]
pub const fn distinct_partition(value_hmac: &Hmac256) -> usize {
    (value_hmac.as_bytes()[0] & 0x3F) as usize
}

/// Aggregated distinct value record stored in `distinct/p{00..63}.seg`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredDistinctValue {
    /// Keyed HMAC-SHA256 digest of the normalized value.
    pub value_hmac: Hmac256,
    /// Detector identifier that matched this value.
    pub detector_id: DetectorId,
    /// Canonical detector key string.
    pub detector_key: String,
    /// Finding severity.
    pub severity: Severity,
    /// Redacted preview suitable for display.
    pub masked_preview: MaskedPreview,
    /// Total number of occurrences across all committed objects.
    pub total_count: u64,
    /// Number of distinct indexed objects containing this `(value_hmac, detector_id)`.
    pub affected_object_count: u64,
    /// Dense `RowId` (`u32`) bitmap of affected indexed objects (`Affected | Skipped | Errored`).
    pub object_row_ids: RoaringBitmap,
}

/// Per-partition metadata stored inside `distinct/index.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctPartitionMeta {
    /// Partition index (`0..64`).
    pub partition: u8,
    /// Number of distinct `(value_hmac, detector_id)` records in `distinct/p{partition:02}.seg`.
    pub distinct_count: u64,
    /// Sum of `total_count` across all records in this partition.
    pub total_occurrences: u64,
    /// Total byte length of `distinct/p{partition:02}.seg`.
    pub segment_bytes: u64,
    /// Byte offset where data records start in `distinct/p{partition:02}.seg`.
    pub data_offset: u64,
    /// Byte offset where the `[u64; distinct_count]` offset index begins.
    pub index_offset: u64,
}

/// Summary metadata persisted in `distinct/index.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctIndexSummary {
    /// Total number of distinct `(value_hmac, detector_id)` entries across all 64 partitions.
    pub total_distinct_values: u64,
    /// Total number of occurrences across all 64 partitions.
    pub total_occurrences: u64,
    /// Per-partition metadata for partitions `0..64`.
    pub partitions: Vec<DistinctPartitionMeta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct DistinctKey {
    pub(crate) value_hmac: Hmac256,
    pub(crate) detector_id: DetectorId,
    pub(crate) object_id: u64,
    pub(crate) generation: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct DistinctAccum {
    pub(crate) detector_key: String,
    pub(crate) severity: Severity,
    pub(crate) masked_preview: MaskedPreview,
    pub(crate) count: u64,
}

fn estimate_distinct_entry_bytes(detector_key: &str, masked_preview: &str) -> usize {
    128usize
        .saturating_add(detector_key.len())
        .saturating_add(masked_preview.len())
}

pub(crate) fn insert_accum(
    partitions: &mut [HashMap<DistinctKey, DistinctAccum>],
    rec: &FindingRecord,
    generation: u64,
) -> usize {
    let part = distinct_partition(&rec.value_hmac);
    let key = DistinctKey {
        value_hmac: rec.value_hmac,
        detector_id: rec.detector_id,
        object_id: rec.object_id,
        generation,
    };
    match partitions[part].entry(key) {
        Entry::Occupied(mut occ) => {
            let val = occ.get_mut();
            val.count = val.count.saturating_add(1);
            if rec.severity > val.severity {
                val.severity = rec.severity;
            }
            if val.masked_preview.as_str().is_empty() && !rec.masked_preview.as_str().is_empty() {
                val.masked_preview = rec.masked_preview.clone();
            }
            0
        }
        Entry::Vacant(vac) => {
            let approx =
                estimate_distinct_entry_bytes(&rec.detector_key, rec.masked_preview.as_str());
            vac.insert(DistinctAccum {
                detector_key: rec.detector_key.clone(),
                severity: rec.severity,
                masked_preview: rec.masked_preview.clone(),
                count: 1,
            });
            approx
        }
    }
}

pub(crate) fn persist_temp_file(tmp: NamedTempFile, dest: &Path) -> Result<(), SinkError> {
    tmp.as_file().sync_all()?;
    tmp.persist(dest)
        .map_err(|err| SinkError::Io(err.error.to_string()))?;
    Ok(())
}

pub(crate) fn sync_dir(dir_path: &Path) {
    #[cfg(unix)]
    if dir_path.is_dir()
        && let Ok(dir) = File::open(dir_path)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir_path;
}

/// Per-worker 64-partition in-memory buffer accounted under `PoolKind::FindingsStream`.
#[derive(Debug)]
pub(crate) struct WorkerDistinctState {
    epoch: u32,
    worker_id: u16,
    partitions: Vec<HashMap<DistinctKey, DistinctAccum>>,
    estimated_bytes: usize,
    leased_bytes: u64,
    leases: Vec<BufferLease>,
}

impl WorkerDistinctState {
    pub(crate) fn new(epoch: u32, worker_id: u16) -> Self {
        let mut partitions = Vec::with_capacity(DISTINCT_PARTITIONS);
        for _ in 0..DISTINCT_PARTITIONS {
            partitions.push(HashMap::new());
        }
        Self {
            epoch,
            worker_id,
            partitions,
            estimated_bytes: 0,
            leased_bytes: 0,
            leases: Vec::new(),
        }
    }

    pub(crate) fn record(&mut self, rec: &FindingRecord, generation: u64) {
        let delta = insert_accum(&mut self.partitions, rec, generation);
        self.estimated_bytes = self.estimated_bytes.saturating_add(delta);
    }

    #[must_use]
    pub(crate) const fn estimated_bytes(&self) -> usize {
        self.estimated_bytes
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.partitions.iter().all(HashMap::is_empty)
    }

    pub(crate) fn spill_all(&mut self, inner: &StoreInner) -> Result<(), SinkError> {
        if self.is_empty() {
            self.estimated_bytes = 0;
            self.leased_bytes = 0;
            self.leases.clear();
            return Ok(());
        }

        let needs_discard_check = inner.discard_seq.load(Ordering::Acquire) != 0
            || self
                .partitions
                .iter()
                .any(|m| m.keys().any(|k| k.generation != 0));

        let discard_gens: Option<HashMap<u64, u64>> = if needs_discard_check {
            let mut ids = Vec::new();
            for part in &self.partitions {
                for key in part.keys() {
                    ids.push(key.object_id);
                }
            }
            ids.sort_unstable();
            ids.dedup();
            let runtime = inner
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Some(
                ids.into_iter()
                    .map(|id| (id, runtime.discard_generation(id)))
                    .collect(),
            )
        } else {
            None
        };

        for (part_idx, map) in self.partitions.iter_mut().enumerate() {
            if map.is_empty() {
                continue;
            }
            let mut entries: Vec<(DistinctKey, DistinctAccum)> = map
                .drain()
                .filter(|(k, _)| {
                    discard_gens.as_ref().is_none_or(|gens| {
                        gens.get(&k.object_id).copied().unwrap_or(0) == k.generation
                    })
                })
                .collect();
            if entries.is_empty() {
                continue;
            }
            entries.sort_unstable_by_key(|a| a.0);
            let seq = inner.next_run_seq();
            let filename = format!(
                "p{part_idx:02}_e{}_w{}_{seq}.run",
                self.epoch, self.worker_id
            );
            write_run_file(&inner.runs_dir, &filename, part_idx, &entries)?;
        }

        self.estimated_bytes = 0;
        self.leased_bytes = 0;
        self.leases.clear();
        Ok(())
    }

    pub(crate) fn account_or_spill(&mut self, inner: &StoreInner) -> Result<(), SinkError> {
        let threshold = inner.distinct_spill_threshold_bytes.max(1);
        if self.estimated_bytes >= threshold
            || inner.blocking_acquire_waiters.load(Ordering::SeqCst) > 0
        {
            return self.spill_all(inner);
        }
        let target = u64::try_from(self.estimated_bytes).unwrap_or(u64::MAX);
        if target <= self.leased_bytes {
            return Ok(());
        }
        let needed = target.saturating_sub(self.leased_bytes);
        match inner
            .governor
            .try_acquire_lease(PoolKind::FindingsStream, needed)
        {
            Ok(lease) => {
                self.leased_bytes = self.leased_bytes.saturating_add(lease.bytes());
                self.leases.push(lease);
                Ok(())
            }
            Err(PoolError::PoolExhausted { .. } | PoolError::ExceedsPoolCapacity { .. }) => {
                self.spill_all(inner)
            }
            Err(err) => Err(map_pool_error(&err)),
        }
    }
}

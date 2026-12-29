//! Atomic persistence and CRC32C-verified loading of `scans/<scan_ulid>/index/`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;

use ads_sink::{DiscoveryStats, ScanSummary, SinkError};
use ads_types::PluginFaultSummary;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::IndexSnapshot;
use super::dir_registry::DirRegistry;
use super::segment::{FrozenSegment, SEGMENT_CAPACITY, StringDict};
use crate::distinct::{persist_temp_file, sync_dir};

/// Current schema version for `index/manifest.json`.
pub const INDEX_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Current schema version for `index/remediations.json`.
pub const REMEDIATIONS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedRemediations {
    schema_version: u32,
    #[serde(default)]
    counts: BTreeMap<u64, u64>,
}

/// Byte width of one `(object_id: u64 LE, wal_checkpoint_offset: u64 LE)` record in `index/object_dir.bin`.
pub(crate) const OBJECT_DIR_ENTRY_BYTES: u64 = 16;
const OBJECT_DIR_ENTRY_LEN: usize = 16;

/// Summary metadata persisted in `index/manifest.json` for O(1) lazy `open_readonly`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedStoreSummary {
    /// Complete scan summary at the time the index was persisted.
    pub scan_summary: ScanSummary,
    /// Optional discovery stats snapshot from `WalRecord::DiscoveryCheckpoint`.
    pub discovery_stats: Option<DiscoveryStats>,
    /// Total distinct `(value_hmac, detector_id)` entries from `distinct/index.bin` when finalized.
    pub total_distinct_values: Option<u64>,
    /// Deterministically aggregated plugin faults sorted by `plugin_id`.
    pub plugin_faults: Vec<PluginFaultSummary>,
    /// Number of `WalRecord::RemediationEvent` records persisted up to `wal_valid_len`.
    pub remediation_count: u64,
    /// WAL frame offsets for paused `committed_giant` checkpoints (`object_id -> wal_offset`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub paused_giant_offsets: BTreeMap<u64, u64>,
    /// Skipped object counts grouped by `SkipReason::reason_code`.
    #[serde(default)]
    pub skipped_by_reason: BTreeMap<String, u64>,
}

/// Manifest metadata persisted atomically in `index/manifest.json` after all segment files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexManifest {
    /// Schema version (`INDEX_MANIFEST_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Valid byte length of `ledger/wal.seg` covered by this index snapshot.
    pub wal_valid_len: u64,
    /// Total indexed rows (`Affected | Skipped | Errored`) across all segments.
    pub total_rows: u32,
    /// Number of `seg_{nnnn:04}.bin` files on disk.
    pub segment_count: usize,
    /// CRC32C of `index/dir_registry.bin` payload.
    pub dir_registry_crc32c: u32,
    /// CRC32C of each `index/seg_{nnnn:04}.bin` payload in segment order.
    pub segment_crcs: Vec<u32>,
    /// Row count of each segment in segment order.
    pub segment_rows: Vec<u32>,
    /// Interned format strings (`format_dict`).
    pub format_dict: Vec<String>,
    /// Interned source strings (`source_dict`).
    pub source_dict: Vec<String>,
    /// Interned category strings (`category_dict`).
    pub category_dict: Vec<String>,
    /// Byte offset of the last valid WAL frame (`0` when no frames exist).
    #[serde(default)]
    pub last_frame_offset: u64,
    /// CRC32C of the last valid WAL frame (`0` when no frames exist).
    #[serde(default)]
    pub last_frame_crc32c: u32,
    /// CRC32C of `index/object_dir.bin` payload (`None` in legacy manifests).
    #[serde(default)]
    pub object_dir_crc32c: Option<u32>,
    /// Persisted summary snapshot for O(1) lazy `open_readonly` (`None` in legacy manifests).
    #[serde(default)]
    pub persisted_summary: Option<PersistedStoreSummary>,
}

/// Atomically persists `snapshot`, `object_dir.bin`, `remediations.json`, and `manifest.json` into `index_dir/`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn save_index_to_dir(
    index_dir: &Path,
    snapshot: &IndexSnapshot,
    wal_valid_len: u64,
    last_frame_offset: u64,
    last_frame_crc32c: u32,
    object_wal_offsets: &BTreeMap<u64, u64>,
    remediation_counts: &BTreeMap<u64, u64>,
    persisted_summary: PersistedStoreSummary,
) -> Result<(), SinkError> {
    fs::create_dir_all(index_dir)?;

    let segment_count = snapshot.segment_count();
    let mut segment_crcs = Vec::with_capacity(segment_count);
    let mut segment_rows = Vec::with_capacity(segment_count);

    for (seg_idx, seg) in snapshot.iter_segments() {
        let seg_path = index_dir.join(format!("seg_{seg_idx:04}.bin"));
        let crc = seg.serialize_to_file_no_dir_sync(&seg_path)?;
        segment_crcs.push(crc);
        segment_rows.push(seg.len);
    }

    // Remove any stale segment files beyond `segment_count`.
    if let Ok(entries) = fs::read_dir(index_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(name_str) = name.to_str()
                && let Some(idx) = parse_segment_filename(name_str)
                && idx >= segment_count
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    let dir_path = index_dir.join("dir_registry.bin");
    let dir_registry_crc32c = snapshot
        .dir_registry
        .serialize_to_file_no_dir_sync(&dir_path)?;

    let object_dir_crc32c = write_object_dir_atomic(index_dir, object_wal_offsets)?;
    write_remediations_atomic_no_dir_sync(index_dir, remediation_counts)?;

    let manifest = IndexManifest {
        schema_version: INDEX_MANIFEST_SCHEMA_VERSION,
        wal_valid_len,
        total_rows: snapshot.total_rows,
        segment_count,
        dir_registry_crc32c,
        segment_crcs,
        segment_rows,
        format_dict: snapshot.format_dict.as_slice().to_vec(),
        source_dict: snapshot.source_dict.as_slice().to_vec(),
        category_dict: snapshot.category_dict.as_slice().to_vec(),
        last_frame_offset,
        last_frame_crc32c,
        object_dir_crc32c: Some(object_dir_crc32c),
        persisted_summary: Some(persisted_summary),
    };

    write_manifest_atomic(index_dir, &manifest)
}

fn write_object_dir_atomic(
    index_dir: &Path,
    object_wal_offsets: &BTreeMap<u64, u64>,
) -> Result<u32, SinkError> {
    let tmp = NamedTempFile::new_in(index_dir)?;
    let mut writer = BufWriter::with_capacity(64 * 1024, tmp);
    let mut crc = 0u32;
    let mut rec = [0u8; 16];
    for (&object_id, &wal_offset) in object_wal_offsets {
        rec[0..8].copy_from_slice(&object_id.to_le_bytes());
        rec[8..16].copy_from_slice(&wal_offset.to_le_bytes());
        crc = crc32c::crc32c_append(crc, &rec);
        writer.write_all(&rec)?;
    }
    writer.flush()?;
    let tmp = writer
        .into_inner()
        .map_err(|err| SinkError::Io(err.to_string()))?;
    persist_temp_file(tmp, &index_dir.join("object_dir.bin"))?;
    Ok(crc)
}

fn write_manifest_atomic(index_dir: &Path, manifest: &IndexManifest) -> Result<(), SinkError> {
    let json = serde_json::to_vec_pretty(manifest).map_err(|err| SinkError::Io(err.to_string()))?;
    let mut tmp = NamedTempFile::new_in(index_dir)?;
    tmp.write_all(&json)?;
    persist_temp_file(tmp, &index_dir.join("manifest.json"))?;
    sync_dir(index_dir);
    Ok(())
}

fn write_remediations_atomic_no_dir_sync(
    index_dir: &Path,
    counts: &BTreeMap<u64, u64>,
) -> Result<(), SinkError> {
    let payload = PersistedRemediations {
        schema_version: REMEDIATIONS_SCHEMA_VERSION,
        counts: counts.clone(),
    };
    let json = serde_json::to_vec(&payload).map_err(|err| SinkError::Io(err.to_string()))?;
    let mut tmp = NamedTempFile::new_in(index_dir)?;
    tmp.write_all(&json)?;
    persist_temp_file(tmp, &index_dir.join("remediations.json"))?;
    Ok(())
}

/// Atomically persists `index/remediations.json` and fsyncs `index_dir`.
pub(crate) fn write_remediations_atomic(
    index_dir: &Path,
    counts: &BTreeMap<u64, u64>,
) -> Result<(), SinkError> {
    write_remediations_atomic_no_dir_sync(index_dir, counts)?;
    sync_dir(index_dir);
    Ok(())
}

/// Reads and parses `index/remediations.json`, returning `None` if absent or invalid.
pub(crate) fn read_remediations_from_dir(index_dir: &Path) -> Option<BTreeMap<u64, u64>> {
    let bytes = fs::read(index_dir.join("remediations.json")).ok()?;
    let persisted: PersistedRemediations = serde_json::from_slice(&bytes).ok()?;
    if persisted.schema_version != REMEDIATIONS_SCHEMA_VERSION {
        return None;
    }
    Some(persisted.counts)
}

/// Updates `index/manifest.json` after `append_remediation_event` strictly when it exists, is valid,
/// matches `INDEX_MANIFEST_SCHEMA_VERSION`, and its current `wal_valid_len == prev_wal_valid_len`.
pub(crate) fn try_update_manifest_after_remediation(
    index_dir: &Path,
    prev_wal_valid_len: u64,
    prev_last_frame_offset: u64,
    prev_last_frame_crc32c: u32,
    new_wal_valid_len: u64,
    new_last_frame_offset: u64,
    new_last_frame_crc32c: u32,
) -> Result<(), SinkError> {
    let manifest_path = index_dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Ok(());
    }
    let Ok(bytes) = fs::read(&manifest_path) else {
        return Ok(());
    };
    let Ok(mut manifest) = serde_json::from_slice::<IndexManifest>(&bytes) else {
        return Ok(());
    };
    if manifest.schema_version != INDEX_MANIFEST_SCHEMA_VERSION
        || manifest.wal_valid_len != prev_wal_valid_len
    {
        return Ok(());
    }
    let has_tail_metadata = manifest.persisted_summary.is_some()
        || manifest.last_frame_offset != 0
        || manifest.last_frame_crc32c != 0;
    if has_tail_metadata
        && (manifest.last_frame_offset != prev_last_frame_offset
            || manifest.last_frame_crc32c != prev_last_frame_crc32c)
    {
        return Ok(());
    }
    manifest.wal_valid_len = new_wal_valid_len;
    manifest.last_frame_offset = new_last_frame_offset;
    manifest.last_frame_crc32c = new_last_frame_crc32c;
    if let Some(summary) = manifest.persisted_summary.as_mut() {
        summary.remediation_count = summary.remediation_count.saturating_add(1);
    }
    write_manifest_atomic(index_dir, &manifest)
}

/// Reads and parses `index/manifest.json`, returning `None` if absent or invalid.
pub(crate) fn read_manifest_from_dir(index_dir: &Path) -> Option<IndexManifest> {
    let manifest_bytes = fs::read(index_dir.join("manifest.json")).ok()?;
    let manifest: IndexManifest = serde_json::from_slice(&manifest_bytes).ok()?;
    if manifest.schema_version != INDEX_MANIFEST_SCHEMA_VERSION {
        return None;
    }
    Some(manifest)
}

/// Verifies `index/object_dir.bin` length (`expected_total_rows * 16`) and CRC32C in O(1) RAM.
pub(crate) fn verify_object_dir_file(
    object_dir_path: &Path,
    expected_total_rows: u32,
    expected_crc32c: u32,
) -> bool {
    let Ok(mut file) = File::open(object_dir_path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let expected_len = u64::from(expected_total_rows) * OBJECT_DIR_ENTRY_BYTES;
    if meta.len() != expected_len {
        return false;
    }
    let mut crc = 0u32;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => crc = crc32c::crc32c_append(crc, &buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    crc == expected_crc32c
}

#[inline]
pub(crate) fn decode_object_dir_entry(bytes: &[u8], idx: usize) -> (u64, u64) {
    let base = idx * OBJECT_DIR_ENTRY_LEN;
    let obj_id = u64::from_le_bytes([
        bytes[base],
        bytes[base + 1],
        bytes[base + 2],
        bytes[base + 3],
        bytes[base + 4],
        bytes[base + 5],
        bytes[base + 6],
        bytes[base + 7],
    ]);
    let offset = u64::from_le_bytes([
        bytes[base + 8],
        bytes[base + 9],
        bytes[base + 10],
        bytes[base + 11],
        bytes[base + 12],
        bytes[base + 13],
        bytes[base + 14],
        bytes[base + 15],
    ]);
    (obj_id, offset)
}

/// Binary-searches an in-memory slice of 16-byte `(object_id, wal_offset)` records.
#[must_use]
pub(crate) fn binary_search_object_dir_slice(bytes: &[u8], target_object_id: u64) -> Option<u64> {
    let count = bytes.len() / OBJECT_DIR_ENTRY_LEN;
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (obj_id, offset) = decode_object_dir_entry(bytes, mid);
        match obj_id.cmp(&target_object_id) {
            Ordering::Equal => return Some(offset),
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
        }
    }
    None
}

/// Performs positional O(log N) binary search over an already-opened `index/object_dir.bin`
/// using `pread` / `seek_read` without mutating the file cursor or loading the file into RAM.
pub(crate) fn lookup_object_wal_offset(
    file: &File,
    file_len: u64,
    target_object_id: u64,
) -> Result<Option<u64>, SinkError> {
    const LEAF_ENTRIES: u64 = 256;
    const LEAF_BUF_BYTES: usize = 256 * OBJECT_DIR_ENTRY_LEN;
    if file_len == 0 || file_len % OBJECT_DIR_ENTRY_BYTES != 0 {
        return Ok(None);
    }
    let count = file_len / OBJECT_DIR_ENTRY_BYTES;
    let mut lo = 0u64;
    let mut hi = count;
    let mut rec = [0u8; 16];
    while hi - lo > LEAF_ENTRIES {
        let mid = lo + (hi - lo) / 2;
        crate::occ::read_exact_at_file(file, &mut rec, mid * OBJECT_DIR_ENTRY_BYTES)?;
        let (obj_id, offset) = decode_object_dir_entry(&rec, 0);
        match obj_id.cmp(&target_object_id) {
            Ordering::Equal => return Ok(Some(offset)),
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
        }
    }
    if lo >= hi {
        return Ok(None);
    }
    let leaf_bytes = usize::try_from((hi - lo) * OBJECT_DIR_ENTRY_BYTES).unwrap_or(0);
    let mut leaf_buf = [0u8; LEAF_BUF_BYTES];
    crate::occ::read_exact_at_file(
        file,
        &mut leaf_buf[..leaf_bytes],
        lo * OBJECT_DIR_ENTRY_BYTES,
    )?;
    Ok(binary_search_object_dir_slice(
        &leaf_buf[..leaf_bytes],
        target_object_id,
    ))
}

/// Bounded 64 KiB (`4 096`-entry) sliding window over `index/object_dir.bin` for sequential
/// or clustered lookups in `lazy_readonly` sessions without loading the full directory into RAM.
#[derive(Debug, Default)]
pub(crate) struct ObjectDirWindow {
    buf: Vec<u8>,
    start_idx: u64,
    end_idx: u64,
}

impl ObjectDirWindow {
    const WINDOW_ENTRIES: u64 = 4096;

    fn load_block(&mut self, file: &File, start_idx: u64, count: u64) -> Result<(), SinkError> {
        let end_idx = start_idx.saturating_add(Self::WINDOW_ENTRIES).min(count);
        let byte_len = usize::try_from((end_idx - start_idx) * OBJECT_DIR_ENTRY_BYTES).unwrap_or(0);
        self.buf.resize(byte_len, 0);
        crate::occ::read_exact_at_file(file, &mut self.buf, start_idx * OBJECT_DIR_ENTRY_BYTES)?;
        self.start_idx = start_idx;
        self.end_idx = end_idx;
        Ok(())
    }

    pub(crate) fn lookup(
        &mut self,
        file: &File,
        file_len: u64,
        target_object_id: u64,
    ) -> Result<Option<u64>, SinkError> {
        if file_len == 0 || file_len % OBJECT_DIR_ENTRY_BYTES != 0 {
            return Ok(None);
        }
        let count = file_len / OBJECT_DIR_ENTRY_BYTES;

        if self.start_idx < self.end_idx && self.end_idx <= count {
            let entries = self.buf.len() / OBJECT_DIR_ENTRY_LEN;
            let (first_id, _) = decode_object_dir_entry(&self.buf, 0);
            let (last_id, _) = decode_object_dir_entry(&self.buf, entries - 1);
            if target_object_id >= first_id && target_object_id <= last_id {
                return Ok(binary_search_object_dir_slice(&self.buf, target_object_id));
            }
            if target_object_id < first_id && self.start_idx == 0 {
                return Ok(None);
            }
            if target_object_id > last_id {
                if self.end_idx == count {
                    return Ok(None);
                }
                let next_start = self.end_idx;
                self.load_block(file, next_start, count)?;
                let next_entries = self.buf.len() / OBJECT_DIR_ENTRY_LEN;
                let (n_first, _) = decode_object_dir_entry(&self.buf, 0);
                let (n_last, _) = decode_object_dir_entry(&self.buf, next_entries - 1);
                if target_object_id < n_first {
                    return Ok(None);
                }
                if target_object_id <= n_last {
                    return Ok(binary_search_object_dir_slice(&self.buf, target_object_id));
                }
                if self.end_idx == count {
                    return Ok(None);
                }
            }
        }

        let (mut lo, mut hi) = if self.start_idx < self.end_idx && self.end_idx <= count {
            let (first_id, _) = decode_object_dir_entry(&self.buf, 0);
            if target_object_id < first_id {
                (0, self.start_idx)
            } else {
                (self.end_idx, count)
            }
        } else {
            (0, count)
        };

        let mut rec = [0u8; 16];
        while hi - lo > Self::WINDOW_ENTRIES {
            let mid = lo + (hi - lo) / 2;
            crate::occ::read_exact_at_file(file, &mut rec, mid * OBJECT_DIR_ENTRY_BYTES)?;
            let (obj_id, offset) = decode_object_dir_entry(&rec, 0);
            match obj_id.cmp(&target_object_id) {
                Ordering::Equal => {
                    self.load_block(file, mid, count)?;
                    return Ok(Some(offset));
                }
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }
        if lo >= hi {
            return Ok(None);
        }
        self.load_block(file, lo, count)?;
        Ok(binary_search_object_dir_slice(&self.buf, target_object_id))
    }
}

/// Attempts to load and CRC32C-verify `index/` without WAL replay.
///
/// Returns `None` if `manifest.json` is missing/corrupt/stale (`wal_valid_len` mismatch),
/// or if `dir_registry.bin` or any `seg_{nnnn:04}.bin` fails CRC32C or structural validation.
pub(crate) fn try_load_index_from_dir(
    index_dir: &Path,
    expected_wal_valid_len: u64,
) -> Option<IndexSnapshot> {
    let manifest = read_manifest_from_dir(index_dir)?;
    if manifest.wal_valid_len != expected_wal_valid_len {
        return None;
    }
    load_snapshot_from_manifest(index_dir, &manifest)
}

/// Loads and CRC32C-verifies `IndexSnapshot` from an already-validated [`IndexManifest`].
pub(crate) fn load_snapshot_from_manifest(
    index_dir: &Path,
    manifest: &IndexManifest,
) -> Option<IndexSnapshot> {
    if manifest.schema_version != INDEX_MANIFEST_SCHEMA_VERSION
        || manifest.segment_crcs.len() != manifest.segment_count
        || manifest.segment_rows.len() != manifest.segment_count
    {
        return None;
    }

    let sum_rows: u64 = manifest.segment_rows.iter().map(|&r| u64::from(r)).sum();
    if sum_rows != u64::from(manifest.total_rows) {
        return None;
    }

    let format_dict = Arc::new(StringDict::from_vec(manifest.format_dict.clone()).ok()?);
    let source_dict = Arc::new(StringDict::from_vec(manifest.source_dict.clone()).ok()?);
    let category_dict = Arc::new(StringDict::from_vec(manifest.category_dict.clone()).ok()?);

    let (dir_registry, dir_crc) =
        DirRegistry::deserialize_from_file(&index_dir.join("dir_registry.bin")).ok()?;
    if dir_crc != manifest.dir_registry_crc32c {
        return None;
    }

    let mut frozen_segments = Vec::with_capacity(manifest.segment_count);
    let mut active_tail = None;

    for i in 0..manifest.segment_count {
        let seg_path = index_dir.join(format!("seg_{i:04}.bin"));
        let (seg, seg_crc) = FrozenSegment::deserialize_from_file(&seg_path).ok()?;
        if seg_crc != manifest.segment_crcs[i]
            || seg.seg_idx as usize != i
            || seg.len != manifest.segment_rows[i]
            || seg.is_empty()
        {
            return None;
        }
        if i + 1 < manifest.segment_count {
            if seg.len() != SEGMENT_CAPACITY {
                return None;
            }
            frozen_segments.push(Arc::new(seg));
        } else if seg.len() == SEGMENT_CAPACITY {
            frozen_segments.push(Arc::new(seg));
        } else {
            active_tail = Some(Arc::new(seg));
        }
    }

    Some(IndexSnapshot {
        frozen_segments,
        active_tail,
        dir_registry: Arc::new(dir_registry),
        format_dict,
        source_dict,
        category_dict,
        total_rows: manifest.total_rows,
        generation: 1,
    })
}

fn parse_segment_filename(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("seg_")?.strip_suffix(".bin")?;
    if rest.len() < 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<usize>().ok()
}

//! Atomic persistence and CRC32C-verified loading of `scans/<scan_ulid>/index/`.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use ads_sink::SinkError;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::IndexSnapshot;
use super::dir_registry::DirRegistry;
use super::segment::{FrozenSegment, SEGMENT_CAPACITY, StringDict};
use crate::distinct::{persist_temp_file, sync_dir};

/// Current schema version for `index/manifest.json`.
pub const INDEX_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Manifest metadata persisted atomically in `index/manifest.json` after all segment files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// Atomically persists `snapshot` into `index_dir/` (`seg_*.bin`, `dir_registry.bin`, `manifest.json` last).
pub(crate) fn save_index_to_dir(
    index_dir: &Path,
    snapshot: &IndexSnapshot,
    wal_valid_len: u64,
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
    };

    write_manifest_atomic(index_dir, &manifest)
}

fn write_manifest_atomic(index_dir: &Path, manifest: &IndexManifest) -> Result<(), SinkError> {
    let json =
        serde_json::to_vec_pretty(manifest).map_err(|err| SinkError::Io(err.to_string()))?;
    let mut tmp = NamedTempFile::new_in(index_dir)?;
    tmp.write_all(&json)?;
    persist_temp_file(tmp, &index_dir.join("manifest.json"))?;
    sync_dir(index_dir);
    Ok(())
}

/// Updates `index/manifest.json` with `new_wal_valid_len` strictly when it exists, is valid,
/// matches `INDEX_MANIFEST_SCHEMA_VERSION`, and its current `wal_valid_len == prev_wal_valid_len`.
pub(crate) fn try_update_manifest_wal_valid_len(
    index_dir: &Path,
    prev_wal_valid_len: u64,
    new_wal_valid_len: u64,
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
    manifest.wal_valid_len = new_wal_valid_len;
    write_manifest_atomic(index_dir, &manifest)
}

/// Attempts to load and CRC32C-verify `index/` without WAL replay.
///
/// Returns `None` if `manifest.json` is missing/corrupt/stale (`wal_valid_len` mismatch),
/// or if `dir_registry.bin` or any `seg_{nnnn:04}.bin` fails CRC32C or structural validation.
pub(crate) fn try_load_index_from_dir(
    index_dir: &Path,
    expected_wal_valid_len: u64,
) -> Option<IndexSnapshot> {
    let manifest_bytes = fs::read(index_dir.join("manifest.json")).ok()?;
    let manifest: IndexManifest = serde_json::from_slice(&manifest_bytes).ok()?;

    if manifest.schema_version != INDEX_MANIFEST_SCHEMA_VERSION
        || manifest.wal_valid_len != expected_wal_valid_len
        || manifest.segment_crcs.len() != manifest.segment_count
        || manifest.segment_rows.len() != manifest.segment_count
    {
        return None;
    }

    let sum_rows: u64 = manifest.segment_rows.iter().map(|&r| u64::from(r)).sum();
    if sum_rows != u64::from(manifest.total_rows) {
        return None;
    }

    let format_dict = Arc::new(StringDict::from_vec(manifest.format_dict).ok()?);
    let source_dict = Arc::new(StringDict::from_vec(manifest.source_dict).ok()?);
    let category_dict = Arc::new(StringDict::from_vec(manifest.category_dict).ok()?);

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

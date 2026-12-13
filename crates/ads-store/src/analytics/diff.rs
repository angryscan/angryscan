//! Path-level and streaming `value_hmac` cross-scan diff (`diff_scans`).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use ads_sink::{ObjectStatus, SinkError};
use ads_types::Severity;

use crate::distinct::{DISTINCT_PARTITIONS, DistinctPartitionStream, StoredDistinctValue};
use crate::index::IndexSnapshot;
use crate::store::ScanStore;

use super::types::{
    DiffOptions, PathDiff, PathDiffItem, PersistingLeakEntry, PersistingPathDiff, ScanDiff,
    ValueDiff, ValueDiffStatus, ValueLeakEntry,
};

#[derive(Clone, Copy)]
struct PathSnapshotRow {
    status: ObjectStatus,
    finding_count: u64,
    size: u64,
    max_severity: Option<Severity>,
}

const fn include_status(status: ObjectStatus, options: DiffOptions) -> bool {
    match status {
        ObjectStatus::Affected => true,
        ObjectStatus::Errored => options.include_errored,
        ObjectStatus::Skipped => options.include_skipped,
        ObjectStatus::Clean => false,
    }
}

fn collect_paths(
    snapshot: &IndexSnapshot,
    options: DiffOptions,
) -> BTreeMap<&str, PathSnapshotRow> {
    let mut map = BTreeMap::new();
    for (_, seg) in snapshot.iter_segments() {
        for local in 0..seg.len() {
            let status = seg.statuses[local];
            if !include_status(status, options) {
                continue;
            }
            if let Some(uri) = seg.uri(local) {
                map.insert(
                    uri,
                    PathSnapshotRow {
                        status,
                        finding_count: seg.finding_counts[local],
                        size: seg.sizes[local],
                        max_severity: seg.max_severities[local],
                    },
                );
            }
        }
    }
    map
}

fn saturating_delta(target: u64, base: u64) -> i64 {
    if target >= base {
        i64::try_from(target - base).unwrap_or(i64::MAX)
    } else {
        let diff = i64::try_from(base - target).unwrap_or(i64::MAX);
        diff.saturating_neg()
    }
}

fn compute_path_diff(
    base_snap: &IndexSnapshot,
    target_snap: &IndexSnapshot,
    options: DiffOptions,
) -> PathDiff {
    let base_map = collect_paths(base_snap, options);
    let target_map = collect_paths(target_snap, options);

    let mut added_paths = Vec::new();
    let mut removed_paths = Vec::new();
    let mut persisting_paths = Vec::new();

    let mut base_iter = base_map.into_iter().peekable();
    let mut target_iter = target_map.into_iter().peekable();

    while let (Some(&(b_uri, _)), Some(&(t_uri, _))) = (base_iter.peek(), target_iter.peek()) {
        match b_uri.cmp(t_uri) {
            Ordering::Less => {
                let (uri, row) = base_iter.next().expect("peeked");
                removed_paths.push(PathDiffItem {
                    uri: String::from(uri),
                    status: row.status,
                    finding_count: row.finding_count,
                    size: row.size,
                    max_severity: row.max_severity,
                });
            }
            Ordering::Greater => {
                let (uri, row) = target_iter.next().expect("peeked");
                added_paths.push(PathDiffItem {
                    uri: String::from(uri),
                    status: row.status,
                    finding_count: row.finding_count,
                    size: row.size,
                    max_severity: row.max_severity,
                });
            }
            Ordering::Equal => {
                let (uri, b_row) = base_iter.next().expect("peeked");
                let (_, t_row) = target_iter.next().expect("peeked");
                persisting_paths.push(PersistingPathDiff {
                    uri: String::from(uri),
                    base_status: b_row.status,
                    target_status: t_row.status,
                    base_findings: b_row.finding_count,
                    target_findings: t_row.finding_count,
                    delta_findings: saturating_delta(t_row.finding_count, b_row.finding_count),
                    base_size: b_row.size,
                    target_size: t_row.size,
                });
            }
        }
    }

    for (uri, row) in base_iter {
        removed_paths.push(PathDiffItem {
            uri: String::from(uri),
            status: row.status,
            finding_count: row.finding_count,
            size: row.size,
            max_severity: row.max_severity,
        });
    }
    for (uri, row) in target_iter {
        added_paths.push(PathDiffItem {
            uri: String::from(uri),
            status: row.status,
            finding_count: row.finding_count,
            size: row.size,
            max_severity: row.max_severity,
        });
    }

    PathDiff {
        added_paths,
        removed_paths,
        persisting_paths,
    }
}

fn into_leak_entry(v: StoredDistinctValue) -> ValueLeakEntry {
    ValueLeakEntry {
        value_hmac: v.value_hmac,
        detector_id: v.detector_id,
        detector_key: v.detector_key,
        severity: v.severity,
        masked_preview: v.masked_preview,
        total_count: v.total_count,
        affected_object_count: v.affected_object_count,
    }
}

fn merge_value_partition(
    base_stream: &mut DistinctPartitionStream,
    target_stream: &mut DistinctPartitionStream,
    diff: &mut ValueDiff,
) -> Result<(), SinkError> {
    let mut b_cur = base_stream.next_entry()?;
    let mut t_cur = target_stream.next_entry()?;

    loop {
        match (b_cur.take(), t_cur.take()) {
            (Some(b), Some(t)) => {
                let ord = (b.value_hmac, b.detector_id).cmp(&(t.value_hmac, t.detector_id));
                match ord {
                    Ordering::Less => {
                        diff.remediated_leaks.push(into_leak_entry(b));
                        b_cur = base_stream.next_entry()?;
                        t_cur = Some(t);
                    }
                    Ordering::Greater => {
                        diff.new_leaks.push(into_leak_entry(t));
                        b_cur = Some(b);
                        t_cur = target_stream.next_entry()?;
                    }
                    Ordering::Equal => {
                        let severity = b.severity.max(t.severity);
                        let masked_preview = if t.masked_preview.as_str().is_empty() {
                            b.masked_preview
                        } else {
                            t.masked_preview
                        };
                        let detector_key = if t.detector_key.is_empty() {
                            b.detector_key
                        } else {
                            t.detector_key
                        };
                        diff.persisting_leaks.push(PersistingLeakEntry {
                            value_hmac: t.value_hmac,
                            detector_id: t.detector_id,
                            detector_key,
                            severity,
                            masked_preview,
                            base_count: b.total_count,
                            target_count: t.total_count,
                            delta_count: saturating_delta(t.total_count, b.total_count),
                            base_affected_objects: b.affected_object_count,
                            target_affected_objects: t.affected_object_count,
                        });
                        b_cur = base_stream.next_entry()?;
                        t_cur = target_stream.next_entry()?;
                    }
                }
            }
            (Some(b), None) => {
                diff.remediated_leaks.push(into_leak_entry(b));
                while let Some(next_b) = base_stream.next_entry()? {
                    diff.remediated_leaks.push(into_leak_entry(next_b));
                }
                break;
            }
            (None, Some(t)) => {
                diff.new_leaks.push(into_leak_entry(t));
                while let Some(next_t) = target_stream.next_entry()? {
                    diff.new_leaks.push(into_leak_entry(next_t));
                }
                break;
            }
            (None, None) => break,
        }
    }

    Ok(())
}

/// Computes a path-level diff (always) and a streaming `value_hmac` diff (only when `key_id` matches)
/// comparing `base` (`Affected` objects by default) to `target`.
pub fn diff_scans(base: &ScanStore, target: &ScanStore) -> Result<ScanDiff, SinkError> {
    diff_scans_with_options(base, target, &DiffOptions::default())
}

/// Computes a cross-scan diff with explicit [`DiffOptions`] controlling `Errored`/`Skipped` path inclusion.
pub fn diff_scans_with_options(
    base: &ScanStore,
    target: &ScanStore,
    options: &DiffOptions,
) -> Result<ScanDiff, SinkError> {
    let base_meta = base.meta();
    let target_meta = target.meta();

    let base_snap = base.live_index_snapshot();
    let target_snap = target.live_index_snapshot();
    let path_diff = compute_path_diff(&base_snap, &target_snap, *options);

    let value_diff = if base_meta.key_id == target_meta.key_id {
        let mut vdiff = ValueDiff::default();
        for partition in 0..DISTINCT_PARTITIONS {
            let mut base_stream = DistinctPartitionStream::open(base.distinct_dir(), partition)?;
            let mut target_stream =
                DistinctPartitionStream::open(target.distinct_dir(), partition)?;
            merge_value_partition(&mut base_stream, &mut target_stream, &mut vdiff)?;
        }
        ValueDiffStatus::Available(vdiff)
    } else {
        ValueDiffStatus::UnavailableKeyMismatch {
            base_key_id: base_meta.key_id,
            target_key_id: target_meta.key_id,
        }
    };

    Ok(ScanDiff {
        base_scan_ulid: base_meta.scan_ulid,
        target_scan_ulid: target_meta.scan_ulid,
        path_diff,
        value_diff,
    })
}

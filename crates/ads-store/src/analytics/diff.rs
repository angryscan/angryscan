//! Path-level and streaming `value_hmac` cross-scan diff (`diff_scans`).

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};

use ads_sink::{ObjectStatus, SinkError};
use ads_types::{DetectorId, Hmac256, Severity};

use crate::distinct::{DISTINCT_PARTITIONS, DistinctPartitionStream, StoredDistinctValue};
use crate::index::IndexSnapshot;
use crate::meta::DetectorManifestEntry;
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

fn manifest_key_map(manifest: &[DetectorManifestEntry]) -> HashMap<DetectorId, &str> {
    manifest
        .iter()
        .map(|entry| (entry.detector_id, entry.key.as_str()))
        .collect()
}

fn resolve_detector_key(v: &StoredDistinctValue, keys: &HashMap<DetectorId, &str>) -> String {
    if let Some(&key) = keys.get(&v.detector_id)
        && !key.is_empty()
    {
        return String::from(key);
    }
    v.detector_key.clone()
}

fn into_leak_entry(v: StoredDistinctValue, detector_key: String) -> ValueLeakEntry {
    ValueLeakEntry {
        value_hmac: v.value_hmac,
        detector_id: v.detector_id,
        detector_key,
        severity: v.severity,
        masked_preview: v.masked_preview,
        total_count: v.total_count,
        affected_object_count: v.affected_object_count,
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum BucketMatchKey {
    Key(String),
    Unkeyed(DetectorId),
}

struct ResolvedBucketEntry {
    value: StoredDistinctValue,
    detector_key: String,
}

fn merge_same_key_entry(acc: &mut StoredDistinctValue, next: StoredDistinctValue) {
    acc.total_count = acc.total_count.saturating_add(next.total_count);
    acc.severity = acc.severity.max(next.severity);
    if acc.masked_preview.as_str().is_empty() && !next.masked_preview.as_str().is_empty() {
        acc.masked_preview = next.masked_preview;
    }
    if acc.object_row_ids.is_empty() && next.object_row_ids.is_empty() {
        acc.affected_object_count = acc
            .affected_object_count
            .saturating_add(next.affected_object_count);
    } else {
        acc.object_row_ids |= next.object_row_ids;
        acc.affected_object_count = acc.object_row_ids.len();
    }
}

fn group_bucket(
    bucket: Vec<StoredDistinctValue>,
    keys: &HashMap<DetectorId, &str>,
) -> BTreeMap<BucketMatchKey, ResolvedBucketEntry> {
    let mut grouped: BTreeMap<BucketMatchKey, ResolvedBucketEntry> = BTreeMap::new();
    for entry in bucket {
        let detector_key = resolve_detector_key(&entry, keys);
        let match_key = if detector_key.is_empty() {
            BucketMatchKey::Unkeyed(entry.detector_id)
        } else {
            BucketMatchKey::Key(detector_key.clone())
        };
        match grouped.entry(match_key) {
            Entry::Vacant(vac) => {
                vac.insert(ResolvedBucketEntry {
                    value: entry,
                    detector_key,
                });
            }
            Entry::Occupied(mut occ) => {
                merge_same_key_entry(&mut occ.get_mut().value, entry);
            }
        }
    }
    grouped
}

fn take_value_bucket(
    stream: &mut DistinctPartitionStream,
    cur: &mut Option<StoredDistinctValue>,
    target_hmac: Hmac256,
) -> Result<Vec<StoredDistinctValue>, SinkError> {
    let mut bucket = Vec::new();
    while cur.as_ref().is_some_and(|v| v.value_hmac == target_hmac) {
        bucket.push(cur.take().expect("checked Some"));
        *cur = stream.next_entry()?;
    }
    Ok(bucket)
}

fn drain_bucket_as_leaks(
    stream: &mut DistinctPartitionStream,
    cur: &mut Option<StoredDistinctValue>,
    target_hmac: Hmac256,
    keys: &HashMap<DetectorId, &str>,
    out: &mut Vec<ValueLeakEntry>,
) -> Result<(), SinkError> {
    while cur.as_ref().is_some_and(|v| v.value_hmac == target_hmac) {
        let entry = cur.take().expect("checked Some");
        let detector_key = resolve_detector_key(&entry, keys);
        out.push(into_leak_entry(entry, detector_key));
        *cur = stream.next_entry()?;
    }
    Ok(())
}

fn merge_hmac_bucket(
    base_bucket: Vec<StoredDistinctValue>,
    target_bucket: Vec<StoredDistinctValue>,
    base_keys: &HashMap<DetectorId, &str>,
    target_keys: &HashMap<DetectorId, &str>,
    diff: &mut ValueDiff,
) {
    let mut base_iter = group_bucket(base_bucket, base_keys).into_iter().peekable();
    let mut target_iter = group_bucket(target_bucket, target_keys)
        .into_iter()
        .peekable();

    while let (Some((b_key, _)), Some((t_key, _))) = (base_iter.peek(), target_iter.peek()) {
        match b_key.cmp(t_key) {
            Ordering::Less => {
                let (_, b) = base_iter.next().expect("peeked");
                diff.remediated_leaks
                    .push(into_leak_entry(b.value, b.detector_key));
            }
            Ordering::Greater => {
                let (_, t) = target_iter.next().expect("peeked");
                diff.new_leaks
                    .push(into_leak_entry(t.value, t.detector_key));
            }
            Ordering::Equal => {
                let (_, b) = base_iter.next().expect("peeked");
                let (_, t) = target_iter.next().expect("peeked");
                let b_val = b.value;
                let t_val = t.value;
                let severity = b_val.severity.max(t_val.severity);
                let masked_preview = if t_val.masked_preview.as_str().is_empty() {
                    b_val.masked_preview
                } else {
                    t_val.masked_preview
                };
                diff.persisting_leaks.push(PersistingLeakEntry {
                    value_hmac: t_val.value_hmac,
                    detector_id: t_val.detector_id,
                    detector_key: t.detector_key,
                    severity,
                    masked_preview,
                    base_count: b_val.total_count,
                    target_count: t_val.total_count,
                    delta_count: saturating_delta(t_val.total_count, b_val.total_count),
                    base_affected_objects: b_val.affected_object_count,
                    target_affected_objects: t_val.affected_object_count,
                });
            }
        }
    }

    for (_, b) in base_iter {
        diff.remediated_leaks
            .push(into_leak_entry(b.value, b.detector_key));
    }
    for (_, t) in target_iter {
        diff.new_leaks
            .push(into_leak_entry(t.value, t.detector_key));
    }
}

fn merge_value_partition(
    base_stream: &mut DistinctPartitionStream,
    target_stream: &mut DistinctPartitionStream,
    base_keys: &HashMap<DetectorId, &str>,
    target_keys: &HashMap<DetectorId, &str>,
    diff: &mut ValueDiff,
) -> Result<(), SinkError> {
    let mut b_cur = base_stream.next_entry()?;
    let mut t_cur = target_stream.next_entry()?;

    loop {
        match (
            b_cur.as_ref().map(|v| v.value_hmac),
            t_cur.as_ref().map(|v| v.value_hmac),
        ) {
            (Some(b_hmac), Some(t_hmac)) => match b_hmac.cmp(&t_hmac) {
                Ordering::Less => {
                    drain_bucket_as_leaks(
                        base_stream,
                        &mut b_cur,
                        b_hmac,
                        base_keys,
                        &mut diff.remediated_leaks,
                    )?;
                }
                Ordering::Greater => {
                    drain_bucket_as_leaks(
                        target_stream,
                        &mut t_cur,
                        t_hmac,
                        target_keys,
                        &mut diff.new_leaks,
                    )?;
                }
                Ordering::Equal => {
                    let base_bucket = take_value_bucket(base_stream, &mut b_cur, b_hmac)?;
                    let target_bucket = take_value_bucket(target_stream, &mut t_cur, t_hmac)?;
                    merge_hmac_bucket(base_bucket, target_bucket, base_keys, target_keys, diff);
                }
            },
            (Some(_), None) => {
                while let Some(b) = b_cur.take() {
                    let detector_key = resolve_detector_key(&b, base_keys);
                    diff.remediated_leaks.push(into_leak_entry(b, detector_key));
                    b_cur = base_stream.next_entry()?;
                }
                break;
            }
            (None, Some(_)) => {
                while let Some(t) = t_cur.take() {
                    let detector_key = resolve_detector_key(&t, target_keys);
                    diff.new_leaks.push(into_leak_entry(t, detector_key));
                    t_cur = target_stream.next_entry()?;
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
        let base_keys = manifest_key_map(&base_meta.detector_manifest);
        let target_keys = manifest_key_map(&target_meta.detector_manifest);
        let mut vdiff = ValueDiff::default();
        for partition in 0..DISTINCT_PARTITIONS {
            let mut base_stream = DistinctPartitionStream::open(base.distinct_dir(), partition)?;
            let mut target_stream =
                DistinctPartitionStream::open(target.distinct_dir(), partition)?;
            merge_value_partition(
                &mut base_stream,
                &mut target_stream,
                &base_keys,
                &target_keys,
                &mut vdiff,
            )?;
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

#[cfg(test)]
mod tests {
    use ads_types::MaskedPreview;
    use roaring::RoaringBitmap;

    use super::*;

    fn stored(
        hmac_byte: u8,
        detector_id: u16,
        detector_key: &str,
        severity: Severity,
        preview: &str,
        count: u64,
        rows: &[u32],
    ) -> StoredDistinctValue {
        let mut bitmap = RoaringBitmap::new();
        for &r in rows {
            bitmap.insert(r);
        }
        StoredDistinctValue {
            value_hmac: Hmac256([hmac_byte; 32]),
            detector_id: DetectorId(detector_id),
            detector_key: String::from(detector_key),
            severity,
            masked_preview: MaskedPreview::new(preview),
            total_count: count,
            affected_object_count: bitmap.len(),
            object_row_ids: bitmap,
        }
    }

    #[test]
    fn bucket_merge_handles_duplicate_keys_unkeyed_detectors_and_manifest_fallback() {
        let base_manifest = [DetectorManifestEntry {
            detector_id: DetectorId(0),
            key: String::from("a.det"),
            category: String::from("pii"),
            severity: Severity::High,
            jurisdiction: None,
            normalizer: ads_types::Normalizer::DigitsOnly,
            normalizer_version: 1,
        }];
        let target_manifest = [DetectorManifestEntry {
            detector_id: DetectorId(7),
            key: String::from("a.det"),
            category: String::from("pii"),
            severity: Severity::Critical,
            jurisdiction: None,
            normalizer: ads_types::Normalizer::DigitsOnly,
            normalizer_version: 1,
        }];
        let base_keys = manifest_key_map(&base_manifest);
        let target_keys = manifest_key_map(&target_manifest);

        // base has:
        // - DetectorId(0): resolved from manifest -> "a.det"
        // - DetectorId(5): absent from manifest, fallback to StoredDistinctValue.detector_key -> "a.det" (coalesced!)
        // - DetectorId(10): empty key, absent from manifest -> Unkeyed(10)
        // - DetectorId(11): empty key, absent from manifest -> Unkeyed(11)
        let base_bucket = vec![
            stored(0x11, 0, "stale.key", Severity::Medium, "", 2, &[1, 2]),
            stored(0x11, 5, "a.det", Severity::High, "****aa", 3, &[2, 3]),
            stored(0x11, 10, "", Severity::Low, "****10", 1, &[4]),
            stored(0x11, 11, "", Severity::Low, "****11", 1, &[5]),
        ];
        // target has:
        // - DetectorId(7): resolved from manifest -> "a.det"
        // - DetectorId(9): absent from manifest, fallback to "fallback.new" -> NewLeak
        // - DetectorId(10): empty key, absent from manifest -> Unkeyed(10) (matches base Unkeyed(10))
        let target_bucket = vec![
            stored(0x11, 7, "", Severity::Critical, "", 6, &[10, 11]),
            stored(
                0x11,
                9,
                "fallback.new",
                Severity::Medium,
                "****99",
                4,
                &[12],
            ),
            stored(0x11, 10, "", Severity::Medium, "****10b", 2, &[13]),
        ];

        let mut diff = ValueDiff::default();
        merge_hmac_bucket(
            base_bucket,
            target_bucket,
            &base_keys,
            &target_keys,
            &mut diff,
        );

        assert_eq!(diff.persisting_leaks.len(), 2);
        assert_eq!(diff.new_leaks.len(), 1);
        assert_eq!(diff.remediated_leaks.len(), 1);

        let persisting_a = diff
            .persisting_leaks
            .iter()
            .find(|e| e.detector_key == "a.det")
            .expect("a.det persisting");
        assert_eq!(persisting_a.detector_id, DetectorId(7));
        assert_eq!(persisting_a.base_count, 5);
        assert_eq!(persisting_a.target_count, 6);
        assert_eq!(persisting_a.delta_count, 1);
        assert_eq!(persisting_a.base_affected_objects, 3); // union of {1,2} and {2,3}
        assert_eq!(persisting_a.target_affected_objects, 2);
        assert_eq!(persisting_a.severity, Severity::Critical);
        assert_eq!(persisting_a.masked_preview.as_str(), "****aa");

        let persisting_unkeyed = diff
            .persisting_leaks
            .iter()
            .find(|e| e.detector_key.is_empty())
            .expect("unkeyed(10) persisting");
        assert_eq!(persisting_unkeyed.detector_id, DetectorId(10));
        assert_eq!(persisting_unkeyed.base_count, 1);
        assert_eq!(persisting_unkeyed.target_count, 2);

        assert_eq!(diff.new_leaks[0].detector_key, "fallback.new");
        assert_eq!(diff.new_leaks[0].detector_id, DetectorId(9));

        assert_eq!(diff.remediated_leaks[0].detector_key, "");
        assert_eq!(diff.remediated_leaks[0].detector_id, DetectorId(11));
    }
}

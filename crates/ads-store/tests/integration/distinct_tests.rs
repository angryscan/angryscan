use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use ads_mem::{MemoryGovernor, MemoryProfile, PoolKind};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, GiantFileCheckpoint, ObjectScanSummary, ObjectStatus,
    ResultSink, ScanLifecycleState, SinkError,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, DistinctIndexSummary, ScanStore,
    ScanStoreConfig, StoredDistinctValue,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, ReadPlan, Severity,
    compute_key_id,
};
use roaring::RoaringBitmap;
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

fn make_governor(findings_stream_cap: u64) -> Arc<MemoryGovernor> {
    let explicit_budget = findings_stream_cap.saturating_mul(20);
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(explicit_budget),
        },
        explicit_budget.max(1024 * MIB),
        None,
        4,
    ))
}

fn make_config(spill_threshold_bytes: usize) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&[0x42; 32]),
        plan_fingerprint: [0xAB; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: spill_threshold_bytes,
        detector_manifest: vec![
            DetectorManifestEntry {
                detector_id: DetectorId(0),
                key: String::from("ru.inn.12"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: Some(String::from("ru")),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
            },
            DetectorManifestEntry {
                detector_id: DetectorId(1),
                key: String::from("card.pan"),
                category: String::from("financial"),
                severity: Severity::Critical,
                jurisdiction: Some(String::from("global")),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
            },
        ],
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ads_store::ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    }
}

fn make_hmac(idx: u32) -> Hmac256 {
    let mut bytes = [0u8; 32];
    bytes[0] = (idx % 64) as u8;
    bytes[1..5].copy_from_slice(&idx.to_le_bytes());
    bytes[5] = 0x5A;
    Hmac256(bytes)
}

fn make_finding_hmac(
    object_id: u64,
    detector_id: u16,
    offset: u64,
    hmac: Hmac256,
    idx: u32,
) -> FindingRecord {
    FindingRecord {
        object_id,
        detector_id: DetectorId(detector_id),
        severity: if detector_id == 0 {
            Severity::High
        } else {
            Severity::Critical
        },
        flags: FindingFlags::EMPTY,
        value_hmac: hmac,
        masked_preview: MaskedPreview::new(format!("****{idx:04}")),
        locator: Locator::file_byte_range(
            format!("file:///obj_{object_id}.txt"),
            offset,
            offset + 12,
        ),
        confidence_bp: 9500,
        detector_key: if detector_id == 0 {
            String::from("ru.inn.12")
        } else {
            String::from("card.pan")
        },
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    }
}

fn list_files(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names
}

fn has_run_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("run"))
}

fn run_four_workers_50k(store: &Arc<ScanStore>, runs_dir: &Path) -> bool {
    let saw_spill_before_flush = AtomicBool::new(false);
    thread::scope(|s| {
        for tid in 0..4usize {
            let store_ref = Arc::clone(store);
            let saw_ref = &saw_spill_before_flush;
            s.spawn(move || {
                let mut writer = store_ref.open_worker_writer(tid).expect("open worker");
                let mut by_obj: BTreeMap<u64, Vec<FindingRecord>> = BTreeMap::new();
                for occ_idx in 1..50_000u32 {
                    if (occ_idx % 4) as usize != tid {
                        continue;
                    }
                    let val_idx = occ_idx % 5_000;
                    let obj_id = 100 + (tid as u64) * 1000 + u64::from(occ_idx / 2_000);
                    let f = make_finding_hmac(
                        obj_id,
                        0,
                        u64::from(occ_idx) * 16,
                        make_hmac(val_idx),
                        val_idx,
                    );
                    by_obj.entry(obj_id).or_default().push(f);
                }
                for (obj_id, findings) in by_obj {
                    let mut summary = ObjectScanSummary::new(
                        obj_id,
                        format!("file:///w{tid}_{obj_id}.txt"),
                        ObjectStatus::Affected,
                    );
                    summary.occurrence_count = findings.len() as u64;
                    summary.detector_ids = vec![DetectorId(0)];
                    writer
                        .emit_batch(FindingBatch::new(findings, vec![summary], Vec::new()))
                        .expect("emit worker obj");
                }
                if list_files(runs_dir)
                    .iter()
                    .any(|n| n.starts_with('p') && n.contains("_e0_w") && has_run_extension(n))
                {
                    saw_ref.store(true, Ordering::Release);
                }
                writer.flush().expect("flush worker");
            });
        }
    });
    saw_spill_before_flush.load(Ordering::Acquire)
}

#[test]
#[allow(clippy::too_many_lines)]
fn high_load_spill_merge_64kib_threshold_with_stall_timeout_and_readonly_lookup() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(8 * MIB);
    let store = Arc::new(
        ScanStore::create(tmp.path(), make_config(64 * 1024), Arc::clone(&gov))
            .expect("create store"),
    );
    let scan_dir = store.scan_dir().to_path_buf();

    // Clean object (no RowId) + Errored(StallTimeout) object (gets RowId 0 + contributes partial findings).
    {
        let mut w = store.open_worker_writer(0).expect("open w0");
        let clean_summary = ObjectScanSummary::new(1, "file:///clean.txt", ObjectStatus::Clean);
        let stall_hmac = make_hmac(0);
        let f_stall = make_finding_hmac(2, 0, 0, stall_hmac, 0);
        let mut stall_summary =
            ObjectScanSummary::new(2, "file:///stalled.bin", ObjectStatus::Errored);
        stall_summary.error_kind = Some(ErrorKind::StallTimeout);
        stall_summary.occurrence_count = 1;
        stall_summary.distinct_value_count = 1;
        stall_summary.detector_ids = vec![DetectorId(0)];
        w.emit_batch(FindingBatch::new(
            vec![f_stall],
            vec![clean_summary, stall_summary],
            Vec::new(),
        ))
        .expect("emit clean + stalled");
        w.flush().expect("flush initial");
    }

    assert_eq!(store.object_row_id(1), None);
    assert_eq!(store.object_row_id(2), Some(0));

    let mut expected_counts: BTreeMap<u32, u64> = BTreeMap::new();
    let mut expected_objects: BTreeMap<u32, BTreeSet<u64>> = BTreeMap::new();
    expected_counts.insert(0, 1);
    expected_objects.entry(0).or_default().insert(2);

    for occ_idx in 1..50_000u32 {
        let val_idx = occ_idx % 5_000;
        let worker_tid = u64::from(occ_idx % 4);
        let obj_id = 100 + worker_tid * 1000 + u64::from(occ_idx / 2_000);
        *expected_counts.entry(val_idx).or_insert(0) += 1;
        expected_objects.entry(val_idx).or_default().insert(obj_id);
    }

    let saw_spill_before_flush = run_four_workers_50k(&store, &scan_dir.join("runs"));
    assert!(
        saw_spill_before_flush,
        "64 KiB watermark must spill runs/p*_e0_w*.run during emission before flush()"
    );
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);

    let _summary = store.finalize().expect("finalize");

    for p in 0..64 {
        assert!(
            scan_dir
                .join("distinct")
                .join(format!("p{p:02}.seg"))
                .is_file(),
            "missing distinct/p{p:02}.seg"
        );
    }
    assert!(scan_dir.join("distinct").join("index.bin").is_file());
    assert_eq!(
        list_files(&scan_dir.join("runs")),
        Vec::<String>::new(),
        "runs/ must be empty after finalize"
    );

    let stats: DistinctIndexSummary = store.distinct_stats().expect("distinct_stats");
    assert_eq!(stats.total_distinct_values, 5_000);
    assert_eq!(stats.total_occurrences, 50_000);
    assert_eq!(stats.partitions.len(), 64);

    let all_values: Vec<StoredDistinctValue> =
        store.iter_distinct_values().expect("iter_distinct_values");
    assert_eq!(all_values.len(), 5_000);

    for val_idx in 0..5_000u32 {
        let hmac = make_hmac(val_idx);
        let found = store.lookup_distinct_value(&hmac).expect("lookup");
        assert_eq!(found.len(), 1, "expected 1 entry for val_idx={val_idx}");
        let rec = &found[0];
        assert_eq!(rec.value_hmac, hmac);
        assert_eq!(rec.detector_id, DetectorId(0));
        assert_eq!(rec.total_count, expected_counts[&val_idx]);

        let mut expected_bitmap = RoaringBitmap::new();
        for &obj_id in &expected_objects[&val_idx] {
            let row_id = store
                .object_row_id(obj_id)
                .expect("indexed object must have row_id");
            expected_bitmap.insert(row_id);
        }
        assert_eq!(rec.affected_object_count, expected_bitmap.len());
        assert_eq!(rec.object_row_ids, expected_bitmap);
    }

    drop(store);
    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    let ro_stats = ro.distinct_stats().expect("ro distinct_stats");
    assert_eq!(ro_stats.total_distinct_values, 5_000);
    assert_eq!(ro_stats.total_occurrences, 50_000);

    let stall_lookup = ro
        .lookup_distinct_value(&make_hmac(0))
        .expect("ro lookup stall");
    assert_eq!(stall_lookup.len(), 1);
    assert_eq!(stall_lookup[0].total_count, expected_counts[&0]);
    assert!(
        stall_lookup[0]
            .object_row_ids
            .contains(ro.object_row_id(2).expect("row_id 0"))
    );
}

fn setup_crash_epoch0_before_watermark(
    scan_dir: &Path,
    store: &ScanStore,
    h_shared: Hmac256,
    h_stall: Hmac256,
    h_uncommitted: Hmac256,
) {
    let mut w0 = store.open_worker_writer(0).expect("open w0");
    let mut s1 = ObjectScanSummary::new(1, "file:///committed_1.txt", ObjectStatus::Affected);
    s1.occurrence_count = 2;
    let mut s2 = ObjectScanSummary::new(2, "file:///stalled_2.bin", ObjectStatus::Errored);
    s2.error_kind = Some(ErrorKind::StallTimeout);
    s2.occurrence_count = 1;
    w0.emit_batch(FindingBatch::new(
        vec![
            make_finding_hmac(1, 0, 0, h_shared, 10),
            make_finding_hmac(1, 0, 20, h_shared, 10),
            make_finding_hmac(2, 0, 0, h_stall, 11),
        ],
        vec![s1, s2],
        Vec::new(),
    ))
    .expect("emit committed objects");

    let mut w1 = store.open_worker_writer(1).expect("open w1");
    w1.emit_batch(FindingBatch::new(
        vec![
            make_finding_hmac(99, 0, 0, h_shared, 10),
            make_finding_hmac(99, 0, 16, h_uncommitted, 99),
        ],
        Vec::new(),
        Vec::new(),
    ))
    .expect("emit uncommitted giant");
    w1.flush().expect("flush giant stripe");

    let giant_cp = GiantFileCheckpoint {
        object_id: 99,
        source_uri: String::from("file:///giant_crashed.bin"),
        source_fingerprint: None,
        watermark_byte: MIB,
        total_bytes: 10 * MIB,
        findings_count: 2,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&giant_cp)
        .expect("record giant cp");

    let corrupt_run = scan_dir.join("runs").join("p00_e0_w9_0.run");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&corrupt_run)
        .expect("corrupt run");
    f.write_all(b"CORRUPT").expect("write corrupt");
}

#[test]
fn crash_recovery_before_first_watermark_rebuilds_runs_from_occ_without_loss_or_dupes() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(8 * MIB);
    let store = ScanStore::create(
        tmp.path(),
        make_config(DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES),
        Arc::clone(&gov),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_shared = make_hmac(10);
    let h_stall = make_hmac(11);
    let h_uncommitted = make_hmac(99);
    setup_crash_epoch0_before_watermark(&scan_dir, &store, h_shared, h_stall, h_uncommitted);
    drop(store);

    let resumed =
        ScanStore::open_for_resume(&scan_dir, make_governor(8 * MIB)).expect("open_for_resume");
    assert_eq!(resumed.epoch(), 1);
    assert!(resumed.export_resume_state().giant_checkpoints.is_empty());

    let runs_after_recovery = list_files(&scan_dir.join("runs"));
    assert!(
        !runs_after_recovery.iter().any(|n| n.contains("_e0_w")),
        "stale/corrupt e0 worker runs must be removed, found: {runs_after_recovery:?}"
    );
    assert!(
        runs_after_recovery
            .iter()
            .any(|n| n.contains("_e0_recovered.run")),
        "expected rebuilt _e0_recovered.run files, found: {runs_after_recovery:?}"
    );

    {
        let mut w = resumed.open_worker_writer(0).expect("open epoch 1 writer");
        let mut s3 = ObjectScanSummary::new(3, "file:///epoch1_obj3.txt", ObjectStatus::Affected);
        s3.occurrence_count = 1;
        let mut s99 =
            ObjectScanSummary::new(99, "file:///giant_crashed.bin", ObjectStatus::Affected);
        s99.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(3, 0, 0, h_shared, 10),
                make_finding_hmac(99, 0, 0, h_uncommitted, 99),
            ],
            vec![s3, s99],
            Vec::new(),
        ))
        .expect("emit epoch 1");
        w.flush().expect("flush epoch 1");
    }

    resumed.finalize().expect("finalize");

    let shared_res = resumed
        .lookup_distinct_value(&h_shared)
        .expect("lookup shared");
    assert_eq!(shared_res.len(), 1);
    assert_eq!(shared_res[0].total_count, 3);
    assert_eq!(shared_res[0].affected_object_count, 2);
    let mut expected_shared_rows = RoaringBitmap::new();
    expected_shared_rows.insert(resumed.object_row_id(1).unwrap());
    expected_shared_rows.insert(resumed.object_row_id(3).unwrap());
    assert_eq!(shared_res[0].object_row_ids, expected_shared_rows);

    let stall_res = resumed
        .lookup_distinct_value(&h_stall)
        .expect("lookup stall");
    assert_eq!(stall_res.len(), 1);
    assert_eq!(stall_res[0].total_count, 1);
    assert_eq!(stall_res[0].affected_object_count, 1);

    let uncomm_res = resumed
        .lookup_distinct_value(&h_uncommitted)
        .expect("lookup 99");
    assert_eq!(uncomm_res.len(), 1);
    assert_eq!(uncomm_res[0].total_count, 1);
}

#[test]
fn clean_pause_flushes_runs_before_paused_and_merges_across_epochs() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(4 * 1024 * 1024),
        make_governor(8 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_both = make_hmac(7);
    let h_epoch0_only = make_hmac(8);
    let h_giant = make_hmac(9);

    let mut w0 = store.open_worker_writer(0).expect("open w0");
    let mut s1 = ObjectScanSummary::new(1, "file:///p0.txt", ObjectStatus::Affected);
    s1.occurrence_count = 2;
    w0.emit_batch(FindingBatch::new(
        vec![
            make_finding_hmac(1, 0, 0, h_both, 7),
            make_finding_hmac(1, 0, 16, h_epoch0_only, 8),
            make_finding_hmac(50, 0, 0, h_giant, 9),
        ],
        vec![s1],
        Vec::new(),
    ))
    .expect("emit epoch 0");

    let cp0 = GiantFileCheckpoint {
        object_id: 50,
        source_uri: String::from("file:///giant_paused.bin"),
        source_fingerprint: None,
        watermark_byte: MIB,
        total_bytes: 2 * MIB,
        findings_count: 1,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&cp0)
        .expect("record giant cp");

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause epoch 0");

    let runs_at_pause = list_files(&scan_dir.join("runs"));
    assert!(
        runs_at_pause
            .iter()
            .any(|n| n.contains("_e0_w0_") && has_run_extension(n)),
        "Paused must flush active distinct buffers to runs/, got: {runs_at_pause:?}"
    );
    drop(w0);
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(8 * MIB)).expect("resume");
    let runs_after_resume = list_files(&scan_dir.join("runs"));
    assert_eq!(runs_after_resume, runs_at_pause);

    let mut w1 = resumed.open_worker_writer(0).expect("open w1");
    let mut s2 = ObjectScanSummary::new(2, "file:///p1.txt", ObjectStatus::Affected);
    s2.occurrence_count = 1;
    let mut s50 = ObjectScanSummary::new(50, "file:///giant_paused.bin", ObjectStatus::Affected);
    s50.occurrence_count = 2;
    w1.emit_batch(FindingBatch::new(
        vec![
            make_finding_hmac(2, 0, 0, h_both, 7),
            make_finding_hmac(50, 0, MIB, h_giant, 9),
        ],
        vec![s2, s50],
        Vec::new(),
    ))
    .expect("emit epoch 1");
    w1.flush().expect("flush epoch 1");
    drop(w1);

    resumed.finalize().expect("finalize");
    assert_eq!(list_files(&scan_dir.join("runs")), Vec::<String>::new());

    let both = resumed
        .lookup_distinct_value(&h_both)
        .expect("lookup h_both");
    assert_eq!(both.len(), 1);
    assert_eq!(both[0].total_count, 2);
    assert_eq!(both[0].affected_object_count, 2);

    let giant = resumed
        .lookup_distinct_value(&h_giant)
        .expect("lookup h_giant");
    assert_eq!(giant.len(), 1);
    assert_eq!(giant[0].total_count, 2);
    assert_eq!(giant[0].affected_object_count, 1);
    assert!(
        giant[0]
            .object_row_ids
            .contains(resumed.object_row_id(50).unwrap())
    );
}

#[test]
fn discard_staged_object_leaves_no_phantom_distinct_values_even_after_spill() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(512), make_governor(4 * MIB))
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    let mut writer = store.open_worker_writer(0).expect("open w0");

    let mut tier1_hmacs = Vec::new();
    let mut tier1_findings = Vec::new();
    for i in 0..32u32 {
        let h = make_hmac(500 + i);
        tier1_hmacs.push(h);
        tier1_findings.push(make_finding_hmac(50, 0, u64::from(i) * 16, h, 500 + i));
    }
    writer
        .emit_batch(FindingBatch::new(tier1_findings, Vec::new(), Vec::new()))
        .expect("emit tier 1");
    assert_ne!(
        list_files(&scan_dir.join("runs")),
        Vec::<String>::new(),
        "expected Tier-1 distinct spill before discard"
    );

    store.discard_staged_object(50).expect("discard obj 50");

    let tier2_hmac = make_hmac(900);
    let mut s50 = ObjectScanSummary::new(50, "file:///escalated.pdf", ObjectStatus::Affected);
    s50.occurrence_count = 1;
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding_hmac(50, 1, 0, tier2_hmac, 900)],
            vec![s50],
            Vec::new(),
        ))
        .expect("emit tier 2");
    writer.flush().expect("flush");
    drop(writer);

    store.finalize().expect("finalize");

    for h in &tier1_hmacs {
        assert_eq!(
            store.lookup_distinct_value(h).expect("lookup discarded"),
            Vec::<StoredDistinctValue>::new()
        );
    }
    let kept = store
        .lookup_distinct_value(&tier2_hmac)
        .expect("lookup tier 2");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].total_count, 1);
    assert_eq!(kept[0].affected_object_count, 1);
}

#[test]
fn quota_accounting_multi_detector_hmac_and_multi_epoch_giant_crash_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(4 * MIB);
    let store = ScanStore::create(tmp.path(), make_config(4 * 1024 * 1024), Arc::clone(&gov))
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_shared_det = make_hmac(42);

    // Epoch 0: giant file starts and pauses cleanly with detector 0 + detector 1 on same HMAC
    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        w0.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(10, 0, 0, h_shared_det, 42),
                make_finding_hmac(10, 1, 0, h_shared_det, 42),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit giant epoch 0");
        assert!(
            gov.pool_stats(PoolKind::FindingsStream).used_bytes > 0,
            "buffered distinct entries must be accounted under FindingsStream quota"
        );

        let cp0 = GiantFileCheckpoint {
            object_id: 10,
            source_uri: String::from("file:///multi_epoch_giant.bin"),
            source_fingerprint: None,
            watermark_byte: MIB,
            total_bytes: 3 * MIB,
            findings_count: 2,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        };
        store.record_giant_file_checkpoint(&cp0).expect("cp0");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause 0");
        assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);
    }
    drop(store);

    // Epoch 1: giant file finishes and commits ObjectCheckpoint, then epoch 1 crashes without Paused
    let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 1");
    {
        let mut w1 = ep1.open_worker_writer(0).expect("open w1");
        let mut s10 =
            ObjectScanSummary::new(10, "file:///multi_epoch_giant.bin", ObjectStatus::Affected);
        s10.occurrence_count = 3;
        w1.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(10, 0, MIB, h_shared_det, 42)],
            vec![s10],
            Vec::new(),
        ))
        .expect("emit giant completion in epoch 1");
        // Crash without flush() and without Paused { epoch: 1 }!
    }
    drop(ep1);

    // Epoch 2: crash recovery of epoch 1 MUST NOT double-count epoch 0's occ_refs of object 10!
    let ep2 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 2");
    ep2.finalize().expect("finalize ep2");

    let entries = ep2
        .lookup_distinct_value(&h_shared_det)
        .expect("lookup multi-detector");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].detector_id, DetectorId(0));
    assert_eq!(entries[0].total_count, 2);
    assert_eq!(entries[1].detector_id, DetectorId(1));
    assert_eq!(entries[1].total_count, 1);
}

#[test]
fn resume_after_discard_staged_object_preserves_epoch1_findings() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_tier1 = make_hmac(701);
    let h_tier2_ep0 = make_hmac(702);
    let h_tier2_ep1 = make_hmac(703);

    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(50, 0, 0, h_tier1, 701)],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit tier 1");
        w0.flush().expect("flush tier 1");
        store.discard_staged_object(50).expect("discard obj 50");

        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(50, 1, 100, h_tier2_ep0, 702)],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit tier 2 epoch 0");
        w0.flush().expect("flush tier 2 epoch 0");

        let cp0 = GiantFileCheckpoint {
            object_id: 50,
            source_uri: String::from("file:///escalated_giant.pdf"),
            source_fingerprint: None,
            watermark_byte: MIB,
            total_bytes: 2 * MIB,
            findings_count: 1,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        };
        store.record_giant_file_checkpoint(&cp0).expect("cp0");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause 0");
    }
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume");
    {
        let mut w1 = resumed.open_worker_writer(0).expect("open w1");
        let mut s50 =
            ObjectScanSummary::new(50, "file:///escalated_giant.pdf", ObjectStatus::Affected);
        s50.occurrence_count = 2;
        w1.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(50, 1, MIB, h_tier2_ep1, 703)],
            vec![s50],
            Vec::new(),
        ))
        .expect("emit tier 2 epoch 1");
        w1.flush().expect("flush epoch 1");
    }

    resumed.finalize().expect("finalize");

    let occ_findings = resumed.read_object_findings(50).expect("read findings");
    assert_eq!(occ_findings.len(), 2);
    assert_eq!(resumed.lookup_distinct_value(&h_tier1).unwrap().len(), 0);
    assert_eq!(
        resumed.lookup_distinct_value(&h_tier2_ep0).unwrap().len(),
        1
    );
    assert_eq!(
        resumed.lookup_distinct_value(&h_tier2_ep1).unwrap().len(),
        1
    );
}

#[test]
fn small_findings_stream_pool_does_not_deadlock_with_distinct_leases() {
    let tmp = TempDir::new().expect("tempdir");
    // FindingsStream pool = 4 KiB (5% of 80 KiB), much smaller than 1 MiB distinct spill threshold!
    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(80 * 1024),
        },
        1024 * MIB,
        None,
        2,
    ));
    assert_eq!(
        gov.pool_stats(PoolKind::FindingsStream).capacity_bytes,
        4096
    );

    let store = Arc::new(
        ScanStore::create(
            tmp.path(),
            make_config(DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES),
            Arc::clone(&gov),
        )
        .expect("create store"),
    );

    let (tx, rx) = mpsc::channel();
    let store_ref = Arc::clone(&store);
    let handle = thread::spawn(move || {
        let mut w0 = store_ref.open_worker_writer(0).expect("open w0");
        let mut w1 = store_ref.open_worker_writer(1).expect("open w1");

        // Accumulate > 3 KiB of distinct leases across w0 + w1, then emit a 2 KiB batch.
        let mut f0 = Vec::new();
        for i in 0..16u32 {
            f0.push(make_finding_hmac(1, 0, u64::from(i), make_hmac(i), i));
        }
        w0.emit_batch(FindingBatch::new(f0, Vec::new(), Vec::new()).with_batch_bytes(1024))
            .expect("w0 batch 1");

        let mut f1 = Vec::new();
        for i in 16..32u32 {
            f1.push(make_finding_hmac(2, 0, u64::from(i), make_hmac(i), i));
        }
        w1.emit_batch(FindingBatch::new(f1, Vec::new(), Vec::new()).with_batch_bytes(1024))
            .expect("w1 batch 1");

        // Now distinct leases are ~4 KiB; a 3 KiB blocking emit_batch MUST spill distinct and succeed!
        let mut s1 = ObjectScanSummary::new(1, "file:///1.txt", ObjectStatus::Affected);
        s1.occurrence_count = 16;
        w0.emit_batch(FindingBatch::new(Vec::new(), vec![s1], Vec::new()).with_batch_bytes(3072))
            .expect("w0 blocking batch after distinct spill");

        let mut s2 = ObjectScanSummary::new(2, "file:///2.txt", ObjectStatus::Affected);
        s2.occurrence_count = 16;
        w1.emit_batch(FindingBatch::new(Vec::new(), vec![s2], Vec::new()).with_batch_bytes(3072))
            .expect("w1 blocking batch after distinct spill");

        w0.flush().expect("flush w0");
        w1.flush().expect("flush w1");
        let _ = tx.send(());
    });

    if rx.recv_timeout(Duration::from_secs(2)).is_err() {
        store.close();
        let _ = handle.join();
        panic!("emit_batch deadlocked holding FindingsStream distinct leases");
    }
    handle.join().expect("worker thread join");
    store.finalize().expect("finalize");
    assert_eq!(store.distinct_stats().unwrap().total_distinct_values, 32);
}

#[test]
fn dropped_worker_without_flush_preserves_committed_distinct_values() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_dropped = make_hmac(811);
    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        let mut s1 =
            ObjectScanSummary::new(1, "file:///committed_no_flush.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(1, 0, 0, h_dropped, 811)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit committed");
        // Drop w0 intentionally WITHOUT calling w0.flush()!
    }

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume");
    resumed.finalize().expect("finalize");
    let found = resumed
        .lookup_distinct_value(&h_dropped)
        .expect("lookup after dropped worker");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].total_count, 1);
}

#[test]
fn corrupt_run_and_segment_lengths_return_io_error_without_oom_or_panic() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(512), make_governor(4 * MIB))
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    // Case A: valid finalize first to inspect distinct/p00.seg, then test bogus lengths/offsets.
    let h0 = make_hmac(0); // partition 0
    {
        let mut w = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///ok.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(1, 0, 0, h0, 0)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit");
        w.flush().expect("flush");
    }
    store.finalize().expect("finalize");

    // Corrupt distinct/p00.seg index table entry_off to point out of data bounds (into index table itself).
    let seg_path = scan_dir.join("distinct").join("p00.seg");
    let mut seg_bytes = fs::read(&seg_path).expect("read p00.seg");
    let len = seg_bytes.len();
    let bogus_off = u64::try_from(len - 8).expect("len fits u64");
    seg_bytes[len - 8..len].copy_from_slice(&bogus_off.to_le_bytes());
    fs::write(&seg_path, &seg_bytes).expect("write corrupt offset");
    assert!(matches!(
        store.lookup_distinct_value(&h0),
        Err(SinkError::Io(_))
    ));

    // Restore valid offset and corrupt bmp_len inside entry to u32::MAX -> must error without OOM!
    let tmp2 = TempDir::new().expect("tempdir2");
    let store2 = ScanStore::create(tmp2.path(), make_config(512), make_governor(4 * MIB))
        .expect("create store2");
    let scan_dir2 = store2.scan_dir().to_path_buf();
    {
        let mut w = store2.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///ok2.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(1, 0, 0, h0, 0)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit");
        w.flush().expect("flush");
    }
    store2.finalize().expect("finalize2");
    let seg_path2 = scan_dir2.join("distinct").join("p00.seg");
    let mut seg_bytes2 = fs::read(&seg_path2).expect("read p00.seg 2");
    // Entry 0 starts at byte 28; bmp_len is at 28 + 60..64.
    seg_bytes2[28 + 60..28 + 64].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&seg_path2, &seg_bytes2).expect("write corrupt bmp_len");
    assert!(matches!(
        store2.read_distinct_partition(0),
        Err(SinkError::Io(_))
    ));

    // Case B: corrupt .run file with det_len = u32::MAX -> finalize returns Err(SinkError::Io(_)) without OOM!
    let tmp3 = TempDir::new().expect("tempdir3");
    let store3 = ScanStore::create(tmp3.path(), make_config(512), make_governor(4 * MIB))
        .expect("create store3");
    let run_path = store3.scan_dir().join("runs").join("p00_e0_w0_0.run");
    let mut run_buf = Vec::new();
    run_buf.extend_from_slice(b"ADSRUN01");
    run_buf.extend_from_slice(&[0u8, 0, 0, 0]);
    run_buf.extend_from_slice(&1u64.to_le_bytes());
    run_buf.extend_from_slice(&[0u8; 60]); // fixed fields up to det_len
    run_buf.extend_from_slice(&u32::MAX.to_le_bytes()); // det_len
    run_buf.extend_from_slice(&0u32.to_le_bytes()); // prev_len
    run_buf.extend_from_slice(&0u32.to_le_bytes()); // trailer crc
    fs::write(&run_path, &run_buf).expect("write corrupt run");
    assert!(matches!(store3.finalize(), Err(SinkError::Io(_))));
    assert_ne!(store3.meta().status, ScanLifecycleState::Completed);
}

#[test]
fn concurrent_workers_small_findings_stream_pool_never_deadlock() {
    let tmp = TempDir::new().expect("tempdir");
    // FindingsStream pool = 4 KiB; each worker's batch is 2560 B (> 50% of pool)
    // while distinct_spill_threshold_bytes is 1 MiB.
    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(80 * 1024),
        },
        1024 * MIB,
        None,
        4,
    ));
    assert_eq!(
        gov.pool_stats(PoolKind::FindingsStream).capacity_bytes,
        4096
    );

    let store = Arc::new(
        ScanStore::create(
            tmp.path(),
            make_config(DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES),
            Arc::clone(&gov),
        )
        .expect("create store"),
    );

    let (tx, rx) = mpsc::channel();
    let store_ref = Arc::clone(&store);
    let handle = thread::spawn(move || {
        thread::scope(|s| {
            for tid in 0..4usize {
                let store_w = Arc::clone(&store_ref);
                s.spawn(move || {
                    let mut w = store_w.open_worker_writer(tid).expect("open worker");
                    for iter in 0..40u32 {
                        let obj_id = (tid as u64) * 100 + u64::from(iter) + 1;
                        let mut findings = Vec::with_capacity(16);
                        for k in 0..16u32 {
                            let tid_u32 = u32::try_from(tid).expect("tid fits u32");
                            let val_idx = iter * 16 + k + tid_u32 * 1000;
                            findings.push(make_finding_hmac(
                                obj_id,
                                0,
                                u64::from(k) * 16,
                                make_hmac(val_idx),
                                val_idx,
                            ));
                        }
                        let mut summary = ObjectScanSummary::new(
                            obj_id,
                            format!("file:///conc_{tid}_{iter}.txt"),
                            ObjectStatus::Affected,
                        );
                        summary.occurrence_count = 16;
                        w.emit_batch(
                            FindingBatch::new(findings, vec![summary], Vec::new())
                                .with_batch_bytes(2560),
                        )
                        .expect("concurrent emit_batch");
                    }
                    // Half of the workers flush, half drop without flush()
                    if tid % 2 == 0 {
                        w.flush().expect("flush even worker");
                    }
                });
            }
        });
        let _ = tx.send(());
    });

    if rx.recv_timeout(Duration::from_secs(3)).is_err() {
        store.close();
        let _ = handle.join();
        panic!("concurrent emit_batch deadlocked on FindingsStream distinct leases");
    }
    handle.join().expect("worker driver join");
    store.finalize().expect("finalize");
    assert_eq!(store.distinct_stats().unwrap().total_distinct_values, 2560);
    assert_eq!(store.distinct_stats().unwrap().total_occurrences, 2560);
}

#[test]
fn multi_pass_merge_exceeding_max_fan_in_preserves_counts_and_bitmaps() {
    let tmp = TempDir::new().expect("tempdir");
    // Spill threshold = 1 byte forces every emit_batch with findings to write a new .run file.
    let store = ScanStore::create(tmp.path(), make_config(1), make_governor(4 * MIB))
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    // All values land in partition 0 (`hmac[0] == 0`).
    let h_shared = make_hmac(0);
    let h_pair = make_hmac(64);
    let mut expected_unique = Vec::new();
    let mut expected_shared_objs = BTreeSet::new();
    let mut expected_pair_objs = BTreeSet::new();

    {
        let mut w = store.open_worker_writer(0).expect("open w0");
        for i in 0..80u32 {
            let obj_id = u64::from(i) + 1;
            let h_unique = make_hmac((i + 2) * 64);
            expected_unique.push((obj_id, h_unique));

            let mut findings = vec![
                make_finding_hmac(obj_id, 0, 0, h_shared, 0),
                make_finding_hmac(obj_id, 0, 16, h_unique, i + 2),
            ];
            expected_shared_objs.insert(obj_id);
            if i % 2 == 0 {
                findings.push(make_finding_hmac(obj_id, 0, 32, h_pair, 64));
                findings.push(make_finding_hmac(obj_id, 0, 48, h_pair, 64));
                expected_pair_objs.insert(obj_id);
            }

            let mut summary = ObjectScanSummary::new(
                obj_id,
                format!("file:///fan_{i}.txt"),
                ObjectStatus::Affected,
            );
            summary.occurrence_count = findings.len() as u64;
            w.emit_batch(FindingBatch::new(findings, vec![summary], Vec::new()))
                .expect("emit batch");
        }
        w.flush().expect("flush");
    }

    let p0_runs: Vec<String> = list_files(&scan_dir.join("runs"))
        .into_iter()
        .filter(|n| n.starts_with("p00_") && has_run_extension(n))
        .collect();
    assert!(
        p0_runs.len() > ads_store::distinct::MAX_MERGE_FAN_IN,
        "expected > MAX_MERGE_FAN_IN ({}) runs in partition 0, got {}",
        ads_store::distinct::MAX_MERGE_FAN_IN,
        p0_runs.len()
    );

    store.finalize().expect("finalize");
    assert_eq!(list_files(&scan_dir.join("runs")), Vec::<String>::new());

    let shared_vals = store
        .lookup_distinct_value(&h_shared)
        .expect("lookup shared");
    assert_eq!(shared_vals.len(), 1);
    assert_eq!(shared_vals[0].total_count, 80);
    assert_eq!(shared_vals[0].affected_object_count, 80);
    let mut expected_shared_bmp = RoaringBitmap::new();
    for obj_id in expected_shared_objs {
        expected_shared_bmp.insert(store.object_row_id(obj_id).expect("row_id"));
    }
    assert_eq!(shared_vals[0].object_row_ids, expected_shared_bmp);

    let pair_vals = store.lookup_distinct_value(&h_pair).expect("lookup pair");
    assert_eq!(pair_vals.len(), 1);
    assert_eq!(pair_vals[0].total_count, 80);
    assert_eq!(pair_vals[0].affected_object_count, 40);
    let mut expected_pair_bmp = RoaringBitmap::new();
    for obj_id in expected_pair_objs {
        expected_pair_bmp.insert(store.object_row_id(obj_id).expect("row_id"));
    }
    assert_eq!(pair_vals[0].object_row_ids, expected_pair_bmp);

    for (obj_id, h_unique) in expected_unique {
        let vals = store
            .lookup_distinct_value(&h_unique)
            .expect("lookup unique");
        assert_eq!(vals.len(), 1);
        assert_eq!(vals[0].total_count, 1);
        assert_eq!(vals[0].affected_object_count, 1);
        assert!(
            vals[0]
                .object_row_ids
                .contains(store.object_row_id(obj_id).unwrap())
        );
    }
}

#[test]
fn crash_inside_cleanup_runs_dir_preserves_all_epochs_on_resume_and_finalize() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(4 * 1024 * 1024),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_ep0_p0 = make_hmac(0); // partition 0
    let h_ep0_p1 = make_hmac(1); // partition 1
    let h_ep1_p2 = make_hmac(2); // partition 2

    // Epoch 0: two objects across partitions 0 and 1, then Paused { epoch: 0 }
    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///ep0_p0.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        let mut s2 = ObjectScanSummary::new(2, "file:///ep0_p1.txt", ObjectStatus::Affected);
        s2.occurrence_count = 2;
        w0.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(1, 0, 0, h_ep0_p0, 0),
                make_finding_hmac(2, 0, 0, h_ep0_p1, 1),
                make_finding_hmac(2, 0, 16, h_ep0_p1, 1),
            ],
            vec![s1, s2],
            Vec::new(),
        ))
        .expect("emit epoch 0");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause epoch 0");
    }
    drop(store);

    // Epoch 1: emit object 3 in partition 2, flush, snapshot pre-Completed WAL & meta + one e0 run
    let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 1");
    {
        let mut w1 = ep1.open_worker_writer(0).expect("open w1");
        let mut s3 = ObjectScanSummary::new(3, "file:///ep1_p2.txt", ObjectStatus::Affected);
        s3.occurrence_count = 1;
        w1.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(3, 0, 0, h_ep1_p2, 2)],
            vec![s3],
            Vec::new(),
        ))
        .expect("emit epoch 1");
        w1.flush().expect("flush epoch 1");
    }

    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let pre_completed_wal = fs::read(&wal_path).expect("read pre-completed wal");
    let meta_path = scan_dir.join("meta.json");
    let pre_completed_meta = fs::read(&meta_path).expect("read pre-completed meta");

    let e0_p1_run_name = list_files(&scan_dir.join("runs"))
        .into_iter()
        .find(|n| n.starts_with("p01_e0_"))
        .expect("expected p01_e0_*.run");
    let saved_e0_p1_run =
        fs::read(scan_dir.join("runs").join(&e0_p1_run_name)).expect("read p01_e0 run");

    ep1.finalize().expect("finalize epoch 1");
    drop(ep1);

    // Simulate crash right in the middle of cleanup_runs_dir:
    // - distinct/p{00..63}.seg + distinct/index.bin are already committed
    // - p00_e0_*.run and p02_e1_*.run were deleted, p01_e0_*.run still remains
    // - WAL has no StateTransition(Completed) yet, meta.json still Resumed { epoch: 1 }
    fs::write(&wal_path, &pre_completed_wal).expect("restore pre-completed wal");
    fs::write(&meta_path, &pre_completed_meta).expect("restore pre-completed meta");
    fs::write(
        scan_dir.join("runs").join(&e0_p1_run_name),
        &saved_e0_p1_run,
    )
    .expect("restore leftover p01_e0 run");

    let ep2 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 2");
    ep2.finalize().expect("finalize ep2");

    assert_eq!(list_files(&scan_dir.join("runs")), Vec::<String>::new());
    let stats = ep2.distinct_stats().expect("distinct stats");
    assert_eq!(stats.total_distinct_values, 3);
    assert_eq!(stats.total_occurrences, 4);

    assert_eq!(
        ep2.lookup_distinct_value(&h_ep0_p0).unwrap()[0].total_count,
        1
    );
    assert_eq!(
        ep2.lookup_distinct_value(&h_ep0_p1).unwrap()[0].total_count,
        2
    );
    assert_eq!(
        ep2.lookup_distinct_value(&h_ep1_p2).unwrap()[0].total_count,
        1
    );
}

#[test]
fn resume_and_finalize_after_completed_multi_epoch_preserves_all_epochs() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(4 * 1024 * 1024),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_ep0 = make_hmac(10);
    let h_ep1 = make_hmac(11);
    let h_ep2 = make_hmac(12);

    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///ep0.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(1, 0, 0, h_ep0, 10)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit ep0");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause ep0");
    }
    drop(store);

    let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 1");
    {
        let mut w1 = ep1.open_worker_writer(0).expect("open w1");
        let mut s2 = ObjectScanSummary::new(2, "file:///ep1.txt", ObjectStatus::Affected);
        s2.occurrence_count = 2;
        w1.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(2, 0, 0, h_ep1, 11),
                make_finding_hmac(2, 0, 16, h_ep1, 11),
            ],
            vec![s2],
            Vec::new(),
        ))
        .expect("emit ep1");
        ep1.record_state_transition(ScanLifecycleState::Paused { epoch: 1 })
            .expect("pause ep1");
    }
    drop(ep1);

    let ep2 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 2");
    {
        let mut w2 = ep2.open_worker_writer(0).expect("open w2");
        let mut s3 = ObjectScanSummary::new(3, "file:///ep2.txt", ObjectStatus::Affected);
        s3.occurrence_count = 3;
        w2.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(3, 0, 0, h_ep2, 12),
                make_finding_hmac(3, 0, 16, h_ep2, 12),
                make_finding_hmac(3, 0, 32, h_ep2, 12),
            ],
            vec![s3],
            Vec::new(),
        ))
        .expect("emit ep2");
        w2.flush().expect("flush ep2");
    }
    ep2.finalize().expect("finalize ep2");
    assert_eq!(ep2.distinct_stats().unwrap().total_distinct_values, 3);
    assert_eq!(ep2.distinct_stats().unwrap().total_occurrences, 6);
    assert_eq!(ep2.lookup_distinct_value(&h_ep0).unwrap()[0].total_count, 1);
    assert_eq!(ep2.lookup_distinct_value(&h_ep1).unwrap()[0].total_count, 2);
    assert_eq!(ep2.lookup_distinct_value(&h_ep2).unwrap()[0].total_count, 3);
    drop(ep2);

    // Completed is terminal: open_for_resume must fail with InvalidStateTransition without altering distinct/.
    let err = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB))
        .expect_err("open_for_resume after Completed must fail");
    assert_eq!(
        err,
        SinkError::InvalidStateTransition {
            from: ScanLifecycleState::Completed,
            to: ScanLifecycleState::Resumed { epoch: 3 },
        }
    );

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly after rejected resume");
    assert_eq!(ro.meta().status, ScanLifecycleState::Completed);
    assert_eq!(ro.meta().epoch, 2);
    assert_eq!(ro.distinct_stats().unwrap().total_distinct_values, 3);
    assert_eq!(ro.distinct_stats().unwrap().total_occurrences, 6);
    assert_eq!(ro.lookup_distinct_value(&h_ep0).unwrap()[0].total_count, 1);
    assert_eq!(ro.lookup_distinct_value(&h_ep1).unwrap()[0].total_count, 2);
    assert_eq!(ro.lookup_distinct_value(&h_ep2).unwrap()[0].total_count, 3);
}

#[test]
fn failed_scan_resume_recovers_runs_rolls_back_pending_giant_and_clears_finished_at_ns() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(4 * 1024 * 1024),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_committed = make_hmac(21);
    let h_pending_giant = make_hmac(22);
    let h_after_resume = make_hmac(23);

    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///ok.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(1, 0, 0, h_committed, 21),
                make_finding_hmac(99, 0, 0, h_pending_giant, 22),
            ],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit");
        w0.flush().expect("flush");
    }
    store
        .record_giant_file_checkpoint(&GiantFileCheckpoint {
            object_id: 99,
            source_uri: String::from("file:///giant_failed.bin"),
            source_fingerprint: None,
            watermark_byte: MIB,
            total_bytes: 4 * MIB,
            findings_count: 1,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        })
        .expect("giant cp");
    store
        .record_state_transition_at(ScanLifecycleState::Failed, 8_888_888_000)
        .expect("record Failed");
    drop(store);

    let failed_meta = ads_store::ScanMeta::read(&scan_dir).expect("read failed meta");
    assert_eq!(failed_meta.status, ScanLifecycleState::Failed);
    assert_eq!(failed_meta.finished_at_ns, Some(8_888_888_000));

    let resumed =
        ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume from Failed");
    assert_eq!(
        resumed.meta().status,
        ScanLifecycleState::Resumed { epoch: 1 }
    );
    assert_eq!(resumed.meta().finished_at_ns, None);
    assert!(resumed.export_resume_state().giant_checkpoints.is_empty());

    {
        let mut w1 = resumed.open_worker_writer(0).expect("open w1");
        let mut s2 = ObjectScanSummary::new(2, "file:///after.txt", ObjectStatus::Affected);
        s2.occurrence_count = 2;
        w1.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(2, 0, 0, h_after_resume, 23),
                make_finding_hmac(2, 0, 16, h_after_resume, 23),
            ],
            vec![s2],
            Vec::new(),
        ))
        .expect("emit after resume");
        w1.flush().expect("flush after resume");
    }
    resumed.finalize().expect("finalize");

    let stats = resumed.distinct_stats().expect("distinct stats");
    assert_eq!(stats.total_distinct_values, 2);
    assert_eq!(stats.total_occurrences, 3);
    assert_eq!(
        resumed.lookup_distinct_value(&h_committed).unwrap()[0].total_count,
        1
    );
    assert_eq!(
        resumed.lookup_distinct_value(&h_pending_giant).unwrap(),
        Vec::new()
    );
    assert_eq!(
        resumed.lookup_distinct_value(&h_after_resume).unwrap()[0].total_count,
        2
    );
}

#[test]
fn failed_after_pause_with_post_pause_commit_rebuilds_epoch_runs_on_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(4 * 1024 * 1024),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_pre_pause = make_hmac(31);
    let h_post_pause = make_hmac(32);

    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///pre_pause.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(1, 0, 0, h_pre_pause, 31)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit pre_pause");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause");

        let mut s2 = ObjectScanSummary::new(2, "file:///post_pause.txt", ObjectStatus::Affected);
        s2.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(2, 0, 0, h_post_pause, 32)],
            vec![s2],
            Vec::new(),
        ))
        .expect("emit post_pause");
        w0.flush().expect("flush post_pause");
    }
    store
        .record_state_transition_at(ScanLifecycleState::Failed, 5_555_555_000)
        .expect("record Failed");
    drop(store);

    let resumed =
        ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume from Failed");
    resumed.finalize().expect("finalize");

    let stats = resumed.distinct_stats().expect("distinct stats");
    assert_eq!(stats.total_distinct_values, 2);
    assert_eq!(stats.total_occurrences, 2);
    assert_eq!(
        resumed.lookup_distinct_value(&h_pre_pause).unwrap()[0].total_count,
        1
    );
    assert_eq!(
        resumed.lookup_distinct_value(&h_post_pause).unwrap()[0].total_count,
        1
    );
}

#[test]
fn crash_in_cleanup_with_damaged_segment_and_interrupted_resume_preserves_epoch0() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(4 * 1024 * 1024),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let h_ep0 = make_hmac(64); // partition 0
    let h_ep1 = make_hmac(1); // partition 1

    {
        let mut w0 = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///ep0.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![make_finding_hmac(1, 0, 0, h_ep0, 64)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit ep0");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause ep0");
    }
    drop(store);

    let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 1");
    {
        let mut w1 = ep1.open_worker_writer(0).expect("open w1");
        let mut s2 = ObjectScanSummary::new(2, "file:///ep1.txt", ObjectStatus::Affected);
        s2.occurrence_count = 2;
        w1.emit_batch(FindingBatch::new(
            vec![
                make_finding_hmac(2, 0, 0, h_ep1, 1),
                make_finding_hmac(2, 0, 16, h_ep1, 1),
            ],
            vec![s2],
            Vec::new(),
        ))
        .expect("emit ep1");
        ep1.record_state_transition(ScanLifecycleState::Paused { epoch: 1 })
            .expect("pause ep1");
    }

    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let pre_completed_wal = fs::read(&wal_path).expect("read pre-completed wal");
    let meta_path = scan_dir.join("meta.json");
    let pre_completed_meta = fs::read(&meta_path).expect("read pre-completed meta");

    ep1.finalize().expect("finalize ep1");
    drop(ep1);

    // Simulate crash in cleanup_runs_dir before Completed + damaged distinct/p00.seg
    fs::write(&wal_path, &pre_completed_wal).expect("restore pre-completed wal");
    fs::write(&meta_path, &pre_completed_meta).expect("restore pre-completed meta");
    fs::write(scan_dir.join("distinct").join("p00.seg"), b"CORRUPT").expect("corrupt p00.seg");

    // Simulate transient I/O interruption during first open_for_resume (occ_e1_w0 temporarily unavailable)
    let occ_e1 = scan_dir.join("occ").join("occ_e1_w0.seg");
    let occ_e1_bak = scan_dir.join("occ").join("occ_e1_w0.seg.bak");
    fs::rename(&occ_e1, &occ_e1_bak).expect("hide occ_e1");
    let _ = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB));
    fs::rename(&occ_e1_bak, &occ_e1).expect("restore occ_e1");

    // Second open_for_resume + finalize must still rebuild BOTH epoch 0 and epoch 1 without loss.
    let ep_retry =
        ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("retry resume");
    ep_retry.finalize().expect("finalize retry");

    let stats = ep_retry.distinct_stats().expect("distinct stats");
    assert_eq!(stats.total_distinct_values, 2);
    assert_eq!(stats.total_occurrences, 3);
    assert_eq!(
        ep_retry.lookup_distinct_value(&h_ep0).unwrap()[0].total_count,
        1
    );
    assert_eq!(
        ep_retry.lookup_distinct_value(&h_ep1).unwrap()[0].total_count,
        2
    );
}

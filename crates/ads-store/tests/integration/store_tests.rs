use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use std::thread;

use ads_mem::{MemoryGovernor, MemoryProfile, PoolKind};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, GiantFileCheckpoint, ObjectScanSummary, ObjectStatus,
    ResultSink, ScanLifecycleState, SinkError, SkipReason,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, OCC_TARGET_FRAME_BYTES,
    OccFrameRef, SCAN_META_SCHEMA_VERSION, ScanMeta, ScanStore, ScanStoreConfig, WalRecord,
    generate_scan_ulid,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, Normalizer,
    ObjectFlags, ReadPlan, Severity, SourceFingerprint, compute_key_id,
};
use tempfile::TempDir;

const KIB: u64 = 1024;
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

fn make_config(plan_fingerprint: [u8; 32], started_at_ns: u64) -> ScanStoreConfig {
    let key_id = compute_key_id(&[0x42; 32]);
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns,
        key_id,
        plan_fingerprint,
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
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
        trigger: ads_sink::ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    }
}

fn make_finding(object_id: u64, detector_id: u16, offset: u64, tag: u8) -> FindingRecord {
    FindingRecord {
        object_id,
        detector_id: DetectorId(detector_id),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256([tag; 32]),
        masked_preview: MaskedPreview::new(format!("****{tag:02x}")),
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

fn make_fp(size_bytes: u64, mtime_ns: i64, inode: &str) -> SourceFingerprint {
    SourceFingerprint {
        size_bytes,
        mtime_ns: Some(mtime_ns),
        etag_or_inode: Some(String::from(inode)),
        content_sha256: None,
    }
}

#[test]
fn ulid_generation_and_directory_layout() {
    let ulid_a = generate_scan_ulid();
    let ulid_b = generate_scan_ulid();
    assert_eq!(ulid_a.len(), 26);
    assert_eq!(ulid_b.len(), 26);
    assert_ne!(ulid_a, ulid_b);

    let crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    assert!(ulid_a.chars().all(|c| crockford.contains(c)));
    assert!(ulid_b.chars().all(|c| crockford.contains(c)));

    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(4 * MIB);
    let plan_fp = [0xAA; 32];
    let store = ScanStore::create(tmp.path(), make_config(plan_fp, 1_700_000_000_000), gov)
        .expect("create store");

    let scan_dir = store.scan_dir();
    assert!(scan_dir.starts_with(tmp.path().join("scans")));
    assert!(scan_dir.join("meta.json").is_file());
    assert!(scan_dir.join("ledger").join("wal.seg").is_file());
    assert!(scan_dir.join("occ").is_dir());
    assert!(scan_dir.join("runs").is_dir());
    assert!(scan_dir.join("distinct").is_dir());
    assert!(scan_dir.join("index").is_dir());

    let meta = ScanMeta::read(scan_dir).expect("read meta");
    assert_eq!(meta.schema_version, SCAN_META_SCHEMA_VERSION);
    assert_eq!(meta.epoch, 0);
    assert_eq!(meta.status, ScanLifecycleState::Running);
    assert_eq!(meta.plan_fingerprint, plan_fp);
    assert_eq!(meta.started_at_ns, 1_700_000_000_000);
    assert_eq!(meta.detector_manifest.len(), 2);
}

fn write_epoch0_four_workers(store: &Arc<ScanStore>, giant_id: u64, giant_uri: &str) {
    thread::scope(|s| {
        for tid in 0..4usize {
            let store_ref = Arc::clone(store);
            s.spawn(move || {
                let mut writer = store_ref
                    .open_worker_writer(tid)
                    .expect("open worker writer");
                let tid_u8 = u8::try_from(tid).expect("tid fits u8");
                let obj_id = (tid as u64) + 1;
                let f1 = make_finding(obj_id, 0, 100 + tid as u64, tid_u8 + 1);
                let mut summary = ObjectScanSummary::new(
                    obj_id,
                    format!("file:///small_{tid}.txt"),
                    ObjectStatus::Affected,
                );
                summary.total_bytes = 512;
                summary.scanned_bytes = 512;
                summary.detector_ids = vec![DetectorId(0)];
                summary.occurrence_count = 1;
                summary.distinct_value_count = 1;
                summary.source_fingerprint =
                    Some(make_fp(512, 1_749_000_000_000, &format!("dev1:{obj_id}")));
                writer
                    .emit_batch(FindingBatch::new(vec![f1], vec![summary], Vec::new()))
                    .expect("emit normal object");

                let mut gf = make_finding(giant_id, 1, (tid as u64) * 1024, 0x10 + tid_u8);
                gf.locator = Locator::file_byte_range(
                    giant_uri,
                    (tid as u64) * 1024,
                    (tid as u64) * 1024 + 16,
                );
                writer
                    .emit_batch(FindingBatch::new(vec![gf], Vec::new(), Vec::new()))
                    .expect("emit giant stripe epoch 0");
                writer.flush().expect("flush worker epoch 0");
            });
        }
    });
}

fn write_epoch1_two_workers(
    resumed: &Arc<ScanStore>,
    giant_id: u64,
    giant_uri: &str,
    giant_fp: &SourceFingerprint,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let remaining = AtomicUsize::new(2);
    thread::scope(|s| {
        for tid in 0..2usize {
            let store_ref = Arc::clone(resumed);
            let remaining_ref = &remaining;
            s.spawn(move || {
                let mut writer = store_ref
                    .open_worker_writer(tid)
                    .expect("open worker writer epoch 1");
                let tid_u8 = u8::try_from(tid).expect("tid fits u8");
                let offset = 8 * MIB + (tid as u64) * 1024;
                let mut gf = make_finding(giant_id, 0, offset, 0x20 + tid_u8);
                gf.locator = Locator::file_byte_range(giant_uri, offset, offset + 16);

                writer
                    .emit_batch(FindingBatch::new(vec![gf], Vec::new(), Vec::new()))
                    .expect("emit giant stripe epoch 1");
                writer.flush().expect("flush worker epoch 1");

                // Barrier matching `ads-flow`: only the last finishing stripe emits terminal ObjectScanSummary.
                if remaining_ref.fetch_sub(1, Ordering::AcqRel) == 1 {
                    let mut summary =
                        ObjectScanSummary::new(giant_id, giant_uri, ObjectStatus::Affected);
                    summary.total_bytes = 16 * MIB;
                    summary.scanned_bytes = 16 * MIB;
                    summary.detector_ids = vec![DetectorId(0), DetectorId(1)];
                    summary.occurrence_count = 6;
                    summary.distinct_value_count = 6;
                    summary.source_fingerprint = Some(giant_fp.clone());
                    writer
                        .emit_batch(FindingBatch::new(Vec::new(), vec![summary], Vec::new()))
                        .expect("emit terminal summary");
                    writer.flush().expect("flush terminal summary");
                }
            });
        }
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn multithreaded_resume_giant_file_remediation_and_corrupt_wal_tail() {
    let tmp = TempDir::new().expect("tempdir");
    let plan_fp = [0x77; 32];
    let started_at_ns = 1_750_000_000_123_456_789;
    let store = Arc::new(
        ScanStore::create(
            tmp.path(),
            make_config(plan_fp, started_at_ns),
            make_governor(8 * MIB),
        )
        .expect("create epoch 0 store"),
    );
    let scan_dir = store.scan_dir().to_path_buf();

    let giant_id = 9001u64;
    let giant_uri = String::from("file:///giant.bin");
    let giant_fp = make_fp(16 * MIB, 1_749_000_000_000, "dev1:9001");

    write_epoch0_four_workers(&store, giant_id, &giant_uri);
    for tid in 0..4 {
        assert!(
            scan_dir
                .join("occ")
                .join(format!("occ_e0_w{tid}.seg"))
                .is_file()
        );
    }

    let cp0 = GiantFileCheckpoint {
        object_id: giant_id,
        source_uri: giant_uri.clone(),
        source_fingerprint: Some(giant_fp.clone()),
        watermark_byte: 8 * MIB,
        total_bytes: 16 * MIB,
        findings_count: 4,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&cp0)
        .expect("record giant cp");
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("record Paused");
    drop(store);

    // Append 17 corrupt bytes to ledger/wal.seg and delete index/ before resuming Paused scan.
    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let paused_valid_len = fs::metadata(&wal_path).expect("wal metadata").len();
    {
        let mut wal_file = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        wal_file
            .write_all(&[
                0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
            ])
            .expect("append 17 corrupt bytes");
        wal_file.sync_all().expect("sync corrupt tail");
    }
    fs::remove_dir_all(scan_dir.join("index")).expect("remove index dir");

    // Epoch 1: resume with different cpu_threads (2 workers); open_for_resume truncates tail and rebuilds index.
    let resumed = Arc::new(
        ScanStore::open_for_resume(&scan_dir, make_governor(8 * MIB))
            .expect("open_for_resume epoch 1 truncates tail"),
    );
    assert_eq!(resumed.wal_truncated_bytes(), 17);
    assert!(!resumed.loaded_index_from_disk());
    assert!(fs::metadata(&wal_path).expect("wal len").len() > paused_valid_len);
    assert_eq!(resumed.epoch(), 1);
    assert_eq!(resumed.meta().plan_fingerprint, plan_fp);
    assert_eq!(resumed.meta().started_at_ns, started_at_ns);
    let resume_state = resumed.export_resume_state();
    assert_eq!(resume_state.epoch, 1);
    assert_eq!(resume_state.plan_fingerprint, plan_fp);
    assert_eq!(resume_state.completed_uris.len(), 4);
    assert_eq!(resume_state.giant_checkpoints.get(&giant_uri), Some(&cp0));
    assert!(resume_state.next_object_id > giant_id);

    write_epoch1_two_workers(&resumed, giant_id, &giant_uri, &giant_fp);
    for tid in 0..4 {
        assert!(
            scan_dir
                .join("occ")
                .join(format!("occ_e0_w{tid}.seg"))
                .is_file()
        );
    }
    for tid in 0..2 {
        assert!(
            scan_dir
                .join("occ")
                .join(format!("occ_e1_w{tid}.seg"))
                .is_file()
        );
    }

    let giant_refs = resumed.object_occ_refs(giant_id);
    let epochs_present: BTreeSet<u32> = giant_refs.iter().map(|r| r.epoch).collect();
    assert_eq!(epochs_present, BTreeSet::from([0, 1]));

    let all_giant_findings = resumed
        .read_object_findings(giant_id)
        .expect("read giant findings across epochs");
    assert_eq!(all_giant_findings.len(), 6);
    let tags: BTreeSet<u8> = all_giant_findings
        .iter()
        .map(|f| f.value_hmac.0[0])
        .collect();
    assert_eq!(tags, BTreeSet::from([0x10, 0x11, 0x12, 0x13, 0x20, 0x21]));

    let new_fp = make_fp(16 * MIB, 1_750_000_005_000, "dev1:9001");
    resumed
        .record_remediation_event(giant_id, &giant_uri, new_fp.clone(), 6, 1_750_000_005_999)
        .expect("record remediation event");
    resumed
        .record_state_transition(ScanLifecycleState::Completed)
        .expect("record Completed");
    drop(resumed);

    // Append 17 corrupt bytes to ledger/wal.seg and delete index/
    let valid_len_before = fs::metadata(&wal_path).expect("wal metadata").len();
    let mut wal_file = OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .expect("open wal");
    wal_file
        .write_all(&[
            0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
        ])
        .expect("append 17 corrupt bytes");
    wal_file.sync_all().expect("sync corrupt tail");
    drop(wal_file);
    fs::remove_dir_all(scan_dir.join("index")).expect("remove index dir");

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.wal_truncated_bytes(), 17);
    assert_eq!(
        fs::metadata(&wal_path).expect("wal len").len(),
        valid_len_before + 17
    );
    assert_eq!(ro.meta().plan_fingerprint, plan_fp);
    assert_eq!(ro.meta().started_at_ns, started_at_ns);

    let rems = ro.remediation_events();
    assert_eq!(rems.len(), 1);
    assert_eq!(rems[0].object_id, giant_id);
    assert_eq!(rems[0].source_uri, giant_uri);
    assert_eq!(rems[0].new_fingerprint, new_fp);
    assert_eq!(rems[0].replaced_count, 6);

    let wal_recs = ro.wal_records().expect("wal records");
    let has_giant_ckpt = wal_recs.iter().any(|r| match r {
        WalRecord::ObjectCheckpoint { summary, occ_refs } if summary.object_id == giant_id => {
            occ_refs
                .iter()
                .map(|rf| rf.epoch)
                .collect::<BTreeSet<u32>>()
                == BTreeSet::from([0, 1])
        }
        _ => false,
    });
    assert!(
        has_giant_ckpt,
        "ObjectCheckpoint must preserve occ_refs from epochs 0 and 1"
    );
    assert_eq!(ro.read_object_findings(giant_id).expect("read").len(), 6);
    drop(ro);

    let err = ScanStore::open_for_resume(&scan_dir, make_governor(8 * MIB))
        .expect_err("open_for_resume after Completed must fail");
    assert_eq!(
        err,
        SinkError::InvalidStateTransition {
            from: ScanLifecycleState::Completed,
            to: ScanLifecycleState::Resumed { epoch: 2 },
        }
    );
    assert_eq!(
        fs::metadata(&wal_path).expect("wal len unchanged").len(),
        valid_len_before + 17,
        "rejected open_for_resume must not truncate WAL"
    );
    let meta_after = ScanMeta::read(&scan_dir).expect("read meta");
    assert_eq!(meta_after.status, ScanLifecycleState::Completed);
    assert_eq!(meta_after.epoch, 1);
}

#[test]
fn crash_recovery_ignores_unpaused_giant_file_checkpoint_and_keeps_committed_objects() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config([0x11; 32], 1_700_000_000),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut writer = store.open_worker_writer(0).expect("open worker 0");
    let mut s1 = ObjectScanSummary::new(1, "file:///done_affected.txt", ObjectStatus::Affected);
    s1.occurrence_count = 1;
    let s2 = ObjectScanSummary::new(2, "file:///done_clean.txt", ObjectStatus::Clean);
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 0, 0x01), make_finding(99, 0, 0, 0x09)],
            vec![s1, s2],
            Vec::new(),
        ))
        .expect("emit committed + giant findings");
    writer.flush().expect("flush");

    let crashed_cp = GiantFileCheckpoint {
        object_id: 99,
        source_uri: String::from("file:///crashed_giant.bin"),
        source_fingerprint: Some(make_fp(10 * MIB, 1_700_000_000, "dev:99")),
        watermark_byte: 4 * MIB,
        total_bytes: 10 * MIB,
        findings_count: 1,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&crashed_cp)
        .expect("record giant cp");
    drop(writer);
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume");
    let rs = resumed.export_resume_state();
    assert!(rs.giant_checkpoints.is_empty());
    assert_eq!(
        rs.completed_uris.get("file:///done_affected.txt"),
        Some(&ObjectStatus::Affected)
    );
    assert_eq!(
        rs.completed_uris.get("file:///done_clean.txt"),
        Some(&ObjectStatus::Clean)
    );
}

#[test]
fn multi_epoch_crash_rolls_back_to_prior_cleanly_paused_giant_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config([0x12; 32], 1_700_000_000),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w0 = store.open_worker_writer(0).expect("open w0");
    w0.emit_batch(FindingBatch::new(
        vec![make_finding(200, 0, 10, 0x33)],
        Vec::new(),
        Vec::new(),
    ))
    .expect("emit");
    w0.flush().expect("flush");
    let clean_cp = GiantFileCheckpoint {
        object_id: 200,
        source_uri: String::from("file:///giant_two_epoch.bin"),
        source_fingerprint: None,
        watermark_byte: 2 * MIB,
        total_bytes: 10 * MIB,
        findings_count: 1,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&clean_cp)
        .expect("record clean cp");
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause cleanly");
    drop(w0);
    drop(store);

    let epoch1 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume 1");
    let mut w1 = epoch1.open_worker_writer(0).expect("open w0");
    w1.emit_batch(FindingBatch::new(
        vec![make_finding(200, 0, 3 * MIB, 0x44)],
        Vec::new(),
        Vec::new(),
    ))
    .expect("emit");
    w1.flush().expect("flush");
    let crashed_cp2 = GiantFileCheckpoint {
        object_id: 200,
        source_uri: String::from("file:///giant_two_epoch.bin"),
        source_fingerprint: None,
        watermark_byte: 6 * MIB,
        total_bytes: 10 * MIB,
        findings_count: 2,
        epoch: epoch1.epoch(),
        ..GiantFileCheckpoint::default()
    };
    epoch1
        .record_giant_file_checkpoint(&crashed_cp2)
        .expect("record cp before crash");
    drop(w1);
    drop(epoch1);

    let recovered = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("recover");
    let rs = recovered.export_resume_state();
    assert_eq!(
        rs.giant_checkpoints.get("file:///giant_two_epoch.bin"),
        Some(&clean_cp)
    );
    let findings = recovered
        .read_object_findings(200)
        .expect("read rolled-back");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].value_hmac.0[0], 0x33);
}

#[test]
fn discard_staged_object_drops_tier1_refs_before_and_after_flush() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(4 * MIB);
    let store = ScanStore::create(tmp.path(), make_config([0x22; 32], 1_700_000_000), gov)
        .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("open worker 0");

    // Case A: flush() before discard_staged_object
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(50, 0, 10, 0xA1)],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit tier 1");
    writer.flush().expect("flush tier 1");
    store.discard_staged_object(50).expect("discard object 50");

    let mut summary50 =
        ObjectScanSummary::new(50, "file:///escalated_50.pdf", ObjectStatus::Affected);
    summary50.occurrence_count = 1;
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(50, 1, 200, 0xB2)],
            vec![summary50],
            Vec::new(),
        ))
        .expect("emit tier 2");
    writer.flush().expect("flush tier 2");

    let findings50 = store.read_object_findings(50).expect("read object 50");
    assert_eq!(findings50.len(), 1);
    assert_eq!(findings50[0].value_hmac.0[0], 0xB2);

    // Case B: discard_staged_object BEFORE flush()
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(51, 0, 10, 0xC1)],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit tier 1 un-flushed");
    store.discard_staged_object(51).expect("discard object 51");

    let mut summary51 =
        ObjectScanSummary::new(51, "file:///escalated_51.pdf", ObjectStatus::Affected);
    summary51.occurrence_count = 1;
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(51, 1, 300, 0xD2)],
            vec![summary51],
            Vec::new(),
        ))
        .expect("emit tier 2");
    writer.flush().expect("flush tier 2");

    let findings51 = store.read_object_findings(51).expect("read object 51");
    assert_eq!(findings51.len(), 1);
    assert_eq!(findings51[0].value_hmac.0[0], 0xD2);
}

#[test]
fn export_resume_state_and_incremental_baseline_contracts() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(4 * MIB);
    let plan_fp = [0x99; 32];
    let started_ns = 1_755_000_000_000;
    let store =
        ScanStore::create(tmp.path(), make_config(plan_fp, started_ns), gov).expect("create store");
    let mut writer = store.open_worker_writer(0).expect("open worker 0");

    let fp_fast = make_fp(2048, 1_754_000_000_000, "dev1:10");
    let mut s_fast = ObjectScanSummary::new(10, "file:///fast.txt", ObjectStatus::Clean);
    s_fast.object_flags = ObjectFlags::FAST_SCANNED;
    s_fast.source_fingerprint = Some(fp_fast.clone());

    let fp_err = make_fp(4096, 1_754_000_000_000, "dev1:11");
    let mut s_err = ObjectScanSummary::new(11, "file:///stalled.bin", ObjectStatus::Errored);
    s_err.error_kind = Some(ErrorKind::StallTimeout);
    s_err.source_fingerprint = Some(fp_err.clone());

    let fp_skip = make_fp(1024, 1_754_000_000_000, "dev1:12");
    let mut s_skip = ObjectScanSummary::new(12, "file:///locked.pdf", ObjectStatus::Skipped);
    s_skip.skip_reason = Some(SkipReason::Encrypted);
    s_skip.source_fingerprint = Some(fp_skip.clone());

    writer
        .emit_batch(FindingBatch::new(
            Vec::new(),
            vec![s_fast, s_err, s_skip],
            Vec::new(),
        ))
        .expect("emit summaries");
    writer.flush().expect("flush");

    let cp = GiantFileCheckpoint {
        object_id: 25,
        source_uri: String::from("file:///giant_active.dat"),
        source_fingerprint: None,
        watermark_byte: MIB,
        total_bytes: 10 * MIB,
        findings_count: 0,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&cp)
        .expect("record giant cp");

    let resume = store.export_resume_state();
    assert_eq!(resume.epoch, 0);
    assert_eq!(resume.plan_fingerprint, plan_fp);
    assert_eq!(resume.next_object_id, 26);
    assert_eq!(
        resume.completed_uris.get("file:///fast.txt"),
        Some(&ObjectStatus::Clean)
    );
    assert_eq!(
        resume.completed_uris.get("file:///stalled.bin"),
        Some(&ObjectStatus::Errored)
    );
    assert_eq!(
        resume.completed_uris.get("file:///locked.pdf"),
        Some(&ObjectStatus::Skipped)
    );
    assert_eq!(
        resume.giant_checkpoints.get("file:///giant_active.dat"),
        Some(&cp)
    );

    let baseline = store.export_incremental_baseline();
    assert_eq!(baseline.plan_fingerprint, plan_fp);
    assert_eq!(baseline.baseline_started_at_ns, started_ns);
    assert_eq!(baseline.entries.len(), 3);

    let e_fast = baseline
        .entries
        .get("file:///fast.txt")
        .expect("fast entry");
    assert_eq!(e_fast.source_fingerprint, fp_fast);
    assert!(e_fast.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert_eq!(e_fast.status, ObjectStatus::Clean);

    let e_err = baseline
        .entries
        .get("file:///stalled.bin")
        .expect("err entry");
    assert_eq!(e_err.source_fingerprint, fp_err);
    assert_eq!(e_err.status, ObjectStatus::Errored);

    let e_skip = baseline
        .entries
        .get("file:///locked.pdf")
        .expect("skip entry");
    assert_eq!(e_skip.source_fingerprint, fp_skip);
    assert_eq!(e_skip.status, ObjectStatus::Skipped);
}

#[test]
fn zstd_64kib_frame_buffering_and_multi_frame_filtering() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(8 * MIB);
    let store = ScanStore::create(tmp.path(), make_config([0x33; 32], 1_700_000_000), gov)
        .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("open worker 0");

    // Emit enough findings for interleaved object_ids to exceed OCC_TARGET_FRAME_BYTES (64 KiB)
    let mut findings = Vec::new();
    for i in 0..800u64 {
        let obj_id = if i % 2 == 0 { 100 } else { 200 };
        let mut f = make_finding(obj_id, 0, i * 32, (i & 0xFF) as u8);
        f.locator.segments.push(LocatorSegment::JsonPath {
            path: format!("$.records[{i}].customer.taxpayer_identification_number"),
        });
        findings.push(f);
    }
    const {
        assert!(OCC_TARGET_FRAME_BYTES == 64 * 1024);
    }

    let mut s100 = ObjectScanSummary::new(100, "file:///obj_100.json", ObjectStatus::Affected);
    s100.occurrence_count = 400;
    let mut s200 = ObjectScanSummary::new(200, "file:///obj_200.json", ObjectStatus::Affected);
    s200.occurrence_count = 400;

    writer
        .emit_batch(FindingBatch::new(findings, vec![s100, s200], Vec::new()))
        .expect("emit large batch");
    writer.flush().expect("flush");

    let refs_100: Vec<OccFrameRef> = store.object_occ_refs(100);
    assert!(
        refs_100.len() >= 2,
        "expected >= 2 64KiB zstd frames, got {}",
        refs_100.len()
    );

    let f100 = store.read_object_findings(100).expect("read obj 100");
    let f200 = store.read_object_findings(200).expect("read obj 200");
    assert_eq!(f100.len(), 400);
    assert_eq!(f200.len(), 400);
    assert!(f100.iter().all(|f| f.object_id == 100));
    assert!(f200.iter().all(|f| f.object_id == 200));
}

#[test]
fn backpressure_and_close_semantics() {
    let tmp = TempDir::new().expect("tempdir");
    // Tiny FindingsStream pool capacity (2 KiB)
    let gov = make_governor(2 * KIB);
    let store = ScanStore::create(
        tmp.path(),
        make_config([0x55; 32], 1_700_000_000),
        Arc::clone(&gov),
    )
    .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("open worker 0");

    // Batch exceeding pool capacity returns BatchExceedsPoolCapacity
    let oversized = FindingBatch::new(Vec::new(), Vec::new(), Vec::new()).with_batch_bytes(4 * KIB);
    assert!(matches!(
        writer.try_emit_batch(oversized),
        Err(SinkError::BatchExceedsPoolCapacity { .. })
    ));

    // Hold entire pool externally so try_emit_batch hits BackpressureFull
    let held_lease = gov
        .try_acquire_lease(PoolKind::FindingsStream, 2 * KIB)
        .expect("acquire full pool");
    let small = FindingBatch::new(vec![make_finding(1, 0, 0, 1)], Vec::new(), Vec::new())
        .with_batch_bytes(512);
    assert!(matches!(
        writer.try_emit_batch(small.clone()),
        Err(SinkError::BackpressureFull { .. })
    ));
    drop(held_lease);

    // Now try_emit_batch succeeds
    writer
        .try_emit_batch(small)
        .expect("succeeds after release");

    // Close wakes/rejects subsequent operations with SinkError::Closed
    store.close();
    assert!(matches!(
        store.open_worker_writer(1),
        Err(SinkError::Closed)
    ));
    assert!(matches!(writer.flush(), Err(SinkError::Closed)));
    assert!(matches!(store.finalize(), Err(SinkError::Closed)));
}

#[test]
fn corrupt_wal_crc32c_payload_truncates_and_reopen_is_clean() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config([0x66; 32], 1_700_000_000),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut writer = store.open_worker_writer(0).expect("open w0");
    let mut s1 = ObjectScanSummary::new(1, "file:///valid.txt", ObjectStatus::Affected);
    s1.occurrence_count = 1;
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 0, 0x0A)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit");
    writer.flush().expect("flush");
    drop(writer);
    drop(store);

    // Append a well-sized WAL frame (payload_len <= remaining) with corrupted payload byte -> CRC32C mismatch
    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let valid_len_before = fs::metadata(&wal_path).expect("wal metadata").len();
    let payload = b"corrupted-cbor-payload-with-valid-length";
    let wrong_crc = crc32c::crc32c(payload) ^ 0x0000_0001;
    let payload_len = u32::try_from(payload.len()).expect("len fits u32");
    {
        let mut wal_file = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        wal_file
            .write_all(&payload_len.to_le_bytes())
            .expect("write len");
        wal_file
            .write_all(&wrong_crc.to_le_bytes())
            .expect("write bad crc");
        wal_file.write_all(payload).expect("write payload");
        wal_file.sync_all().expect("sync");
    }
    let expected_corrupt_bytes = 8 + payload.len() as u64;

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.wal_truncated_bytes(), expected_corrupt_bytes);
    assert_eq!(ro.read_object_findings(1).expect("read obj 1").len(), 1);
    drop(ro);

    let repaired = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume");
    assert_eq!(repaired.wal_truncated_bytes(), expected_corrupt_bytes);
    assert_eq!(
        repaired.read_object_findings(1).expect("read obj 1").len(),
        1
    );
    drop(repaired);

    let ro_after = ScanStore::open_readonly(&scan_dir).expect("open_readonly after truncation");
    assert_eq!(ro_after.wal_truncated_bytes(), 0);
    // Note: open_for_resume appended StateTransition(Resumed), so valid_len_before < final len < valid_len_before + corrupt
    let len_after_resume = fs::metadata(&wal_path).expect("wal len after resume").len();
    assert!(len_after_resume > valid_len_before);
    assert!(len_after_resume < valid_len_before + expected_corrupt_bytes + 64);
}

#[test]
fn scan_ulid_validation_and_collision_rejection() {
    let tmp = TempDir::new().expect("tempdir");

    for invalid in ["", "../escape", "/abs/path", "nested/dir", "bad.ulid!"] {
        let mut cfg = make_config([0x44; 32], 1_700_000_000);
        cfg.scan_ulid = Some(String::from(invalid));
        let err = ScanStore::create(tmp.path(), cfg, make_governor(4 * MIB))
            .expect_err("invalid scan_ulid must fail");
        assert!(matches!(err, SinkError::Io(_)));
    }

    let mut cfg1 = make_config([0x44; 32], 1_700_000_000);
    cfg1.scan_ulid = Some(String::from("01JEXAMPLETESTOK0000000001"));
    let first = ScanStore::create(tmp.path(), cfg1, make_governor(4 * MIB)).expect("first create");
    drop(first);

    let mut cfg2 = make_config([0x55; 32], 1_700_000_001);
    cfg2.scan_ulid = Some(String::from("01JEXAMPLETESTOK0000000001"));
    let err = ScanStore::create(tmp.path(), cfg2, make_governor(4 * MIB))
        .expect_err("duplicate scan_ulid must fail instead of overwriting");
    assert!(matches!(err, SinkError::Io(_)));
}

#[test]
fn mismatched_paused_epoch_does_not_commit_giant_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config([0x88; 32], 1_700_000_000),
        make_governor(4 * MIB),
    )
    .expect("create");
    let scan_dir = store.scan_dir().to_path_buf();

    let cp = GiantFileCheckpoint {
        object_id: 77,
        source_uri: String::from("file:///giant_mismatch.bin"),
        source_fingerprint: None,
        watermark_byte: MIB,
        total_bytes: 8 * MIB,
        findings_count: 0,
        epoch: 0,
        ..GiantFileCheckpoint::default()
    };
    store
        .record_giant_file_checkpoint(&cp)
        .expect("record giant cp");
    // Wrong epoch in Paused state transition must not promote epoch 0's pending checkpoint
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 99 })
        .expect("record mismatched paused");
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume");
    assert!(resumed.export_resume_state().giant_checkpoints.is_empty());
}

#[test]
fn occ_reader_rejects_oversized_or_out_of_bounds_frame_ref_before_allocation() {
    use ads_store::{OccFrameRef, OccSegmentReader, OccSegmentWriter, occ};

    let tmp = TempDir::new().expect("tempdir");
    let occ_dir = tmp.path().join("occ");
    fs::create_dir_all(&occ_dir).expect("mkdir occ");

    let dict = zstd::dict::EncoderDictionary::copy(b"object_id", 3);
    let mut writer = OccSegmentWriter::new(&occ_dir, 0, 0, &dict).expect("occ writer");
    let (valid_ref, _) = writer
        .write_frame(&[make_finding(1, 0, 0, 0x11)])
        .expect("write frame")
        .expect("non-empty");
    writer.sync().expect("sync");

    let reader = OccSegmentReader::new(&occ_dir);

    let err_cap = reader
        .read_object_findings(
            1,
            &[OccFrameRef {
                compressed_len: occ::MAX_OCC_FRAME_COMPRESSED_BYTES + 1,
                ..valid_ref
            }],
        )
        .expect_err("compressed_len above MAX_OCC_FRAME_COMPRESSED_BYTES must fail before resize");
    assert!(
        matches!(err_cap, SinkError::Io(ref msg) if msg.contains("exceeds MAX_OCC_FRAME_COMPRESSED_BYTES")),
        "expected cap error, got: {err_cap:?}"
    );

    let err_eof = reader
        .read_object_findings(
            1,
            &[OccFrameRef {
                compressed_len: 1_000_000,
                ..valid_ref
            }],
        )
        .expect_err("out-of-bounds compressed_len must fail before resize");
    assert!(
        matches!(err_eof, SinkError::Io(ref msg) if msg.contains("exceeds segment length")),
        "expected segment length error, got: {err_eof:?}"
    );

    let err_overflow = reader
        .read_object_findings(
            1,
            &[OccFrameRef {
                offset: u64::MAX - 4,
                compressed_len: 16,
                ..valid_ref
            }],
        )
        .expect_err("offset overflow must fail before resize");
    assert!(matches!(err_overflow, SinkError::Io(_)));
}

#[test]
fn wal_writer_rejects_frame_exceeding_max_wal_frame_bytes() {
    use ads_store::{MAX_WAL_FRAME_BYTES, WalReader, WalWriter};
    use ads_types::PluginFaultSummary;

    let tmp = TempDir::new().expect("tempdir");
    let wal_path = tmp.path().join("wal.seg");
    let mut writer = WalWriter::create(&wal_path).expect("create wal");

    let oversized_len = usize::try_from(MAX_WAL_FRAME_BYTES).expect("fits usize") + 1024;
    let oversized_record = WalRecord::PluginFault {
        fault: PluginFaultSummary {
            plugin_id: String::from("test-plugin"),
            fault_count: 1,
            disabled_faulted: false,
            last_error: Some("x".repeat(oversized_len)),
        },
    };
    let err = writer
        .append(&oversized_record)
        .expect_err("WAL frame exceeding MAX_WAL_FRAME_BYTES must fail");
    assert!(matches!(err, SinkError::Io(_)));
    assert_eq!(
        fs::metadata(&wal_path).expect("wal metadata").len(),
        ads_store::WAL_MAGIC.len() as u64,
        "rejected oversized WAL append must not write partial bytes"
    );

    writer
        .append(&WalRecord::StateTransition {
            state: ScanLifecycleState::Completed,
            timestamp_ns: 42,
        })
        .expect("subsequent valid append must succeed");
    writer.sync().expect("sync wal");

    let replay = WalReader::replay_readonly(&wal_path).expect("replay wal");
    assert_eq!(replay.records.len(), 1);
    assert_eq!(replay.truncated_bytes, 0);
}

#[test]
fn scan_lock_created_with_metadata_and_blocks_concurrent_resume_until_close_or_drop() {
    let tmp = TempDir::new().expect("tempdir");
    let started_at_ns = 1_750_111_222_333;
    let store = ScanStore::create(
        tmp.path(),
        make_config([0x33; 32], started_at_ns),
        make_governor(4 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    let scan_ulid = store.meta().scan_ulid;
    let lock_path = scan_dir.join("scan.lock");
    assert!(lock_path.is_file(), "scan.lock must exist after create");

    let lock_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&lock_path).expect("read scan.lock"))
            .expect("scan.lock must be valid JSON");
    assert_eq!(
        lock_json.get("pid").and_then(serde_json::Value::as_u64),
        Some(u64::from(std::process::id()))
    );
    assert!(
        lock_json
            .get("hostname")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|h| !h.is_empty()),
        "scan.lock must record non-empty hostname: {lock_json}"
    );
    assert_eq!(
        lock_json
            .get("started_at_ns")
            .and_then(serde_json::Value::as_u64),
        Some(started_at_ns)
    );
    assert_eq!(
        lock_json.get("epoch").and_then(serde_json::Value::as_u64),
        Some(0)
    );

    // Concurrent open_for_resume while create() store is active must fail with ScanAlreadyActive.
    let err = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB))
        .expect_err("concurrent open_for_resume must fail");
    assert_eq!(
        err,
        SinkError::ScanAlreadyActive {
            scan_ulid: scan_ulid.clone(),
        }
    );

    // Read-only access must remain non-blocking even while scan.lock is held.
    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly during active scan");
    assert_eq!(ro.meta().scan_ulid, scan_ulid);
    drop(ro);

    // Explicit close() releases scan.lock even before store is dropped.
    store.close();
    let resumed =
        ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume after close");
    assert_eq!(resumed.epoch(), 1);
    drop(store);

    let resumed_lock: serde_json::Value =
        serde_json::from_slice(&fs::read(&lock_path).expect("read resumed scan.lock"))
            .expect("resumed scan.lock JSON");
    assert_eq!(
        resumed_lock
            .get("epoch")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    // Concurrent open_for_resume while resumed store is active must fail with ScanAlreadyActive.
    let err2 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB))
        .expect_err("concurrent open_for_resume on resumed store must fail");
    assert_eq!(
        err2,
        SinkError::ScanAlreadyActive {
            scan_ulid: scan_ulid.clone(),
        }
    );

    // Dropping resumed store releases scan.lock for subsequent resume.
    drop(resumed);
    let resumed2 =
        ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume after drop");
    assert_eq!(resumed2.epoch(), 2);
    drop(resumed2);

    // Missing scan_dir must fail with SinkError::Io without creating the directory.
    let missing_dir = tmp.path().join("scans").join("01MISSINGSCANDIR0000000000");
    let missing_err = ScanStore::open_for_resume(&missing_dir, make_governor(4 * MIB))
        .expect_err("missing scan_dir must fail");
    assert!(matches!(missing_err, SinkError::Io(_)));
    assert!(!missing_dir.exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn open_for_resume_fsm_matrix_enforces_allowed_and_terminal_states() {
    use ads_sink::SourceCheckpoint;

    let create_seeded_store = |root: &std::path::Path, targets: Vec<String>| -> ScanStore {
        let mut cfg = make_config([0x5A; 32], 1_750_200_000_000);
        cfg.targets = targets;
        let store = ScanStore::create(root, cfg, make_governor(4 * MIB)).expect("create store");
        let mut w = store.open_worker_writer(0).expect("open w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///seeded.txt", ObjectStatus::Affected);
        s1.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 0, 0x71)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit seeded");
        w.flush().expect("flush seeded");
        drop(w);
        store
            .record_source_checkpoint(&SourceCheckpoint {
                object_id: 2,
                source_uri: String::from("s3://bucket/feed"),
                epoch: 0,
                cursor: String::from("cursor-e0"),
                ..SourceCheckpoint::default()
            })
            .expect("record source checkpoint");
        store
    };

    // 1. Allowed: Paused, Interrupted, Failed, crashed Running, crashed Resumed -> Resumed { epoch + 1 }
    for case in ["paused", "interrupted", "failed", "running", "resumed"] {
        let tmp = TempDir::new().expect("tempdir");
        let targets = vec![String::from("/data/root-a"), String::from("/data/root-b")];
        let store = create_seeded_store(tmp.path(), targets.clone());
        let scan_dir = store.scan_dir().to_path_buf();

        let expected_next_epoch = match case {
            "paused" => {
                store
                    .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
                    .expect("pause");
                drop(store);
                1
            }
            "interrupted" => {
                store
                    .record_state_transition(ScanLifecycleState::Interrupted { epoch: 0 })
                    .expect("interrupt");
                drop(store);
                1
            }
            "failed" => {
                store
                    .record_giant_file_checkpoint(&GiantFileCheckpoint {
                        object_id: 99,
                        source_uri: String::from("file:///uncommitted_giant.bin"),
                        source_fingerprint: None,
                        watermark_byte: MIB,
                        total_bytes: 8 * MIB,
                        findings_count: 1,
                        epoch: 0,
                        ..GiantFileCheckpoint::default()
                    })
                    .expect("record giant cp");
                store
                    .record_state_transition_at(ScanLifecycleState::Failed, 9_999_999_000)
                    .expect("fail");
                let failed_meta = ScanMeta::read(&scan_dir).expect("read failed meta");
                assert_eq!(failed_meta.status, ScanLifecycleState::Failed);
                assert_eq!(failed_meta.finished_at_ns, Some(9_999_999_000));
                drop(store);
                1
            }
            "running" => {
                assert_eq!(store.meta().status, ScanLifecycleState::Running);
                drop(store);
                1
            }
            "resumed" => {
                drop(store);
                let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB))
                    .expect("first resume");
                assert_eq!(ep1.meta().status, ScanLifecycleState::Resumed { epoch: 1 });
                ep1.record_source_checkpoint(&SourceCheckpoint {
                    object_id: 3,
                    source_uri: String::from("s3://bucket/feed"),
                    epoch: 1,
                    cursor: String::from("cursor-e1"),
                    ..SourceCheckpoint::default()
                })
                .expect("update source checkpoint in e1");
                ep1.record_giant_file_checkpoint(&GiantFileCheckpoint {
                    object_id: 99,
                    source_uri: String::from("file:///crashed_resumed_giant.bin"),
                    source_fingerprint: None,
                    watermark_byte: MIB,
                    total_bytes: 8 * MIB,
                    findings_count: 1,
                    epoch: 1,
                    ..GiantFileCheckpoint::default()
                })
                .expect("record uncommitted giant cp in e1");
                drop(ep1);
                2
            }
            _ => unreachable!(),
        };

        let resumed =
            ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB)).expect("resume allowed");
        let meta = resumed.meta();
        assert_eq!(meta.epoch, expected_next_epoch, "case={case}");
        assert_eq!(
            meta.status,
            ScanLifecycleState::Resumed {
                epoch: expected_next_epoch
            },
            "case={case}"
        );
        assert_eq!(meta.finished_at_ns, None, "case={case}");
        assert_eq!(meta.targets, targets, "case={case}");
        let disk_meta = ScanMeta::read(&scan_dir).expect("read resumed disk meta");
        assert_eq!(disk_meta, meta, "case={case}");

        let rs = resumed.export_resume_state();
        assert!(
            rs.giant_checkpoints.is_empty(),
            "unpaused giant checkpoint must be rolled back for case={case}"
        );
        assert_eq!(
            rs.completed_uris.get("file:///seeded.txt"),
            Some(&ObjectStatus::Affected),
            "case={case}"
        );
        let expected_cursor = if case == "resumed" {
            "cursor-e1"
        } else {
            "cursor-e0"
        };
        assert_eq!(
            rs.source_checkpoints
                .get("s3://bucket/feed")
                .map(|cp| cp.cursor.as_str()),
            Some(expected_cursor),
            "case={case}"
        );
    }

    // 2. Rejected terminal states: Completed and Cancelled -> InvalidStateTransition
    for terminal in [ScanLifecycleState::Completed, ScanLifecycleState::Cancelled] {
        let tmp = TempDir::new().expect("tempdir");
        let store = create_seeded_store(tmp.path(), vec![String::from("/data/term")]);
        let scan_dir = store.scan_dir().to_path_buf();
        store
            .record_state_transition_at(terminal, 7_777_777_000)
            .expect("record terminal");
        drop(store);

        let wal_len_before = fs::metadata(scan_dir.join("ledger").join("wal.seg"))
            .expect("wal len")
            .len();

        for attempt in 0..2 {
            let err = ScanStore::open_for_resume(&scan_dir, make_governor(4 * MIB))
                .expect_err("terminal state must reject open_for_resume");
            assert_eq!(
                err,
                SinkError::InvalidStateTransition {
                    from: terminal,
                    to: ScanLifecycleState::Resumed { epoch: 1 },
                },
                "terminal={terminal:?} attempt={attempt} (lock must be released on failure)"
            );
        }

        let meta_after = ScanMeta::read(&scan_dir).expect("read meta after rejection");
        assert_eq!(meta_after.status, terminal);
        assert_eq!(meta_after.epoch, 0);
        assert_eq!(meta_after.finished_at_ns, Some(7_777_777_000));
        assert_eq!(
            fs::metadata(scan_dir.join("ledger").join("wal.seg"))
                .expect("wal len after")
                .len(),
            wal_len_before
        );
    }
}

#[test]
fn cbor_roundtrip_db_cell_and_db_record_via_occ_and_ciborium() {
    let db_cell = LocatorSegment::DbCell {
        table: String::from("users"),
        pk_hash: [0x5A; 16],
        column: String::from("ssn"),
    };
    let mut cell_cbor = Vec::new();
    ciborium::into_writer(&db_cell, &mut cell_cbor).expect("cbor encode DbCell");
    let cell_decoded: LocatorSegment =
        ciborium::from_reader(cell_cbor.as_slice()).expect("cbor decode DbCell");
    assert_eq!(cell_decoded, db_cell);

    let db_record = LocatorSegment::DbRecord {
        schema: Some(String::from("billing")),
        table: String::from("invoices"),
        row_locator: String::from("rowid=42"),
        column: String::from("notes"),
        byte_range: Some((12, 31)),
    };
    let mut rec_cbor = Vec::new();
    ciborium::into_writer(&db_record, &mut rec_cbor).expect("cbor encode DbRecord");
    let rec_decoded: LocatorSegment =
        ciborium::from_reader(rec_cbor.as_slice()).expect("cbor decode DbRecord");
    assert_eq!(rec_decoded, db_record);

    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(4 * MIB);
    let store = ScanStore::create(tmp.path(), make_config([0x77; 32], 1_700_000_000), gov)
        .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("open worker 0");

    let mut f_cell = make_finding(1, 0, 0, 1);
    f_cell.locator = Locator::new("postgres://db/public", vec![db_cell]);
    let mut f_rec = make_finding(1, 0, 0, 2);
    f_rec.locator = Locator::new("postgres://db/billing", vec![db_record]);

    let mut summary = ObjectScanSummary::new(1, "postgres://db/billing", ObjectStatus::Affected);
    summary.occurrence_count = 2;
    writer
        .emit_batch(FindingBatch::new(
            vec![f_cell.clone(), f_rec.clone()],
            vec![summary],
            Vec::new(),
        ))
        .expect("emit db findings");
    writer.flush().expect("flush");
    store.finalize().expect("finalize");

    let read_back = store.read_object_findings(1).expect("read findings");
    assert_eq!(read_back.len(), 2);
    assert_eq!(read_back[0].locator, f_cell.locator);
    assert_eq!(read_back[1].locator, f_rec.locator);
}

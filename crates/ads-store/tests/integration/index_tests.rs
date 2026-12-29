use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink,
    ScanLifecycleState, SkipReason,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, DirRegistry, SEGMENT_CAPACITY,
    ScanStore, ScanStoreConfig,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, ObjectFlags, ReadPlan,
    Severity, compute_key_id,
};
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

fn make_config_with_detectors(detector_manifest: Vec<DetectorManifestEntry>) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_700_000_000_000,
        key_id: compute_key_id(&[0x42; 32]),
        plan_fingerprint: [0x11; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest,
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

fn make_detector_manifest() -> Vec<DetectorManifestEntry> {
    vec![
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
        DetectorManifestEntry {
            detector_id: DetectorId(65_000),
            key: String::from("custom.high_id"),
            category: String::from("secret"),
            severity: Severity::Medium,
            jurisdiction: None,
            normalizer: Normalizer::AsciiLower,
            normalizer_version: 1,
        },
    ]
}

fn make_finding(object_id: u64, detector_id: u16, tag: u8) -> FindingRecord {
    FindingRecord {
        object_id,
        detector_id: DetectorId(detector_id),
        severity: if detector_id == 1 {
            Severity::Critical
        } else if detector_id == 65_000 {
            Severity::Medium
        } else {
            Severity::High
        },
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256([tag; 32]),
        masked_preview: MaskedPreview::new(format!("****{tag:02x}")),
        locator: Locator::file_byte_range(format!("file:///obj_{object_id}.txt"), 0, 10),
        confidence_bp: 9500,
        detector_key: match detector_id {
            1 => String::from("card.pan"),
            65_000 => String::from("custom.high_id"),
            _ => String::from("ru.inn.12"),
        },
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    }
}

fn assert_dir_registry_crc_roundtrip(reg: &DirRegistry, expected_unix_id: u32) {
    let tmp = TempDir::new().expect("tempdir");
    let bin_path = tmp.path().join("dir_registry.bin");
    let crc = reg.serialize_to_file(&bin_path).expect("serialize");
    let (loaded, loaded_crc) = DirRegistry::deserialize_from_file(&bin_path).expect("deserialize");
    assert_eq!(crc, loaded_crc);
    assert_eq!(loaded.len(), reg.len());
    assert_eq!(loaded.root().total_objects, reg.root().total_objects);
    assert_eq!(loaded.root().clean_objects, reg.root().clean_objects);
    assert_eq!(loaded.find_by_path("/var/log/app"), Some(expected_unix_id));

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&bin_path)
        .expect("open bin");
    let len = file.metadata().expect("meta").len();
    file.seek(SeekFrom::Start(len - 1)).expect("seek");
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte).expect("read");
    byte[0] ^= 0xFF;
    file.seek(SeekFrom::Start(len - 1)).expect("seek");
    file.write_all(&byte).expect("write");
    file.sync_all().expect("sync");
    assert!(DirRegistry::deserialize_from_file(&bin_path).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn dir_registry_normalizes_paths_computes_iterative_euler_and_roundtrips_crc() {
    let mut reg = DirRegistry::new();

    let d_unix = reg.record_object(
        "file:///var/log/app/service.log",
        ObjectStatus::Affected,
        1024,
        3,
    );
    let d_clean = reg.record_object(
        "file:///var/log/clean/empty.log",
        ObjectStatus::Clean,
        512,
        0,
    );
    let d_win = reg.record_object(
        r"C:\Users\Alice\docs\secret.txt",
        ObjectStatus::Skipped,
        2048,
        0,
    );
    let d_win_uri = reg.record_object(
        "file:///C:/Users/Alice/docs/other.txt",
        ObjectStatus::Errored,
        256,
        1,
    );
    let d_stdin = reg.record_object("stdin://-", ObjectStatus::Affected, 64, 2);
    let d_win_ext = reg.record_object(
        r"\\?\C:\Users\Alice\docs\long.txt",
        ObjectStatus::Affected,
        128,
        1,
    );
    let d_unc_ext = reg.record_object(
        r"\\?\UNC\filesrv\share\sub\doc.txt",
        ObjectStatus::Affected,
        128,
        1,
    );
    let d_localhost = reg.record_object(
        "file://localhost/var/log/app/host.log",
        ObjectStatus::Affected,
        64,
        0,
    );
    let d_localhost_backup = reg.record_object(
        "file://localhost_backup/data/item.txt",
        ObjectStatus::Affected,
        64,
        0,
    );

    assert_eq!(d_win, d_win_uri);
    assert_eq!(d_win, d_win_ext);
    assert_eq!(d_unix, d_localhost);
    assert_eq!(
        reg.get(d_unc_ext).expect("unc").full_path,
        "//filesrv/share/sub"
    );
    assert_eq!(
        reg.get(d_localhost_backup)
            .expect("localhost_backup")
            .full_path,
        "localhost_backup/data"
    );

    reg.recompute_euler();

    let var_log_id = reg.find_by_path("/var/log").expect("/var/log exists");
    let var_log = reg.get(var_log_id).expect("var/log node");
    let unix_node = reg.get(d_unix).expect("unix leaf");
    let clean_node = reg.get(d_clean).expect("clean leaf");
    let win_node = reg.get(d_win).expect("win leaf");
    let stdin_node = reg.get(d_stdin).expect("stdin node");

    assert_eq!(unix_node.full_path, "/var/log/app");
    assert_eq!(clean_node.full_path, "/var/log/clean");
    assert_eq!(win_node.full_path, "C:/Users/Alice/docs");
    assert_eq!(stdin_node.full_path, "stdin://");

    assert!(var_log.contains_subtree(unix_node));
    assert!(var_log.contains_subtree(clean_node));
    assert!(!var_log.contains_subtree(win_node));
    assert!(!var_log.contains_subtree(stdin_node));
    assert!(reg.root().contains_subtree(win_node));
    assert!(reg.root().contains_subtree(stdin_node));

    assert_eq!(var_log.total_objects, 3);
    assert_eq!(var_log.affected_objects, 2);
    assert_eq!(var_log.clean_objects, 1);
    assert_eq!(var_log.total_bytes, 1600);
    assert_eq!(var_log.total_findings, 3);

    assert_eq!(win_node.total_objects, 3);
    assert_eq!(win_node.affected_objects, 1);
    assert_eq!(win_node.skipped_objects, 1);
    assert_eq!(win_node.errored_objects, 1);
    assert_eq!(win_node.total_bytes, 2432);
    assert_eq!(win_node.total_findings, 2);

    // Deep path check (depth 2_500) to guarantee iterative DFS does not overflow the stack.
    let mut deep_uri = String::from("file://");
    for i in 0..2_500 {
        let _ = write!(deep_uri, "/d{i}");
    }
    deep_uri.push_str("/leaf.txt");
    let d_deep = reg.record_object(&deep_uri, ObjectStatus::Affected, 10, 1);
    reg.recompute_euler();
    let deep_node = reg.get(d_deep).expect("deep node");
    let d0_id = reg.find_by_path("/d0").expect("/d0");
    assert!(reg.is_ancestor(d0_id, d_deep));
    assert!(reg.root().contains_subtree(deep_node));

    assert_dir_registry_crc_roundtrip(&reg, d_unix);
}

#[test]
fn clean_objects_excluded_from_live_index_but_counted_in_dir_registry() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(16 * MIB);
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        gov,
    )
    .expect("create store");

    let mut writer = store.open_worker_writer(0).expect("worker");

    let mut clean_1 = ObjectScanSummary::new(1, "file:///data/clean/a.txt", ObjectStatus::Clean);
    clean_1.total_bytes = 1000;
    clean_1.scanned_bytes = 1000;

    let mut clean_2 = ObjectScanSummary::new(2, "file:///data/clean/b.txt", ObjectStatus::Clean);
    clean_2.total_bytes = 2500;
    clean_2.scanned_bytes = 2500;

    let mut affected =
        ObjectScanSummary::new(3, "file:///data/dirty/c.txt", ObjectStatus::Affected);
    affected.total_bytes = 500;
    affected.scanned_bytes = 500;
    affected.detector_ids = vec![DetectorId(0)];
    affected.max_severity = Some(Severity::High);
    affected.occurrence_count = 2;
    affected.distinct_value_count = 1;
    affected.format = Some(String::from("text"));
    affected.source_id = Some(String::from("fs"));

    let mut skipped = ObjectScanSummary::new(4, "file:///data/dirty/d.pdf", ObjectStatus::Skipped);
    skipped.total_bytes = 700;
    skipped.skip_reason = Some(SkipReason::Encrypted);

    let mut errored =
        ObjectScanSummary::new(5, "file:///data/dirty/sub/e.csv", ObjectStatus::Errored);
    errored.total_bytes = 900;
    errored.error_kind = Some(ErrorKind::StallTimeout);

    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(3, 0, 0xAA)],
            vec![clean_1, clean_2, affected, skipped, errored],
            Vec::new(),
        ))
        .expect("emit");
    writer.flush().expect("flush");
    drop(writer);

    store.publish_live_snapshot();
    let snap = store.live_index_snapshot();
    assert_eq!(snap.total_rows, 3);
    assert_eq!(store.indexed_object_count(), 3);
    assert_eq!(store.object_row_id(1), None);
    assert_eq!(store.object_row_id(2), None);
    assert_eq!(store.object_row_id(3), Some(0));
    assert_eq!(store.object_row_id(4), Some(1));
    assert_eq!(store.object_row_id(5), Some(2));

    let dir_reg = &snap.dir_registry;
    let data_id = dir_reg.find_by_path("/data").expect("/data");
    let clean_dir_id = dir_reg.find_by_path("/data/clean").expect("/data/clean");
    let dirty_dir_id = dir_reg.find_by_path("/data/dirty").expect("/data/dirty");
    let sub_dir_id = dir_reg
        .find_by_path("/data/dirty/sub")
        .expect("/data/dirty/sub");

    let data_node = dir_reg.get(data_id).unwrap();
    let clean_node = dir_reg.get(clean_dir_id).unwrap();
    let dirty_node = dir_reg.get(dirty_dir_id).unwrap();
    let sub_node = dir_reg.get(sub_dir_id).unwrap();

    assert_eq!(clean_node.clean_objects, 2);
    assert_eq!(clean_node.total_objects, 2);
    assert_eq!(clean_node.total_bytes, 3500);
    assert_eq!(data_node.clean_objects, 2);
    assert_eq!(data_node.affected_objects, 1);
    assert_eq!(data_node.skipped_objects, 1);
    assert_eq!(data_node.errored_objects, 1);
    assert_eq!(data_node.total_objects, 5);
    assert_eq!(data_node.total_bytes, 5600);
    assert_eq!(data_node.total_findings, 2);

    assert!(dirty_node.euler_in <= sub_node.euler_in && sub_node.euler_in <= dirty_node.euler_out);
    assert!(
        !(clean_node.euler_in <= sub_node.euler_in && sub_node.euler_in <= clean_node.euler_out)
    );

    let summary = store.finalize().expect("finalize");
    assert_eq!(summary.clean_objects, 2);
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.skipped_objects, 1);
    assert_eq!(summary.errored_objects, 1);
}

fn spawn_live_reader(store: ScanStore, stop: Arc<AtomicBool>) -> thread::JoinHandle<usize> {
    thread::spawn(move || {
        let mut prev_rows = 0u32;
        let mut prev_gen = 0u64;
        let mut observed_snapshots = 0usize;
        let mut seg0_ptr: Option<*const ads_store::FrozenSegment> = None;
        let mut seg1_ptr: Option<*const ads_store::FrozenSegment> = None;

        while !stop.load(Ordering::Acquire) {
            let snap = store.live_index_snapshot();
            assert!(snap.total_rows >= prev_rows);
            assert!(snap.generation >= prev_gen);
            prev_rows = snap.total_rows;
            prev_gen = snap.generation;

            let sum_seg_rows: usize = snap.iter_segments().map(|(_, s)| s.len()).sum();
            assert_eq!(sum_seg_rows, snap.total_rows as usize);

            if !snap.frozen_segments.is_empty() {
                let p0 = Arc::as_ptr(&snap.frozen_segments[0]);
                if let Some(expected) = seg0_ptr {
                    assert_eq!(p0, expected, "frozen segment 0 must never be reallocated");
                } else {
                    seg0_ptr = Some(p0);
                }
            }
            if snap.frozen_segments.len() >= 2 {
                let p1 = Arc::as_ptr(&snap.frozen_segments[1]);
                if let Some(expected) = seg1_ptr {
                    assert_eq!(p1, expected, "frozen segment 1 must never be reallocated");
                } else {
                    seg1_ptr = Some(p1);
                }
            }

            observed_snapshots += 1;
            thread::sleep(Duration::from_millis(5));
        }
        observed_snapshots
    })
}

fn emit_135k_objects(store: &ScanStore, total_objects: usize, batch_size: usize) -> BTreeSet<u32> {
    let mut writer = store.open_worker_writer(0).expect("worker");
    let mut expected_det_65000_rows = BTreeSet::new();

    for chunk_start in (0..total_objects).step_by(batch_size) {
        let chunk_end = (chunk_start + batch_size).min(total_objects);
        let mut summaries = Vec::with_capacity(chunk_end - chunk_start);
        let mut findings = Vec::new();

        for i in chunk_start..chunk_end {
            let object_id = i as u64 + 1;
            let row_id = u32::try_from(i).unwrap();
            let dir_bucket = i % 32;
            let has_65000 = i % 97 == 0;
            if has_65000 {
                expected_det_65000_rows.insert(row_id);
                findings.push(make_finding(object_id, 65_000, 0x77));
            } else if i % 2 == 0 {
                findings.push(make_finding(object_id, 0, 0x11));
            }

            let mut summary = ObjectScanSummary::new(
                object_id,
                format!("file:///corp/dept_{dir_bucket:02}/doc_{i}.txt"),
                ObjectStatus::Affected,
            );
            summary.total_bytes = 128 + (i as u64 % 256);
            summary.scanned_bytes = summary.total_bytes;
            summary.detector_ids = if has_65000 {
                vec![DetectorId(0), DetectorId(65_000)]
            } else if i % 2 == 0 {
                vec![DetectorId(0)]
            } else {
                vec![DetectorId(1)]
            };
            summary.max_severity = Some(if has_65000 || i % 2 == 0 {
                Severity::High
            } else {
                Severity::Critical
            });
            summary.occurrence_count = 1;
            summary.distinct_value_count = 1;
            summary.format = Some(if i % 3 == 0 {
                String::from("csv")
            } else {
                String::from("txt")
            });
            summary.source_id = Some(String::from("fs"));
            summary.object_flags = if i % 10 == 0 {
                ObjectFlags::FAST_SCANNED
            } else {
                ObjectFlags::EMPTY
            };
            summaries.push(summary);
        }

        writer
            .emit_batch(FindingBatch::new(findings, summaries, Vec::new()))
            .expect("emit batch");
    }

    writer.flush().expect("flush");
    expected_det_65000_rows
}

fn emit_single_extra_object(store: &ScanStore, object_id: u64, uri: String) {
    let mut summary = ObjectScanSummary::new(object_id, uri, ObjectStatus::Affected);
    summary.total_bytes = 256;
    summary.scanned_bytes = 256;
    summary.detector_ids = vec![DetectorId(0)];
    summary.max_severity = Some(Severity::High);
    summary.occurrence_count = 1;
    let mut writer = store.open_worker_writer(1).expect("extra worker");
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(object_id, 0, 0x22)],
            vec![summary],
            Vec::new(),
        ))
        .expect("emit extra");
    writer.flush().expect("flush extra");
}

#[test]
fn live_segmented_index_135k_objects_arcswap_detector_65000_and_fast_reload() {
    const TOTAL_OBJECTS: usize = 135_000;
    const TOTAL_OBJECTS_U32: u32 = 135_000;
    const BATCH_SIZE: usize = 500;

    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(64 * MIB);
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        gov,
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader_handle = spawn_live_reader(store.clone(), Arc::clone(&stop_reader));

    let expected_det_65000_rows = emit_135k_objects(&store, TOTAL_OBJECTS, BATCH_SIZE);

    stop_reader.store(true, Ordering::Release);
    let observed = reader_handle.join().expect("reader thread");
    assert!(observed >= 1);

    store.publish_live_snapshot();
    let live_snap = store.live_index_snapshot();
    assert_eq!(live_snap.total_rows, TOTAL_OBJECTS_U32);
    assert_eq!(live_snap.frozen_segments.len(), 2);
    assert_eq!(live_snap.frozen_segments[0].len(), SEGMENT_CAPACITY);
    assert_eq!(live_snap.frozen_segments[1].len(), SEGMENT_CAPACITY);
    assert_eq!(
        live_snap.active_tail.as_ref().expect("active tail").len(),
        TOTAL_OBJECTS - 2 * SEGMENT_CAPACITY
    );

    // Check Arc::ptr_eq across a real generation bump after emitting an extra object into segment 2.
    let gen_before = live_snap.generation;
    let seg0_before = Arc::clone(&live_snap.frozen_segments[0]);
    let seg1_before = Arc::clone(&live_snap.frozen_segments[1]);
    drop(live_snap);

    emit_single_extra_object(
        &store,
        TOTAL_OBJECTS as u64 + 1,
        format!("file:///corp/dept_00/doc_{TOTAL_OBJECTS}.txt"),
    );

    store.publish_live_snapshot();
    let live_snap2 = store.live_index_snapshot();
    assert!(live_snap2.generation > gen_before);
    assert_eq!(live_snap2.total_rows, TOTAL_OBJECTS_U32 + 1);
    assert!(Arc::ptr_eq(&seg0_before, &live_snap2.frozen_segments[0]));
    assert!(Arc::ptr_eq(&seg1_before, &live_snap2.frozen_segments[1]));

    // Verify DetectorId(65_000) filtering across all 3 segments and 1:1 row_id with distinct/
    let mut indexed_det_65000_rows = BTreeSet::new();
    for (seg_idx, seg) in live_snap2.iter_segments() {
        if let Some(bm) = seg.by_detector.get(&DetectorId(65_000)) {
            for local_row in bm {
                let global_row = u32::try_from(seg_idx * SEGMENT_CAPACITY).unwrap() + local_row;
                indexed_det_65000_rows.insert(global_row);
            }
        }
    }
    assert_eq!(indexed_det_65000_rows, expected_det_65000_rows);

    drop(live_snap2);
    let _summary = store.finalize().expect("finalize");

    let distinct_vals = store
        .lookup_distinct_value(&Hmac256([0x77; 32]))
        .expect("lookup distinct");
    assert_eq!(distinct_vals.len(), 1);
    let distinct_rows: BTreeSet<u32> = distinct_vals[0].object_row_ids.iter().collect();
    assert_eq!(distinct_rows, expected_det_65000_rows);

    let orig_snap = Arc::clone(&store.live_index_snapshot());
    store.close();
    drop(store);

    let reopened = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(
        reopened.loaded_index_from_disk(),
        "must load persisted index/ directly without WAL rebuild"
    );

    let loaded_snap = reopened.live_index_snapshot();
    assert_eq!(loaded_snap.total_rows, TOTAL_OBJECTS_U32 + 1);
    assert_eq!(loaded_snap.frozen_segments.len(), 2);
    assert_eq!(
        loaded_snap.active_tail.as_ref().map(|t| t.len()),
        Some(TOTAL_OBJECTS + 1 - 2 * SEGMENT_CAPACITY)
    );
    assert_eq!(
        loaded_snap.dir_registry.root().total_objects,
        orig_snap.dir_registry.root().total_objects
    );
    assert_eq!(
        loaded_snap.dir_registry.root().total_bytes,
        orig_snap.dir_registry.root().total_bytes
    );
    assert_eq!(loaded_snap.dir_registry.len(), orig_snap.dir_registry.len());

    for check_row in [0u32, 97, 65_535, 65_536, 131_071, 131_072, 134_999] {
        let orig_row = orig_snap.get_row(check_row).expect("orig row");
        let load_row = loaded_snap.get_row(check_row).expect("loaded row");
        assert_eq!(orig_row.object_id, load_row.object_id);
        assert_eq!(orig_row.uri, load_row.uri);
        assert_eq!(orig_row.dir_id, load_row.dir_id);
        assert_eq!(orig_row.size, load_row.size);
        assert_eq!(orig_row.detector_ids, load_row.detector_ids);
        assert_eq!(orig_row.status, load_row.status);
    }
}

fn assert_rebuilt_index_matches(
    scan_dir: &std::path::Path,
    expected_snap: &ads_store::IndexSnapshot,
    expected_rows: u32,
) {
    let reopened = ScanStore::open_readonly(scan_dir).expect("open_readonly");
    assert!(!reopened.loaded_index_from_disk());
    let snap = reopened.live_index_snapshot();
    assert_eq!(snap.total_rows, expected_rows);
    assert_eq!(
        snap.dir_registry.root().total_objects,
        expected_snap.dir_registry.root().total_objects
    );
    assert_eq!(
        snap.dir_registry.root().clean_objects,
        expected_snap.dir_registry.root().clean_objects
    );
    for row_id in 0..expected_rows {
        let a = expected_snap.get_row(row_id).unwrap();
        let b = snap.get_row(row_id).unwrap();
        assert_eq!(a.object_id, b.object_id);
        assert_eq!(a.uri, b.uri);
        assert_eq!(a.dir_id, b.dir_id);
        assert_eq!(a.status, b.status);
        assert_eq!(a.detector_ids, b.detector_ids);
    }
}

#[test]
fn missing_or_corrupt_index_triggers_automatic_wal_rebuild_preserving_row_ids() {
    let tmp = TempDir::new().expect("tempdir");
    let gov = make_governor(16 * MIB);
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        gov,
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut writer = store.open_worker_writer(0).expect("worker");
    let mut summaries = Vec::new();
    let mut findings = Vec::new();
    for i in 0..100u64 {
        let object_id = i + 1;
        let status = match i % 4 {
            0 => ObjectStatus::Affected,
            1 => ObjectStatus::Clean,
            2 => ObjectStatus::Skipped,
            _ => ObjectStatus::Errored,
        };
        if status == ObjectStatus::Affected {
            findings.push(make_finding(object_id, 65_000, (i % 7) as u8));
        }
        let mut s = ObjectScanSummary::new(
            object_id,
            format!("file:///tree/branch_{}/item_{i}.dat", i % 5),
            status,
        );
        s.total_bytes = 500 + i;
        s.scanned_bytes = s.total_bytes;
        if status == ObjectStatus::Affected {
            s.detector_ids = vec![DetectorId(65_000)];
            s.max_severity = Some(Severity::Medium);
            s.occurrence_count = 1;
            s.distinct_value_count = 1;
        } else if status == ObjectStatus::Skipped {
            s.skip_reason = Some(SkipReason::BinaryUnsupported);
        } else if status == ObjectStatus::Errored {
            s.error_kind = Some(ErrorKind::Io);
        }
        summaries.push(s);
    }

    writer
        .emit_batch(FindingBatch::new(findings, summaries, Vec::new()))
        .expect("emit");
    writer.flush().expect("flush");
    drop(writer);
    let _ = store.finalize().expect("finalize");
    let expected_snap = Arc::clone(&store.live_index_snapshot());
    store.close();
    drop(store);

    // 1. Corrupt 1 byte in index/seg_0000.bin -> must rebuild from WAL
    let seg0_path = scan_dir.join("index").join("seg_0000.bin");
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&seg0_path)
            .expect("open seg0");
        let len = f.metadata().unwrap().len();
        f.seek(SeekFrom::Start(len / 2)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0x5A;
        f.seek(SeekFrom::Start(len / 2)).unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }
    assert_rebuilt_index_matches(&scan_dir, &expected_snap, 75);

    // 2. Delete index/ completely -> must rebuild from WAL
    fs::remove_dir_all(scan_dir.join("index")).expect("remove index dir");
    assert_rebuilt_index_matches(&scan_dir, &expected_snap, 75);
}

#[test]
fn paused_persists_index_and_open_for_resume_loads_from_disk() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w1 = store.open_worker_writer(0).expect("w1");
    let mut s1 = ObjectScanSummary::new(10, "file:///paused/a.txt", ObjectStatus::Affected);
    s1.total_bytes = 400;
    s1.detector_ids = vec![DetectorId(1)];
    s1.max_severity = Some(Severity::Critical);
    s1.occurrence_count = 1;
    w1.emit_batch(FindingBatch::new(
        vec![make_finding(10, 1, 0x33)],
        vec![s1],
        Vec::new(),
    ))
    .expect("emit s1");
    w1.flush().expect("flush");
    drop(w1);
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    store.close();
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(16 * MIB)).expect("resume");
    assert!(
        resumed.loaded_index_from_disk(),
        "cleanly paused scan should load persisted index/ on resume"
    );
    assert_eq!(resumed.live_index_snapshot().total_rows, 1);

    let mut w2 = resumed.open_worker_writer(0).expect("w2");
    let mut s2 = ObjectScanSummary::new(11, "file:///paused/b.txt", ObjectStatus::Affected);
    s2.total_bytes = 600;
    s2.detector_ids = vec![DetectorId(65_000)];
    s2.max_severity = Some(Severity::Medium);
    s2.occurrence_count = 1;
    w2.emit_batch(FindingBatch::new(
        vec![make_finding(11, 65_000, 0x44)],
        vec![s2],
        Vec::new(),
    ))
    .expect("emit s2");
    w2.flush().expect("flush");
    drop(w2);

    resumed.finalize().expect("finalize resumed");
    assert_eq!(resumed.live_index_snapshot().total_rows, 2);
    assert_eq!(resumed.object_row_id(10), Some(0));
    assert_eq!(resumed.object_row_id(11), Some(1));
}

#[test]
fn concurrent_multi_worker_publish_and_finalize_preserves_monotonic_snapshots() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(64 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader = spawn_live_reader(store.clone(), Arc::clone(&stop_reader));

    let workers: Vec<_> = (0..4usize)
        .map(|tid| {
            let s = store.clone();
            thread::spawn(move || {
                let mut writer = s.open_worker_writer(tid).expect("worker");
                for batch_idx in 0..25u64 {
                    let mut summaries = Vec::new();
                    let mut findings = Vec::new();
                    for j in 0..10u64 {
                        let object_id = (tid as u64) * 1000 + batch_idx * 10 + j + 1;
                        let is_clean = (object_id + batch_idx) % 3 == 0;
                        let status = if is_clean {
                            ObjectStatus::Clean
                        } else {
                            ObjectStatus::Affected
                        };
                        let mut summary = ObjectScanSummary::new(
                            object_id,
                            format!("file:///mw/worker_{tid}/obj_{object_id}.txt"),
                            status,
                        );
                        summary.total_bytes = 100;
                        if !is_clean {
                            summary.detector_ids = vec![DetectorId(0)];
                            summary.max_severity = Some(Severity::High);
                            summary.occurrence_count = 1;
                            findings.push(make_finding(object_id, 0, (object_id % 13) as u8));
                        }
                        summaries.push(summary);
                    }
                    writer
                        .emit_batch(FindingBatch::new(findings, summaries, Vec::new()))
                        .expect("emit");
                    if batch_idx % 5 == 0 {
                        s.publish_live_snapshot();
                    }
                }
                writer.flush().expect("flush");
            })
        })
        .collect();

    for w in workers {
        w.join().expect("worker join");
    }
    stop_reader.store(true, Ordering::Release);
    let _ = reader.join().expect("reader join");

    let summary = store.finalize().expect("finalize");
    let expected_total =
        summary.affected_objects + summary.skipped_objects + summary.errored_objects;
    let snap = Arc::clone(&store.live_index_snapshot());
    assert_eq!(u64::from(snap.total_rows), expected_total);
    assert_eq!(snap.dir_registry.root().total_objects, 1000);
    store.close();
    drop(store);

    let reopened = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(reopened.loaded_index_from_disk());
    let loaded = reopened.live_index_snapshot();
    assert_eq!(loaded.total_rows, snap.total_rows);
    assert_eq!(loaded.dir_registry.root().total_objects, 1000);
    assert_eq!(
        loaded.dir_registry.root().clean_objects,
        snap.dir_registry.root().clean_objects
    );
}

#[test]
fn duplicate_object_id_clean_then_affected_keeps_row_id_invariant() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("worker");

    let clean = ObjectScanSummary::new(42, "file:///dup/a.txt", ObjectStatus::Clean);
    let mut affected = ObjectScanSummary::new(42, "file:///dup/a.txt", ObjectStatus::Affected);
    affected.detector_ids = vec![DetectorId(0)];
    affected.max_severity = Some(Severity::High);
    affected.occurrence_count = 1;

    writer
        .emit_batch(FindingBatch::new(Vec::new(), vec![clean], Vec::new()))
        .expect("emit clean");
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(42, 0, 0x11)],
            vec![affected.clone()],
            Vec::new(),
        ))
        .expect("emit affected after clean");
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(42, 0, 0x12)],
            vec![affected],
            Vec::new(),
        ))
        .expect("emit duplicate affected");
    writer.flush().expect("flush");
    drop(writer);

    let scan_dir = store.scan_dir().to_path_buf();
    store.finalize().expect("finalize");
    assert_eq!(store.object_row_id(42), Some(0));
    assert_eq!(store.indexed_object_count(), 1);
    assert_eq!(store.live_index_snapshot().total_rows, 1);
    store.close();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());
    assert_eq!(ro.object_row_id(42), Some(0));
    assert_eq!(ro.indexed_object_count(), 1);
    assert_eq!(ro.live_index_snapshot().total_rows, 1);
}

#[test]
fn binary_validation_rejects_truncated_facets_cycles_and_invalid_utf8_boundaries() {
    use ads_store::{FrozenSegment, StringDict, UNSET_DICT_ID};

    assert!(StringDict::from_vec(vec![String::from("csv"), String::from("csv")]).is_err());

    let max_entries: Vec<String> = (0..usize::from(UNSET_DICT_ID))
        .map(|i| format!("entry_{i}"))
        .collect();
    let full_dict = StringDict::from_vec(max_entries.clone())
        .expect("StringDict::from_vec must accept exactly 65535 entries");
    assert_eq!(full_dict.len(), usize::from(UNSET_DICT_ID));
    let mut overflow_entries = max_entries;
    overflow_entries.push(String::from("entry_overflow"));
    assert!(StringDict::from_vec(overflow_entries).is_err());

    let tmp = TempDir::new().expect("tempdir");

    // 1. Corrupt dir_registry.bin with a valid CRC32C but a parent cycle on root (dir_id = 0, parent = 1).
    let mut reg = DirRegistry::new();
    let _ = reg.record_object("file:///a/b/c.txt", ObjectStatus::Affected, 10, 1);
    reg.recompute_euler();
    let dir_path = tmp.path().join("dir_registry.bin");
    reg.serialize_to_file(&dir_path).expect("serialize dir");
    {
        let mut bytes = fs::read(&dir_path).expect("read dir");
        bytes[24..28].copy_from_slice(&1u32.to_le_bytes());
        let crc = crc32c::crc32c(&bytes[16..]);
        bytes[12..16].copy_from_slice(&crc.to_le_bytes());
        fs::write(&dir_path, &bytes).expect("write cyclic dir");
    }
    assert!(DirRegistry::deserialize_from_file(&dir_path).is_err());

    // 2. Build a 2-row segment with multi-byte UTF-8 URI in the same dir.
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let mut writer = store.open_worker_writer(0).expect("worker");
    let mut s1 = ObjectScanSummary::new(1, "file:///utf8/тест.txt", ObjectStatus::Affected);
    s1.detector_ids = vec![DetectorId(0)];
    s1.max_severity = Some(Severity::High);
    s1.occurrence_count = 1;
    let mut s2 = ObjectScanSummary::new(2, "file:///utf8/b.txt", ObjectStatus::Affected);
    s2.detector_ids = vec![DetectorId(0)];
    s2.max_severity = Some(Severity::High);
    s2.occurrence_count = 1;
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 0x22), make_finding(2, 0, 0x23)],
            vec![s1, s2],
            Vec::new(),
        ))
        .expect("emit");
    writer.flush().expect("flush");
    drop(writer);
    store.finalize().expect("finalize");

    let seg_path = store.scan_dir().join("index").join("seg_0000.bin");
    let orig_bytes = fs::read(&seg_path).expect("read seg");

    // Truncated `by_dir` count with valid CRC32C must fail instead of returning empty `by_dir`.
    let mut single_dir_bm = roaring::RoaringBitmap::new();
    single_dir_bm.insert(0);
    single_dir_bm.insert(1);
    let tail_bytes = 4 + 4 + 4 + single_dir_bm.serialized_size();
    let mut truncated = orig_bytes[..orig_bytes.len() - tail_bytes + 4].to_vec();
    let tlen = truncated.len();
    truncated[tlen - 4..tlen].copy_from_slice(&50u32.to_le_bytes());
    let seg_crc = crc32c::crc32c(&truncated[24..]);
    truncated[20..24].copy_from_slice(&seg_crc.to_le_bytes());
    let bad_seg_path = tmp.path().join("bad_seg.bin");
    fs::write(&bad_seg_path, &truncated).expect("write bad seg");
    assert!(FrozenSegment::deserialize_from_file(&bad_seg_path).is_err());

    // Split multi-byte UTF-8 char in `uri_offsets[1]` with valid CRC32C must fail.
    // 2 rows: header (24) + object_ids (16) + uri_offsets[0] (4) -> offset 44..48 is uri_offsets[1].
    let mut bad_utf8 = orig_bytes;
    bad_utf8[44..48].copy_from_slice(&14u32.to_le_bytes());
    let bad_utf8_crc = crc32c::crc32c(&bad_utf8[24..]);
    bad_utf8[20..24].copy_from_slice(&bad_utf8_crc.to_le_bytes());
    let bad_utf8_path = tmp.path().join("bad_utf8_seg.bin");
    fs::write(&bad_utf8_path, &bad_utf8).expect("write bad utf8 seg");
    assert!(FrozenSegment::deserialize_from_file(&bad_utf8_path).is_err());
}

#[test]
fn dir_registry_rejects_oversized_node_count_without_oom_and_rebuilds_from_wal() {
    let tmp = TempDir::new().expect("tempdir");
    let bad_path = tmp.path().join("oversized_dir_registry.bin");

    // 20-byte file with valid CRC32C and node_count = 16_777_216 (would OOM ~3.5 GiB without guard).
    let payload = 16_777_216u32.to_le_bytes();
    let crc = crc32c::crc32c(&payload);
    let mut bytes = Vec::with_capacity(20);
    bytes.extend_from_slice(b"ADSIDIR1");
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes.extend_from_slice(&payload);
    fs::write(&bad_path, &bytes).expect("write oversized dir_registry");

    let err = DirRegistry::deserialize_from_file(&bad_path)
        .expect_err("oversized node_count must fail before allocation");
    assert!(
        err.to_string().contains("invalid dir_registry node_count"),
        "unexpected error: {err}"
    );

    // Verify try_load_index_from_dir falls back to WAL rebuild even if manifest CRC matches crafted file.
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    let mut writer = store.open_worker_writer(0).expect("worker");
    let mut s1 = ObjectScanSummary::new(1, "file:///oom/a.txt", ObjectStatus::Affected);
    s1.detector_ids = vec![DetectorId(0)];
    s1.max_severity = Some(Severity::High);
    s1.occurrence_count = 1;
    writer
        .emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 0x11)],
            vec![s1],
            Vec::new(),
        ))
        .expect("emit");
    writer.flush().expect("flush");
    drop(writer);
    store.finalize().expect("finalize");
    store.close();
    drop(store);

    fs::write(scan_dir.join("index").join("dir_registry.bin"), &bytes)
        .expect("overwrite dir_registry");
    let manifest_path = scan_dir.join("index").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest")).expect("json");
    manifest["dir_registry_crc32c"] = serde_json::json!(crc);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");

    let reopened = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(!reopened.loaded_index_from_disk());
    assert_eq!(reopened.live_index_snapshot().total_rows, 1);
    assert_eq!(
        reopened
            .live_index_snapshot()
            .dir_registry
            .find_by_path("/oom"),
        Some(1)
    );
}

#[test]
fn format_dict_overflow_fails_before_wal_append_and_preserves_resume() {
    const MAX_DICT: usize = u16::MAX as usize;
    const MAX_DICT_U32: u32 = u16::MAX as u32;
    const BATCH: usize = 1024;

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    let mut writer = store.open_worker_writer(0).expect("worker");

    for start in (0..MAX_DICT).step_by(BATCH) {
        let end = (start + BATCH).min(MAX_DICT);
        let mut summaries = Vec::with_capacity(end - start);
        for i in start..end {
            let mut s = ObjectScanSummary::new(
                i as u64 + 1,
                format!("file:///dict/obj_{i}.dat"),
                ObjectStatus::Skipped,
            );
            s.skip_reason = Some(SkipReason::BinaryUnsupported);
            s.format = Some(format!("fmt_{i}"));
            summaries.push(s);
        }
        writer
            .emit_batch(FindingBatch::new(Vec::new(), summaries, Vec::new()))
            .expect("emit within StringDict capacity");
    }

    let mut overflow = ObjectScanSummary::new(
        MAX_DICT as u64 + 1,
        "file:///dict/overflow.dat",
        ObjectStatus::Skipped,
    );
    overflow.skip_reason = Some(SkipReason::BinaryUnsupported);
    overflow.format = Some(String::from("fmt_overflow"));
    let err = writer
        .emit_batch(FindingBatch::new(Vec::new(), vec![overflow], Vec::new()))
        .expect_err("65536th distinct format must fail");
    assert!(err.to_string().contains("StringDict"));

    writer.flush().expect("flush");
    drop(writer);
    store.close();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.indexed_object_count(), MAX_DICT_U32);
    assert_eq!(ro.live_index_snapshot().total_rows, MAX_DICT_U32);
    assert_eq!(ro.object_summary(MAX_DICT as u64 + 1), None);
    drop(ro);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(16 * MIB)).expect("resume");
    let summary = resumed.finalize().expect("finalize");
    assert_eq!(summary.skipped_objects, MAX_DICT as u64);
    resumed.close();
    drop(resumed);

    let ro_full = ScanStore::open_readonly(&scan_dir).expect("open_readonly after finalize");
    assert!(
        ro_full.loaded_index_from_disk(),
        "persisted index with 65535-entry StringDict must load directly from disk"
    );
    assert_eq!(ro_full.live_index_snapshot().format_dict.len(), MAX_DICT);
}

#[test]
fn dir_registry_serialize_rejects_dirty_euler_and_deserialize_validates_euler() {
    let tmp = TempDir::new().expect("tempdir");
    let mut reg = DirRegistry::new();
    let _ = reg.record_object("file:///euler/a/b.txt", ObjectStatus::Affected, 100, 1);
    let dirty_path = tmp.path().join("dirty_dir.bin");
    assert!(
        reg.serialize_to_file(&dirty_path).is_err(),
        "serialize_to_file must reject euler_dirty == true"
    );

    reg.recompute_euler();
    let valid_path = tmp.path().join("valid_dir.bin");
    reg.serialize_to_file(&valid_path)
        .expect("serialize clean euler");

    // Corrupt root's euler_out (header=16, node_count=4, dir_id=4, parent_id=4, euler_in=4 => offset 32..36).
    let mut bytes = fs::read(&valid_path).expect("read valid");
    bytes[32..36].copy_from_slice(&0u32.to_le_bytes());
    let crc = crc32c::crc32c(&bytes[16..]);
    bytes[12..16].copy_from_slice(&crc.to_le_bytes());
    let bad_euler_path = tmp.path().join("bad_euler_dir.bin");
    fs::write(&bad_euler_path, &bytes).expect("write bad euler");
    assert!(
        DirRegistry::deserialize_from_file(&bad_euler_path).is_err(),
        "deserialize_from_file must reject invalid Euler intervals even with valid CRC32C"
    );
}

#[test]
fn dir_registry_distinguishes_posix_unc_and_relative_roots() {
    let tmp = TempDir::new().expect("tempdir");
    let mut reg = DirRegistry::new();

    let posix_dir = reg.record_object("file:///filesrv/a.txt", ObjectStatus::Affected, 100, 1);
    let unc_dir = reg.record_object(r"\\filesrv\share\b.txt", ObjectStatus::Affected, 200, 2);
    let rel_dir = reg.record_object("filesrv/c.txt", ObjectStatus::Affected, 300, 3);
    reg.recompute_euler();

    let posix_id = reg.find_by_path("/filesrv").expect("/filesrv");
    let unc_root_id = reg.find_by_path("//filesrv").expect("//filesrv");
    let unc_share_id = reg
        .find_by_path("//filesrv/share")
        .expect("//filesrv/share");
    let rel_id = reg.find_by_path("filesrv").expect("filesrv");

    assert_eq!(posix_dir, posix_id);
    assert_eq!(unc_dir, unc_share_id);
    assert_eq!(rel_dir, rel_id);

    assert_ne!(posix_id, unc_root_id);
    assert_ne!(posix_id, rel_id);
    assert_ne!(unc_root_id, rel_id);
    assert_eq!(reg.root().children.len(), 3);

    assert_eq!(reg.get(posix_id).unwrap().total_objects, 1);
    assert_eq!(reg.get(unc_root_id).unwrap().total_objects, 1);
    assert_eq!(reg.get(rel_id).unwrap().total_objects, 1);

    assert!(reg.is_ancestor(unc_root_id, unc_share_id));
    assert!(!reg.is_ancestor(posix_id, unc_share_id));
    assert!(!reg.is_ancestor(rel_id, unc_share_id));

    // Roundtrip through binary serialization and ensure subsequent inserts still resolve separately.
    let bin_path = tmp.path().join("roots_dir_registry.bin");
    reg.serialize_to_file(&bin_path).expect("serialize");
    let (mut loaded, _) = DirRegistry::deserialize_from_file(&bin_path).expect("deserialize");
    assert_eq!(
        loaded.record_object("file:///filesrv/a2.txt", ObjectStatus::Clean, 10, 0),
        posix_id
    );
    assert_eq!(
        loaded.record_object(r"\\filesrv\share\b2.txt", ObjectStatus::Clean, 20, 0),
        unc_share_id
    );
    assert_eq!(
        loaded.record_object("filesrv/c2.txt", ObjectStatus::Clean, 30, 0),
        rel_id
    );
    assert_eq!(loaded.get(posix_id).unwrap().total_objects, 2);
    assert_eq!(loaded.get(unc_root_id).unwrap().total_objects, 2);
    assert_eq!(loaded.get(rel_id).unwrap().total_objects, 2);
}

#[test]
fn open_readonly_rebuilds_from_wal_on_row_count_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    let mut s1 = ObjectScanSummary::new(1, "file:///mismatch/a.txt", ObjectStatus::Affected);
    s1.detector_ids = vec![DetectorId(0)];
    s1.max_severity = Some(Severity::High);
    s1.occurrence_count = 1;
    w.emit_batch(FindingBatch::new(
        vec![make_finding(1, 0, 0x11)],
        vec![s1],
        Vec::new(),
    ))
    .expect("emit 1");
    w.flush().expect("flush 1");
    drop(w);

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");

    // Snapshot index/ files from the 1-row paused state.
    let stale_index_dir = tmp.path().join("stale_index");
    fs::create_dir_all(&stale_index_dir).expect("mkdir stale");
    for entry in fs::read_dir(scan_dir.join("index")).expect("read index") {
        let entry = entry.expect("entry");
        fs::copy(entry.path(), stale_index_dir.join(entry.file_name())).expect("copy");
    }

    // Emit a second object and close without updating index/.
    let mut w2 = store.open_worker_writer(0).expect("worker 2");
    let mut s2 = ObjectScanSummary::new(2, "file:///mismatch/b.txt", ObjectStatus::Affected);
    s2.detector_ids = vec![DetectorId(0)];
    s2.max_severity = Some(Severity::High);
    s2.occurrence_count = 1;
    w2.emit_batch(FindingBatch::new(
        vec![make_finding(2, 0, 0x22)],
        vec![s2],
        Vec::new(),
    ))
    .expect("emit 2");
    w2.flush().expect("flush 2");
    drop(w2);
    store.close();
    drop(store);

    // Restore 1-row index files and patch manifest wal_valid_len to match WAL length so
    // try_load_index_from_dir succeeds with total_rows=1 while WAL has 2 indexed rows.
    let wal_len = fs::metadata(scan_dir.join("ledger").join("wal.seg"))
        .expect("wal meta")
        .len();
    for entry in fs::read_dir(&stale_index_dir).expect("read stale") {
        let entry = entry.expect("entry");
        fs::copy(entry.path(), scan_dir.join("index").join(entry.file_name())).expect("restore");
    }
    let manifest_path = scan_dir.join("index").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest")).expect("json");
    manifest["wal_valid_len"] = serde_json::json!(wal_len);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write manifest");

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(!ro.loaded_index_from_disk());
    assert_eq!(ro.live_index_snapshot().total_rows, 2);
    assert_eq!(ro.indexed_object_count(), 2);
}

#[test]
fn clean_objects_restored_by_streaming_export_resume_and_baseline() {
    use ads_sink::DiscoveryStats;
    use ads_types::SourceFingerprint;

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    let mut clean_summaries = Vec::with_capacity(2_500);
    for i in 1..=2_500u64 {
        let mut s = ObjectScanSummary::new(
            i,
            format!("file:///clean/sub_{}/f_{i}.txt", i % 10),
            ObjectStatus::Clean,
        );
        s.total_bytes = 64 + (i % 32);
        s.scanned_bytes = s.total_bytes;
        s.source_fingerprint = Some(SourceFingerprint {
            size_bytes: s.total_bytes,
            mtime_ns: Some(1_700_000_000_000 + i64::try_from(i).unwrap_or(0)),
            etag_or_inode: Some(format!("ino-{i}")),
            content_sha256: None,
        });
        clean_summaries.push(s);
    }
    w.emit_batch(FindingBatch::new(Vec::new(), clean_summaries, Vec::new()))
        .expect("emit clean batch");

    let mut aff = ObjectScanSummary::new(2_501, "file:///dirty/a.txt", ObjectStatus::Affected);
    aff.total_bytes = 512;
    aff.scanned_bytes = 512;
    aff.detector_ids = vec![DetectorId(0)];
    aff.max_severity = Some(Severity::High);
    aff.occurrence_count = 1;
    aff.source_fingerprint = Some(SourceFingerprint {
        size_bytes: 512,
        mtime_ns: Some(1_700_000_009_999),
        etag_or_inode: Some(String::from("ino-2501")),
        content_sha256: None,
    });
    w.emit_batch(FindingBatch::new(
        vec![make_finding(2_501, 0, 0x55)],
        vec![aff],
        Vec::new(),
    ))
    .expect("emit affected");
    w.flush().expect("flush");
    drop(w);

    store
        .record_discovery_checkpoint(DiscoveryStats::default())
        .expect("discovery checkpoint");

    // Live store exports must recover all 2500 Clean + 1 Affected from WAL.
    let live_resume = store.export_resume_state();
    assert_eq!(live_resume.completed_uris.len(), 2_501);
    assert_eq!(
        live_resume
            .completed_uris
            .get("file:///clean/sub_5/f_5.txt"),
        Some(&ObjectStatus::Clean)
    );
    assert_eq!(
        live_resume.completed_uris.get("file:///dirty/a.txt"),
        Some(&ObjectStatus::Affected)
    );
    let live_baseline = store.export_incremental_baseline();
    assert_eq!(live_baseline.entries.len(), 2_501);
    assert_eq!(
        live_baseline
            .entries
            .get("file:///clean/sub_5/f_5.txt")
            .expect("clean baseline entry")
            .status,
        ObjectStatus::Clean
    );

    let summary = store.finalize().expect("finalize");
    assert_eq!(summary.clean_objects, 2_500);
    assert_eq!(summary.affected_objects, 1);
    store.close();
    drop(store);

    // Lazy open_readonly must also restore all 2500 Clean + 1 Affected on export.
    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());
    assert_eq!(ro.scan_summary().clean_objects, 2_500);
    assert_eq!(ro.scan_summary().affected_objects, 1);
    let ro_resume = ro.export_resume_state();
    assert_eq!(ro_resume.completed_uris.len(), 2_501);
    let ro_baseline = ro.export_incremental_baseline();
    assert_eq!(ro_baseline.entries.len(), 2_501);
    assert_eq!(
        ro.object_summary(5).expect("clean summary").status,
        ObjectStatus::Clean
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn lazy_open_readonly_o1_ignores_corrupt_middle_wal_and_serves_object_dir_and_remediation() {
    use ads_sink::DiscoveryStats;
    use ads_store::{IndexManifest, RemediationEvent, WAL_MAGIC};
    use ads_types::{PluginFaultSummary, SourceFingerprint};

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    // Emit a Clean object first so its WAL frame sits in the middle of wal.seg, NOT in object_dir.bin.
    let mut clean1 = ObjectScanSummary::new(1, "file:///o1/clean_mid.txt", ObjectStatus::Clean);
    clean1.total_bytes = 100;
    clean1.scanned_bytes = 100;
    w.emit_batch(FindingBatch::new(Vec::new(), vec![clean1], Vec::new()))
        .expect("emit clean");

    // Emit Affected, Skipped, Errored (3 indexed objects).
    let mut aff = ObjectScanSummary::new(10, "file:///o1/aff.txt", ObjectStatus::Affected);
    aff.total_bytes = 200;
    aff.scanned_bytes = 200;
    aff.detector_ids = vec![DetectorId(1)];
    aff.max_severity = Some(Severity::Critical);
    aff.occurrence_count = 1;
    aff.distinct_value_count = 1;

    let mut skip = ObjectScanSummary::new(20, "file:///o1/skip.bin", ObjectStatus::Skipped);
    skip.total_bytes = 300;
    skip.skip_reason = Some(SkipReason::BinaryUnsupported);

    let mut err_obj = ObjectScanSummary::new(30, "file:///o1/err.txt", ObjectStatus::Errored);
    err_obj.total_bytes = 400;
    err_obj.error_kind = Some(ErrorKind::Io);
    err_obj.error_message = Some(String::from("disk error"));

    w.emit_batch(FindingBatch::new(
        vec![make_finding(10, 1, 0x77)],
        vec![aff.clone(), skip.clone(), err_obj.clone()],
        Vec::new(),
    ))
    .expect("emit indexed");
    w.flush().expect("flush");
    drop(w);

    let mut dstats = DiscoveryStats {
        discovery_finished: true,
        ..DiscoveryStats::default()
    };
    dstats.discovered_total.add(1000);
    dstats.selected_for_scan.add(1000);
    dstats.completed_scanned.add(300);
    dstats.skipped_during_scan.add(300);
    dstats.errored_during_scan.add(400);
    store
        .record_discovery_checkpoint(dstats)
        .expect("discovery cp");
    store
        .report_plugin_fault(PluginFaultSummary {
            plugin_id: String::from("test-plug"),
            fault_count: 2,
            disabled_faulted: false,
            last_error: Some(String::from("boom")),
        })
        .expect("plugin fault");

    let finalized_summary = store.finalize().expect("finalize");
    store.close();
    drop(store);

    // index/object_dir.bin must exist with 3 * 16 = 48 bytes, and manifest.json must carry O(1) tail + summary.
    let object_dir_path = scan_dir.join("index").join("object_dir.bin");
    assert!(object_dir_path.is_file(), "index/object_dir.bin must exist");
    assert_eq!(
        fs::metadata(&object_dir_path)
            .expect("object_dir meta")
            .len(),
        3 * 16
    );
    let manifest: IndexManifest = serde_json::from_slice(
        &fs::read(scan_dir.join("index").join("manifest.json")).expect("read manifest"),
    )
    .expect("parse manifest");
    assert!(manifest.last_frame_offset >= WAL_MAGIC.len() as u64);
    assert_ne!(manifest.last_frame_crc32c, 0);
    assert!(manifest.object_dir_crc32c.is_some());
    let persisted = manifest
        .persisted_summary
        .as_ref()
        .expect("persisted_summary");
    assert_eq!(persisted.remediation_count, 0);
    assert_eq!(persisted.total_distinct_values, Some(1));
    assert_eq!(persisted.discovery_stats, Some(dstats));

    // Backup clean wal.seg before corrupting the middle Clean frame.
    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let clean_wal_bytes = fs::read(&wal_path).expect("read wal");

    // Locate the Clean ObjectCheckpoint frame (second frame, right after initial Running StateTransition).
    let mut first_hdr = [0u8; 4];
    first_hdr.copy_from_slice(&clean_wal_bytes[WAL_MAGIC.len()..WAL_MAGIC.len() + 4]);
    let first_payload_len = u32::from_le_bytes(first_hdr) as usize;
    let clean_frame_offset = WAL_MAGIC.len() + 8 + first_payload_len;
    let mut clean_hdr = [0u8; 4];
    clean_hdr.copy_from_slice(&clean_wal_bytes[clean_frame_offset..clean_frame_offset + 4]);
    let clean_payload_len = u32::from_le_bytes(clean_hdr) as usize;
    assert!(clean_payload_len > 4);

    // Corrupt a payload byte inside the middle Clean frame (length of wal.seg stays identical,
    // last frame is untouched, object_dir.bin frames are untouched).
    let mut corrupted_middle = clean_wal_bytes.clone();
    corrupted_middle[clean_frame_offset + 8 + clean_payload_len / 2] ^= 0xFF;
    fs::write(&wal_path, &corrupted_middle).expect("write corrupted middle wal");

    let ro_lazy = ScanStore::open_readonly(&scan_dir).expect("O(1) lazy open_readonly");
    assert!(
        ro_lazy.loaded_index_from_disk(),
        "O(1) open_readonly must succeed without reading middle WAL frames"
    );
    assert_eq!(ro_lazy.wal_truncated_bytes(), 0);
    assert_eq!(
        ro_lazy.scan_summary().affected_objects,
        finalized_summary.affected_objects
    );
    assert_eq!(
        ro_lazy.scan_summary().clean_objects,
        finalized_summary.clean_objects
    );
    assert_eq!(
        ro_lazy.scan_summary().skipped_objects,
        finalized_summary.skipped_objects
    );
    assert_eq!(
        ro_lazy.scan_summary().errored_objects,
        finalized_summary.errored_objects
    );
    assert_eq!(ro_lazy.discovery_stats(), Some(dstats));
    assert_eq!(ro_lazy.plugin_faults().len(), 1);
    assert_eq!(ro_lazy.indexed_object_count(), 3);
    assert_eq!(ro_lazy.object_row_id(10), Some(0));
    assert_eq!(ro_lazy.object_row_id(20), Some(1));
    assert_eq!(ro_lazy.object_row_id(30), Some(2));
    assert_eq!(ro_lazy.row_id_to_object_id(0), Some(10));
    assert_eq!(ro_lazy.row_id_to_object_id(1), Some(20));
    assert_eq!(ro_lazy.row_id_to_object_id(2), Some(30));
    assert_eq!(ro_lazy.remediation_events(), Vec::new());

    // Non-Clean object_summary and read_object_findings read ONLY their target WAL frame via object_dir.bin!
    assert_eq!(ro_lazy.object_summary(10), Some(aff));
    assert_eq!(ro_lazy.object_summary(20), Some(skip));
    assert_eq!(ro_lazy.object_summary(30), Some(err_obj));
    assert_eq!(ro_lazy.read_object_findings(10).expect("findings").len(), 1);
    drop(ro_lazy);

    // Restore valid WAL, append remediation event, verify lazy open_readonly stays O(1) and returns it.
    fs::write(&wal_path, &clean_wal_bytes).expect("restore clean wal");
    let rem_ev = RemediationEvent {
        object_id: 10,
        source_uri: String::from("file:///o1/aff.txt"),
        new_fingerprint: SourceFingerprint {
            size_bytes: 200,
            mtime_ns: Some(1_800_000_000_000),
            etag_or_inode: Some(String::from("ino-10")),
            content_sha256: None,
        },
        replaced_count: 1,
        timestamp_ns: 9_000_000_001,
        mode: None,
        detector_keys: Vec::new(),
        value_hmac_count: 0,
        excluded_count: 0,
        backup_created: false,
        signatures_stripped: false,
    };
    ScanStore::append_remediation_event(&scan_dir, rem_ev.clone()).expect("append remediation");

    let ro_rem = ScanStore::open_readonly(&scan_dir).expect("open_readonly after remediation");
    assert!(ro_rem.loaded_index_from_disk());
    assert_eq!(ro_rem.wal_truncated_bytes(), 0);
    assert_eq!(ro_rem.remediation_events(), vec![rem_ev]);
    assert_eq!(
        ro_rem.object_summary(1).expect("clean via stream").status,
        ObjectStatus::Clean
    );
    let manifest_after_rem: IndexManifest = serde_json::from_slice(
        &fs::read(scan_dir.join("index").join("manifest.json")).expect("read manifest after rem"),
    )
    .expect("parse manifest after rem");
    assert_eq!(
        manifest_after_rem
            .persisted_summary
            .expect("persisted after rem")
            .remediation_count,
        1
    );
}

#[test]
fn lazy_open_readonly_falls_back_to_full_wal_replay_on_tail_or_object_dir_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    let mut aff = ObjectScanSummary::new(1, "file:///fb/a.txt", ObjectStatus::Affected);
    aff.total_bytes = 100;
    aff.detector_ids = vec![DetectorId(0)];
    aff.max_severity = Some(Severity::High);
    aff.occurrence_count = 1;
    w.emit_batch(FindingBatch::new(
        vec![make_finding(1, 0, 0x11)],
        vec![aff.clone()],
        Vec::new(),
    ))
    .expect("emit");
    w.flush().expect("flush");
    drop(w);
    store.finalize().expect("finalize");
    store.close();
    drop(store);

    let object_dir_path = scan_dir.join("index").join("object_dir.bin");
    let orig_object_dir = fs::read(&object_dir_path).expect("read object_dir");

    // 1. Corrupt object_dir.bin -> falls back to full WAL replay (loaded_index_from_disk == false).
    let mut bad_dir = orig_object_dir.clone();
    bad_dir[0] ^= 0xFF;
    fs::write(&object_dir_path, &bad_dir).expect("write bad object_dir");
    let ro_bad_dir = ScanStore::open_readonly(&scan_dir).expect("open_readonly bad object_dir");
    assert!(!ro_bad_dir.loaded_index_from_disk());
    assert_eq!(ro_bad_dir.object_summary(1), Some(aff.clone()));
    drop(ro_bad_dir);

    // 2. Missing object_dir.bin -> falls back to full WAL replay.
    fs::remove_file(&object_dir_path).expect("remove object_dir");
    let ro_missing_dir =
        ScanStore::open_readonly(&scan_dir).expect("open_readonly missing object_dir");
    assert!(!ro_missing_dir.loaded_index_from_disk());
    assert_eq!(ro_missing_dir.object_summary(1), Some(aff.clone()));
    drop(ro_missing_dir);

    // 3. Restore object_dir.bin, append corrupt bytes to WAL tail -> wal_truncated_bytes > 0 & loaded_index_from_disk == false.
    fs::write(&object_dir_path, &orig_object_dir).expect("restore object_dir");
    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let mut f = OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .expect("open wal");
    f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3])
        .expect("append corrupt tail");
    f.sync_all().expect("sync wal");
    drop(f);

    let ro_tail = ScanStore::open_readonly(&scan_dir).expect("open_readonly corrupt tail");
    assert_eq!(ro_tail.wal_truncated_bytes(), 7);
    assert!(!ro_tail.loaded_index_from_disk());
    assert_eq!(ro_tail.object_summary(1), Some(aff));
}

#[test]
fn lazy_and_fallback_open_readonly_match_scan_summary_after_resume() {
    use ads_sink::TelemetryTracker;

    let tmp = TempDir::new().expect("tempdir");
    let tel0 = Arc::new(TelemetryTracker::new());
    let store = ScanStore::create_with_telemetry(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
        Arc::clone(&tel0),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    tel0.record_discovered(300);
    tel0.record_selected(300);
    {
        let mut w0 = store.open_worker_writer(0).expect("w0");
        let mut s1 = ObjectScanSummary::new(1, "file:///res/clean.txt", ObjectStatus::Clean);
        s1.total_bytes = 100;
        s1.scanned_bytes = 100;
        let mut s2 = ObjectScanSummary::new(2, "file:///res/aff1.txt", ObjectStatus::Affected);
        s2.total_bytes = 100;
        s2.scanned_bytes = 100;
        s2.detector_ids = vec![DetectorId(0)];
        s2.max_severity = Some(Severity::High);
        s2.occurrence_count = 1;
        w0.emit_batch(FindingBatch::new(
            vec![make_finding(2, 0, 0x01)],
            vec![s1, s2],
            Vec::new(),
        ))
        .expect("emit ep0");
        w0.flush().expect("flush ep0");
    }
    tel0.finish_object(1, ObjectStatus::Clean, 100);
    tel0.finish_object(2, ObjectStatus::Affected, 100);
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause ep0");
    store.close();
    drop(store);

    // Resume with a fresh TelemetryTracker where prior objects are SkipPreScan.
    let tel1 = Arc::new(TelemetryTracker::new());
    let resumed = ScanStore::open_for_resume_with_telemetry(
        &scan_dir,
        make_governor(16 * MIB),
        Arc::clone(&tel1),
    )
    .expect("resume");
    tel1.record_discovered(300);
    tel1.record_skipped_pre_scan(200);
    tel1.record_selected(100);
    tel1.mark_discovery_finished();
    {
        let mut w1 = resumed.open_worker_writer(0).expect("w1");
        let mut s3 = ObjectScanSummary::new(3, "file:///res/aff2.txt", ObjectStatus::Affected);
        s3.total_bytes = 100;
        s3.scanned_bytes = 100;
        s3.detector_ids = vec![DetectorId(1)];
        s3.max_severity = Some(Severity::Critical);
        s3.occurrence_count = 1;
        w1.emit_batch(FindingBatch::new(
            vec![make_finding(3, 1, 0x02)],
            vec![s3],
            Vec::new(),
        ))
        .expect("emit ep1");
        w1.flush().expect("flush ep1");
    }
    tel1.finish_object(3, ObjectStatus::Affected, 100);
    resumed.finalize().expect("finalize");
    resumed.close();
    drop(resumed);

    let ro_lazy = ScanStore::open_readonly(&scan_dir).expect("lazy open_readonly");
    assert!(ro_lazy.loaded_index_from_disk());
    let lazy_sum = ro_lazy.scan_summary();
    drop(ro_lazy);

    // Force fallback WAL replay by removing object_dir.bin.
    fs::remove_file(scan_dir.join("index").join("object_dir.bin")).expect("remove object_dir");
    let ro_fallback = ScanStore::open_readonly(&scan_dir).expect("fallback open_readonly");
    assert!(!ro_fallback.loaded_index_from_disk());
    let fallback_sum = ro_fallback.scan_summary();

    assert_eq!(lazy_sum, fallback_sum);
    assert_eq!(lazy_sum.clean_objects, 1);
    assert_eq!(lazy_sum.affected_objects, 2);
    assert_eq!(lazy_sum.stats.completed_scanned.count, 3);
    assert_eq!(lazy_sum.stats.completed_scanned.bytes, 300);
}

#[test]
fn lazy_export_resume_state_preserves_indexed_status_over_later_clean() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    let mut aff = ObjectScanSummary::new(1, "file:///dup_uri.txt", ObjectStatus::Affected);
    aff.total_bytes = 100;
    aff.detector_ids = vec![DetectorId(0)];
    aff.max_severity = Some(Severity::High);
    aff.occurrence_count = 1;
    aff.source_fingerprint = Some(test_fp(100, "ino-dup"));
    let mut clean_same_uri = ObjectScanSummary::new(1, "file:///dup_uri.txt", ObjectStatus::Clean);
    clean_same_uri.total_bytes = 100;
    clean_same_uri.source_fingerprint = Some(test_fp(100, "ino-dup"));
    w.emit_batch(FindingBatch::new(
        vec![make_finding(1, 0, 0x11)],
        vec![aff, clean_same_uri],
        Vec::new(),
    ))
    .expect("emit");
    w.flush().expect("flush");
    drop(w);
    store.finalize().expect("finalize");
    store.close();
    drop(store);

    let ro_lazy = ScanStore::open_readonly(&scan_dir).expect("lazy open_readonly");
    assert!(ro_lazy.loaded_index_from_disk());
    let lazy_rs = ro_lazy.export_resume_state();
    drop(ro_lazy);

    fs::remove_file(scan_dir.join("index").join("object_dir.bin")).expect("remove object_dir");
    let ro_fallback = ScanStore::open_readonly(&scan_dir).expect("fallback open_readonly");
    assert!(!ro_fallback.loaded_index_from_disk());
    let fallback_rs = ro_fallback.export_resume_state();

    assert_eq!(lazy_rs.completed_uris, fallback_rs.completed_uris);
    assert_eq!(
        lazy_rs.completed_uris.get("file:///dup_uri.txt"),
        Some(&ObjectStatus::Affected)
    );
    assert_eq!(
        ro_fallback
            .export_incremental_baseline()
            .entries
            .get("file:///dup_uri.txt")
            .map(|e| e.status),
        Some(ObjectStatus::Affected)
    );
}

#[test]
fn append_remediation_event_rejects_mismatched_tail_metadata_with_matching_wal_len() {
    use ads_store::{IndexManifest, RemediationEvent};
    use ads_types::SourceFingerprint;

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    let mut aff = ObjectScanSummary::new(1, "file:///rem/a.txt", ObjectStatus::Affected);
    aff.total_bytes = 64;
    aff.detector_ids = vec![DetectorId(0)];
    aff.max_severity = Some(Severity::High);
    aff.occurrence_count = 1;
    w.emit_batch(FindingBatch::new(
        vec![make_finding(1, 0, 0x22)],
        vec![aff],
        Vec::new(),
    ))
    .expect("emit");
    w.flush().expect("flush");
    drop(w);
    store.finalize().expect("finalize");
    store.close();
    drop(store);

    let manifest_path = scan_dir.join("index").join("manifest.json");
    let mut manifest: IndexManifest =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("parse manifest");
    // Corrupt last_frame_crc32c while keeping wal_valid_len intact.
    manifest.last_frame_crc32c ^= 0xDEAD_BEEF;
    let bad_crc = manifest.last_frame_crc32c;
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize"),
    )
    .expect("write manifest");

    ScanStore::append_remediation_event(
        &scan_dir,
        RemediationEvent {
            object_id: 1,
            source_uri: String::from("file:///rem/a.txt"),
            new_fingerprint: SourceFingerprint {
                size_bytes: 64,
                mtime_ns: Some(1_700_000_000_000),
                etag_or_inode: Some(String::from("ino-1")),
                content_sha256: None,
            },
            replaced_count: 1,
            timestamp_ns: 1_800_000_000_000,
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        },
    )
    .expect("append remediation");

    let manifest_after: IndexManifest =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest after"))
            .expect("parse manifest after");
    assert_eq!(
        manifest_after.last_frame_crc32c, bad_crc,
        "mismatched tail metadata must prevent manifest overwrite"
    );

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(!ro.loaded_index_from_disk());
    assert_eq!(ro.remediation_events().len(), 1);
}

fn test_fp(size: u64, ino: &str) -> ads_types::SourceFingerprint {
    ads_types::SourceFingerprint {
        size_bytes: size,
        mtime_ns: Some(1_700_000_000_000),
        etag_or_inode: Some(String::from(ino)),
        content_sha256: None,
    }
}

fn assert_retry_views(
    store: &ScanStore,
    expected_resume: &std::collections::BTreeMap<String, ObjectStatus>,
) {
    let s = store.scan_summary();
    assert_eq!(s.clean_objects, 1);
    assert_eq!(s.affected_objects, 1);
    assert_eq!(s.errored_objects, 0);
    assert_eq!(s.skipped_objects, 0);
    assert_eq!(store.export_resume_state().completed_uris, *expected_resume);
    let bl = store.export_incremental_baseline();
    assert_eq!(
        bl.entries
            .get("file:///retry/to_clean.txt")
            .map(|e| e.status),
        Some(ObjectStatus::Clean)
    );
    assert_eq!(
        bl.entries
            .get("file:///retry/to_affected.txt")
            .map(|e| e.status),
        Some(ObjectStatus::Affected)
    );
}

#[test]
fn retry_errored_object_with_new_id_updates_counts_resume_baseline_and_lazy_open() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w0 = store.open_worker_writer(0).expect("worker 0");
    let mut err_to_clean =
        ObjectScanSummary::new(1, "file:///retry/to_clean.txt", ObjectStatus::Errored);
    err_to_clean.total_bytes = 128;
    err_to_clean.error_kind = Some(ErrorKind::StallTimeout);
    err_to_clean.source_fingerprint = Some(test_fp(128, "ino-1"));

    let mut err_to_affected =
        ObjectScanSummary::new(2, "file:///retry/to_affected.txt", ObjectStatus::Errored);
    err_to_affected.total_bytes = 256;
    err_to_affected.error_kind = Some(ErrorKind::Io);
    err_to_affected.source_fingerprint = Some(test_fp(256, "ino-2"));

    w0.emit_batch(FindingBatch::new(
        Vec::new(),
        vec![err_to_clean, err_to_affected],
        Vec::new(),
    ))
    .expect("emit epoch 0");
    w0.flush().expect("flush epoch 0");
    drop(w0);

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    store.close();
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(16 * MIB)).expect("resume");
    let mut w1 = resumed.open_worker_writer(0).expect("worker 1");

    let mut retried_clean =
        ObjectScanSummary::new(3, "file:///retry/to_clean.txt", ObjectStatus::Clean);
    retried_clean.total_bytes = 128;
    retried_clean.scanned_bytes = 128;
    retried_clean.source_fingerprint = Some(test_fp(128, "ino-1"));

    let mut retried_affected =
        ObjectScanSummary::new(4, "file:///retry/to_affected.txt", ObjectStatus::Affected);
    retried_affected.total_bytes = 256;
    retried_affected.scanned_bytes = 256;
    retried_affected.detector_ids = vec![DetectorId(0)];
    retried_affected.max_severity = Some(Severity::High);
    retried_affected.occurrence_count = 1;
    retried_affected.source_fingerprint = Some(test_fp(256, "ino-2"));

    w1.emit_batch(FindingBatch::new(
        vec![make_finding(4, 0, 0x33)],
        vec![retried_clean, retried_affected],
        Vec::new(),
    ))
    .expect("emit epoch 1");
    w1.flush().expect("flush epoch 1");
    drop(w1);

    let summary = resumed.finalize().expect("finalize");
    assert_eq!(summary.clean_objects, 1);
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.errored_objects, 0);
    assert_eq!(summary.skipped_objects, 0);

    let live_resume = resumed.export_resume_state();
    assert_eq!(
        live_resume.completed_uris.get("file:///retry/to_clean.txt"),
        Some(&ObjectStatus::Clean)
    );
    assert_eq!(
        live_resume
            .completed_uris
            .get("file:///retry/to_affected.txt"),
        Some(&ObjectStatus::Affected)
    );
    assert_retry_views(&resumed, &live_resume.completed_uris);

    resumed.close();
    drop(resumed);

    let ro_lazy = ScanStore::open_readonly(&scan_dir).expect("lazy open_readonly");
    assert!(ro_lazy.loaded_index_from_disk());
    assert_retry_views(&ro_lazy, &live_resume.completed_uris);
    drop(ro_lazy);

    fs::remove_file(scan_dir.join("index").join("object_dir.bin")).expect("remove object_dir");
    let ro_fallback = ScanStore::open_readonly(&scan_dir).expect("fallback open_readonly");
    assert!(!ro_fallback.loaded_index_from_disk());
    assert_retry_views(&ro_fallback, &live_resume.completed_uris);
}

#[test]
fn append_remediation_event_rejects_active_store_via_scan_lock_and_succeeds_after_close() {
    use ads_sink::SinkError;
    use ads_store::RemediationEvent;
    use ads_types::SourceFingerprint;

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).expect("worker");
    let mut aff = ObjectScanSummary::new(1, "file:///rem/lock.txt", ObjectStatus::Affected);
    aff.total_bytes = 64;
    aff.detector_ids = vec![DetectorId(0)];
    aff.max_severity = Some(Severity::High);
    aff.occurrence_count = 1;
    w.emit_batch(FindingBatch::new(
        vec![make_finding(1, 0, 0x44)],
        vec![aff],
        Vec::new(),
    ))
    .expect("emit");
    w.flush().expect("flush");
    drop(w);
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");

    let wal_path = scan_dir.join("ledger").join("wal.seg");
    let manifest_path = scan_dir.join("index").join("manifest.json");
    let wal_before = fs::read(&wal_path).expect("read wal before");
    let manifest_before = fs::read(&manifest_path).expect("read manifest before");

    let event = RemediationEvent {
        object_id: 1,
        source_uri: String::from("file:///rem/lock.txt"),
        new_fingerprint: SourceFingerprint {
            size_bytes: 64,
            mtime_ns: Some(1_700_000_000_000),
            etag_or_inode: Some(String::from("ino-lock")),
            content_sha256: None,
        },
        replaced_count: 1,
        timestamp_ns: 1_800_000_000_000,
        mode: None,
        detector_keys: Vec::new(),
        value_hmac_count: 0,
        excluded_count: 0,
        backup_created: false,
        signatures_stripped: false,
    };

    let err = ScanStore::append_remediation_event(&scan_dir, event.clone())
        .expect_err("must reject active ScanStore::create");
    assert!(
        matches!(err, SinkError::ScanAlreadyActive { .. }),
        "expected ScanAlreadyActive, got {err:?}"
    );
    assert_eq!(fs::read(&wal_path).expect("wal after err"), wal_before);
    assert_eq!(
        fs::read(&manifest_path).expect("manifest after err"),
        manifest_before
    );

    store.close();
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(16 * MIB)).expect("resume");
    let wal_resumed = fs::read(&wal_path).expect("read wal resumed");
    let err2 = ScanStore::append_remediation_event(&scan_dir, event.clone())
        .expect_err("must reject active ScanStore::open_for_resume");
    assert!(
        matches!(err2, SinkError::ScanAlreadyActive { .. }),
        "expected ScanAlreadyActive, got {err2:?}"
    );
    assert_eq!(fs::read(&wal_path).expect("wal after err2"), wal_resumed);

    resumed.finalize().expect("finalize");
    resumed.close();
    drop(resumed);

    ScanStore::append_remediation_event(&scan_dir, event).expect("append after close");

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());
    assert_eq!(ro.remediation_events().len(), 1);
}

#[test]
fn lazy_readonly_paused_giant_file_reads_occ_refs_and_findings() {
    use ads_sink::GiantFileCheckpoint;

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let giant_id = 10u64;
    let mut w = store.open_worker_writer(0).expect("worker");
    w.emit_batch(FindingBatch::new(
        vec![make_finding(giant_id, 0, 0x51)],
        Vec::new(),
        Vec::new(),
    ))
    .expect("emit batch 1");
    w.emit_batch(FindingBatch::new(
        vec![make_finding(giant_id, 1, 0x52)],
        Vec::new(),
        Vec::new(),
    ))
    .expect("emit batch 2");
    w.flush().expect("flush");
    drop(w);

    store
        .record_giant_file_checkpoint(&GiantFileCheckpoint {
            object_id: giant_id,
            source_uri: String::from("file:///giant/archive.tar"),
            source_fingerprint: None,
            watermark_byte: 1024 * 1024,
            total_bytes: 4 * 1024 * 1024,
            findings_count: 2,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        })
        .expect("giant checkpoint");
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    store.close();
    drop(store);

    let ro_lazy = ScanStore::open_readonly(&scan_dir).expect("lazy open_readonly");
    assert!(ro_lazy.loaded_index_from_disk());
    let lazy_refs = ro_lazy.object_occ_refs(giant_id);
    let lazy_findings = ro_lazy
        .read_object_findings(giant_id)
        .expect("lazy read_object_findings");
    assert_ne!(lazy_refs.len(), 0);
    assert_eq!(lazy_findings.len(), 2);
    drop(ro_lazy);

    fs::remove_file(scan_dir.join("index").join("object_dir.bin")).expect("remove object_dir");
    let ro_fallback = ScanStore::open_readonly(&scan_dir).expect("fallback open_readonly");
    assert!(!ro_fallback.loaded_index_from_disk());
    let fallback_refs = ro_fallback.object_occ_refs(giant_id);
    let fallback_findings = ro_fallback
        .read_object_findings(giant_id)
        .expect("fallback read_object_findings");
    assert_eq!(lazy_refs, fallback_refs);
    assert_eq!(lazy_findings, fallback_findings);
}

#[test]
fn export_incremental_baseline_removes_stale_entry_when_retry_has_no_fingerprint() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config_with_detectors(make_detector_manifest()),
        make_governor(16 * MIB),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let uri = "file:///retry/stale_fp_removed.txt";
    let mut w0 = store.open_worker_writer(0).expect("worker 0");
    let mut errored = ObjectScanSummary::new(1, uri, ObjectStatus::Errored);
    errored.total_bytes = 128;
    errored.error_kind = Some(ErrorKind::Io);
    errored.source_fingerprint = Some(test_fp(128, "ino-1"));
    w0.emit_batch(FindingBatch::new(Vec::new(), vec![errored], Vec::new()))
        .expect("emit epoch 0");
    w0.flush().expect("flush epoch 0");
    drop(w0);

    assert!(
        store
            .export_incremental_baseline()
            .entries
            .contains_key(uri),
        "initial Errored object with fingerprint must be recorded in baseline"
    );

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    store.close();
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor(16 * MIB)).expect("resume");
    let mut w1 = resumed.open_worker_writer(0).expect("worker 1");
    let mut retried_clean = ObjectScanSummary::new(2, uri, ObjectStatus::Clean);
    retried_clean.total_bytes = 128;
    retried_clean.scanned_bytes = 128;
    retried_clean.source_fingerprint = None;
    w1.emit_batch(FindingBatch::new(
        Vec::new(),
        vec![retried_clean],
        Vec::new(),
    ))
    .expect("emit epoch 1");
    w1.flush().expect("flush epoch 1");
    drop(w1);

    resumed.finalize().expect("finalize");
    assert!(
        !resumed
            .export_incremental_baseline()
            .entries
            .contains_key(uri),
        "retry with source_fingerprint == None must remove stale baseline entry"
    );
    resumed.close();
    drop(resumed);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(
        !ro.export_incremental_baseline().entries.contains_key(uri),
        "readonly baseline must also omit stale entry when retry has source_fingerprint == None"
    );
}

#[test]
fn dir_registry_strips_query_and_fragment_for_non_file_uris_only() {
    let mut reg = DirRegistry::new();

    let s3_dir = reg.record_object(
        "s3://bucket/folder/data.parquet?versionId=7#frag/with/slashes",
        ObjectStatus::Affected,
        1024,
        1,
    );
    reg.recompute_euler();

    assert_eq!(
        reg.get(s3_dir).expect("s3 dir").full_path,
        "s3://bucket/folder"
    );
    assert!(reg.find_by_path("s3://").is_some());
    assert!(reg.find_by_path("s3://bucket").is_some());
    assert!(reg.find_by_path("s3://bucket/folder").is_some());

    let file_dir = reg.record_object("file:///tmp/a?b#c.txt", ObjectStatus::Affected, 64, 1);
    let file_nested_dir =
        reg.record_object("file:///tmp/a?b#c/leaf.txt", ObjectStatus::Affected, 64, 1);
    reg.recompute_euler();

    assert_eq!(reg.get(file_dir).expect("file dir").full_path, "/tmp");
    assert_eq!(
        reg.get(file_nested_dir).expect("file nested dir").full_path,
        "/tmp/a?b#c"
    );
    assert!(reg.find_by_path("/tmp/a?b#c").is_some());
}

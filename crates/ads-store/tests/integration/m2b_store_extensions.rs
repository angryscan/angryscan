use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use std::thread;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink,
    ScanLifecycleState, ScanTrigger, SinkError, SkipReason, SourceCheckpoint, TelemetryTracker,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, DistinctStreamError,
    INDEX_MANIFEST_SCHEMA_VERSION, IndexManifest, RemediationEvent, SCAN_META_SCHEMA_VERSION,
    ScanMeta, ScanStore, ScanStoreConfig, StoredDistinctValue, WalRecord,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, PluginFaultSummary,
    ReadPlan, Severity, SourceFingerprint, compute_key_id,
};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

fn make_governor() -> Arc<MemoryGovernor> {
    let budget = 64 * MIB;
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(budget),
        },
        budget,
        None,
        4,
    ))
}

fn make_config(untrusted_packs_allowed: bool, untrusted_pack_ids: Vec<String>) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&[0x42; 32]),
        plan_fingerprint: [0xAB; 32],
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
        untrusted_packs_allowed,
        untrusted_pack_ids,
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    }
}

fn make_fp(tag: u64) -> SourceFingerprint {
    SourceFingerprint {
        size_bytes: 100 + tag,
        mtime_ns: Some(1_750_000_000_000 + i64::try_from(tag).unwrap_or(0)),
        etag_or_inode: Some(format!("inode-{tag}")),
        content_sha256: None,
    }
}

fn make_finding(object_id: u64, partition: u8, tag: u32) -> FindingRecord {
    let mut hmac = [0u8; 32];
    hmac[0] = partition;
    hmac[1..5].copy_from_slice(&tag.to_le_bytes());
    FindingRecord {
        object_id,
        detector_id: DetectorId(0),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256(hmac),
        masked_preview: MaskedPreview::new(format!("****{tag:04}")),
        locator: Locator::file_byte_range(format!("file:///obj_{object_id}.txt"), 0, 12),
        confidence_bp: 9500,
        detector_key: String::from("ru.inn.12"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    }
}

#[test]
fn scan_meta_untrusted_packs_roundtrip_and_legacy_defaults() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(
            true,
            vec![String::from("dev.pack"), String::from("local.pack")],
        ),
        make_governor(),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let live_meta = store.meta();
    assert!(live_meta.untrusted_packs_allowed);
    assert_eq!(
        live_meta.untrusted_pack_ids,
        vec![String::from("dev.pack"), String::from("local.pack")]
    );
    store.finalize().expect("finalize");
    drop(store);

    let disk_meta = ScanMeta::read(&scan_dir).expect("read meta.json");
    assert!(disk_meta.untrusted_packs_allowed);
    assert_eq!(
        disk_meta.untrusted_pack_ids,
        vec![String::from("dev.pack"), String::from("local.pack")]
    );

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.meta().untrusted_packs_allowed);
    assert_eq!(
        ro.meta().untrusted_pack_ids,
        vec![String::from("dev.pack"), String::from("local.pack")]
    );

    // Legacy meta.json without untrusted_packs_allowed / untrusted_pack_ids deserializes with defaults.
    let mut legacy_json: serde_json::Value =
        serde_json::from_slice(&fs::read(scan_dir.join("meta.json")).expect("read raw meta"))
            .expect("parse json");
    let obj = legacy_json.as_object_mut().expect("json object");
    obj.remove("untrusted_packs_allowed");
    obj.remove("untrusted_pack_ids");
    let legacy_meta: ScanMeta =
        serde_json::from_value(legacy_json).expect("deserialize legacy ScanMeta");
    assert_eq!(legacy_meta.schema_version, SCAN_META_SCHEMA_VERSION);
    assert!(!legacy_meta.untrusted_packs_allowed);
    assert_eq!(legacy_meta.untrusted_pack_ids, Vec::<String>::new());
}

#[test]
fn append_remediation_event_concurrent_preserves_meta_and_updates_valid_manifest() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(
        tmp.path(),
        make_config(true, vec![String::from("dev.pack")]),
        make_governor(),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        let mut s = ObjectScanSummary::new(1, "file:///a.txt", ObjectStatus::Affected);
        s.total_bytes = 128;
        s.scanned_bytes = 128;
        s.occurrence_count = 1;
        s.distinct_value_count = 1;
        s.detector_ids = vec![DetectorId(0)];
        w.emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 1)],
            vec![s],
            Vec::new(),
        ))
        .expect("emit batch");
        w.flush().expect("flush");
    }
    store.finalize().expect("finalize");
    drop(store);

    let meta_bytes_before = fs::read(scan_dir.join("meta.json")).expect("read meta before");
    let meta_before = ScanMeta::read(&scan_dir).expect("parse meta before");
    assert_eq!(meta_before.status, ScanLifecycleState::Completed);
    assert_eq!(meta_before.epoch, 0);
    assert!(meta_before.finished_at_ns.is_some());

    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let dir = scan_dir.clone();
        handles.push(thread::spawn(move || {
            for idx in 0..3u64 {
                let tag = tid * 10 + idx + 1;
                let event = RemediationEvent {
                    object_id: tag,
                    source_uri: format!("file:///remediated_{tag}.txt"),
                    new_fingerprint: make_fp(tag),
                    replaced_count: tag,
                    timestamp_ns: 2_000_000_000 + tag,
                    mode: None,
                    detector_keys: Vec::new(),
                    value_hmac_count: 0,
                    excluded_count: 0,
                    backup_created: false,
                    signatures_stripped: false,
                };
                ScanStore::append_remediation_event(&dir, event).expect("append_remediation_event");
            }
        }));
    }
    for h in handles {
        h.join().expect("join thread");
    }

    let meta_bytes_after = fs::read(scan_dir.join("meta.json")).expect("read meta after");
    assert_eq!(
        meta_bytes_before, meta_bytes_after,
        "append_remediation_event must never modify meta.json"
    );

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(
        ro.loaded_index_from_disk(),
        "manifest.wal_valid_len must stay in sync so Stage A index loads without WAL rebuild"
    );
    assert_eq!(ro.wal_truncated_bytes(), 0);
    assert_eq!(ro.meta().status, ScanLifecycleState::Completed);
    assert_eq!(ro.meta().epoch, 0);
    assert_eq!(ro.meta().untrusted_pack_ids, vec![String::from("dev.pack")]);

    let mut events = ro.remediation_events();
    assert_eq!(events.len(), 12);
    events.sort_by_key(|e| e.object_id);
    for (i, ev) in events.iter().enumerate() {
        let tid = u64::try_from(i).expect("fits u64") / 3;
        let idx = u64::try_from(i).expect("fits u64") % 3;
        let expected_tag = tid * 10 + idx + 1;
        assert_eq!(ev.object_id, expected_tag);
        assert_eq!(
            ev.source_uri,
            format!("file:///remediated_{expected_tag}.txt")
        );
        assert_eq!(ev.new_fingerprint, make_fp(expected_tag));
        assert_eq!(ev.replaced_count, expected_tag);
        assert_eq!(ev.timestamp_ns, 2_000_000_000 + expected_tag);
    }
}

#[test]
fn append_remediation_event_truncates_corrupt_tail_with_valid_manifest() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(false, Vec::new()), make_governor())
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        let mut s = ObjectScanSummary::new(1, "file:///b.txt", ObjectStatus::Affected);
        s.total_bytes = 64;
        s.scanned_bytes = 64;
        s.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![make_finding(1, 2, 10)],
            vec![s],
            Vec::new(),
        ))
        .expect("emit batch");
        w.flush().expect("flush");
    }
    store.finalize().expect("finalize");
    drop(store);

    let wal_path = scan_dir.join("ledger").join("wal.seg");
    {
        let mut wal_file = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal");
        wal_file.write_all(&[0xDE; 17]).expect("write corrupt tail");
        wal_file.sync_all().expect("sync corrupt tail");
    }
    ScanStore::append_remediation_event(
        &scan_dir,
        RemediationEvent {
            object_id: 1,
            source_uri: String::from("file:///b.txt"),
            new_fingerprint: make_fp(1),
            replaced_count: 1,
            timestamp_ns: 3_000_000_001,
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        },
    )
    .expect("append after corrupt tail");

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly A");
    assert!(ro.loaded_index_from_disk());
    assert_eq!(ro.wal_truncated_bytes(), 0);
    assert_eq!(ro.remediation_events().len(), 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn append_remediation_event_protects_stale_and_corrupt_manifest_and_errors_on_missing_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(false, Vec::new()), make_governor())
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        let mut s = ObjectScanSummary::new(1, "file:///b.txt", ObjectStatus::Affected);
        s.total_bytes = 64;
        s.scanned_bytes = 64;
        s.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![make_finding(1, 2, 10)],
            vec![s],
            Vec::new(),
        ))
        .expect("emit batch");
        w.flush().expect("flush");
    }
    store.finalize().expect("finalize");
    drop(store);

    // Intentionally stale manifest.wal_valid_len -> MUST NOT overwrite manifest as valid.
    let manifest_path = scan_dir.join("index").join("manifest.json");
    let mut manifest: IndexManifest =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("parse manifest");
    assert_eq!(manifest.schema_version, INDEX_MANIFEST_SCHEMA_VERSION);
    let stale_len = manifest.wal_valid_len.saturating_sub(10).max(8);
    manifest.wal_valid_len = stale_len;
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize stale manifest"),
    )
    .expect("write stale manifest");

    ScanStore::append_remediation_event(
        &scan_dir,
        RemediationEvent {
            object_id: 1,
            source_uri: String::from("file:///b.txt"),
            new_fingerprint: make_fp(2),
            replaced_count: 2,
            timestamp_ns: 3_000_000_002,
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        },
    )
    .expect("append with stale manifest");

    let manifest_after: IndexManifest =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest after"))
            .expect("parse manifest after");
    assert_eq!(
        manifest_after.wal_valid_len, stale_len,
        "stale manifest.wal_valid_len must never be overwritten as valid"
    );

    let ro_stale = ScanStore::open_readonly(&scan_dir).expect("open_readonly stale");
    assert!(
        !ro_stale.loaded_index_from_disk(),
        "stale manifest must force LiveObjectIndex rebuild from WAL"
    );
    assert_eq!(ro_stale.remediation_events().len(), 1);
    drop(ro_stale);

    // Corrupt manifest.json is left untouched while event is still written.
    let corrupt_manifest = b"{not valid json";
    fs::write(&manifest_path, corrupt_manifest).expect("write corrupt manifest");
    ScanStore::append_remediation_event(
        &scan_dir,
        RemediationEvent {
            object_id: 1,
            source_uri: String::from("file:///b.txt"),
            new_fingerprint: make_fp(3),
            replaced_count: 3,
            timestamp_ns: 3_000_000_003,
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        },
    )
    .expect("append with corrupt manifest");
    assert_eq!(
        fs::read(&manifest_path).expect("read corrupt manifest after"),
        corrupt_manifest
    );
    let ro_corrupt = ScanStore::open_readonly(&scan_dir).expect("open_readonly corrupt");
    assert!(!ro_corrupt.loaded_index_from_disk());
    assert_eq!(ro_corrupt.remediation_events().len(), 2);

    // Missing ledger / meta.json returns error.
    let missing_dir = tmp.path().join("nonexistent_scan");
    let err = ScanStore::append_remediation_event(
        &missing_dir,
        RemediationEvent {
            object_id: 99,
            source_uri: String::from("file:///missing.txt"),
            new_fingerprint: make_fp(99),
            replaced_count: 1,
            timestamp_ns: 1,
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        },
    )
    .expect_err("missing scan dir must fail");
    assert!(matches!(err, SinkError::Io(_)));
}

fn seed_mixed_objects_and_telemetry(store: &ScanStore, telemetry: &TelemetryTracker) {
    for bytes in [100u64, 50, 30, 20, 50] {
        telemetry.record_discovered(bytes);
    }
    telemetry.record_skipped_pre_scan(50);
    for bytes in [100u64, 50, 30, 20] {
        telemetry.record_selected(bytes);
    }
    telemetry.mark_discovery_finished();

    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        let mut s_aff = ObjectScanSummary::new(1, "file:///aff.txt", ObjectStatus::Affected);
        s_aff.total_bytes = 100;
        s_aff.scanned_bytes = 100;
        s_aff.occurrence_count = 3;
        s_aff.distinct_value_count = 2;
        s_aff.detector_ids = vec![DetectorId(0)];

        let mut s_clean = ObjectScanSummary::new(2, "file:///clean.txt", ObjectStatus::Clean);
        s_clean.total_bytes = 50;
        s_clean.scanned_bytes = 50;

        let mut s_skip = ObjectScanSummary::new(3, "file:///skip.bin", ObjectStatus::Skipped);
        s_skip.total_bytes = 30;
        s_skip.skip_reason = Some(SkipReason::BinaryUnsupported);

        let mut s_err = ObjectScanSummary::new(4, "file:///err.txt", ObjectStatus::Errored);
        s_err.total_bytes = 20;
        s_err.error_kind = Some(ErrorKind::Io);
        s_err.error_message = Some(String::from("read error"));

        w.emit_batch(FindingBatch::new(
            vec![
                make_finding(1, 0, 1),
                make_finding(1, 0, 1),
                make_finding(1, 1, 2),
            ],
            vec![s_aff, s_clean, s_skip, s_err],
            Vec::new(),
        ))
        .expect("emit batch");
        w.flush().expect("flush");
    }

    telemetry.finish_object(1, ObjectStatus::Affected, 100);
    telemetry.finish_object(2, ObjectStatus::Clean, 50);
    telemetry.finish_object(3, ObjectStatus::Skipped, 30);
    telemetry.finish_object(4, ObjectStatus::Errored, 20);
}

#[test]
fn readonly_accessors_scan_summary_discovery_stats_plugin_faults() {
    let tmp = TempDir::new().expect("tempdir");
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = ScanStore::create_with_telemetry(
        tmp.path(),
        make_config(false, Vec::new()),
        make_governor(),
        Arc::clone(&telemetry),
    )
    .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    seed_mixed_objects_and_telemetry(&store, &telemetry);

    let expected_stats = telemetry.stats();
    store
        .record_discovery_checkpoint(expected_stats)
        .expect("record discovery checkpoint");

    for (plugin_id, fault_count, disabled_faulted, msg) in [
        ("z-plugin", 1, false, "timeout"),
        ("a-plugin", 2, false, "err1"),
        ("a-plugin", 3, true, "err2"),
    ] {
        store
            .report_plugin_fault(PluginFaultSummary {
                plugin_id: String::from(plugin_id),
                fault_count,
                disabled_faulted,
                last_error: Some(String::from(msg)),
            })
            .expect("report fault");
    }

    let live_summary = store.scan_summary();
    assert_eq!(live_summary.affected_objects, 1);
    assert_eq!(live_summary.clean_objects, 1);
    assert_eq!(live_summary.skipped_objects, 1);
    assert_eq!(live_summary.errored_objects, 1);
    assert_eq!(live_summary.total_occurrences, 3);
    assert_eq!(live_summary.stats, expected_stats);
    assert!((live_summary.byte_progress_ratio - 1.0).abs() < 1e-9);

    let finalized_summary = store.finalize().expect("finalize");
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.discovery_stats(), Some(expected_stats));
    assert_eq!(
        ro.plugin_faults(),
        vec![
            PluginFaultSummary {
                plugin_id: String::from("a-plugin"),
                fault_count: 5,
                disabled_faulted: true,
                last_error: Some(String::from("err2")),
            },
            PluginFaultSummary {
                plugin_id: String::from("z-plugin"),
                fault_count: 1,
                disabled_faulted: false,
                last_error: Some(String::from("timeout")),
            },
        ]
    );

    let ro_summary = ro.scan_summary();
    assert_eq!(
        ro_summary.affected_objects,
        finalized_summary.affected_objects
    );
    assert_eq!(ro_summary.clean_objects, finalized_summary.clean_objects);
    assert_eq!(
        ro_summary.skipped_objects,
        finalized_summary.skipped_objects
    );
    assert_eq!(
        ro_summary.errored_objects,
        finalized_summary.errored_objects
    );
    assert_eq!(
        ro_summary.total_occurrences,
        finalized_summary.total_occurrences
    );
    assert_eq!(ro_summary.plugin_faults, finalized_summary.plugin_faults);
    assert_eq!(ro_summary.stats, expected_stats);
    assert!((ro_summary.byte_progress_ratio - 1.0).abs() < 1e-9);
}

#[test]
fn readonly_scan_summary_without_discovery_checkpoint_synthesizes_stats() {
    let tmp_no_cp = TempDir::new().expect("tempdir no_cp");
    let no_cp_store = ScanStore::create(
        tmp_no_cp.path(),
        make_config(false, Vec::new()),
        make_governor(),
    )
    .expect("create no_cp");
    let no_cp_dir = no_cp_store.scan_dir().to_path_buf();
    {
        let mut w = no_cp_store.open_worker_writer(0).expect("open worker");
        let mut s = ObjectScanSummary::new(1, "file:///x.txt", ObjectStatus::Affected);
        s.total_bytes = 256;
        s.scanned_bytes = 256;
        s.occurrence_count = 2;
        w.emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 1), make_finding(1, 0, 2)],
            vec![s],
            Vec::new(),
        ))
        .expect("emit batch");
    }
    no_cp_store.finalize().expect("finalize no_cp");
    drop(no_cp_store);

    let ro_no_cp = ScanStore::open_readonly(&no_cp_dir).expect("open_readonly no_cp");
    assert_eq!(ro_no_cp.discovery_stats(), None);
    let no_cp_sum = ro_no_cp.scan_summary();
    assert_eq!(no_cp_sum.affected_objects, 1);
    assert_eq!(no_cp_sum.total_occurrences, 2);
    assert_eq!(no_cp_sum.stats.completed_scanned.count, 1);
    assert_eq!(no_cp_sum.stats.completed_scanned.bytes, 256);
    assert_eq!(no_cp_sum.stats.selected_for_scan.bytes, 256);
    assert!((no_cp_sum.byte_progress_ratio - 1.0).abs() < 1e-9);
}

fn assert_streaming_rejects_non_finalized_scan() {
    let tmp_paused = TempDir::new().expect("tempdir paused");
    let paused_store = ScanStore::create(
        tmp_paused.path(),
        make_config(false, Vec::new()),
        make_governor(),
    )
    .expect("create paused");
    let paused_dir = paused_store.scan_dir().to_path_buf();
    {
        let mut w = paused_store.open_worker_writer(0).expect("open worker");
        let mut s = ObjectScanSummary::new(1, "file:///p.txt", ObjectStatus::Affected);
        s.occurrence_count = 1;
        w.emit_batch(FindingBatch::new(
            vec![make_finding(1, 0, 1)],
            vec![s],
            Vec::new(),
        ))
        .expect("emit batch");
    }
    let err_running = paused_store
        .iter_distinct_values_streaming()
        .expect_err("running scan must return NotFinalized");
    assert!(matches!(err_running, DistinctStreamError::NotFinalized));

    paused_store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    let err_paused_live = paused_store
        .iter_distinct_values_streaming()
        .expect_err("paused live scan must return NotFinalized");
    assert!(matches!(err_paused_live, DistinctStreamError::NotFinalized));
    drop(paused_store);

    let ro_paused = ScanStore::open_readonly(&paused_dir).expect("open_readonly paused");
    let err_paused_ro = ro_paused
        .iter_distinct_values_streaming()
        .expect_err("paused ro scan must return NotFinalized");
    assert!(matches!(err_paused_ro, DistinctStreamError::NotFinalized));
}

#[test]
fn iter_distinct_values_streaming_matches_eager_and_rejects_paused() {
    // 1) Completed scan with 0 findings returns Ok empty stream.
    let tmp_empty = TempDir::new().expect("tempdir empty");
    let empty_store = ScanStore::create(
        tmp_empty.path(),
        make_config(false, Vec::new()),
        make_governor(),
    )
    .expect("create empty");
    let empty_dir = empty_store.scan_dir().to_path_buf();
    empty_store.finalize().expect("finalize empty");
    drop(empty_store);

    let ro_empty = ScanStore::open_readonly(&empty_dir).expect("open_readonly empty");
    let empty_items: Vec<StoredDistinctValue> = ro_empty
        .iter_distinct_values_streaming()
        .expect("streaming on completed 0-finding scan")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect empty");
    assert_eq!(empty_items, Vec::<StoredDistinctValue>::new());

    // 2) Completed scan with values across all 64 partitions matches iter_distinct_values() 1-for-1.
    let tmp_full = TempDir::new().expect("tempdir full");
    let full_store = ScanStore::create(
        tmp_full.path(),
        make_config(false, Vec::new()),
        make_governor(),
    )
    .expect("create full");
    let full_dir = full_store.scan_dir().to_path_buf();
    {
        let mut w = full_store.open_worker_writer(0).expect("open worker");
        let mut findings = Vec::new();
        let mut summaries = Vec::new();
        for p in 0..64u8 {
            let obj_id = u64::from(p) + 1;
            for copy in 0..3u32 {
                let tag = u32::from(p) * 10 + copy;
                findings.push(make_finding(obj_id, p, tag));
            }
            let mut s =
                ObjectScanSummary::new(obj_id, format!("file:///p{p}.txt"), ObjectStatus::Affected);
            s.occurrence_count = 3;
            s.distinct_value_count = 3;
            summaries.push(s);
        }
        w.emit_batch(FindingBatch::new(findings, summaries, Vec::new()))
            .expect("emit batch");
        w.flush().expect("flush");
    }
    full_store.finalize().expect("finalize full");

    let eager_live = full_store.iter_distinct_values().expect("eager live");
    let stream_live: Vec<StoredDistinctValue> = full_store
        .iter_distinct_values_streaming()
        .expect("stream live")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect stream live");
    assert_eq!(stream_live.len(), 64 * 3);
    assert_eq!(stream_live, eager_live);
    drop(full_store);

    let ro_full = ScanStore::open_readonly(&full_dir).expect("open_readonly full");
    let eager_ro = ro_full.iter_distinct_values().expect("eager ro");
    let stream_ro: Vec<StoredDistinctValue> = ro_full
        .iter_distinct_values_streaming()
        .expect("stream ro")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect stream ro");
    assert_eq!(stream_ro, eager_ro);

    // Deleting a single partition file on a Completed scan causes NotFinalized.
    fs::remove_file(full_dir.join("distinct").join("p63.seg")).expect("remove p63.seg");
    let err_missing_seg = ro_full
        .iter_distinct_values_streaming()
        .expect_err("missing distinct segment must fail");
    assert!(matches!(err_missing_seg, DistinctStreamError::NotFinalized));

    // 3) Paused scan returns DistinctStreamError::NotFinalized.
    assert_streaming_rejects_non_finalized_scan();
}

#[test]
fn scan_meta_targets_job_id_trigger_roundtrip_and_legacy_defaults() {
    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = make_config(false, Vec::new());
    cfg.targets = vec![String::from("/data/a"), String::from("/data/b")];
    cfg.job_id = Some(String::from("nightly-job"));
    cfg.trigger = ScanTrigger::Scheduled {
        schedule_id: String::from("02-00-utc"),
    };

    let store = ScanStore::create(tmp.path(), cfg, make_governor()).expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let live_meta = store.meta();
    assert_eq!(live_meta.targets, vec!["/data/a", "/data/b"]);
    assert_eq!(live_meta.job_id.as_deref(), Some("nightly-job"));
    assert_eq!(
        live_meta.trigger,
        ScanTrigger::Scheduled {
            schedule_id: String::from("02-00-utc")
        }
    );
    store.finalize().expect("finalize");
    drop(store);

    let disk_meta = ScanMeta::read(&scan_dir).expect("read disk meta");
    assert_eq!(disk_meta.targets, vec!["/data/a", "/data/b"]);
    assert_eq!(disk_meta.job_id.as_deref(), Some("nightly-job"));
    assert_eq!(
        disk_meta.trigger,
        ScanTrigger::Scheduled {
            schedule_id: String::from("02-00-utc")
        }
    );

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.meta().targets, vec!["/data/a", "/data/b"]);
    assert_eq!(ro.meta().job_id.as_deref(), Some("nightly-job"));
    assert_eq!(ro.meta().trigger, disk_meta.trigger);

    // Legacy M2 meta.json without targets / job_id / trigger deserializes with defaults.
    let mut legacy_json: serde_json::Value =
        serde_json::from_slice(&fs::read(scan_dir.join("meta.json")).expect("read raw meta"))
            .expect("parse json");
    let obj = legacy_json.as_object_mut().expect("json object");
    obj.remove("targets");
    obj.remove("job_id");
    obj.remove("trigger");
    let legacy_meta: ScanMeta =
        serde_json::from_value(legacy_json).expect("deserialize legacy ScanMeta");
    assert_eq!(legacy_meta.schema_version, SCAN_META_SCHEMA_VERSION);
    assert_eq!(legacy_meta.targets, Vec::<String>::new());
    assert_eq!(legacy_meta.job_id, None);
    assert_eq!(legacy_meta.trigger, ScanTrigger::Manual);
}

#[test]
fn source_checkpoint_persists_in_wal_and_restores_across_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(false, Vec::new()), make_governor())
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let cp1 = SourceCheckpoint {
        object_id: 10,
        source_uri: String::from("s3://bucket/a"),
        epoch: 0,
        cursor: String::from("cursor-1"),
        ..SourceCheckpoint::default()
    };
    let cp1_updated = SourceCheckpoint {
        object_id: 12,
        source_uri: String::from("s3://bucket/a"),
        epoch: 0,
        cursor: String::from("cursor-2"),
        scanned_bytes: 4096,
        row_count: 100,
        occurrence_count: 3,
        detector_ids: vec![DetectorId(0)],
        max_severity: Some(Severity::High),
        ..SourceCheckpoint::default()
    };
    let cp2 = SourceCheckpoint {
        object_id: 11,
        source_uri: String::from("pg://db/users"),
        epoch: 0,
        cursor: String::from("lsn-999"),
        ..SourceCheckpoint::default()
    };

    store.record_source_checkpoint(&cp1).expect("record cp1");
    store
        .record_source_checkpoint(&cp1_updated)
        .expect("record cp1 updated");
    store.record_source_checkpoint(&cp2).expect("record cp2");

    let live_resume = store.export_resume_state();
    assert_eq!(
        live_resume.source_checkpoints.get("s3://bucket/a"),
        Some(&cp1_updated)
    );
    assert_eq!(
        live_resume.source_checkpoints.get("pg://db/users"),
        Some(&cp2)
    );
    assert_eq!(live_resume.next_object_id, 13);

    // Transition to Interrupted clears finished_at_ns and writes meta.json
    store
        .record_state_transition_at(ScanLifecycleState::Interrupted { epoch: 0 }, 9_999_999)
        .expect("record Interrupted");
    let interrupted_meta = ScanMeta::read(&scan_dir).expect("read interrupted meta");
    assert_eq!(
        interrupted_meta.status,
        ScanLifecycleState::Interrupted { epoch: 0 }
    );
    assert_eq!(interrupted_meta.finished_at_ns, None);

    let wal_records = store.wal_records().expect("wal_records");
    assert!(wal_records.iter().any(|r| matches!(
        r,
        WalRecord::SourceCheckpoint {
            object_id: 12,
            source_uri,
            epoch: 0,
            cursor,
            scanned_bytes: 4096,
            row_count: 100,
            occurrence_count: 3,
            detector_ids,
            max_severity: Some(Severity::High),
            has_unverified_findings: false,
            occ_refs: _,
        } if source_uri == "s3://bucket/a"
            && cursor == "cursor-2"
            && detector_ids == &[DetectorId(0)]
    )));
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    let resumed_state = resumed.export_resume_state();
    assert_eq!(
        resumed_state.source_checkpoints.get("s3://bucket/a"),
        Some(&cp1_updated)
    );
    assert_eq!(
        resumed_state.source_checkpoints.get("pg://db/users"),
        Some(&cp2)
    );
    assert!(resumed_state.next_object_id >= 13);
}

fn assert_no_raw_secrets(haystack: &str, context: &str) {
    for secret in ["p@ss", "alice", "t1", "ghp_tok", "abc", "xyz"] {
        assert!(
            !haystack.contains(secret),
            "{context} leaked secret '{secret}': {haystack}"
        );
    }
}

fn make_affected_summary(
    object_id: u64,
    uri: &str,
    total_bytes: u64,
    format: &str,
    source_id: &str,
) -> ObjectScanSummary {
    let mut summary = ObjectScanSummary::new(object_id, uri, ObjectStatus::Affected);
    summary.total_bytes = total_bytes;
    summary.scanned_bytes = total_bytes;
    summary.occurrence_count = 1;
    summary.distinct_value_count = 1;
    summary.max_severity = Some(Severity::High);
    summary.format = Some(String::from(format));
    summary.source_id = Some(String::from(source_id));
    summary.detector_ids = vec![DetectorId(0)];
    summary.source_fingerprint = Some(make_fp(object_id));
    summary
}

fn verify_sanitized_wal_records(
    wal_records: &[WalRecord],
    clean_pg: &str,
    clean_https: &str,
    file_uri: &str,
) {
    let mut saw_obj = [false; 3];
    let mut saw_src = [false; 2];
    let mut saw_giant = [false; 2];
    let mut saw_rem_pg = false;
    let mut saw_rem_https = false;
    let mut saw_rem_file = 0usize;

    for rec in wal_records {
        match rec {
            WalRecord::ObjectCheckpoint { summary, .. } => match summary.object_id {
                0 => {
                    assert_eq!(summary.uri, clean_pg);
                    saw_obj[0] = true;
                }
                1 => {
                    assert_eq!(summary.uri, clean_https);
                    saw_obj[1] = true;
                }
                2 => {
                    assert_eq!(summary.uri, file_uri);
                    saw_obj[2] = true;
                }
                _ => {}
            },
            WalRecord::SourceCheckpoint {
                object_id,
                source_uri,
                ..
            } => match object_id {
                10 => {
                    assert_eq!(source_uri, clean_pg);
                    saw_src[0] = true;
                }
                11 => {
                    assert_eq!(source_uri, file_uri);
                    saw_src[1] = true;
                }
                _ => {}
            },
            WalRecord::GiantFileCheckpoint { checkpoint, .. } => match checkpoint.object_id {
                12 => {
                    assert_eq!(checkpoint.source_uri, clean_https);
                    saw_giant[0] = true;
                }
                13 => {
                    assert_eq!(checkpoint.source_uri, file_uri);
                    saw_giant[1] = true;
                }
                _ => {}
            },
            WalRecord::RemediationEvent {
                object_id,
                source_uri,
                ..
            } => match object_id {
                0 => {
                    assert_eq!(source_uri, clean_pg);
                    saw_rem_pg = true;
                }
                1 => {
                    assert_eq!(source_uri, clean_https);
                    saw_rem_https = true;
                }
                2 => {
                    assert_eq!(source_uri, file_uri);
                    saw_rem_file += 1;
                }
                _ => {}
            },
            _ => {}
        }
    }
    assert!(
        saw_obj == [true; 3]
            && saw_src == [true; 2]
            && saw_giant == [true; 2]
            && saw_rem_pg
            && saw_rem_https
            && saw_rem_file == 2
    );
}

fn emit_and_verify_batch_uris(
    store: &ScanStore,
    scan_dir: &std::path::Path,
    raw_uris: (&str, &str, &str),
    clean_uris: (&str, &str, &str),
) {
    use ads_store::OccSegmentReader;

    let (raw_pg, raw_https, file_uri) = raw_uris;
    let (clean_pg, clean_https, _) = clean_uris;

    let mut writer = store.open_worker_writer(0).expect("open worker writer");
    let mut f0 = make_finding(0, 0, 1);
    f0.locator = Locator::file_byte_range(raw_pg, 0, 10);
    let mut f1 = make_finding(1, 1, 2);
    f1.locator = Locator::file_byte_range(raw_https, 0, 10);
    let mut f2 = make_finding(2, 2, 3);
    f2.locator = Locator::file_byte_range(file_uri, 0, 10);

    let s0 = make_affected_summary(0, raw_pg, 100, "sql", "postgres");
    let s1 = make_affected_summary(1, raw_https, 200, "text", "git");
    let s2 = make_affected_summary(2, file_uri, 300, "text", "fs");

    writer
        .emit_batch(FindingBatch::new(
            vec![f0, f1, f2],
            vec![s0, s1, s2],
            Vec::new(),
        ))
        .expect("emit batch");
    drop(writer);

    store.publish_live_snapshot();
    let snap = store.live_index_snapshot();
    let indexed_uris: Vec<String> = snap
        .iter_segments()
        .flat_map(|(_idx, seg)| (0..seg.len()).filter_map(move |r| seg.uri(r).map(str::to_owned)))
        .collect();
    assert_eq!(indexed_uris, vec![clean_pg, clean_https, file_uri]);
    assert_eq!(store.object_summary(0).expect("summary 0").uri, clean_pg);
    assert_eq!(store.object_summary(1).expect("summary 1").uri, clean_https);
    assert_eq!(store.object_summary(2).expect("summary 2").uri, file_uri);

    let occ_reader = OccSegmentReader::new(&scan_dir.join("occ"));
    for (id, expected_uri) in [(0, clean_pg), (1, clean_https), (2, file_uri)] {
        let occ = occ_reader
            .read_object_findings(id, &store.object_occ_refs(id))
            .expect("read occ");
        assert_eq!(occ[0].locator.source_uri, expected_uri);
    }
}

fn record_and_verify_checkpoints(
    store: &ScanStore,
    raw_pg: &str,
    raw_https: &str,
    clean_pg: &str,
    clean_https: &str,
    file_uri: &str,
) {
    use ads_sink::GiantFileCheckpoint;

    for (object_id, source_uri, cursor) in [(10, raw_pg, "cur-1"), (11, file_uri, "cur-2")] {
        store
            .record_source_checkpoint(&SourceCheckpoint {
                object_id,
                source_uri: String::from(source_uri),
                epoch: 0,
                cursor: String::from(cursor),
                ..SourceCheckpoint::default()
            })
            .expect("record source checkpoint");
    }

    for (object_id, source_uri) in [(12, raw_https), (13, file_uri)] {
        store
            .record_giant_file_checkpoint(&GiantFileCheckpoint {
                object_id,
                source_uri: String::from(source_uri),
                source_fingerprint: Some(make_fp(object_id)),
                watermark_byte: 5_000_000,
                total_bytes: 10_000_000,
                findings_count: 4,
                epoch: 0,
                ..GiantFileCheckpoint::default()
            })
            .expect("record giant checkpoint");
    }

    store
        .record_remediation_event(0, raw_pg, make_fp(20), 1, 1_750_000_001_000)
        .expect("remediation event pg");
    store
        .record_remediation_event(2, file_uri, make_fp(21), 1, 1_750_000_002_000)
        .expect("remediation event file");

    let resume_state = store.export_resume_state();
    assert!(resume_state.source_checkpoints.contains_key(clean_pg));
    assert!(!resume_state.source_checkpoints.contains_key(raw_pg));
    assert!(resume_state.source_checkpoints.contains_key(file_uri));
    assert!(resume_state.giant_checkpoints.contains_key(clean_https));
    assert!(!resume_state.giant_checkpoints.contains_key(raw_https));
    assert!(resume_state.giant_checkpoints.contains_key(file_uri));
    assert_eq!(store.remediation_events()[0].source_uri, clean_pg);
    assert_eq!(store.remediation_events()[1].source_uri, file_uri);
}

#[test]
fn uri_sanitization_strips_credentials_and_preserves_file_uris_everywhere() {
    let tmp = TempDir::new().expect("tempdir");

    let raw_pg = "postgres://alice:p@ss@db/app?token=t1";
    let clean_pg = "postgres://db/app?token=[REDACTED]";
    let raw_https = "https://ghp_tok@git.example/r?access_token=abc#id_token=xyz";
    let clean_https = "https://git.example/r?access_token=[REDACTED]#id_token=[REDACTED]";
    let file_uri = "file:///tmp/a?b#c@d.txt";

    let mut cfg = make_config(false, Vec::new());
    cfg.targets = vec![
        String::from(raw_pg),
        String::from(raw_https),
        String::from(file_uri),
    ];

    let store = ScanStore::create(tmp.path(), cfg, make_governor()).expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    let expected_targets = vec![
        String::from(clean_pg),
        String::from(clean_https),
        String::from(file_uri),
    ];
    assert_eq!(store.meta().targets, expected_targets);
    assert_eq!(
        ScanMeta::read(&scan_dir).expect("read meta").targets,
        expected_targets
    );
    let raw_meta_json = fs::read_to_string(scan_dir.join("meta.json")).expect("read raw meta.json");
    assert_no_raw_secrets(&raw_meta_json, "meta.json");

    emit_and_verify_batch_uris(
        &store,
        &scan_dir,
        (raw_pg, raw_https, file_uri),
        (clean_pg, clean_https, file_uri),
    );
    record_and_verify_checkpoints(&store, raw_pg, raw_https, clean_pg, clean_https, file_uri);

    store.finalize().expect("finalize");
    store.close();
    drop(store);

    for (object_id, source_uri, ts) in [
        (1, raw_https, 1_750_000_003_000),
        (2, file_uri, 1_750_000_004_000),
    ] {
        ScanStore::append_remediation_event(
            &scan_dir,
            RemediationEvent {
                object_id,
                source_uri: String::from(source_uri),
                new_fingerprint: make_fp(30 + object_id),
                replaced_count: 1,
                timestamp_ns: ts,
                mode: None,
                detector_keys: Vec::new(),
                value_hmac_count: 0,
                excluded_count: 0,
                backup_created: false,
                signatures_stripped: false,
            },
        )
        .expect("append remediation event");
    }

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    verify_sanitized_wal_records(
        &ro.wal_records().expect("wal_records"),
        clean_pg,
        clean_https,
        file_uri,
    );

    let wal_bytes = fs::read(scan_dir.join("ledger").join("wal.seg")).expect("read raw wal.seg");
    assert_no_raw_secrets(&String::from_utf8_lossy(&wal_bytes), "wal.seg");
}

#[test]
fn store_preserves_skipped_by_reason_across_pause_resume_and_lazy_readonly() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(false, Vec::new()), make_governor())
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        let mut s1 = ObjectScanSummary::new(1, "file:///enc.zip", ObjectStatus::Skipped);
        s1.total_bytes = 100;
        s1.skip_reason = Some(SkipReason::Encrypted);

        let mut s2 = ObjectScanSummary::new(2, "file:///bad.pdf", ObjectStatus::Skipped);
        s2.total_bytes = 200;
        s2.skip_reason = Some(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("unmappable_font:/SecretFontName"),
            suggested_plugin: Some(String::from("ads-extractor-pdfium")),
        });
        w.emit_batch(FindingBatch::new(Vec::new(), vec![s1, s2], Vec::new()))
            .expect("emit epoch 0");
        w.flush().expect("flush epoch 0");
    }

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    let paused_summary = store.scan_summary();
    assert_eq!(paused_summary.skipped_objects, 2);
    assert_eq!(
        paused_summary.skipped_by_reason.values().sum::<u64>(),
        paused_summary.skipped_objects
    );
    store.close();
    drop(store);

    // Resume in epoch 1 and add another skipped object.
    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    {
        let mut w = resumed.open_worker_writer(0).expect("open worker 1");
        let mut s3 = ObjectScanSummary::new(3, "file:///bin.dat", ObjectStatus::Skipped);
        s3.total_bytes = 50;
        s3.skip_reason = Some(SkipReason::BinaryUnsupported);
        w.emit_batch(FindingBatch::new(Vec::new(), vec![s3], Vec::new()))
            .expect("emit epoch 1");
        w.flush().expect("flush epoch 1");
    }
    let finalized = resumed.finalize().expect("finalize resumed");
    assert_eq!(finalized.skipped_objects, 3);
    assert_eq!(
        finalized.skipped_by_reason.values().sum::<u64>(),
        finalized.skipped_objects
    );
    assert_eq!(finalized.skipped_by_reason.get("encrypted"), Some(&1));
    assert_eq!(
        finalized
            .skipped_by_reason
            .get("escalation_unavailable:pdf:unmappable_font"),
        Some(&1)
    );
    assert_eq!(
        finalized.skipped_by_reason.get("binary_unsupported"),
        Some(&1)
    );
    resumed.close();
    drop(resumed);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    let ro_summary = ro.scan_summary();
    assert_eq!(ro_summary.skipped_by_reason, finalized.skipped_by_reason);
    assert_eq!(
        ro_summary.skipped_by_reason.values().sum::<u64>(),
        ro_summary.skipped_objects
    );

    // Backward-compatible serde deserialization of ScanSummary without `skipped_by_reason`.
    let legacy_json = r#"{
        "stats":{"discovered_total":{"count":0,"bytes":0},"selected_for_scan":{"count":0,"bytes":0},"skipped_pre_scan":{"count":0,"bytes":0},"completed_scanned":{"count":0,"bytes":0},"skipped_during_scan":{"count":0,"bytes":0},"errored_during_scan":{"count":0,"bytes":0},"discovery_finished":true},
        "affected_objects":0,"clean_objects":0,"skipped_objects":0,"errored_objects":0,"total_occurrences":0,"plugin_faults":[],"byte_progress_ratio":1.0
    }"#;
    let parsed: ads_sink::ScanSummary =
        serde_json::from_str(legacy_json).expect("legacy ScanSummary");
    assert!(parsed.skipped_by_reason.is_empty());

    // Pre-2.1 manifest without `skipped_by_reason` when `skipped_objects > 0` must fall back
    // to WAL replay and reconstruct `skipped_by_reason`.
    let manifest_path = scan_dir.join("index").join("manifest.json");
    let mut manifest_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest")).expect("json");
    if let Some(ps) = manifest_val
        .get_mut("persisted_summary")
        .and_then(|v| v.as_object_mut())
    {
        ps.remove("skipped_by_reason");
        if let Some(ss) = ps.get_mut("scan_summary").and_then(|v| v.as_object_mut()) {
            ss.remove("skipped_by_reason");
        }
    }
    fs::write(&manifest_path, serde_json::to_vec(&manifest_val).unwrap()).expect("write legacy");

    let legacy_ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly legacy manifest");
    let legacy_summary = legacy_ro.scan_summary();
    assert_eq!(legacy_summary.skipped_objects, 3);
    assert_eq!(
        legacy_summary.skipped_by_reason,
        finalized.skipped_by_reason
    );
}

#[test]
fn m3b_external_analyzer_utf8_span_and_active_analyzers_roundtrip() {
    use ads_store::ActiveAnalyzerMeta;
    use ads_types::LocatorSegment;

    let tmp = TempDir::new().expect("tempdir");
    let analyzer_meta = ActiveAnalyzerMeta {
        plugin_id: String::from("org.angryscan.onnx_ner"),
        version: String::from("0.1.0"),
        config_sha256: "a".repeat(64),
        companion_digest_sha256: "b".repeat(64),
    };
    let mut cfg = make_config(false, Vec::new());
    cfg.active_analyzers = vec![analyzer_meta.clone()];

    let store = ScanStore::create(tmp.path(), cfg, make_governor()).expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    assert_eq!(store.meta().active_analyzers, vec![analyzer_meta.clone()]);

    let mut finding = make_finding(1, 0, 1);
    finding.flags = FindingFlags::EXTERNAL_ANALYZER;
    finding.locator = Locator::new(
        "file:///data/sample.csv",
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 2,
                col: 1,
            },
            LocatorSegment::FileByteRange { start: 10, end: 50 },
            LocatorSegment::Utf8Span { start: 12, end: 34 },
        ],
    );

    let mut summary = ObjectScanSummary::new(
        1,
        String::from("file:///data/sample.csv"),
        ObjectStatus::Affected,
    );
    summary.occurrence_count = 1;
    summary.distinct_value_count = 1;
    summary.detector_ids = vec![DetectorId(0)];
    summary.max_severity = Some(Severity::High);
    summary.source_fingerprint = Some(make_fp(1));

    let mut writer = store.open_worker_writer(0).expect("open worker");
    writer
        .emit_batch(FindingBatch::new(
            vec![finding.clone()],
            vec![summary],
            Vec::new(),
        ))
        .expect("emit batch");
    writer.flush().expect("flush");
    drop(writer);

    store.finalize().expect("finalize");
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.meta().active_analyzers, vec![analyzer_meta]);
    let restored = ro.read_object_findings(1).expect("read_object_findings");
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].flags, FindingFlags::EXTERNAL_ANALYZER);
    assert_eq!(restored[0].locator, finding.locator);

    // Legacy M3a meta.json without `active_analyzers` deserializes cleanly.
    let mut legacy_json: serde_json::Value =
        serde_json::from_slice(&fs::read(scan_dir.join("meta.json")).expect("read raw meta"))
            .expect("parse json");
    let obj = legacy_json.as_object_mut().expect("json object");
    assert!(obj.remove("active_analyzers").is_some());
    let legacy_meta: ScanMeta =
        serde_json::from_value(legacy_json).expect("deserialize legacy M3a ScanMeta");
    assert_eq!(
        legacy_meta.active_analyzers,
        Vec::<ActiveAnalyzerMeta>::new()
    );

    // Empty `active_analyzers` is omitted on serialization (`skip_serializing_if`).
    let serialized_empty = serde_json::to_value(&legacy_meta).expect("serialize empty");
    assert!(
        serialized_empty
            .as_object()
            .expect("obj")
            .get("active_analyzers")
            .is_none()
    );

    // Unknown LocatorSegment variant in CBOR fails cleanly without panic.
    let mut unknown_cbor = Vec::new();
    let fake_map = ciborium::Value::Map(vec![(
        ciborium::Value::Text(String::from("FutureUnknownSegment")),
        ciborium::Value::Map(vec![]),
    )]);
    ciborium::into_writer(&fake_map, &mut unknown_cbor).expect("encode fake cbor");
    assert!(ciborium::from_reader::<LocatorSegment, _>(unknown_cbor.as_slice()).is_err());
}

#[test]
fn active_engines_roundtrip_legacy_and_resume_preservation() {
    use ads_store::{ActiveEngineMeta, SCAN_META_SCHEMA_VERSION};

    assert_eq!(SCAN_META_SCHEMA_VERSION, 1);

    let tmp = TempDir::new().expect("tempdir");
    let engine_meta = ActiveEngineMeta {
        plugin_id: String::from("org.angryscan.vectorscan"),
        version: String::from("0.1.0"),
        backend_id: String::from("vectorscan-5.4.11"),
        rules_claimed: 42,
        som_rules: 30,
        end_only_rules: 12,
        fallback_rules: 3,
    };
    let mut cfg = make_config(false, Vec::new());
    cfg.active_engines = vec![engine_meta.clone()];

    let store = ScanStore::create(tmp.path(), cfg, make_governor()).expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    assert_eq!(store.meta().active_engines, vec![engine_meta.clone()]);

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    drop(store);

    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    assert_eq!(resumed.meta().epoch, 1);
    assert_eq!(resumed.meta().active_engines, vec![engine_meta.clone()]);
    resumed.finalize().expect("finalize");
    drop(resumed);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.meta().active_engines, vec![engine_meta]);

    // Legacy meta.json without `active_engines` deserializes cleanly.
    let mut legacy_json: serde_json::Value =
        serde_json::from_slice(&fs::read(scan_dir.join("meta.json")).expect("read raw meta"))
            .expect("parse json");
    let obj = legacy_json.as_object_mut().expect("json object");
    assert!(obj.remove("active_engines").is_some());
    let legacy_meta: ScanMeta =
        serde_json::from_value(legacy_json).expect("deserialize legacy ScanMeta");
    assert_eq!(legacy_meta.schema_version, 1);
    assert_eq!(legacy_meta.active_engines, Vec::<ActiveEngineMeta>::new());

    // Empty `active_engines` is omitted on serialization (`skip_serializing_if`).
    let serialized_empty = serde_json::to_value(&legacy_meta).expect("serialize empty");
    assert!(
        serialized_empty
            .as_object()
            .expect("obj")
            .get("active_engines")
            .is_none()
    );
}

#[test]
fn report_hybrid_gave_up_zero_skips_wal_and_nonzero_persists_through_replay_and_manifest() {
    use ads_store::IndexManifest;

    let tmp = TempDir::new().expect("tempdir");
    let cfg = make_config(false, Vec::new());
    let store = ScanStore::create(tmp.path(), cfg, make_governor()).expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();
    let wal_path = scan_dir.join("ledger").join("wal.seg");

    let wal_len_before = fs::metadata(&wal_path).expect("wal meta before").len();
    store
        .report_hybrid_gave_up(0)
        .expect("zero delta should succeed");
    let wal_len_after_zero = fs::metadata(&wal_path).expect("wal meta after zero").len();
    assert_eq!(
        wal_len_after_zero, wal_len_before,
        "report_hybrid_gave_up(0) must NOT write a record to wal.seg"
    );

    store.report_hybrid_gave_up(4).expect("report 4");
    store.report_hybrid_gave_up(7).expect("report 7");
    let wal_len_after_nonzero = fs::metadata(&wal_path)
        .expect("wal meta after nonzero")
        .len();
    assert!(
        wal_len_after_nonzero > wal_len_before,
        "non-zero delta must append WalRecord::EngineMetrics to wal.seg"
    );

    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    drop(store);

    // Lazy readonly path + export_lazy_resume_state
    let ro_paused = ScanStore::open_readonly(&scan_dir).expect("open_readonly paused");
    assert_eq!(ro_paused.scan_summary().hybrid_gave_up_count, 11);
    let _lazy_resume = ro_paused.export_resume_state();
    drop(ro_paused);

    // Resume and add more gave-up counts
    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    resumed.report_hybrid_gave_up(5).expect("report 5");
    let final_summary = resumed.finalize().expect("finalize");
    assert_eq!(final_summary.hybrid_gave_up_count, 16);
    resumed.close();
    assert_eq!(resumed.report_hybrid_gave_up(0), Err(SinkError::Closed));
    drop(resumed);

    // Reopen readonly (lazy manifest path)
    let ro_manifest = ScanStore::open_readonly(&scan_dir).expect("open_readonly manifest");
    assert_eq!(ro_manifest.scan_summary().hybrid_gave_up_count, 16);
    assert!(matches!(
        ro_manifest.report_hybrid_gave_up(0),
        Err(SinkError::Io(_))
    ));
    drop(ro_manifest);

    // Legacy index/manifest.json without `hybrid_gave_up_count` deserializes cleanly as 0
    let manifest_path = scan_dir.join("index").join("manifest.json");
    let mut manifest_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("parse manifest");
    let removed = manifest_json
        .get_mut("persisted_summary")
        .and_then(|v| v.get_mut("scan_summary"))
        .and_then(|v| v.as_object_mut())
        .and_then(|obj| obj.remove("hybrid_gave_up_count"));
    assert!(removed.is_some());
    let legacy_manifest: IndexManifest =
        serde_json::from_value(manifest_json).expect("deserialize legacy manifest");
    assert_eq!(
        legacy_manifest
            .persisted_summary
            .expect("persisted_summary")
            .scan_summary
            .hybrid_gave_up_count,
        0
    );

    // Remove manifest to force full WAL replay path on open_readonly
    fs::remove_file(&manifest_path).expect("remove manifest");
    let ro_replay = ScanStore::open_readonly(&scan_dir).expect("open_readonly replay");
    assert_eq!(ro_replay.scan_summary().hybrid_gave_up_count, 16);
}

#[test]
fn source_checkpoint_records_occ_refs_and_cleans_up_on_commit_and_discard_including_lazy_readonly()
{
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(false, Vec::new()), make_governor())
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    // Emit staged findings for object 10 and object 20 without committing ObjectCheckpoint yet.
    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        w.emit_batch(FindingBatch::new(
            vec![make_finding(10, 1, 100), make_finding(20, 2, 200)],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit staged");
        w.flush().expect("flush staged");
    }

    let cp10 = SourceCheckpoint {
        object_id: 10,
        source_uri: String::from("pg://db/table_commit"),
        epoch: 0,
        cursor: String::from("row:50"),
        scanned_bytes: 2048,
        row_count: 50,
        occurrence_count: 1,
        detector_ids: vec![DetectorId(0)],
        max_severity: Some(Severity::High),
        ..SourceCheckpoint::default()
    };
    let cp20 = SourceCheckpoint {
        object_id: 20,
        source_uri: String::from("pg://db/table_discard"),
        epoch: 0,
        cursor: String::from("row:25"),
        scanned_bytes: 1024,
        row_count: 25,
        occurrence_count: 1,
        detector_ids: vec![DetectorId(0)],
        max_severity: Some(Severity::High),
        ..SourceCheckpoint::default()
    };
    store.record_source_checkpoint(&cp10).expect("cp10");
    store.record_source_checkpoint(&cp20).expect("cp20");

    // Verify WAL contains occ_refs and partial counters for cp10.
    let wal_records = store.wal_records().expect("wal_records");
    assert!(wal_records.iter().any(|r| matches!(
        r,
        WalRecord::SourceCheckpoint {
            object_id: 10,
            scanned_bytes: 2048,
            row_count: 50,
            occurrence_count: 1,
            occ_refs,
            ..
        } if !occ_refs.is_empty()
    )));

    // Commit object 10 -> must remove cp10 from source_checkpoints.
    {
        let mut w = store.open_worker_writer(0).expect("open worker");
        let s10 = make_affected_summary(10, "pg://db/table_commit", 2048, "pg", "pg");
        w.emit_batch(FindingBatch::new(Vec::new(), vec![s10], Vec::new()))
            .expect("commit 10");
        w.flush().expect("flush 10");
    }
    let live_after_commit = store.export_resume_state();
    assert!(
        !live_after_commit
            .source_checkpoints
            .contains_key("pg://db/table_commit")
    );
    assert!(
        live_after_commit
            .source_checkpoints
            .contains_key("pg://db/table_discard")
    );

    // Discard object 20 -> must remove cp20 from source_checkpoints.
    store.discard_staged_object(20).expect("discard 20");
    let live_after_discard = store.export_resume_state();
    assert!(live_after_discard.source_checkpoints.is_empty());

    // Pause so index/manifest.json is persisted (enabling lazy_readonly path).
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    drop(store);

    // Verify lazy_readonly (`export_lazy_resume_state`) also cleared both cp10 and cp20.
    let ro_lazy = ScanStore::open_readonly(&scan_dir).expect("open_readonly lazy");
    assert!(ro_lazy.loaded_index_from_disk());
    let lazy_rs = ro_lazy.export_resume_state();
    assert!(
        lazy_rs.source_checkpoints.is_empty(),
        "lazy resume state must clear source_checkpoints on ObjectCheckpoint and ObjectDiscarded"
    );
    drop(ro_lazy);

    // Verify full WAL replay path (via open_for_resume) also cleared both cp10 and cp20.
    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    assert!(resumed.export_resume_state().source_checkpoints.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn source_checkpoint_crash_recovers_runs_under_discard_gen_and_recounts_distinct_across_epochs() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(false, Vec::new()), make_governor())
        .expect("create store");
    let scan_dir = store.scan_dir().to_path_buf();

    // Epoch 0: object 5 emits values {tag=1, tag=2}, object 6 emits {tag=99} (will be discarded in ep1).
    {
        let mut w = store.open_worker_writer(0).expect("open w0");
        w.emit_batch(FindingBatch::new(
            vec![
                make_finding(5, 1, 1),
                make_finding(5, 1, 2),
                make_finding(6, 2, 99),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .expect("emit ep0");
        w.flush().expect("flush ep0");
    }
    store
        .record_source_checkpoint(&SourceCheckpoint {
            object_id: 5,
            source_uri: String::from("pg://db/orders"),
            epoch: 0,
            cursor: String::from("id:100"),
            scanned_bytes: 500,
            row_count: 100,
            occurrence_count: 2,
            detector_ids: vec![DetectorId(0)],
            max_severity: Some(Severity::High),
            ..SourceCheckpoint::default()
        })
        .expect("cp5");
    store
        .record_source_checkpoint(&SourceCheckpoint {
            object_id: 6,
            source_uri: String::from("pg://db/will_discard"),
            epoch: 0,
            cursor: String::from("id:10"),
            scanned_bytes: 100,
            row_count: 10,
            occurrence_count: 1,
            detector_ids: vec![DetectorId(0)],
            max_severity: Some(Severity::High),
            ..SourceCheckpoint::default()
        })
        .expect("cp6");

    // Simulate crash (!cleanly_paused): drop store WITHOUT Paused transition, and wipe runs/
    // to prove `recover_runs_for_previous_epoch` reconstructs runs from surviving SourceCheckpoint occ_refs.
    drop(store);
    let runs_dir = scan_dir.join("runs");
    for entry in fs::read_dir(&runs_dir).expect("read runs") {
        let p = entry.expect("entry").path();
        if p.is_file() {
            fs::remove_file(p).expect("remove run");
        }
    }

    // Resume in Epoch 1.
    let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    assert_eq!(ep1.epoch(), 1);
    let rs = ep1.export_resume_state();
    assert_eq!(
        rs.source_checkpoints
            .get("pg://db/orders")
            .map(|c| c.cursor.as_str()),
        Some("id:100")
    );
    assert!(
        !ep1.object_occ_refs(5).is_empty(),
        "finalize_wal_replay must restore staged_occ_refs for surviving SourceCheckpoint"
    );

    // Discard object 6 in Epoch 1 (e.g. CursorInvalid) and re-emit with tag=100 only.
    ep1.discard_staged_object(6).expect("discard 6");

    // Epoch 1: object 5 emits overlapping tag=2 and new tag=3.
    // Intentionally pass a stale/partial distinct_value_count=2 in ObjectScanSummary;
    // `worker.rs` two-phase recount must overwrite it to exact 3 ({tag=1, tag=2, tag=3})!
    {
        let mut w = ep1.open_worker_writer(0).expect("open w0 ep1");
        let mut s5 = ObjectScanSummary::new(5, "pg://db/orders", ObjectStatus::Affected);
        s5.total_bytes = 1000;
        s5.scanned_bytes = 1000;
        s5.occurrence_count = 4;
        s5.distinct_value_count = 2; // intentionally wrong partial count from ep1 only
        s5.detector_ids = vec![DetectorId(0)];
        s5.max_severity = Some(Severity::High);

        let mut s6 = ObjectScanSummary::new(6, "pg://db/will_discard", ObjectStatus::Affected);
        s6.total_bytes = 200;
        s6.scanned_bytes = 200;
        s6.occurrence_count = 1;
        s6.distinct_value_count = 1;
        s6.detector_ids = vec![DetectorId(0)];
        s6.max_severity = Some(Severity::High);

        w.emit_batch(FindingBatch::new(
            vec![
                make_finding(5, 1, 2),
                make_finding(5, 1, 3),
                make_finding(6, 2, 100),
            ],
            vec![s5, s6],
            Vec::new(),
        ))
        .expect("emit ep1");
        w.flush().expect("flush ep1");
    }

    ep1.finalize().expect("finalize");

    // Verify exact distinct_value_count on ObjectScanSummary for resumed object 5.
    let summary5 = ep1.object_summary(5).expect("summary 5");
    assert_eq!(
        summary5.distinct_value_count, 3,
        "two-phase recount must deduplicate overlapping values across epochs"
    );

    // Verify all 4 findings for object 5 are readable across epochs 0 and 1.
    let findings5 = ep1.read_object_findings(5).expect("read findings 5");
    assert_eq!(findings5.len(), 4);

    // Verify distinct index has {tag=1 (count 1), tag=2 (count 2), tag=3 (count 1)} for obj 5,
    // and ONLY {tag=100 (count 1)} for obj 6 (discarded tag=99 from ep0 must NOT appear!).
    let all_distinct = ep1.iter_distinct_values().expect("iter distinct");
    assert_eq!(all_distinct.len(), 4, "distinct entries: {all_distinct:?}");
    let find_val = |part: u8, tag: u32| -> Option<&StoredDistinctValue> {
        let mut h = [0u8; 32];
        h[0] = part;
        h[1..5].copy_from_slice(&tag.to_le_bytes());
        all_distinct.iter().find(|v| v.value_hmac == Hmac256(h))
    };
    assert_eq!(find_val(1, 1).map(|v| v.total_count), Some(1));
    assert_eq!(find_val(1, 2).map(|v| v.total_count), Some(2));
    assert_eq!(find_val(1, 3).map(|v| v.total_count), Some(1));
    assert_eq!(
        find_val(2, 99),
        None,
        "discarded epoch-0 finding must be excluded by discard_generation"
    );
    assert_eq!(find_val(2, 100).map(|v| v.total_count), Some(1));
}

#[test]
fn resumed_object_exact_distinct_recount_spills_with_small_threshold_and_cleans_temp_files() {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = make_config(false, Vec::new());
    // 1024 bytes / 64 bytes per HMAC = 16 entries before spilling to 64-partition temp files.
    cfg.distinct_spill_threshold_bytes = 1024;

    let mut expected_set = std::collections::HashSet::new();
    let scan_dir;

    // Epoch 0: emit tags 0..150 (spread across all 64 partitions, with intra-epoch duplicates)
    // and record SourceCheckpoint.
    {
        let store = ScanStore::create(dir.path(), cfg, make_governor()).expect("create ep0");
        scan_dir = store.scan_dir().to_path_buf();
        {
            let mut w = store.open_worker_writer(0).expect("open w0");
            let mut findings = Vec::with_capacity(180);
            for tag in 0u32..150 {
                let rec = make_finding(10, (tag % 64) as u8, tag);
                expected_set.insert(rec.value_hmac);
                findings.push(rec);
            }
            for tag in 0u32..30 {
                findings.push(make_finding(10, (tag % 64) as u8, tag));
            }
            w.emit_batch(FindingBatch::new(findings, Vec::new(), Vec::new()))
                .expect("emit ep0");
            w.flush().expect("flush ep0");
        }
        store
            .record_source_checkpoint(&SourceCheckpoint {
                object_id: 10,
                source_uri: String::from("pg://db/large_table"),
                epoch: 0,
                cursor: String::from("row:150"),
                scanned_bytes: 1500,
                row_count: 150,
                occurrence_count: 180,
                detector_ids: vec![DetectorId(0)],
                max_severity: Some(Severity::High),
                ..SourceCheckpoint::default()
            })
            .expect("record source checkpoint");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause ep0");
    }

    // Epoch 1: resume, emit overlapping tags 100..250 (plus intra-epoch duplicates), and commit.
    let ep1 = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("open_for_resume");
    assert_eq!(ep1.epoch(), 1);
    {
        let mut w = ep1.open_worker_writer(0).expect("open w0 ep1");
        let mut findings = Vec::with_capacity(180);
        for tag in 100u32..250 {
            let rec = make_finding(10, (tag % 64) as u8, tag);
            expected_set.insert(rec.value_hmac);
            findings.push(rec);
        }
        for tag in 220u32..250 {
            findings.push(make_finding(10, (tag % 64) as u8, tag));
        }
        let mut s10 = ObjectScanSummary::new(10, "pg://db/large_table", ObjectStatus::Affected);
        s10.total_bytes = 3000;
        s10.scanned_bytes = 3000;
        s10.occurrence_count = 360;
        s10.distinct_value_count = 1; // intentionally wrong; must be overwritten by spilled recount
        s10.detector_ids = vec![DetectorId(0)];
        s10.max_severity = Some(Severity::High);

        w.emit_batch(FindingBatch::new(findings, vec![s10], Vec::new()))
            .expect("emit ep1");
        w.flush().expect("flush ep1");
    }

    // Verify no temporary distinct-recount-* directories remain in runs/ after commit.
    let runs_dir = scan_dir.join("runs");
    let leftover_recount_dirs: Vec<_> = fs::read_dir(&runs_dir)
        .expect("read runs dir")
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("distinct-recount-"))
        })
        .collect();
    assert!(
        leftover_recount_dirs.is_empty(),
        "temporary recount partition directories must be cleaned up after commit: {leftover_recount_dirs:?}"
    );

    let summary10 = ep1.object_summary(10).expect("summary 10");
    assert_eq!(
        summary10.distinct_value_count,
        expected_set.len() as u64,
        "spilled exact distinct recount must match HashSet exactly (250)"
    );
    assert_eq!(summary10.distinct_value_count, 250);

    // Simulate an orphaned distinct-recount-* dir left by a SIGKILL crash; finalize() must remove it.
    let orphan_recount = runs_dir.join("distinct-recount-simulated-crash");
    fs::create_dir_all(&orphan_recount).expect("create orphan recount dir");
    fs::write(orphan_recount.join("p00.bin"), [0u8; 32]).expect("write orphan partition");

    ep1.finalize().expect("finalize");
    assert!(
        !orphan_recount.exists(),
        "cleanup_runs_dir on finalize must remove orphaned distinct-recount-* dirs"
    );
    let all_distinct = ep1.iter_distinct_values().expect("iter distinct");
    assert_eq!(all_distinct.len(), 250);
}

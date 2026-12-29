use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use std::thread;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{
    FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink, ScanLifecycleState,
    TelemetryTracker,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, MAX_TRIAGE_FILE_BYTES,
    MAX_TRIAGE_NOTE_BYTES, ObjectFilter, ObjectPageRequest, ObjectSort, RemediationEvent,
    SCAN_META_SCHEMA_VERSION, ScanMeta, ScanStore, ScanStoreConfig, ScanTriageData,
    ScanTriageStore, TRIAGE_SCHEMA_VERSION, TriageLoadWarning, TriageStatus, WAL_MAGIC,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, ObjectFlags, ReadPlan,
    Severity, SourceFingerprint, compute_key_id,
};
use fs4::fs_std::FileExt;
use serde::Serialize;
use tempfile::TempDir;

#[derive(Serialize)]
enum LegacyWalRecord {
    RemediationEvent {
        object_id: u64,
        source_uri: String,
        new_fingerprint: SourceFingerprint,
        replaced_count: u64,
        timestamp_ns: u64,
    },
}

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

fn make_config() -> ScanStoreConfig {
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
        ..ScanStoreConfig::default()
    }
}

fn make_hmac(tag: u8) -> Hmac256 {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[31] = tag;
    Hmac256(b)
}

fn make_fp(tag: u64) -> SourceFingerprint {
    SourceFingerprint {
        size_bytes: 100 + tag,
        mtime_ns: Some(1_750_000_000_000 + i64::try_from(tag).unwrap_or(0)),
        etag_or_inode: Some(format!("inode-{tag}")),
        content_sha256: None,
    }
}

fn make_finding(object_id: u64, det: u16, hmac: Hmac256) -> FindingRecord {
    FindingRecord {
        object_id,
        detector_id: DetectorId(det),
        severity: if det == 1 {
            Severity::Critical
        } else {
            Severity::High
        },
        flags: FindingFlags::EMPTY,
        value_hmac: hmac,
        masked_preview: MaskedPreview::new("****1234"),
        locator: Locator::file_byte_range(format!("file:///obj_{object_id}.txt"), 0, 12),
        confidence_bp: 9500,
        detector_key: if det == 1 {
            String::from("card.pan")
        } else {
            String::from("ru.inn.12")
        },
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    }
}

fn commit_obj(
    store: &ScanStore,
    object_id: u64,
    uri: &str,
    format: &str,
    flags: ObjectFlags,
    findings: Vec<FindingRecord>,
) {
    let mut writer = store.open_worker_writer(0).expect("open worker writer");
    let mut detector_ids: Vec<DetectorId> = findings.iter().map(|f| f.detector_id).collect();
    detector_ids.sort_unstable();
    detector_ids.dedup();
    let max_severity = findings.iter().map(|f| f.severity).max();

    let mut summary = ObjectScanSummary::new(object_id, uri, ObjectStatus::Affected);
    summary.total_bytes = 512;
    summary.scanned_bytes = 512;
    summary.detector_ids = detector_ids;
    summary.occurrence_count = findings.len() as u64;
    summary.distinct_value_count = findings.len() as u64;
    summary.format = Some(format.to_owned());
    summary.max_severity = max_severity;
    summary.object_flags = flags;

    writer
        .emit_batch(FindingBatch {
            findings,
            object_summaries: vec![summary],
            plugin_faults: Vec::new(),
            batch_bytes: None,
        })
        .expect("emit batch");
    writer.flush().expect("flush");
}

#[test]
fn segment_version_stays_1_and_by_object_flags_works_live_and_reopened() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
    let scan_dir = store.scan_dir().to_path_buf();

    commit_obj(
        &store,
        1,
        "file:///a/signed.docx",
        "docx",
        ObjectFlags::DIGITALLY_SIGNED,
        vec![make_finding(1, 0, make_hmac(1))],
    );
    commit_obj(
        &store,
        2,
        "file:///a/unverified.txt",
        "text",
        ObjectFlags::HAS_UNVERIFIED_FINDINGS | ObjectFlags::FAST_SCANNED,
        vec![make_finding(2, 1, make_hmac(2))],
    );
    commit_obj(
        &store,
        3,
        "file:///a/both.docx",
        "docx",
        ObjectFlags::DIGITALLY_SIGNED
            | ObjectFlags::HAS_UNVERIFIED_FINDINGS
            | ObjectFlags::LOCATORS_TRUNCATED,
        vec![make_finding(3, 0, make_hmac(3))],
    );
    commit_obj(
        &store,
        4,
        "file:///a/plain.txt",
        "text",
        ObjectFlags::EMPTY,
        vec![make_finding(4, 0, make_hmac(4))],
    );
    store.publish_live_snapshot();

    // Verify live in-memory by_object_flags bitmaps
    {
        let snap = store.live_index_snapshot();
        let seg = snap.segment(0).expect("segment 0");
        assert_eq!(seg.by_object_flags[0].len(), 1); // LOCATORS_TRUNCATED -> row 2 (obj 3)
        assert_eq!(seg.by_object_flags[1].len(), 1); // FAST_SCANNED -> row 1 (obj 2)
        assert_eq!(seg.by_object_flags[2].len(), 2); // HAS_UNVERIFIED_FINDINGS -> rows 1, 2
        assert_eq!(seg.by_object_flags[3].len(), 2); // DIGITALLY_SIGNED -> rows 0, 2
    }

    // Query live store with object_flags_all
    let live_signed = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            object_flags_all: Some(ObjectFlags::DIGITALLY_SIGNED),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        include_facets: true,
        ..ObjectPageRequest::default()
    });
    assert_eq!(live_signed.total_matches, 2);
    let ids: Vec<u64> = live_signed.rows.iter().map(|r| r.object_id).collect();
    assert_eq!(ids, vec![1, 3]);
    assert_eq!(
        live_signed
            .facets
            .as_ref()
            .and_then(|f| f.by_format.get("docx"))
            .copied(),
        Some(2)
    );

    store.finalize().expect("finalize");
    drop(store);

    // Verify SEGMENT_VERSION == 1 on disk in seg_0000.bin header (bytes 8..12)
    let seg_bytes = fs::read(scan_dir.join("index").join("seg_0000.bin")).expect("read seg_0000");
    assert_eq!(&seg_bytes[0..8], b"ADSISEG1");
    assert_eq!(
        u32::from_le_bytes([seg_bytes[8], seg_bytes[9], seg_bytes[10], seg_bytes[11]]),
        1,
        "SEGMENT_VERSION must remain 1"
    );

    // Reopen readonly from disk and verify by_object_flags rebuilt in memory
    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());
    {
        let snap = ro.live_index_snapshot();
        let seg = snap.segment(0).expect("segment 0");
        assert_eq!(seg.by_object_flags[0].len(), 1);
        assert_eq!(seg.by_object_flags[1].len(), 1);
        assert_eq!(seg.by_object_flags[2].len(), 2);
        assert_eq!(seg.by_object_flags[3].len(), 2);
    }

    let ro_both = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            object_flags_all: Some(
                ObjectFlags::DIGITALLY_SIGNED | ObjectFlags::HAS_UNVERIFIED_FINDINGS,
            ),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(ro_both.total_matches, 1);
    assert_eq!(ro_both.rows[0].object_id, 3);
}

#[test]
#[allow(clippy::too_many_lines)]
fn object_filter_extended_fields_and_combinations() {
    // Check is_empty() semantics first
    assert!(ObjectFilter::default().is_empty());
    assert!(
        ObjectFilter {
            object_flags_all: Some(ObjectFlags::EMPTY),
            ..ObjectFilter::default()
        }
        .is_empty()
    );
    assert!(
        !ObjectFilter {
            object_flags_all: Some(ObjectFlags::DIGITALLY_SIGNED),
            ..ObjectFilter::default()
        }
        .is_empty()
    );
    assert!(
        !ObjectFilter {
            object_ids: Some(Vec::new()),
            ..ObjectFilter::default()
        }
        .is_empty()
    );
    assert!(
        !ObjectFilter {
            excluded_object_ids: vec![1],
            ..ObjectFilter::default()
        }
        .is_empty()
    );
    assert!(
        !ObjectFilter {
            value_hmac: Some(make_hmac(0xAA)),
            ..ObjectFilter::default()
        }
        .is_empty()
    );

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
    let scan_dir = store.scan_dir().to_path_buf();

    let shared_hmac = make_hmac(0x77);
    let other_hmac = make_hmac(0x88);

    commit_obj(
        &store,
        10,
        "file:///d/1.txt",
        "text",
        ObjectFlags::DIGITALLY_SIGNED,
        vec![make_finding(10, 0, shared_hmac)],
    );
    commit_obj(
        &store,
        20,
        "file:///d/2.txt",
        "text",
        ObjectFlags::EMPTY,
        vec![make_finding(20, 0, shared_hmac)],
    );
    commit_obj(
        &store,
        30,
        "file:///d/3.txt",
        "csv",
        ObjectFlags::EMPTY,
        vec![make_finding(30, 1, other_hmac)],
    );
    store.publish_live_snapshot();

    // Before Completed (Running): value_hmac filter must return empty result
    let running_hmac = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            value_hmac: Some(shared_hmac),
            ..ObjectFilter::default()
        },
        limit: 10,
        include_facets: true,
        ..ObjectPageRequest::default()
    });
    assert_eq!(running_hmac.total_matches, 0);
    assert_eq!(running_hmac.rows.len(), 0);

    // Pause and check: still not Completed -> empty result
    store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    let paused_hmac = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            value_hmac: Some(shared_hmac),
            ..ObjectFilter::default()
        },
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(paused_hmac.total_matches, 0);
    assert_eq!(paused_hmac.rows.len(), 0);

    // Resume and finalize to Completed
    drop(store);
    let resumed = ScanStore::open_for_resume(&scan_dir, make_governor()).expect("resume");
    resumed.finalize().expect("finalize");
    drop(resumed);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());

    // value_hmac on Completed scan matches objects 10 and 20
    let completed_hmac = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            value_hmac: Some(shared_hmac),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        include_facets: true,
        ..ObjectPageRequest::default()
    });
    assert_eq!(completed_hmac.total_matches, 2);
    assert_eq!(
        completed_hmac
            .rows
            .iter()
            .map(|r| r.object_id)
            .collect::<Vec<_>>(),
        vec![10, 20]
    );

    // value_hmac + excluded_object_ids = [20] -> only object 10
    let hmac_excl = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            value_hmac: Some(shared_hmac),
            excluded_object_ids: vec![20],
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        include_facets: true,
        ..ObjectPageRequest::default()
    });
    assert_eq!(hmac_excl.total_matches, 1);
    assert_eq!(hmac_excl.rows[0].object_id, 10);
    assert_eq!(
        hmac_excl
            .facets
            .as_ref()
            .and_then(|f| f.by_format.get("text"))
            .copied(),
        Some(1)
    );

    // Unknown value_hmac -> empty
    let unknown_hmac = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            value_hmac: Some(make_hmac(0xFF)),
            ..ObjectFilter::default()
        },
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(unknown_hmac.total_matches, 0);
    assert_eq!(unknown_hmac.rows.len(), 0);

    // object_ids: Some(vec![]) -> empty
    let empty_ids = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            object_ids: Some(Vec::new()),
            ..ObjectFilter::default()
        },
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(empty_ids.total_matches, 0);
    assert_eq!(empty_ids.rows.len(), 0);

    // object_ids: Some(vec![10, 30]) + excluded_object_ids: vec![10] -> only 30
    let ids_excl = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            object_ids: Some(vec![10, 30]),
            excluded_object_ids: vec![10],
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(ids_excl.total_matches, 1);
    assert_eq!(ids_excl.rows[0].object_id, 30);
}

#[test]
fn scan_meta_display_name_and_retry_of_roundtrip_and_legacy_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = make_config();
    cfg.display_name = Some(String::from("Nightly HR Audit"));
    cfg.retry_of_scan_ulid = Some(String::from("01JPREVIOUS000000000000000"));

    let store = ScanStore::create(tmp.path(), cfg, make_governor()).expect("create");
    let scan_dir = store.scan_dir().to_path_buf();
    assert_eq!(
        store.meta().display_name.as_deref(),
        Some("Nightly HR Audit")
    );
    assert_eq!(
        store.meta().retry_of_scan_ulid.as_deref(),
        Some("01JPREVIOUS000000000000000")
    );
    store.finalize().expect("finalize");
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(ro.meta().display_name.as_deref(), Some("Nightly HR Audit"));
    assert_eq!(
        ro.meta().retry_of_scan_ulid.as_deref(),
        Some("01JPREVIOUS000000000000000")
    );

    // Legacy meta.json without display_name and retry_of_scan_ulid must deserialize cleanly.
    let legacy_json = serde_json::json!({
        "schema_version": SCAN_META_SCHEMA_VERSION,
        "scan_ulid": "01JLEGACY00000000000000000",
        "started_at_ns": 1_750_000_000_000u64,
        "status": "Completed",
        "epoch": 0u32,
        "key_id": vec![0u8; 32],
        "plan_fingerprint": vec![0u8; 32],
        "read_plan": "Full",
        "scan_profile": "default",
        "include_raw_values": false
    });
    let legacy_meta: ScanMeta =
        serde_json::from_value(legacy_json).expect("deserialize legacy ScanMeta");
    assert_eq!(legacy_meta.display_name, None);
    assert_eq!(legacy_meta.retry_of_scan_ulid, None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn remediation_event_wal_legacy_compat_enriched_fields_and_o1_remediations_json() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create_with_telemetry(
        tmp.path(),
        make_config(),
        make_governor(),
        Arc::new(TelemetryTracker::new()),
    )
    .expect("create");
    let scan_dir = store.scan_dir().to_path_buf();

    commit_obj(
        &store,
        1,
        "file:///rem/a.txt",
        "text",
        ObjectFlags::EMPTY,
        vec![make_finding(1, 0, make_hmac(0x11))],
    );
    commit_obj(
        &store,
        2,
        "file:///rem/b.txt",
        "text",
        ObjectFlags::EMPTY,
        vec![make_finding(2, 0, make_hmac(0x22))],
    );
    store.publish_live_snapshot();
    store.finalize().expect("finalize");
    drop(store);

    // Append enriched RemediationEvent #1 and #2 for object 1, and #3 for object 2
    let ev1 = RemediationEvent {
        object_id: 1,
        source_uri: String::from("file:///rem/a.txt"),
        new_fingerprint: make_fp(1),
        replaced_count: 3,
        timestamp_ns: 1_750_000_001_000,
        mode: Some(String::from("in_place")),
        detector_keys: vec![String::from("ru.inn.12")],
        value_hmac_count: 2,
        excluded_count: 1,
        backup_created: true,
        signatures_stripped: false,
    };
    let ev2 = RemediationEvent {
        object_id: 1,
        source_uri: String::from("file:///rem/a.txt"),
        new_fingerprint: make_fp(2),
        replaced_count: 1,
        timestamp_ns: 1_750_000_002_000,
        mode: Some(String::from("in_place")),
        detector_keys: vec![String::from("ru.inn.12"), String::from("card.pan")],
        value_hmac_count: 1,
        excluded_count: 0,
        backup_created: false,
        signatures_stripped: true,
    };
    ScanStore::append_remediation_event(&scan_dir, ev1.clone()).expect("append ev1");
    ScanStore::append_remediation_event(&scan_dir, ev2.clone()).expect("append ev2");

    // Verify index/remediations.json exists
    assert!(scan_dir.join("index").join("remediations.json").is_file());

    // Open readonly: must stay O(1) (loaded_index_from_disk == true) and expose counts
    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());
    assert_eq!(ro.object_remediation_count(1), 2);
    assert_eq!(ro.object_remediation_count(2), 0);
    assert_eq!(ro.object_remediation_count(999), 0);

    let page = ro.query_objects(&ObjectPageRequest {
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.rows[0].object_id, 1);
    assert_eq!(page.rows[0].remediation_count, 2);
    assert_eq!(page.rows[1].object_id, 2);
    assert_eq!(page.rows[1].remediation_count, 0);

    let by_hmac = ro
        .lookup_objects_by_value_hmac(&make_hmac(0x11))
        .expect("lookup by hmac");
    assert_eq!(by_hmac.len(), 1);
    assert_eq!(by_hmac[0].remediation_count, 2);

    let events = ro.remediation_events();
    assert_eq!(events, vec![ev1, ev2]);

    // Legacy M3 WAL frame test: write a legacy RemediationEvent CBOR frame without the 6 new fields
    let legacy_wal_path = tmp.path().join("legacy_wal.seg");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&legacy_wal_path)
            .expect("create legacy wal");
        f.write_all(WAL_MAGIC).expect("magic");
        let rec = LegacyWalRecord::RemediationEvent {
            object_id: 42,
            source_uri: String::from("file:///legacy.txt"),
            new_fingerprint: make_fp(42),
            replaced_count: 5,
            timestamp_ns: 1_750_000_009_000,
        };
        let mut payload = Vec::new();
        ciborium::into_writer(&rec, &mut payload).expect("cbor");
        let crc = crc32c::crc32c(&payload);
        f.write_all(&(u32::try_from(payload.len()).unwrap()).to_le_bytes())
            .expect("len");
        f.write_all(&crc.to_le_bytes()).expect("crc");
        f.write_all(&payload).expect("payload");
    }

    let replayed = ads_store::replay_wal_readonly(&legacy_wal_path).expect("replay legacy wal");
    assert_eq!(replayed.records.len(), 1);
    match &replayed.records[0] {
        ads_store::WalRecord::RemediationEvent {
            object_id,
            source_uri,
            replaced_count,
            mode,
            detector_keys,
            value_hmac_count,
            excluded_count,
            backup_created,
            signatures_stripped,
            ..
        } => {
            assert_eq!(*object_id, 42);
            assert_eq!(source_uri, "file:///legacy.txt");
            assert_eq!(*replaced_count, 5);
            assert_eq!(*mode, None);
            assert_eq!(detector_keys.len(), 0);
            assert_eq!(*value_hmac_count, 0);
            assert_eq!(*excluded_count, 0);
            assert!(!*backup_created);
            assert!(!*signatures_stripped);
        }
        other => panic!("expected RemediationEvent, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn triage_store_roundtrip_validation_permissions_quarantine_and_scan_lock_safety() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
    let scan_dir = store.scan_dir().to_path_buf();
    store.finalize().expect("finalize");
    drop(store);

    let triage = ScanTriageStore::new(&scan_dir);

    // 1. Empty load when triage.json does not exist
    let initial = triage.load().expect("initial load");
    assert_eq!(initial.data.schema_version, TRIAGE_SCHEMA_VERSION);
    assert!(initial.data.object_states.is_empty());
    assert!(initial.data.value_states.is_empty());
    assert!(initial.warning.is_none());

    // 2. Round-trip object_states and value_states (uppercase -> lowercase canonicalization)
    let upper_hex = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    let lower_hex = upper_hex.to_ascii_lowercase();

    triage
        .set_object_state(
            7,
            TriageStatus::QueuedForMask,
            Some(String::from("Confirmed PII in HR export")),
            1_750_000_010_000,
        )
        .expect("set_object_state");
    triage
        .set_value_state(
            upper_hex,
            TriageStatus::FalsePositive,
            Some(String::from(
                "Test token Bearer supersecret123 https://user:pass@host/path",
            )),
            1_750_000_020_000,
        )
        .expect("set_value_state");

    let loaded = triage.load().expect("load after writes");
    assert!(loaded.warning.is_none());
    assert_eq!(loaded.data.object_states.len(), 1);
    assert_eq!(
        loaded.data.object_states[&7].status,
        TriageStatus::QueuedForMask
    );
    assert_eq!(
        loaded.data.object_states[&7].note.as_deref(),
        Some("Confirmed PII in HR export")
    );
    assert_eq!(loaded.data.value_states.len(), 1);
    let val_entry = loaded
        .data
        .value_states
        .get(&lower_hex)
        .expect("canonical lowercase key");
    assert_eq!(val_entry.status, TriageStatus::FalsePositive);
    let sanitized_note = val_entry.note.as_deref().expect("note present");
    assert!(!sanitized_note.contains("supersecret123"));
    assert!(!sanitized_note.contains("user:pass"));

    // 3. Unix 0600 permissions check
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let triage_mode = fs::metadata(scan_dir.join("triage.json"))
            .expect("triage.json meta")
            .permissions()
            .mode()
            & 0o777;
        let lock_mode = fs::metadata(scan_dir.join(".triage.lock"))
            .expect(".triage.lock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(triage_mode, 0o600);
        assert_eq!(lock_mode, 0o600);
    }

    // 4. Validation errors: invalid hex, note > 512 bytes, NUL/control chars
    assert!(
        triage
            .set_value_state("not-hex", TriageStatus::Reviewed, None, 1)
            .is_err()
    );
    assert!(
        triage
            .set_value_state("abcd", TriageStatus::Reviewed, None, 1)
            .is_err()
    );
    let oversized_note = "a".repeat(MAX_TRIAGE_NOTE_BYTES + 1);
    assert!(
        triage
            .set_object_state(1, TriageStatus::Reviewed, Some(oversized_note), 1)
            .is_err()
    );
    assert!(
        triage
            .set_object_state(
                1,
                TriageStatus::Reviewed,
                Some(String::from("bad\0note")),
                1
            )
            .is_err()
    );
    assert!(
        triage
            .set_object_state(
                1,
                TriageStatus::Reviewed,
                Some(String::from("bad\x1bnote")),
                1
            )
            .is_err()
    );

    // 5. Clear states
    assert!(triage.clear_object_state(7).expect("clear object"));
    assert!(!triage.clear_object_state(7).expect("clear missing object"));
    assert!(triage.clear_value_state(upper_hex).expect("clear value"));
    let cleared = triage.load().expect("load after clear");
    assert!(cleared.data.object_states.is_empty());
    assert!(cleared.data.value_states.is_empty());

    // 6. Corrupt JSON -> quarantined to triage.json.corrupt + warning
    let triage_path = scan_dir.join("triage.json");
    fs::write(&triage_path, b"{not valid json!!!").expect("write corrupt");
    let recovered = triage.load().expect("load corrupt");
    assert_eq!(recovered.data, ScanTriageData::default());
    match recovered.warning {
        Some(TriageLoadWarning::CorruptFileQuarantined { corrupt_path, .. }) => {
            assert_eq!(corrupt_path, scan_dir.join("triage.json.corrupt"));
            assert!(corrupt_path.is_file());
        }
        other => panic!("expected CorruptFileQuarantined warning, got {other:?}"),
    }

    // 7. Oversized (> 16 MiB) triage.json -> security error (not quarantined)
    let big_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&triage_path)
        .expect("create big file");
    big_file
        .set_len(MAX_TRIAGE_FILE_BYTES + 1)
        .expect("set_len > 16 MiB");
    drop(big_file);
    assert!(triage.load().is_err());
    fs::remove_file(&triage_path).expect("remove big file");

    // 8. O_NOFOLLOW rejects symlink without overwriting target
    #[cfg(unix)]
    {
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"do-not-touch").expect("write victim");
        std::os::unix::fs::symlink(&victim, &triage_path).expect("create symlink");
        assert!(triage.load().is_err());
        assert_eq!(fs::read(&victim).expect("read victim"), b"do-not-touch");
        fs::remove_file(&triage_path).expect("remove symlink");
    }

    // 9. Exclusive scan.lock returns WouldBlock without deadlock, and deleted scan_dir returns NotFound without recreating it
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(scan_dir.join("scan.lock"))
        .expect("open scan.lock");
    FileExt::lock_exclusive(&lock_file).expect("lock_exclusive scan.lock");

    // Non-blocking load still succeeds while exclusive scan.lock is held
    let loaded_under_lock = triage.load().expect("load under exclusive scan.lock");
    assert!(loaded_under_lock.warning.is_none());

    // Mutating under exclusive scan.lock fails immediately with WouldBlock (no deadlock)
    let busy_err = triage
        .set_object_state(99, TriageStatus::Reviewed, None, 123)
        .expect_err("write under exclusive scan.lock must fail");
    assert_eq!(busy_err.kind(), std::io::ErrorKind::WouldBlock);

    // Simulate delete_scan: remove meta.json while still holding exclusive scan.lock,
    // then release lock and remove scan_dir.
    fs::remove_file(scan_dir.join("meta.json")).expect("remove meta.json under scan.lock");
    let _ = FileExt::unlock(&lock_file);
    drop(lock_file);
    fs::remove_dir_all(&scan_dir).expect("remove scan_dir");

    let not_found_err = triage
        .set_object_state(99, TriageStatus::Reviewed, None, 123)
        .expect_err("write to deleted scan must fail");
    assert_eq!(not_found_err.kind(), std::io::ErrorKind::NotFound);
    assert!(
        !scan_dir.exists(),
        "ScanTriageStore must never recreate a deleted scan directory"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn triage_store_live_store_note_sanitization_symlinks_and_schema_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
    let scan_dir = store.scan_dir().to_path_buf();

    // Live ScanStore: triage_store().load() must not deadlock, and set_object_state must return WouldBlock
    let live_triage = store.triage_store();
    let live_load = live_triage.load().expect("live load must not deadlock");
    assert_eq!(live_load.data, ScanTriageData::default());
    let live_write_err = live_triage
        .set_object_state(1, TriageStatus::Reviewed, None, 1)
        .expect_err("live write must return WouldBlock");
    assert_eq!(live_write_err.kind(), std::io::ErrorKind::WouldBlock);

    store.finalize().expect("finalize");
    drop(store);

    let triage = ScanTriageStore::new(&scan_dir);

    // Comprehensive note sanitization (embedded URIs, DSN ;password=, Bearer separators, extended keys)
    let raw_note = "Check (https://alice:pw1@db.internal/x) url=postgres://bob:pw2@pg:5432/prod \
                    host=db;password=secret456 Authorization:Bearer tok1 Bearer:tok2 \
                    client_secret=cs1 refresh_token=rt1 x-api-key=ak1";
    triage
        .set_object_state(1, TriageStatus::Reviewed, Some(String::from(raw_note)), 100)
        .expect("set_object_state with sensitive note");
    let loaded = triage.load().expect("load sanitized note");
    let note = loaded.data.object_states[&1]
        .note
        .as_deref()
        .expect("note present");
    for leaked in [
        "alice:pw1",
        "bob:pw2",
        "secret456",
        "tok1",
        "tok2",
        "cs1",
        "rt1",
        "ak1",
    ] {
        assert!(
            !note.contains(leaked),
            "note must redact '{leaked}', got: {note}"
        );
    }

    // Truncation near 512 bytes must never leave a partial `[REDACTED]` marker
    let prefix = "x".repeat(MAX_TRIAGE_NOTE_BYTES - 15);
    let edge_note = format!("{prefix} password=a");
    assert!(edge_note.len() <= MAX_TRIAGE_NOTE_BYTES);
    triage
        .set_object_state(2, TriageStatus::Reviewed, Some(edge_note), 200)
        .expect("set_object_state near 512B");
    let edge_loaded = triage.load().expect("load edge note");
    let edge_saved = edge_loaded.data.object_states[&2]
        .note
        .as_deref()
        .expect("edge note");
    assert!(edge_saved.len() <= MAX_TRIAGE_NOTE_BYTES);
    assert!(
        !edge_saved.ends_with("[REDAC")
            && !edge_saved.ends_with("[REDA")
            && !edge_saved.ends_with("[RED")
            && !edge_saved.ends_with("[RE")
            && !edge_saved.ends_with("[R")
            && !edge_saved.ends_with('['),
        "truncation must not slice [REDACTED], got tail: {}",
        &edge_saved[edge_saved.len().saturating_sub(20)..]
    );

    // Truncation near 512 bytes with multi-byte UTF-8 (Cyrillic) must not panic or slice `[REDACTED]`
    let cyrillic_note = format!("{} pwd=a", "я".repeat(252));
    assert_eq!(cyrillic_note.len(), 510);
    triage
        .set_object_state(20, TriageStatus::Reviewed, Some(cyrillic_note), 201)
        .expect("set_object_state with Cyrillic note near 512B");
    let cyr_loaded = triage.load().expect("load Cyrillic note");
    let cyr_saved = cyr_loaded.data.object_states[&20]
        .note
        .as_deref()
        .expect("Cyrillic note");
    assert!(cyr_saved.len() <= MAX_TRIAGE_NOTE_BYTES);
    assert!(!cyr_saved.ends_with("[REDAC") && !cyr_saved.ends_with('['));

    // Notes starting with `file://` or `https://` must still redact subsequent DSN/key=value secrets
    for (obj_id, raw, forbidden) in [
        (21u64, "file:///tmp/a.txt password=secret123", "secret123"),
        (
            22u64,
            "https://alice:pw@db.internal/x host=db;password=secret456",
            "secret456",
        ),
        (23u64, "https://host/path token=secret789", "secret789"),
    ] {
        triage
            .set_object_state(obj_id, TriageStatus::Reviewed, Some(String::from(raw)), 202)
            .expect("set_object_state URI-leading note");
        let l = triage.load().expect("load URI-leading note");
        let saved = l.data.object_states[&obj_id]
            .note
            .as_deref()
            .expect("saved note");
        assert!(
            !saved.contains(forbidden) && !saved.contains("alice:pw"),
            "URI-leading note must redact '{forbidden}', got: {saved}"
        );
    }

    // Invalid value_states key must be quarantined without echoing raw key content into warning.reason
    let triage_path = scan_dir.join("triage.json");
    fs::write(
        &triage_path,
        br#"{"schema_version": 1, "object_states": {}, "value_states": {"SUPER_SECRET_KEY_VALUE": {"status": "reviewed", "updated_at_ns": 1}}}"#,
    )
    .expect("write bad key");
    let bad_key = triage.load().expect("load bad key");
    match bad_key.warning {
        Some(TriageLoadWarning::CorruptFileQuarantined { reason, .. }) => {
            assert!(
                !reason.contains("SUPER_SECRET_KEY_VALUE"),
                "warning reason must not echo raw invalid key, got: {reason}"
            );
        }
        other => panic!("expected CorruptFileQuarantined, got {other:?}"),
    }

    // Unsupported schema_version -> quarantined
    fs::write(
        &triage_path,
        br#"{"schema_version": 99, "object_states": {}, "value_states": {}}"#,
    )
    .expect("write bad version");
    let bad_ver = triage.load().expect("load bad version");
    assert!(matches!(
        bad_ver.warning,
        Some(TriageLoadWarning::CorruptFileQuarantined { .. })
    ));

    // Unknown field (deny_unknown_fields) -> quarantined
    fs::write(
        &triage_path,
        br#"{"schema_version": 1, "object_states": {}, "value_states": {}, "extra": 1}"#,
    )
    .expect("write unknown field");
    let bad_field = triage.load().expect("load unknown field");
    assert!(matches!(
        bad_field.warning,
        Some(TriageLoadWarning::CorruptFileQuarantined { .. })
    ));

    // Symlink on .triage.lock must be rejected without modifying target permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let lock_path = scan_dir.join(".triage.lock");
        let _ = fs::remove_file(&lock_path);
        let target = tmp.path().join("lock_target.txt");
        fs::write(&target, b"keep-perms").expect("write target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        std::os::unix::fs::symlink(&target, &lock_path).expect("symlink .triage.lock");

        let err = triage
            .set_object_state(3, TriageStatus::Reviewed, None, 300)
            .expect_err("symlink .triage.lock must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let mode_after = fs::metadata(&target)
            .expect("target meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode_after, 0o644, "symlink target mode must remain 0644");
    }
}

#[test]
fn record_remediation_event_full_concurrent_and_legacy_wal_open_readonly() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
    let scan_dir = store.scan_dir().to_path_buf();

    commit_obj(
        &store,
        1,
        "file:///conc/a.txt",
        "text",
        ObjectFlags::EMPTY,
        vec![make_finding(1, 0, make_hmac(0x31))],
    );
    commit_obj(
        &store,
        2,
        "file:///conc/b.txt",
        "text",
        ObjectFlags::EMPTY,
        vec![make_finding(2, 0, make_hmac(0x32))],
    );
    store.publish_live_snapshot();

    // Concurrent record_remediation_event_full calls across 4 threads before finalize()
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let s = store.clone();
        handles.push(thread::spawn(move || {
            for i in 0..3u64 {
                let obj_id = if (tid + i) % 2 == 0 { 1 } else { 2 };
                s.record_remediation_event_full(RemediationEvent {
                    object_id: obj_id,
                    source_uri: format!("file:///conc/{obj_id}.txt"),
                    new_fingerprint: make_fp(tid * 10 + i),
                    replaced_count: 1,
                    timestamp_ns: 1_750_000_000_000 + tid * 10 + i,
                    mode: Some(String::from("in_place")),
                    detector_keys: vec![String::from("ru.inn.12")],
                    value_hmac_count: 1,
                    excluded_count: 0,
                    backup_created: true,
                    signatures_stripped: false,
                })
                .expect("record_remediation_event_full");
            }
        }));
    }
    for h in handles {
        h.join().expect("join thread");
    }

    store.finalize().expect("finalize");
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert!(ro.loaded_index_from_disk());
    assert_eq!(ro.object_remediation_count(1), 6);
    assert_eq!(ro.object_remediation_count(2), 6);
    assert_eq!(ro.remediation_events().len(), 12);
    drop(ro);

    // Append a legacy M3 RemediationEvent frame directly to wal.seg and verify open_readonly
    let wal_path = scan_dir.join("ledger").join("wal.seg");
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal append");
        let rec = LegacyWalRecord::RemediationEvent {
            object_id: 1,
            source_uri: String::from("file:///conc/a.txt"),
            new_fingerprint: make_fp(999),
            replaced_count: 2,
            timestamp_ns: 1_750_000_999_000,
        };
        let mut payload = Vec::new();
        ciborium::into_writer(&rec, &mut payload).expect("cbor");
        let crc = crc32c::crc32c(&payload);
        f.write_all(&(u32::try_from(payload.len()).unwrap()).to_le_bytes())
            .expect("len");
        f.write_all(&crc.to_le_bytes()).expect("crc");
        f.write_all(&payload).expect("payload");
        f.sync_all().expect("sync");
    }

    let ro_legacy = ScanStore::open_readonly(&scan_dir).expect("open_readonly with legacy wal");
    assert_eq!(ro_legacy.object_remediation_count(1), 7);
    assert_eq!(ro_legacy.remediation_counts_snapshot().get(&1), Some(&7));
    assert_eq!(ro_legacy.remediation_counts_snapshot().get(&2), Some(&6));
    assert_eq!(ro_legacy.remediation_events().len(), 13);
}

#[test]
fn object_flags_unknown_bit_and_snapshot_value_hmac_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");

    let custom_flag = ObjectFlags::from_bits_retain(1 << 10);
    commit_obj(
        &store,
        1,
        "file:///u/with_unknown.txt",
        "text",
        ObjectFlags::DIGITALLY_SIGNED | custom_flag,
        vec![make_finding(1, 0, make_hmac(0x51))],
    );
    commit_obj(
        &store,
        2,
        "file:///u/without_unknown.txt",
        "text",
        ObjectFlags::DIGITALLY_SIGNED,
        vec![make_finding(2, 0, make_hmac(0x52))],
    );
    store.publish_live_snapshot();

    // Unknown bit outside 0..4 matches only object 1
    let res = store.query_objects(&ObjectPageRequest {
        filter: ObjectFilter {
            object_flags_all: Some(ObjectFlags::DIGITALLY_SIGNED | custom_flag),
            ..ObjectFilter::default()
        },
        sort: ObjectSort::ObjectIdAsc,
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(res.total_matches, 1);
    assert_eq!(res.rows[0].object_id, 1);

    // Direct query_objects_in_snapshot with value_hmac must fail closed (empty result)
    let snap = store.live_index_snapshot();
    let direct = ads_store::analytics::query_objects_in_snapshot(
        &snap,
        &ObjectPageRequest {
            filter: ObjectFilter {
                value_hmac: Some(make_hmac(0x51)),
                ..ObjectFilter::default()
            },
            limit: 10,
            ..ObjectPageRequest::default()
        },
    );
    assert_eq!(direct.total_matches, 0);
    assert_eq!(direct.rows.len(), 0);
}

#[test]
fn triage_entry_unknown_field_raw_value_quarantines_file() {
    let valid_hmac = "a".repeat(64);

    // Case 1: unknown field "raw_value" inside object_states
    {
        let tmp = TempDir::new().expect("tempdir");
        let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
        let scan_dir = store.scan_dir().to_path_buf();
        store.finalize().expect("finalize");
        drop(store);

        let triage_path = scan_dir.join("triage.json");
        let payload = serde_json::json!({
            "schema_version": TRIAGE_SCHEMA_VERSION,
            "object_states": {
                "1": {
                    "status": "reviewed",
                    "updated_at_ns": 1_750_000_000_000u64,
                    "raw_value": "secret-leak"
                }
            },
            "value_states": {}
        });
        fs::write(
            &triage_path,
            serde_json::to_vec_pretty(&payload).expect("serialize"),
        )
        .expect("write triage.json");

        let triage_store = ScanTriageStore::new(&scan_dir);
        let loaded = triage_store.load().expect("load should quarantine");
        assert_eq!(loaded.data, ScanTriageData::default());
        match loaded.warning {
            Some(TriageLoadWarning::CorruptFileQuarantined { corrupt_path, .. }) => {
                assert_eq!(corrupt_path, scan_dir.join("triage.json.corrupt"));
                assert!(corrupt_path.is_file());
                assert!(!triage_path.exists());
            }
            other => panic!("expected CorruptFileQuarantined warning, got {other:?}"),
        }
    }

    // Case 2: unknown field "raw_value" inside value_states
    {
        let tmp = TempDir::new().expect("tempdir");
        let store = ScanStore::create(tmp.path(), make_config(), make_governor()).expect("create");
        let scan_dir = store.scan_dir().to_path_buf();
        store.finalize().expect("finalize");
        drop(store);

        let triage_path = scan_dir.join("triage.json");
        let payload = serde_json::json!({
            "schema_version": TRIAGE_SCHEMA_VERSION,
            "object_states": {},
            "value_states": {
                valid_hmac: {
                    "status": "false_positive",
                    "updated_at_ns": 1_750_000_000_000u64,
                    "raw_value": "secret-leak"
                }
            }
        });
        fs::write(
            &triage_path,
            serde_json::to_vec_pretty(&payload).expect("serialize"),
        )
        .expect("write triage.json");

        let triage_store = ScanTriageStore::new(&scan_dir);
        let loaded = triage_store.load().expect("load should quarantine");
        assert_eq!(loaded.data, ScanTriageData::default());
        match loaded.warning {
            Some(TriageLoadWarning::CorruptFileQuarantined { corrupt_path, .. }) => {
                assert_eq!(corrupt_path, scan_dir.join("triage.json.corrupt"));
                assert!(corrupt_path.is_file());
                assert!(!triage_path.exists());
            }
            other => panic!("expected CorruptFileQuarantined warning, got {other:?}"),
        }
    }
}

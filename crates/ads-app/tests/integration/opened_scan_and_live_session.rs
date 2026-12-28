#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ads_app::{
    AppError, DistinctPageRequest, DistinctSort, Hmac256, InMemoryKeystoreBackend,
    MAX_DISTINCT_PAGE_LIMIT, MAX_DISTINCT_PAGE_OFFSET, ObjectPageRequest, ObjectSort,
    ScanLifecycleState, ScanOutputTarget, ScanSource, StartScanOptions, StreamExportFormat,
    TrustConfig, Workspace, WorkspaceOpenOptions, WorkspaceStore, start_scan,
};
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_sink::SinkError;
use ads_types::SourceFingerprint;
use ciborium::cbor;
use crossbeam_channel::{Receiver, bounded};
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn cbor_detector(
    key: &str,
    version: &str,
    pattern: &str,
    boundary_left: &str,
    boundary_right: &str,
    severity: &str,
    normalizer: &str,
) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => version,
        "severity" => severity,
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => boundary_left, "right" => boundary_right },
        "normalizer" => normalizer,
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 3.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "PreserveFormat",
            "keep_first" => 2,
            "keep_last" => 2,
            "mask_char" => '*'
        }
    })
    .expect("detector cbor")
}

fn build_signed_pack_bytes(
    sk: &SigningKey,
    pack_id: &str,
    pack_version: &str,
    detectors: &[ciborium::Value],
) -> Vec<u8> {
    let locales: BTreeMap<&str, &str> = BTreeMap::new();
    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => pack_version,
        "min_engine_abi" => 1,
        "detectors" => detectors,
        "dictionaries" => {
            "bin_tables" => {},
            "fst_sets" => {}
        },
        "locales" => locales
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let key_id = compute_pack_key_id(sk.verifying_key().as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&compressed);
    out
}

fn make_card_detector() -> ciborium::Value {
    cbor_detector(
        "global.payment.card",
        "1.0.0",
        r"\d{4}-\d{4}-\d{4}-\d{4}",
        "Digit",
        "Digit",
        "critical",
        "DigitsOnly",
    )
}

fn make_inn_detector() -> ciborium::Value {
    cbor_detector(
        "test.inn",
        "1.0.0",
        r"\d{12}",
        "Digit",
        "Digit",
        "high",
        "DigitsOnly",
    )
}

fn setup_workspace(ws_dir: &Path, seed: u8) -> Workspace {
    let sk = signing_key(seed);
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init workspace dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let pack_bytes = build_signed_pack_bytes(
        &sk,
        "pack.live.test",
        "1.0.0",
        &[make_inn_detector(), make_card_detector()],
    );
    fs::write(
        store.paths().packs_dir().join("live_test.adspack"),
        pack_bytes,
    )
    .expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

/// Custom `DataSource` that emits `first_batch`, waits until `release_rx` fires (or `cancel()`
/// is signalled), and then emits `second_batch`.
struct GatedMemorySource {
    first_batch: Vec<(PathBuf, Vec<u8>)>,
    second_batch: Vec<(PathBuf, Vec<u8>)>,
    release_rx: Receiver<()>,
}

impl GatedMemorySource {
    fn make_object(path: &Path, bytes: &[u8]) -> DiscoveredObject {
        let uri = format!("file://{}", path.to_string_lossy());
        DiscoveredObject {
            uri,
            source_id: String::from("fs"),
            file_name: path.file_name().map(|n| n.to_string_lossy().into_owned()),
            extension: path.extension().map(|e| e.to_string_lossy().into_owned()),
            mime_hint: None,
            total_bytes: bytes.len() as u64,
            source_fingerprint: Some(SourceFingerprint {
                size_bytes: bytes.len() as u64,
                mtime_ns: Some(1_700_000_000_000_000_000),
                etag_or_inode: None,
                content_sha256: None,
            }),
            opaque_key: path.to_string_lossy().into_owned(),
        }
    }
}

impl DataSource for GatedMemorySource {
    fn source_id(&self) -> &'static str {
        "fs"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        // Ensure `ads_store::LIVE_PUBLISH_INTERVAL` (50 ms) has elapsed before committing
        // `first_batch` so the worker publishes a live index snapshot while the scan is active.
        std::thread::sleep(Duration::from_millis(60));
        for (path, bytes) in &self.first_batch {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            if !emit(DiscoveryEvent::Object(Self::make_object(path, bytes))) {
                return Ok(());
            }
        }

        loop {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            match self.release_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(()) | Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            }
        }

        for (path, bytes) in &self.second_batch {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            if !emit(DiscoveryEvent::Object(Self::make_object(path, bytes))) {
                return Ok(());
            }
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let path = PathBuf::from(&object.opaque_key);
        let bytes = self
            .first_batch
            .iter()
            .chain(self.second_batch.iter())
            .find(|(p, _)| p == &path)
            .map(|(_, b)| b.clone())
            .ok_or_else(|| DataSourceError::Io(String::from("missing in-memory test object")))?;
        Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
    }
}

#[test]
fn live_scan_opened_handle_stage_a_distinct_and_lock_safe_delete() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws"), 41);

    let raw_inn = "770708389312";
    let raw_card_1 = "4276-3800-1234-5679";
    let raw_card_2 = "4276-3800-9999-8888";

    let file_a = tmp.path().join("corpus").join("dir_a").join("first.txt");
    let file_b = tmp.path().join("corpus").join("dir_b").join("second.csv");
    let content_a = format!("inn={raw_inn} card={raw_card_1} repeat_inn={raw_inn}\n");
    let content_b = format!("id,inn,card\n1,{raw_inn},{raw_card_2}\n");

    let target_label = tmp.path().join("corpus").to_string_lossy().into_owned();
    let (release_tx, release_rx) = bounded::<()>(1);
    let source = GatedMemorySource {
        first_batch: vec![(file_a, content_a.into_bytes())],
        second_batch: vec![(file_b, content_b.into_bytes())],
        release_rx,
    };

    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(source),
            targets: vec![target_label.clone()],
        },
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(20),
            ..StartScanOptions::default()
        },
    )
    .expect("start gated scan");

    let active_ulid = session.scan_ulid().expect("store scan_ulid").to_owned();
    let scan_dir = session.scan_dir().expect("store scan_dir").clone();

    let live_opened = session
        .live_scan()
        .expect("store-backed session must return Some(OpenedScan)");
    assert_eq!(live_opened.scan_ulid(), active_ulid);
    assert_eq!(live_opened.targets(), std::slice::from_ref(&target_label));

    // Wait until the first object is committed to the live segmented index while scan is still Running.
    let live_req = ObjectPageRequest {
        limit: 10,
        ..ObjectPageRequest::default()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut live_page = live_opened.query_objects(&live_req);
    while Instant::now() < deadline
        && (live_opened.live_snapshot_generation() == 0 || live_page.total_matches < 1)
    {
        std::thread::sleep(Duration::from_millis(10));
        live_page = live_opened.query_objects(&live_req);
    }
    assert!(
        live_opened.live_snapshot_generation() >= 1,
        "expected live_snapshot_generation >= 1 while scan is active"
    );
    assert_eq!(
        live_page.total_matches, 1,
        "expected first object indexed before gate release"
    );
    assert_eq!(live_opened.meta().status, ScanLifecycleState::Running);

    let first_obj_id = live_page.rows[0].object_id;
    let first_summary = live_opened
        .object_summary(first_obj_id)
        .expect("live object_summary");
    assert_eq!(first_summary.occurrence_count, 3);
    let first_findings = live_opened
        .object_findings(first_obj_id)
        .expect("live object_findings");
    assert_eq!(first_findings.len(), 3);

    let inn_id = ws
        .plan_state()
        .plan
        .find_detector("test.inn")
        .expect("inn detector");
    let card_id = ws
        .plan_state()
        .plan
        .find_detector("global.payment.card")
        .expect("card detector");

    // Live Stage A analytics work while scan is still running.
    let live_treemap = live_opened.query_treemap(None, 4, None);
    assert_ne!(live_treemap.nodes.len(), 0);
    let live_treemap_limited = live_opened.query_treemap_limited(None, 4, Some(1), None);
    assert!(live_treemap_limited.nodes.len() <= 1);

    let live_heatmap = live_opened.query_detector_format_heatmap(None);
    assert_ne!(live_heatmap.cells.len(), 0);

    let live_intersection = live_opened.query_detector_intersection(&[inn_id, card_id], None);
    assert_eq!(live_intersection.object_count, 1);
    let live_intersection_limited =
        live_opened.query_detector_intersection_with_limit(&[inn_id, card_id], None, 1);
    assert_eq!(live_intersection_limited.object_count, 1);
    assert_eq!(live_intersection_limited.sample_row_ids.len(), 1);

    let live_coocc = live_opened.query_cooccurrence_matrix(None, 10);
    assert_ne!(live_coocc.pairs.len(), 0);

    // Pre-finalization distinct APIs must succeed without I/O errors.
    assert!(
        live_opened
            .distinct_stats()
            .expect("live distinct_stats")
            .is_none()
    );
    let live_distinct_page = live_opened
        .query_distinct_values(&DistinctPageRequest {
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("live query_distinct_values");
    assert!(!live_distinct_page.finalized);
    assert_eq!(live_distinct_page.total_matched, 0);
    assert_eq!(live_distinct_page.items.len(), 0);

    let probe_hmac = first_findings[0].value_hmac;
    let live_lookup = live_opened
        .lookup_objects_by_value_hmac(&probe_hmac)
        .expect("live lookup_objects_by_value_hmac");
    assert_eq!(live_lookup.len(), 0);

    // Lock-safe delete_scan must reject active scan without modifying scans/index.json or disk.
    let delete_err = ws
        .scan_view()
        .delete_scan(&active_ulid)
        .expect_err("delete_scan on active scan must fail");
    assert!(
        matches!(
            delete_err,
            AppError::Sink(SinkError::ScanAlreadyActive { ref scan_ulid })
            if scan_ulid == &active_ulid
        ),
        "expected ScanAlreadyActive, got {delete_err:?}"
    );
    assert!(
        ws.store()
            .get_scan(&active_ulid)
            .expect("get_scan")
            .is_some(),
        "scans/index.json entry must remain untouched after refused delete_scan"
    );
    assert!(
        scan_dir.join("meta.json").is_file(),
        "scan directory on disk must remain untouched after refused delete_scan"
    );

    // Release gate, drop live handle, and wait for completion.
    release_tx.send(()).expect("release source gate");
    drop(live_opened);
    let outcome = session.wait().expect("wait completed scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.summary.affected_objects, 2);

    // Inspect finalized scan through ScanView::open_scan.
    let view = ws.scan_view();
    let opened = view.open_scan(&active_ulid).expect("open finalized scan");
    assert_eq!(opened.scan_ulid(), active_ulid);
    assert_eq!(opened.targets(), std::slice::from_ref(&target_label));

    let overview = opened.overview();
    assert_eq!(overview.meta.status, ScanLifecycleState::Completed);
    assert_eq!(overview.summary.affected_objects, 2);
    assert_eq!(overview.targets, vec![target_label]);

    let final_page = opened.query_objects(&ObjectPageRequest {
        sort: ObjectSort::UriAsc,
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(final_page.total_matches, 2);
    for row in &final_page.rows {
        assert!(opened.object_summary(row.object_id).is_some());
        assert_ne!(
            opened
                .object_findings(row.object_id)
                .expect("findings")
                .len(),
            0
        );
    }

    assert_ne!(opened.query_treemap(None, 4, None).nodes.len(), 0);
    assert!(
        opened
            .query_treemap_limited(None, 4, Some(1), None)
            .nodes
            .len()
            <= 1
    );
    assert_ne!(opened.query_detector_format_heatmap(None).cells.len(), 0);
    assert_eq!(
        opened
            .query_detector_intersection(&[inn_id, card_id], None)
            .object_count,
        2
    );
    assert_eq!(
        opened
            .query_detector_intersection_with_limit(&[inn_id, card_id], None, 1)
            .sample_row_ids
            .len(),
        1
    );
    assert_ne!(opened.query_cooccurrence_matrix(None, 10).pairs.len(), 0);

    let stats = opened
        .distinct_stats()
        .expect("finalized distinct_stats")
        .expect("Some(DistinctIndexSummary)");
    assert_eq!(stats.total_distinct_values, 3);
    assert_eq!(stats.total_occurrences, 5);

    let distinct_page = opened
        .query_distinct_values(&DistinctPageRequest {
            sort: DistinctSort::OccurrencesDesc,
            offset: 0,
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("finalized query_distinct_values");
    assert!(distinct_page.finalized);
    assert_eq!(distinct_page.total_matched, 3);
    assert_eq!(distinct_page.items.len(), 3);

    for row in &distinct_page.items {
        assert_ne!(row.value_hmac, Hmac256([0u8; 32]));
        let preview = row.masked_preview.as_str();
        assert!(!preview.contains(raw_inn));
        assert!(!preview.contains(raw_card_1));
        assert!(!preview.contains(raw_card_2));
    }

    // Top distinct value is the shared INN (3 occurrences across 2 objects).
    let top_row = &distinct_page.items[0];
    assert_eq!(top_row.detector_key, "test.inn");
    assert_eq!(top_row.total_count, 3);
    assert_eq!(top_row.affected_object_count, 2);

    let matched_objects = opened
        .lookup_objects_by_value_hmac(&top_row.value_hmac)
        .expect("lookup_objects_by_value_hmac");
    assert_eq!(matched_objects.len(), 2);

    // Drop OpenedScan before calling delete_scan (required especially on Windows).
    drop(opened);
    assert!(
        view.delete_scan(&active_ulid)
            .expect("delete completed scan")
    );
    assert!(!scan_dir.exists());
    assert!(
        ws.store()
            .get_scan(&active_ulid)
            .expect("get_scan")
            .is_none()
    );
}

#[test]
fn streaming_scan_session_live_scan_returns_none() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_streaming"), 42);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(data_dir.join("sample.txt"), "inn=770708389312\n").expect("write sample");

    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: StreamExportFormat::Jsonl,
                writer: Box::new(Vec::new()),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start streaming scan");

    assert!(session.live_scan().is_none());
    let outcome = session.wait().expect("wait streaming scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
}

#[test]
fn scan_view_open_scan_not_found_and_distinct_query_boundaries() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_bounds"), 43);
    let view = ws.scan_view();

    let missing_ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let missing = view.open_scan(missing_ulid);
    assert!(
        matches!(missing, Err(AppError::ScanNotFound { ref scan_ulid }) if scan_ulid == missing_ulid),
        "expected ScanNotFound, got {missing:?}"
    );

    // Deserialize empty JSON object into DistinctPageRequest using #[serde(default)].
    let default_req: DistinctPageRequest =
        serde_json::from_str("{}").expect("empty JSON deserialization");
    assert_eq!(default_req, DistinctPageRequest::default());

    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(
        data_dir.join("doc.txt"),
        "inn=770708389312 card=4276-3800-1234-5679\n",
    )
    .expect("write doc");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let ulid = outcome.scan_ulid.expect("scan_ulid");
    let opened = view.open_scan(&ulid).expect("open scan");

    // limit = 0
    let zero = opened
        .query_distinct_values(&DistinctPageRequest {
            limit: 0,
            ..DistinctPageRequest::default()
        })
        .expect("limit=0");
    assert!(zero.finalized);
    assert_eq!(zero.total_matched, 2);
    assert_eq!(zero.items.len(), 0);

    // limit > MAX_DISTINCT_PAGE_LIMIT clamps cleanly
    let clamped = opened
        .query_distinct_values(&DistinctPageRequest {
            limit: MAX_DISTINCT_PAGE_LIMIT + 100,
            ..DistinctPageRequest::default()
        })
        .expect("clamped limit");
    assert_eq!(clamped.items.len(), 2);

    // offset == MAX_DISTINCT_PAGE_OFFSET returns Ok with empty items and exact total_matched
    let max_ok = opened
        .query_distinct_values(&DistinctPageRequest {
            offset: MAX_DISTINCT_PAGE_OFFSET,
            limit: 10,
            ..DistinctPageRequest::default()
        })
        .expect("offset == MAX_DISTINCT_PAGE_OFFSET");
    assert!(max_ok.finalized);
    assert_eq!(max_ok.total_matched, 2);
    assert_eq!(max_ok.items.len(), 0);

    // offset: 1, limit: usize::MAX clamps cleanly before checked_add
    let huge_limit = opened
        .query_distinct_values(&DistinctPageRequest {
            offset: 1,
            limit: usize::MAX,
            ..DistinctPageRequest::default()
        })
        .expect("offset=1, limit=usize::MAX");
    assert_eq!(huge_limit.total_matched, 2);
    assert_eq!(huge_limit.items.len(), 1);

    // offset > MAX_DISTINCT_PAGE_OFFSET and usize::MAX return InvalidInput
    assert!(matches!(
        opened.query_distinct_values(&DistinctPageRequest {
            offset: MAX_DISTINCT_PAGE_OFFSET + 1,
            limit: 10,
            ..DistinctPageRequest::default()
        }),
        Err(AppError::InvalidInput(_))
    ));
    assert!(matches!(
        opened.query_distinct_values(&DistinctPageRequest {
            offset: usize::MAX,
            limit: 10,
            ..DistinctPageRequest::default()
        }),
        Err(AppError::InvalidInput(_))
    ));
}

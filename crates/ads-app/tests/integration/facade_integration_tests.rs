#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ads_app::{
    AnalyzerBackend, AnalyzerOutput, AppError, AttemptObserver, ContextDisplayMode, DiffOptions,
    ExportError, ExportFormat, ExportFormatSelector, ExportGroupBy, ExportScanOptions,
    ExporterRegistry, ExternalSpanSignal, ExtractorRegistry, ExtractorTier, FsDiscoveryConfig,
    InMemoryKeystoreBackend, MaskConfig, MaskMode, MaskObjectDisposition, MaskOutcome,
    MaskRequestOptions, MaskWarning, MemoryProfile, ObjectPageRequest, ObjectSort, PlanOptions,
    PluginFaultSummary, PostScanExportOptions, PostScanExporter, ResumeScanOptions,
    RevealContextOptions, RevealContextOutcome, SCAN_SPEC_FILE_NAME, SCAN_SPEC_SCHEMA_VERSION,
    ScanEvent, ScanLifecycleState, ScanOutputTarget, ScanProfile, ScanProfileConfig, ScanSource,
    ScanSpec, ScanSpecSource, ScanTrigger, ScanView, Severity, SpanVerifyStatus,
    StallTimeoutOverride, StartScanOptions, StreamExportFormat, StreamingSinkOptions, TrustConfig,
    UserSignature, Workspace, WorkspaceOpenOptions, WorkspaceStore, compute_plan_fingerprint,
    compute_profile_plan_fingerprint, parse_file_uri_to_path, plan_batch_output_paths,
    plan_options_for_sources, reconcile_interrupted_scans, resolve_single_out_path, resume_scan,
    start_scan,
};
use ads_config::{KeyProviderSetting, UserSigBoundarySetting, UserSignatureConfig};
use ads_extract::{
    AttemptEmitter, EscalateReason, ExtractContext, ExtractError, ExtractEvent, ExtractInput,
    ExtractOutcome, ExtractorCapabilities, FormatExtractor, ProbeInfo, ProbeMatch, ZipWriter,
};
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, TrustStore, compute_pack_key_id,
};
use ads_sink::ResultSink;
use ads_store::{ScanStore, WalRecord};
use ads_types::SourceFingerprint;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use encoding_rs::WINDOWS_1251;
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
    locales: &BTreeMap<&str, &str>,
) -> Vec<u8> {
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

fn setup_workspace_with_pack(
    ws_dir: &Path,
    sk: &SigningKey,
    pack_filename: &str,
    pack_id: &str,
    detectors: &[ciborium::Value],
) -> Workspace {
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init workspace dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut locales = BTreeMap::new();
    locales.insert(
        "en",
        "detector-test-inn-name = Test INN\ndetector-global-payment-card-name = Card\n",
    );
    locales.insert(
        "ru",
        "detector-test-inn-name = Тестовый ИНН\ndetector-global-payment-card-name = Карта\n",
    );

    let pack_bytes = build_signed_pack_bytes(sk, pack_id, "1.0.0", detectors, &locales);
    fs::write(store.paths().packs_dir().join(pack_filename), pack_bytes).expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    for (name, data) in entries {
        writer
            .write_deflated_entry(name, None, &mut Cursor::new(*data))
            .expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn make_card_detector() -> ciborium::Value {
    cbor_detector(
        "global.payment.card",
        "1.0.0",
        r"\d{4}-\d{4}-\d{4}-\d{4}",
        "Digit",
        "Digit",
        "high",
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

#[test]
fn parse_file_uri_preserves_percent_literals_and_rejects_non_file_uris() {
    let unix_uri = "file:///tmp/dir with spaces/a%20b%25file.txt";
    assert_eq!(
        parse_file_uri_to_path(unix_uri).expect("unix file uri"),
        PathBuf::from("/tmp/dir with spaces/a%20b%25file.txt")
    );

    let localhost_uri = "file://localhost/var/log/a%20b.log";
    assert_eq!(
        parse_file_uri_to_path(localhost_uri).expect("localhost uri"),
        PathBuf::from("/var/log/a%20b.log")
    );

    assert!(parse_file_uri_to_path("stdin://-").is_err());
    assert!(parse_file_uri_to_path("https://example.com/a.txt").is_err());
    assert!(parse_file_uri_to_path("file://").is_err());
    assert!(parse_file_uri_to_path("file://localhost").is_err());
    assert!(parse_file_uri_to_path("relative/path.txt").is_err());
}

#[test]
fn plan_fingerprint_is_deterministic_and_sensitive_to_all_inputs() {
    let sk = signing_key(1);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(sk.verifying_key().as_bytes());
    let trust = TrustStore::new(false, &[pk]).expect("trust store");
    let limits = PackLoadLimits::default();

    let locales = BTreeMap::new();
    let pack1_bytes = build_signed_pack_bytes(
        &sk,
        "pack.alpha",
        "1.0.0",
        &[make_inn_detector(), make_card_detector()],
        &locales,
    );
    let pack1_v2_bytes = build_signed_pack_bytes(
        &sk,
        "pack.alpha",
        "1.0.1",
        &[make_inn_detector(), make_card_detector()],
        &locales,
    );

    let pack1 = Arc::new(Pack::from_bytes(&pack1_bytes, &trust, &limits).expect("pack1"));
    let pack1_v2 = Arc::new(Pack::from_bytes(&pack1_v2_bytes, &trust, &limits).expect("pack1_v2"));
    let caps = BTreeSet::new();

    let opts_a = PlanOptions {
        include_keys: vec![
            String::from("test.inn"),
            String::from("global.payment.card"),
        ],
        ..PlanOptions::default()
    };
    let opts_a_reordered = PlanOptions {
        include_keys: vec![
            String::from("global.payment.card"),
            String::from("test.inn"),
        ],
        ..PlanOptions::default()
    };

    let plan1 = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, Arc::clone(&pack1))],
        &caps,
        &opts_a,
    )
    .expect("plan1");
    let plan1_reordered = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, Arc::clone(&pack1))],
        &caps,
        &opts_a_reordered,
    )
    .expect("plan1_reordered");

    let fp_base = compute_plan_fingerprint(&plan1, &opts_a, ScanProfile::Balanced);
    let fp_reordered =
        compute_plan_fingerprint(&plan1_reordered, &opts_a_reordered, ScanProfile::Balanced);
    assert_eq!(
        fp_base, fp_reordered,
        "order of include_keys must normalize"
    );

    // 1. ScanProfile change changes fingerprint
    let fp_high_recall = compute_plan_fingerprint(&plan1, &opts_a, ScanProfile::HighRecall);
    assert_ne!(fp_base, fp_high_recall);

    // 2. Pack version change changes fingerprint
    let plan_v2 = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack1_v2)],
        &caps,
        &opts_a,
    )
    .expect("plan_v2");
    let fp_v2 = compute_plan_fingerprint(&plan_v2, &opts_a, ScanProfile::Balanced);
    assert_ne!(fp_base, fp_v2);

    // 3. Detector exclusion changes fingerprint
    let opts_excluded = PlanOptions {
        exclude_keys: vec![String::from("global.payment.card")],
        ..PlanOptions::default()
    };
    let plan_excluded = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, Arc::clone(&pack1))],
        &caps,
        &opts_excluded,
    )
    .expect("plan_excluded");
    let fp_excluded =
        compute_plan_fingerprint(&plan_excluded, &opts_excluded, ScanProfile::Balanced);
    assert_ne!(fp_base, fp_excluded);

    // 4. UserSignature change changes fingerprint
    let opts_sig = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("user.secret"),
            literal: String::from("TOP_SECRET_42"),
            severity: Severity::Critical,
            boundary_mode: ads_detect::UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
        ..opts_a.clone()
    };
    let plan_sig = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack1)],
        &caps,
        &opts_sig,
    )
    .expect("plan_sig");
    let fp_sig = compute_plan_fingerprint(&plan_sig, &opts_sig, ScanProfile::Balanced);
    assert_ne!(fp_base, fp_sig);
}

#[test]
fn workspace_hot_reload_swaps_detection_plan_for_new_scans_and_reveal() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    let target_file = data_dir.join("sample.txt");
    fs::write(&target_file, "inn=770708389312 card=4276-3800-1234-5679\n").expect("write sample");

    let sk = signing_key(2);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "01_inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let shared_swap = Arc::clone(ws.plan_swap());
    assert!(shared_swap.load().find_detector("test.inn").is_some());
    assert!(
        shared_swap
            .load()
            .find_detector("global.payment.card")
            .is_none()
    );

    let out1 = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions::default(),
    )
    .expect("start scan 1")
    .wait()
    .expect("wait scan 1");
    assert_eq!(out1.summary.total_occurrences, 1);

    // Hot-add a second .adspack with card detector and reload without recreating Workspace.
    let card_pack = build_signed_pack_bytes(
        &sk,
        "pack.card",
        "1.0.0",
        &[make_card_detector()],
        &BTreeMap::new(),
    );
    fs::write(ws.paths().packs_dir().join("02_card.adspack"), card_pack).expect("write card pack");

    let fp_before = ws.plan_fingerprint();
    let new_state = ws.reload_packs().expect("reload packs");
    assert_eq!(new_state.packs.len(), 2);
    assert_ne!(fp_before, new_state.plan_fingerprint);
    assert!(
        shared_swap
            .load()
            .find_detector("global.payment.card")
            .is_some()
    );

    let out2 = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan 2")
    .wait()
    .expect("wait scan 2");
    assert_eq!(out2.summary.total_occurrences, 2);

    // RevealContextService on the same Workspace immediately resolves the newly added detector.
    let ulid2 = out2.scan_ulid.as_deref().expect("scan_ulid");
    let view = ws.scan_view();
    let page = view
        .query_objects(
            ulid2,
            &ObjectPageRequest {
                limit: 100,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(page.rows.len(), 1);
    let obj_id = page.rows[0].object_id;
    let findings = view.object_findings(ulid2, obj_id).expect("findings");
    let card_finding = findings
        .iter()
        .find(|f| f.detector_key == "global.payment.card")
        .expect("card finding");
    let revealed = ws
        .reveal_service()
        .reveal_finding_in_scan(
            ulid2,
            obj_id,
            card_finding,
            &RevealContextOptions {
                mode: ContextDisplayMode::Raw,
                ..RevealContextOptions::default()
            },
        )
        .expect("reveal card");
    match revealed {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("4276-3800-1234-5679")
            );
        }
        other => panic!("expected Revealed, got {other:?}"),
    }
}

/// Deterministic slow `DataSource` emitting files with pauses so `ProgressTick` and
/// `IndexUpdated` fire reliably without any busy-loop, and `pause()` triggers cleanly.
struct PacingMemorySource {
    files: Vec<(PathBuf, Vec<u8>)>,
    delay_per_file: Duration,
    pausing_after_n: Option<(usize, Arc<dyn Fn() + Send + Sync>)>,
    emitted: AtomicUsize,
}

impl DataSource for PacingMemorySource {
    fn source_id(&self) -> &'static str {
        "fs"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        for (path, bytes) in &self.files {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            let uri = format!("file://{}", path.to_string_lossy());
            let obj = DiscoveredObject {
                uri: uri.clone(),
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
            };
            if !emit(DiscoveryEvent::Object(obj)) {
                return Ok(());
            }
            let idx = self.emitted.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some((n, ref trigger)) = self.pausing_after_n
                && idx == n
            {
                trigger();
            }
            std::thread::sleep(self.delay_per_file);
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let path = PathBuf::from(&object.opaque_key);
        let bytes = self
            .files
            .iter()
            .find(|(p, _)| p == &path)
            .map(|(_, b)| b.clone())
            .ok_or_else(|| DataSourceError::Io(String::from("missing file")))?;
        Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
    }
}

#[test]
fn scan_session_events_pause_resume_and_discovery_checkpoint() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("corpus");
    fs::create_dir_all(&scan_root).expect("mkdir corpus");

    let mut files = Vec::new();
    for i in 0..4 {
        let p = scan_root.join(format!("doc_{i}.txt"));
        let content = format!("doc {i} inn 77070838931{i}\n");
        fs::write(&p, content.as_bytes()).expect("write doc");
        files.push((p, content.into_bytes()));
    }

    let sk = signing_key(3);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    // 1. Verify push events (`Started`, `ProgressTick`, `IndexUpdated`, `Completed`)
    let slow_source = PacingMemorySource {
        files: files.clone(),
        delay_per_file: Duration::from_millis(45),
        pausing_after_n: None,
        emitted: AtomicUsize::new(0),
    };
    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(slow_source),
            targets: vec![scan_root.to_string_lossy().into_owned()],
        },
        StartScanOptions {
            memory_profile: Some(MemoryProfile::Balanced),
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(25),
            ..StartScanOptions::default()
        },
    )
    .expect("start slow scan");
    let rx = session.subscribe_events();
    let _pull = session.progress_snapshot();
    let outcome = session.wait().expect("wait scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.summary.affected_objects, 4);
    assert!(outcome.discovery_stats.discovery_finished);

    let events: Vec<ScanEvent> = rx.try_iter().collect();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ScanEvent::Started { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ScanEvent::ProgressTick { .. })),
        "expected ProgressTick events, got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ScanEvent::IndexUpdated { .. })),
        "expected IndexUpdated events, got {events:?}"
    );
    assert!(matches!(events.last(), Some(ScanEvent::Completed { .. })));

    // 2. Verify pause() -> Paused -> resume_scan() -> Completed + DiscoveryCheckpoint
    let (pause_req_tx, pause_req_rx) = crossbeam_channel::bounded::<()>(1);
    let (pause_done_tx, pause_done_rx) = crossbeam_channel::bounded::<()>(1);
    let pausing_source = PacingMemorySource {
        files,
        delay_per_file: Duration::from_millis(30),
        pausing_after_n: Some((
            1,
            Arc::new(move || {
                let _ = pause_req_tx.send(());
                let _ = pause_done_rx.recv();
            }),
        )),
        emitted: AtomicUsize::new(0),
    };
    let session_p = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(pausing_source),
            targets: vec![scan_root.to_string_lossy().into_owned()],
        },
        StartScanOptions {
            memory_profile: Some(MemoryProfile::Balanced),
            io_threads: Some(1),
            cpu_threads: Some(1),
            event_tick_interval: Duration::from_millis(25),
            ..StartScanOptions::default()
        },
    )
    .expect("start pausing scan");
    let rx_p = session_p.subscribe_events();
    pause_req_rx.recv().expect("wait for first file");
    session_p.pause();
    pause_done_tx
        .send(())
        .expect("allow discovery to see pause");
    let paused_out = session_p.wait().expect("wait paused");
    assert_eq!(
        paused_out.final_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    let paused_ulid = paused_out.scan_ulid.clone().expect("paused ulid");
    let paused_events: Vec<ScanEvent> = rx_p.try_iter().collect();
    assert!(matches!(
        paused_events.last(),
        Some(ScanEvent::Paused { epoch: 0, .. })
    ));

    // Verify DiscoveryCheckpoint & Stage A validity even in Paused state.
    let paused_overview = ws.scan_view().show_scan(&paused_ulid).expect("show paused");
    assert!(paused_overview.discovery_stats.is_some());
    let ro_paused =
        ScanStore::open_readonly(paused_out.scan_dir.as_ref().unwrap()).expect("ro paused");
    assert!(ro_paused.loaded_index_from_disk());
    drop(ro_paused);

    // Resume to Completed using recorded targets from scans/index.json.
    let resumed_out = resume_scan(
        &ws,
        &paused_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume scan")
    .wait()
    .expect("wait resumed");

    assert_eq!(resumed_out.final_state, ScanLifecycleState::Completed);
    assert_eq!(resumed_out.summary.affected_objects, 4);
    let final_overview = ws
        .scan_view()
        .show_scan(&paused_ulid)
        .expect("show completed");
    assert_eq!(final_overview.meta.epoch, 1);
    assert!(final_overview.discovery_stats.is_some());
    assert!(final_overview.discovery_stats.unwrap().discovery_finished);

    // Verify ScanView list / diff / delete
    let scans = ws.scan_view().list_scans().expect("list scans");
    assert_eq!(scans.len(), 2);
    let diff = ws
        .scan_view()
        .diff_scans(
            &scans[0].scan_ulid,
            &scans[1].scan_ulid,
            DiffOptions::default(),
        )
        .expect("diff scans");
    assert_eq!(diff.path_diff.added_paths.len(), 0);
    assert!(
        ws.scan_view()
            .delete_scan(&paused_ulid)
            .expect("delete scan")
    );
    assert_eq!(
        ws.scan_view()
            .list_scans()
            .expect("list after delete")
            .len(),
        1
    );
}

#[test]
fn reveal_context_service_handles_cp1251_csv_and_literal_percent20_paths() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let special_dir = tmp.path().join("folder with spaces").join("sub%20dir");
    fs::create_dir_all(&special_dir).expect("mkdir special");

    // 1. CP1251 text file inside path containing spaces AND literal "%20"
    let cp1251_path = special_dir.join("клиент%20данные.txt");
    let utf8_text = "Имя: Иван ИНН: 770708389312 карта 4276-3800-1234-5679 конец";
    let (cp1251_bytes, _, had_unmappable) = WINDOWS_1251.encode(utf8_text);
    assert!(!had_unmappable);
    fs::write(&cp1251_path, cp1251_bytes.as_ref()).expect("write cp1251");

    // 2. CSV composite format
    let csv_path = special_dir.join("records.csv");
    fs::write(
        &csv_path,
        "id,inn,card\n1,770708389312,4276-3800-1234-5679\n",
    )
    .expect("write csv");

    let sk = signing_key(4);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "both.adspack",
        "pack.both",
        &[make_inn_detector(), make_card_detector()],
    );

    let out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![special_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = out.scan_ulid.expect("scan_ulid");
    let view = ws.scan_view();
    let page = view
        .query_objects(
            &scan_ulid,
            &ObjectPageRequest {
                sort: ObjectSort::UriAsc,
                limit: 100,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(page.total_matches, 2);
    assert_eq!(page.rows.len(), 2);

    let reveal = ws.reveal_service();
    for row in &page.rows {
        let summary = view
            .object_summary(&scan_ulid, row.object_id)
            .expect("summary")
            .expect("some summary");
        let findings = view
            .object_findings(&scan_ulid, row.object_id)
            .expect("findings");
        let inn_finding = findings
            .iter()
            .find(|f| f.detector_key == "test.inn")
            .expect("inn finding");

        // MaskAllFindings: target AND neighboring card must be masked!
        let masked_all = reveal
            .reveal_finding_in_scan(
                &scan_ulid,
                row.object_id,
                inn_finding,
                &RevealContextOptions {
                    mode: ContextDisplayMode::MaskAllFindings,
                    context_radius_chars: 64,
                    ..RevealContextOptions::default()
                },
            )
            .expect("reveal MaskAllFindings");
        match masked_all {
            RevealContextOutcome::Revealed {
                snippet,
                matched_value,
                status,
                ..
            } => {
                assert_eq!(status, SpanVerifyStatus::Verified);
                assert!(matched_value.is_none());
                assert!(!snippet.contains("770708389312"));
                assert!(!snippet.contains("4276-3800-1234-5679"));
            }
            other => panic!("expected MaskAllFindings Revealed, got {other:?}"),
        }

        // MaskTargetOnly: target masked, neighboring card visible
        let masked_target = reveal
            .reveal_finding_in_scan(
                &scan_ulid,
                row.object_id,
                inn_finding,
                &RevealContextOptions {
                    mode: ContextDisplayMode::MaskTargetOnly,
                    context_radius_chars: 64,
                    ..RevealContextOptions::default()
                },
            )
            .expect("reveal MaskTargetOnly");
        match masked_target {
            RevealContextOutcome::Revealed {
                snippet,
                matched_value,
                status,
                ..
            } => {
                assert_eq!(status, SpanVerifyStatus::Verified);
                assert!(matched_value.is_none());
                assert!(!snippet.contains("770708389312"));
                assert!(snippet.contains("4276-3800-1234-5679"));
            }
            other => panic!("expected MaskTargetOnly Revealed, got {other:?}"),
        }

        // Raw: exact matched value returned
        let raw = reveal
            .reveal_finding_in_scan(
                &scan_ulid,
                row.object_id,
                inn_finding,
                &RevealContextOptions {
                    mode: ContextDisplayMode::Raw,
                    context_radius_chars: 64,
                    ..RevealContextOptions::default()
                },
            )
            .expect("reveal Raw");
        match raw {
            RevealContextOutcome::Revealed {
                matched_value,
                status,
                ..
            } => {
                assert_eq!(status, SpanVerifyStatus::Verified);
                assert_eq!(
                    matched_value.as_deref().map(String::as_str),
                    Some("770708389312")
                );
            }
            other => panic!("expected Raw Revealed, got {other:?}"),
        }

        if std::path::Path::new(&row.uri)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
        {
            assert_eq!(summary.encoding.as_deref(), Some("windows-1251"));
        }
    }
}

#[test]
fn mask_service_dry_run_out_multi_root_collision_inplace_and_signed_docx() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let root_a = tmp.path().join("root_a");
    let root_b = tmp.path().join("root_b");
    fs::create_dir_all(&root_a).expect("mkdir a");
    fs::create_dir_all(&root_b).expect("mkdir b");

    let file_a = root_a.join("shared.txt");
    let file_b = root_b.join("shared.txt");
    let orig_a = "A inn 770708389312\n";
    let orig_b = "B inn 500100732259\n";
    fs::write(&file_a, orig_a).expect("write a");
    fs::write(&file_b, orig_b).expect("write b");

    let sk = signing_key(5);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "both.adspack",
        "pack.both",
        &[make_inn_detector(), make_card_detector()],
    );

    let scan_out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![root_a.clone(), root_b.clone()]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = scan_out.scan_ulid.expect("scan_ulid");
    let scan_dir = scan_out.scan_dir.expect("scan_dir");
    let mask_svc = ws.mask_service();

    // 1. DryRun: untouched files + zero RemediationEvent in WAL + real canonical resolved_path (no /tmp preview)
    let dry_report = mask_svc
        .mask_scan(&scan_ulid, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry run");
    assert_eq!(dry_report.masked_objects, 2);
    assert_eq!(dry_report.remediation_events_recorded, 0);
    for obj in &dry_report.objects {
        assert!(obj.output_path.is_none());
        let expected_canon = fs::canonicalize(&obj.source_path).unwrap();
        match &obj.disposition {
            ads_app::MaskObjectDisposition::Processed(MaskOutcome::Masked {
                resolved_path,
                replaced_count,
                ..
            }) => {
                assert_eq!(resolved_path, &expected_canon);
                assert_eq!(*replaced_count, 1);
            }
            other => panic!("expected Masked dry run outcome, got {other:?}"),
        }
    }
    assert_eq!(fs::read_to_string(&file_a).unwrap(), orig_a);
    assert_eq!(fs::read_to_string(&file_b).unwrap(), orig_b);
    let store_ro = ScanStore::open_readonly(&scan_dir).expect("ro");
    assert_eq!(store_ro.remediation_events().len(), 0);
    drop(store_ro);

    // 2. Single-file --out resolution (file vs dir with trailing slash)
    let exact_out = tmp.path().join("exact_masked.txt");
    assert_eq!(
        resolve_single_out_path(&file_a, &exact_out).unwrap(),
        exact_out
    );
    let dir_out_slash = tmp.path().join("single_dir/");
    assert_eq!(
        resolve_single_out_path(&file_a, &dir_out_slash).unwrap(),
        dir_out_slash.join("shared.txt")
    );
    let page = ws
        .scan_view()
        .query_objects(
            &scan_ulid,
            &ObjectPageRequest {
                sort: ObjectSort::UriAsc,
                limit: 100,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query");
    assert_eq!(page.rows.len(), 2);
    let obj_a_id = page
        .rows
        .iter()
        .find(|r| r.uri.contains("root_a"))
        .unwrap()
        .object_id;
    let single_out_res = mask_svc
        .mask_object_in_scan(
            &scan_ulid,
            obj_a_id,
            &MaskRequestOptions::new(MaskMode::Out {
                path: exact_out.clone(),
                force: false,
            }),
        )
        .expect("single out");
    assert!(!single_out_res.remediation_recorded);
    assert!(exact_out.is_file());
    assert!(
        !fs::read_to_string(&exact_out)
            .unwrap()
            .contains("770708389312")
    );
    assert_eq!(fs::read_to_string(&file_a).unwrap(), orig_a);

    // 3. Multi-root batch --out <dir> + noclobber + force + case-insensitive preflight
    let batch_dir = tmp.path().join("batch_out");
    let out_report = mask_svc
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::Out {
                path: batch_dir.clone(),
                force: false,
            }),
        )
        .expect("batch out");
    assert_eq!(out_report.masked_objects, 2);
    assert_eq!(out_report.remediation_events_recorded, 0);
    assert!(batch_dir.join("0_root_a").join("shared.txt").is_file());
    assert!(batch_dir.join("1_root_b").join("shared.txt").is_file());
    assert_eq!(fs::read_to_string(&file_a).unwrap(), orig_a);
    assert_eq!(fs::read_to_string(&file_b).unwrap(), orig_b);
    assert_eq!(
        ScanStore::open_readonly(&scan_dir)
            .unwrap()
            .remediation_events()
            .len(),
        0
    );

    // Repeat without force -> AbortedOutputExists
    let repeat_noclobber = mask_svc
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::Out {
                path: batch_dir.clone(),
                force: false,
            }),
        )
        .expect("repeat noclobber");
    assert_eq!(repeat_noclobber.aborted_objects, 2);
    assert!(repeat_noclobber.objects.iter().all(|o| matches!(
        &o.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedOutputExists { .. })
    )));

    // Repeat with force -> Masked
    let repeat_force = mask_svc
        .mask_scan(
            &scan_ulid,
            &MaskRequestOptions::new(MaskMode::Out {
                path: batch_dir,
                force: true,
            }),
        )
        .expect("repeat force");
    assert_eq!(repeat_force.masked_objects, 2);
    assert_eq!(repeat_force.remediation_events_recorded, 0);

    // Case-insensitive preflight collision check
    let collision_dir = tmp.path().join("preflight_collision");
    let collision_err = plan_batch_output_paths(
        &collision_dir,
        std::slice::from_ref(&root_a),
        &[
            (1, root_a.join("Report.txt")),
            (2, root_a.join("report.txt")),
        ],
    )
    .expect_err("case-insensitive collision must fail preflight");
    assert!(matches!(
        collision_err,
        AppError::MaskOutputCollision { .. }
    ));
    assert!(!collision_dir.exists());

    // 4. InPlace with backup_ext -> masks file, appends RemediationEvent, keeps index valid!
    let inplace_res = mask_svc
        .mask_object_in_scan(
            &scan_ulid,
            obj_a_id,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: Some(String::from(".bak")),
                fallback_out: None,
            }),
        )
        .expect("inplace");
    assert!(inplace_res.remediation_recorded);
    match &inplace_res.disposition {
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count,
            warnings,
            ..
        }) => {
            assert_eq!(*replaced_count, 1);
            assert!(
                warnings
                    .iter()
                    .any(|w| matches!(w, MaskWarning::BackupContainsRawPii { .. }))
            );
        }
        other => panic!("expected Masked, got {other:?}"),
    }
    assert!(
        !fs::read_to_string(&file_a)
            .unwrap()
            .contains("770708389312")
    );
    assert_eq!(
        fs::read_to_string(root_a.join("shared.txt.bak")).unwrap(),
        orig_a
    );

    let ro_after_rem = ScanStore::open_readonly(&scan_dir).expect("ro after remediation");
    assert!(
        ro_after_rem.loaded_index_from_disk(),
        "RemediationEvent must keep Stage A index/manifest.json valid"
    );
    let rems = ro_after_rem.remediation_events();
    assert_eq!(rems.len(), 1);
    assert_eq!(rems[0].object_id, obj_a_id);
    assert_eq!(rems[0].replaced_count, 1);
    assert!(rems[0].new_fingerprint.content_sha256.is_some());
    assert!(
        ro_after_rem
            .wal_records()
            .unwrap()
            .iter()
            .any(|r| matches!(r, WalRecord::RemediationEvent { .. }))
    );

    // 5. Signed DOCX rejected when force: true without strip_digital_signatures: true
    let card = "4276-3800-1234-5679";
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/>
</Relationships>"#;
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let signed_docx_bytes = build_zip_bytes(&[
        ("word/document.xml", doc_xml.as_bytes()),
        ("_rels/.rels", root_rels),
        ("[Content_Types].xml", content_types),
        ("_xmlsignatures/sig1.xml", b"<Signature/>"),
    ]);

    let docx_dir = tmp.path().join("docx_dir");
    fs::create_dir_all(&docx_dir).expect("mkdir docx");
    let signed_docx_path = docx_dir.join("signed.docx");
    fs::write(&signed_docx_path, &signed_docx_bytes).expect("write signed docx");

    let docx_scan = start_scan(
        &ws,
        ScanSource::fs_paths(vec![docx_dir]),
        StartScanOptions::default(),
    )
    .expect("scan docx")
    .wait()
    .expect("wait docx");
    let docx_ulid = docx_scan.scan_ulid.expect("docx ulid");

    // force: true WITHOUT strip_digital_signatures -> AbortedDigitallySigned
    let docx_out_path = tmp.path().join("signed_out.docx");
    let rejected = mask_svc
        .mask_object_in_scan(
            &docx_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::Out {
                path: docx_out_path.clone(),
                force: true,
            }),
        )
        .expect("mask signed docx without allow");
    assert!(!rejected.remediation_recorded);
    assert_eq!(
        rejected.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedDigitallySigned)
    );
    assert!(!docx_out_path.exists());
    assert_eq!(fs::read(&signed_docx_path).unwrap(), signed_docx_bytes);

    // Explicit strip_digital_signatures: true -> Masked + DigitalSignatureStripped
    let mut allow_opts = MaskRequestOptions::new(MaskMode::Out {
        path: docx_out_path.clone(),
        force: true,
    });
    allow_opts.strip_digital_signatures = true;
    let allowed = mask_svc
        .mask_object_in_scan(&docx_ulid, 1, &allow_opts)
        .expect("mask signed docx with allow");
    assert!(!allowed.remediation_recorded);
    match allowed.disposition {
        MaskObjectDisposition::Processed(MaskOutcome::Masked { warnings, .. }) => {
            assert!(warnings.contains(&MaskWarning::DigitalSignatureStripped));
        }
        other => panic!("expected Masked with DigitalSignatureStripped, got {other:?}"),
    }
    assert!(docx_out_path.is_file());
    assert_eq!(fs::read(&signed_docx_path).unwrap(), signed_docx_bytes);
}

struct SharedBufWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedBufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn export_service_post_scan_with_reveal_and_streaming_sink() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    // Composite CSV + XLSX files
    let csv_path = data_dir.join("export_test.csv");
    fs::write(&csv_path, "name,inn\nAlice,770708389312\n").expect("write csv");

    let xlsx_bytes = build_zip_bytes(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>inn</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>500100732259</t></is></c></row>
  </sheetData>
</worksheet>"#,
        ),
    ]);
    fs::write(data_dir.join("export_test.xlsx"), xlsx_bytes).expect("write xlsx");

    let sk = signing_key(6);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    // 1. Post-scan scan + reveal_on_export
    let scan_out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir.clone()]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = scan_out.scan_ulid.expect("scan_ulid");

    let export_svc = ws.export_service();
    let jsonl_path = tmp.path().join("report.jsonl");
    export_svc
        .export_scan_to_path(
            &scan_ulid,
            &jsonl_path,
            &ExportScanOptions {
                format: ExportFormat::Jsonl,
                group_by: ExportGroupBy::Occurrence,
                include_raw_values: true,
                reveal_on_export: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export jsonl with reveal");

    let jsonl_body = fs::read_to_string(&jsonl_path).expect("read jsonl");
    assert!(jsonl_body.contains("770708389312"));
    assert!(jsonl_body.contains("500100732259"));
    assert!(!jsonl_body.contains("value_hmac"));

    let mut xlsx_buf = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_ulid,
            &mut xlsx_buf,
            &ExportScanOptions {
                format: ExportFormat::Xlsx,
                ..ExportScanOptions::default()
            },
        )
        .expect("export xlsx");
    assert!(xlsx_buf.starts_with(b"PK"));

    // 2. StreamingExportSink via ExportService factory and ScanOutputTarget::Streaming
    let shared_buf = Arc::new(Mutex::new(Vec::<u8>::new()));

    let stream_out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: StreamExportFormat::Jsonl,
                writer: Box::new(SharedBufWriter(Arc::clone(&shared_buf))),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            ..StartScanOptions::default()
        },
    )
    .expect("start streaming scan")
    .wait()
    .expect("wait streaming scan");
    assert!(stream_out.scan_ulid.is_none());
    assert_eq!(stream_out.max_severity, Some(Severity::High));
    let streamed = String::from_utf8(shared_buf.lock().unwrap().clone()).expect("utf8");
    assert!(streamed.contains("test.inn"));
    assert!(!streamed.contains("770708389312"));

    // Direct factory method rejects html/xlsx in streaming mode with localized hint
    let gov = Arc::new(ads_mem::MemoryGovernor::from_system(
        MemoryProfile::Balanced,
    ));
    let tel = Arc::new(ads_sink::TelemetryTracker::new());
    let err = export_svc
        .create_streaming_sink_for_format(
            ExportFormat::Html,
            Box::new(std::io::sink()),
            gov.clone(),
            tel.clone(),
            false,
            false,
        )
        .expect_err("html must be rejected for streaming");
    assert!(matches!(
        err,
        AppError::Export(ads_export::ExportError::UnsupportedStreamFormat { .. })
    ));

    let sink = export_svc
        .create_streaming_sink(
            Box::new(std::io::sink()),
            gov,
            tel,
            &StreamingSinkOptions {
                format: StreamExportFormat::Sarif,
                ..StreamingSinkOptions::default()
            },
        )
        .expect("sarif streaming sink");
    assert_eq!(sink.progress_snapshot().stats.discovered_total.count, 0);
}

#[test]
fn profile_user_signatures_affect_fingerprint_and_hot_reload() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = signing_key(7);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let fp1 = ws.plan_fingerprint();

    let custom_profile = ScanProfileConfig {
        id: String::from("custom"),
        user_signatures: vec![UserSignatureConfig {
            key: String::from("user.token"),
            literal: String::from("INTERNAL_KEY_999"),
            severity: Severity::Critical,
            boundary_mode: UserSigBoundarySetting::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
            enabled: true,
        }],
        ..ScanProfileConfig::default()
    };
    ws.store()
        .save_profile(&custom_profile)
        .expect("save profile");
    let state2 = ws.reload_profile("custom").expect("reload profile");
    assert_ne!(fp1, state2.plan_fingerprint);
    assert!(ws.plan().find_detector("user.token").is_some());
}

#[test]
fn resume_scan_preflight_blocks_errors_without_mutating_paused_state() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("data");
    fs::create_dir_all(&scan_root).expect("mkdir data");

    let mut files = Vec::new();
    for i in 0..3 {
        let p = scan_root.join(format!("doc_{i}.txt"));
        let content = format!("doc {i} inn 77070838931{i}\n");
        fs::write(&p, content.as_bytes()).expect("write doc");
        files.push((p, content.into_bytes()));
    }

    let sk = signing_key(11);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let (pause_req_tx, pause_req_rx) = crossbeam_channel::bounded::<()>(1);
    let (pause_done_tx, pause_done_rx) = crossbeam_channel::bounded::<()>(1);
    let pausing_source = PacingMemorySource {
        files,
        delay_per_file: Duration::from_millis(20),
        pausing_after_n: Some((
            1,
            Arc::new(move || {
                let _ = pause_req_tx.send(());
                let _ = pause_done_rx.recv();
            }),
        )),
        emitted: AtomicUsize::new(0),
    };
    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(pausing_source),
            targets: vec![scan_root.to_string_lossy().into_owned()],
        },
        StartScanOptions {
            memory_profile: Some(MemoryProfile::Balanced),
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start pausing scan");
    pause_req_rx.recv().expect("wait first file");
    session.pause();
    pause_done_tx.send(()).expect("release source");
    let paused = session.wait().expect("wait paused");
    assert_eq!(paused.final_state, ScanLifecycleState::Paused { epoch: 0 });
    let scan_ulid = paused.scan_ulid.expect("scan_ulid");
    let scan_dir = paused.scan_dir.expect("scan_dir");

    // 1. Invalid glob in fs_discovery_override fails resolve_resume_source BEFORE open_for_resume mutates epoch.
    let target_err = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            fs_discovery_override: Some(ads_app::FsDiscoveryConfig {
                exclude_globs: vec![String::from("[unclosed_glob")],
                ..ads_app::FsDiscoveryConfig::new(vec![scan_root])
            }),
            ..ResumeScanOptions::default()
        },
    );
    assert!(target_err.is_err());
    let meta_after_target = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
    assert_eq!(meta_after_target.epoch, 0);
    assert_eq!(
        meta_after_target.status,
        ScanLifecycleState::Paused { epoch: 0 }
    );

    // 2. Plan fingerprint mismatch (e.g. mutated scan_spec.profile_snapshot) must fail BEFORE mutating meta/WAL.
    let orig_spec = ws
        .store()
        .load_scan_spec(&scan_ulid)
        .expect("load scan_spec");
    let mut tampered_spec = orig_spec.clone();
    tampered_spec.profile_snapshot.disabled_detectors = vec![String::from("test.inn")];
    ws.store()
        .save_scan_spec(&scan_ulid, &tampered_spec)
        .expect("save tampered spec");
    let fp_err = resume_scan(&ws, &scan_ulid, ResumeScanOptions::default());
    assert!(matches!(fp_err, Err(AppError::InvalidInput(_))));
    let meta_after_fp = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
    assert_eq!(meta_after_fp.epoch, 0);
    assert_eq!(
        meta_after_fp.status,
        ScanLifecycleState::Paused { epoch: 0 }
    );

    // Restore original scan_spec, open workspace with empty keyring -> missing key check before mutation.
    ws.store()
        .save_scan_spec(&scan_ulid, &orig_spec)
        .expect("restore scan_spec");
    let mut no_key_opts = WorkspaceOpenOptions::portable(&ws_dir);
    no_key_opts.pack_discovery.env_packs_dir_override = Some(None);
    no_key_opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws_no_key =
        Workspace::open_with_keystore(no_key_opts, Box::new(InMemoryKeystoreBackend::new()))
            .expect("open without paused scan key");
    let key_err = resume_scan(&ws_no_key, &scan_ulid, ResumeScanOptions::default());
    assert!(matches!(key_err, Err(AppError::InvalidInput(_))));
    let meta_after_key = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
    assert_eq!(meta_after_key.epoch, 0);
    assert_eq!(
        meta_after_key.status,
        ScanLifecycleState::Paused { epoch: 0 }
    );
}

#[test]
fn profile_disabled_categories_and_min_severity_filter_plan_and_fingerprint() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = signing_key(12);
    let low_fin_det = cbor!({
        "key" => "test.low_fin",
        "version" => "1.0.0",
        "severity" => "low",
        "category" => "financial",
        "pattern" => r"FIN-\d{6}",
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "None", "right" => "None" },
        "normalizer" => "Raw",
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
        "mask_default" => { "strategy" => "Redact", "keep_first" => 0, "keep_last" => 0, "mask_char" => '*' }
    })
    .expect("low financial detector");
    let high_pii_det = make_inn_detector(); // category: "pii", severity: "high"

    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "multi.adspack",
        "pack.multi",
        &[high_pii_det, low_fin_det],
    );
    let fp_all = ws.plan_fingerprint();
    assert!(ws.plan().find_detector("test.inn").is_some());
    assert!(ws.plan().find_detector("test.low_fin").is_some());

    // Disable category "financial" + add Critical user signature
    let no_fin_profile = ScanProfileConfig {
        id: String::from("no_fin"),
        disabled_categories: vec![String::from("financial")],
        user_signatures: vec![
            UserSignatureConfig {
                key: String::from("user.low"),
                literal: String::from("LOW_SIG_123"),
                severity: Severity::Low,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            },
            UserSignatureConfig {
                key: String::from("user.crit"),
                literal: String::from("CRIT_SIG_999"),
                severity: Severity::Critical,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            },
        ],
        ..ScanProfileConfig::default()
    };
    ws.store()
        .save_profile(&no_fin_profile)
        .expect("save no_fin");
    let state_no_fin = ws.reload_profile("no_fin").expect("reload no_fin");
    assert_ne!(fp_all, state_no_fin.plan_fingerprint);
    assert!(state_no_fin.plan.find_detector("test.inn").is_some());
    assert!(state_no_fin.plan.find_detector("test.low_fin").is_none());
    assert!(state_no_fin.plan.find_detector("user.low").is_some());
    assert!(state_no_fin.plan.find_detector("user.crit").is_some());

    // Now set min_severity = High -> filters out low pack detector and user.low
    let high_only_profile = ScanProfileConfig {
        id: String::from("high_only"),
        min_severity: Some(Severity::High),
        user_signatures: no_fin_profile.user_signatures,
        ..ScanProfileConfig::default()
    };
    ws.store()
        .save_profile(&high_only_profile)
        .expect("save high_only");
    let state_high = ws.reload_profile("high_only").expect("reload high_only");
    assert_ne!(state_no_fin.plan_fingerprint, state_high.plan_fingerprint);
    assert!(state_high.plan.find_detector("test.inn").is_some());
    assert!(state_high.plan.find_detector("test.low_fin").is_none());
    assert!(state_high.plan.find_detector("user.low").is_none());
    assert!(state_high.plan.find_detector("user.crit").is_some());

    let sources: Vec<(PackSourceKind, Arc<Pack>)> = state_high
        .packs
        .iter()
        .map(|p| (PackSourceKind::External, Arc::clone(p)))
        .collect();
    let recomputed_opts = plan_options_for_sources(&state_high.profile, &sources, &BTreeSet::new())
        .expect("plan_options_for_sources");
    assert_eq!(
        compute_profile_plan_fingerprint(&state_high.plan, &recomputed_opts, &state_high.profile),
        state_high.plan_fingerprint
    );
}

#[test]
fn failed_reload_plan_preserves_previous_pack_discovery_and_state() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = signing_key(13);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let initial_fp = ws.plan_fingerprint();
    let missing_pack = tmp.path().join("does_not_exist.adspack");

    let bad_discovery = ads_config::PackDiscoveryOptions {
        explicit_packs: vec![missing_pack],
        ..ads_config::PackDiscoveryOptions::default()
    };
    let err = ws.reload_plan(Some(bad_discovery), None);
    assert!(err.is_err(), "expected missing explicit pack to fail");
    assert_eq!(ws.plan_fingerprint(), initial_fp);

    // Subsequent reload_packs must still succeed using intact previous PackDiscoveryOptions.
    let reloaded = ws.reload_packs().expect("reload_packs must remain intact");
    assert_eq!(reloaded.plan_fingerprint, initial_fp);
}

#[test]
fn paused_streaming_sarif_scan_finalizes_valid_sarif_and_summary() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("stream_pause_data");
    fs::create_dir_all(&scan_root).expect("mkdir");
    let mut files = Vec::new();
    for i in 0..4 {
        let p = scan_root.join(format!("s_{i}.txt"));
        let content = format!("stream {i} inn 77070838931{i}\n");
        fs::write(&p, content.as_bytes()).expect("write");
        files.push((p, content.into_bytes()));
    }

    let sk = signing_key(14);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let (pause_req_tx, pause_req_rx) = crossbeam_channel::bounded::<()>(1);
    let (pause_done_tx, pause_done_rx) = crossbeam_channel::bounded::<()>(1);
    let pausing_source = PacingMemorySource {
        files,
        delay_per_file: Duration::from_millis(20),
        pausing_after_n: Some((
            2,
            Arc::new(move || {
                let _ = pause_req_tx.send(());
                let _ = pause_done_rx.recv();
            }),
        )),
        emitted: AtomicUsize::new(0),
    };

    let shared_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let session = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(pausing_source),
            targets: vec![scan_root.to_string_lossy().into_owned()],
        },
        StartScanOptions {
            output: ScanOutputTarget::Streaming {
                format: StreamExportFormat::Sarif,
                writer: Box::new(SharedBufWriter(Arc::clone(&shared_buf))),
                excel_bom: false,
                tool_version: None,
                include_value_hmac: false,
            },
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start streaming sarif scan");
    pause_req_rx
        .recv()
        .expect("wait second file discovery pause hook");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while session.progress_snapshot().stats.completed_scanned.count == 0
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    session.pause();
    pause_done_tx.send(()).expect("release source");
    let paused = session.wait().expect("wait paused");
    assert_eq!(paused.final_state, ScanLifecycleState::Paused { epoch: 0 });
    assert!(paused.summary.affected_objects >= 1);

    let sarif_bytes = shared_buf.lock().unwrap().clone();
    let sarif_json: serde_json::Value =
        serde_json::from_slice(&sarif_bytes).expect("paused streaming SARIF must be valid JSON");
    assert_eq!(sarif_json["version"], "2.1.0");
}

#[test]
fn latest_completed_incremental_skips_mismatched_plan_fingerprint() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("inc_data");
    fs::create_dir_all(&scan_root).expect("mkdir");
    fs::write(scan_root.join("doc.txt"), "inn 770708389312\n").expect("write");

    let sk = signing_key(15);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "both.adspack",
        "pack.both",
        &[make_inn_detector(), make_card_detector()],
    );

    let first = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root.clone()]),
        StartScanOptions::default(),
    )
    .expect("first")
    .wait()
    .expect("wait first");
    assert_eq!(first.summary.affected_objects, 1);

    // Change profile so plan_fingerprint changes
    let new_profile = ScanProfileConfig {
        id: String::from("only_inn"),
        disabled_detectors: vec![String::from("global.payment.card")],
        ..ScanProfileConfig::default()
    };
    ws.store().save_profile(&new_profile).expect("save profile");
    ws.reload_profile("only_inn").expect("reload");

    // Same unchanged file under LatestCompleted must still be rescanned (affected_objects == 1, not skipped)
    let second = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root]),
        StartScanOptions {
            incremental: ads_app::IncrementalMode::LatestCompleted,
            ..StartScanOptions::default()
        },
    )
    .expect("second")
    .wait()
    .expect("wait second");
    assert_eq!(second.summary.affected_objects, 1);
    assert_eq!(second.summary.stats.skipped_pre_scan.count, 0);
}

#[test]
fn workspace_shares_single_arc_pack_and_reload_profile_avoids_disk_reread() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let sk = signing_key(16);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "both.adspack",
        "pack.both",
        &[make_inn_detector(), make_card_detector()],
    );

    let packs_before = ws.packs();
    let plan_before = ws.plan();
    assert_eq!(packs_before.len(), 1);
    assert!(!plan_before.detectors().is_empty());
    assert!(Arc::ptr_eq(
        &packs_before[0],
        &plan_before.detectors()[0].source_pack
    ));

    // Delete the .adspack file from disk after Workspace::open; reload_profile must still
    // recompile the DetectionPlan from the already-loaded Arc<Pack> without reading disk.
    fs::remove_file(ws.paths().packs_dir().join("both.adspack")).expect("remove pack file");
    let new_profile = ScanProfileConfig {
        id: String::from("only_inn"),
        disabled_detectors: vec![String::from("global.payment.card")],
        ..ScanProfileConfig::default()
    };
    ws.store().save_profile(&new_profile).expect("save profile");
    let reloaded = ws
        .reload_profile("only_inn")
        .expect("reload profile without disk pack");
    assert!(reloaded.plan.find_detector("test.inn").is_some());
    assert!(reloaded.plan.find_detector("global.payment.card").is_none());
    assert!(Arc::ptr_eq(&packs_before[0], &reloaded.packs[0]));
    assert!(Arc::ptr_eq(
        &reloaded.packs[0],
        &reloaded.plan.detectors()[0].source_pack
    ));
}

#[test]
fn mask_scan_out_preflight_filters_no_matches_without_buffering_all_items() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("data");
    fs::create_dir_all(&scan_root).expect("mkdir");

    let inn_file = scan_root.join("inn_only.txt");
    let card_file = scan_root.join("card_only.txt");
    fs::write(&inn_file, "inn 770708389312\n").expect("write inn");
    fs::write(&card_file, "card 4276-3800-1234-5679\n").expect("write card");

    let sk = signing_key(17);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "both.adspack",
        "pack.both",
        &[make_inn_detector(), make_card_detector()],
    );

    let out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root]),
        StartScanOptions::default(),
    )
    .expect("start")
    .wait()
    .expect("wait");
    let scan_ulid = out.scan_ulid.expect("scan_ulid");

    let out_dir = tmp.path().join("filtered_out");
    let mut opts = MaskRequestOptions::new(MaskMode::Out {
        path: out_dir.clone(),
        force: false,
    });
    opts.detector_keys = vec![String::from("test.inn")];

    let report = ws
        .mask_service()
        .mask_scan(&scan_ulid, &opts)
        .expect("mask_scan");
    assert_eq!(report.masked_objects, 1);
    assert_eq!(report.no_match_objects, 1);
    assert_eq!(report.objects.len(), 2);

    let inn_res = report
        .objects
        .iter()
        .find(|r| r.source_path == inn_file)
        .expect("inn result");
    let card_res = report
        .objects
        .iter()
        .find(|r| r.source_path == card_file)
        .expect("card result");
    assert!(inn_res.output_path.as_ref().is_some_and(|p| p.is_file()));
    assert!(card_res.output_path.is_none());
    assert_eq!(
        card_res.disposition,
        ads_app::MaskObjectDisposition::NoMatches
    );
}

#[test]
fn plan_options_for_sources_filters_pcre2_before_overlay_resolve() {
    let sk_builtin = signing_key(71);
    let sk_ext = signing_key(72);

    let linear_det = cbor!({
        "key" => "ru.passport",
        "version" => "1.0.0",
        "severity" => "medium",
        "category" => "pii",
        "pattern" => r"\d{4} \d{6}",
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "Digit", "right" => "Digit" },
        "normalizer" => "DigitsOnly",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "pattern_llr" => 3.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "Redact",
            "keep_first" => 0,
            "keep_last" => 0,
            "mask_char" => '*'
        }
    })
    .expect("linear det");

    let pcre2_det = cbor!({
        "key" => "ru.passport",
        "version" => "1.1.0",
        "severity" => "critical",
        "category" => "secret",
        "pattern" => r"(?<=паспорт\s)\d{6}",
        "capabilities_required" => ["pcre2"],
        "max_match_bytes" => 32,
        "boundary" => { "left" => "Digit", "right" => "Digit" },
        "normalizer" => "DigitsOnly",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "pattern_llr" => 3.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "Redact",
            "keep_first" => 0,
            "keep_last" => 0,
            "mask_char" => '*'
        }
    })
    .expect("pcre2 det");

    let locales = BTreeMap::new();
    let trust = {
        let mut t = TrustStore::empty();
        t.add_pubkey(sk_builtin.verifying_key().as_bytes())
            .expect("add builtin key");
        t.add_pubkey(sk_ext.verifying_key().as_bytes())
            .expect("add ext key");
        t
    };

    let builtin_bytes = build_signed_pack_bytes(
        &sk_builtin,
        "pack.builtin",
        "1.0.0",
        &[linear_det],
        &locales,
    );
    let ext_bytes = build_signed_pack_bytes(&sk_ext, "pack.ext", "1.1.0", &[pcre2_det], &locales);

    let builtin_pack =
        Arc::new(Pack::from_bytes(&builtin_bytes, &trust, &PackLoadLimits::default()).unwrap());
    let ext_pack =
        Arc::new(Pack::from_bytes(&ext_bytes, &trust, &PackLoadLimits::default()).unwrap());

    let sources = vec![
        (PackSourceKind::Builtin, builtin_pack),
        (PackSourceKind::External, ext_pack),
    ];

    let mut host_caps = BTreeSet::new();
    host_caps.insert("pcre2".to_owned());

    let profile_disable_secret = ScanProfileConfig {
        disabled_categories: vec![String::from("secret")],
        ..ScanProfileConfig::default()
    };
    let opts_secret = plan_options_for_sources(&profile_disable_secret, &sources, &host_caps)
        .expect("plan_options_for_sources");
    assert!(
        !opts_secret.exclude_keys.iter().any(|k| k == "ru.passport"),
        "1.0.0 is category=pii, must not be excluded by disabled_categories=[secret]: {opts_secret:?}"
    );

    let profile_disable_pii = ScanProfileConfig {
        disabled_categories: vec![String::from("pii")],
        ..ScanProfileConfig::default()
    };
    let opts_pii = plan_options_for_sources(&profile_disable_pii, &sources, &host_caps)
        .expect("plan_options_for_sources");
    assert!(
        opts_pii.exclude_keys.iter().any(|k| k == "ru.passport"),
        "1.0.0 is category=pii, must be excluded by disabled_categories=[pii]: {opts_pii:?}"
    );
}

#[test]
fn start_scan_writes_scan_spec_and_resume_restores_fs_filters_and_run_options() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("corpus");
    let ignored_dir = scan_root.join("ignored").join("nested");
    fs::create_dir_all(&ignored_dir).expect("mkdir ignored");

    // Pre-existing included file (with PII) and initial ignored file.
    let initial_ok = scan_root.join("initial.txt");
    fs::write(&initial_ok, "initial inn 770708389312 end\n").expect("write initial");
    for i in 0..30 {
        let p = scan_root.join(format!("filler_{i:02}.txt"));
        fs::write(&p, format!("filler {i} inn 770708389312\n")).expect("write filler");
    }

    let sk = signing_key(41);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let fs_cfg = FsDiscoveryConfig::new(vec![scan_root.clone()])
        .with_include_globs(["*.txt"])
        .with_exclude_globs(["ignored/**"])
        .with_max_file_size(Some(256))
        .with_follow_symlinks(false);

    let session = start_scan(
        &ws,
        ScanSource::Fs(fs_cfg),
        StartScanOptions {
            store_context_radius: Some(12),
            object_stall_timeout: StallTimeoutOverride::Seconds(45),
            job_id: Some(String::from("job-fs-filters")),
            trigger: ScanTrigger::Cli,
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start fs scan");
    session.pause();
    let paused = session.wait().expect("wait paused");
    let scan_ulid = paused.scan_ulid.expect("scan_ulid");
    let scan_dir = paused.scan_dir.expect("scan_dir");

    // Verify scans/<ulid>/scan_spec.json was written with full Fs filters, packs, and options.
    assert!(scan_dir.join(SCAN_SPEC_FILE_NAME).is_file());
    let spec = ws
        .store()
        .load_scan_spec(&scan_ulid)
        .expect("load scan_spec.json");
    assert_eq!(spec.schema_version, SCAN_SPEC_SCHEMA_VERSION);
    assert_eq!(spec.job_id.as_deref(), Some("job-fs-filters"));
    assert_eq!(spec.trigger, ScanTrigger::Cli);
    assert_eq!(spec.store_context_radius, Some(12));
    assert_eq!(spec.object_stall_timeout_secs, Some(45));
    assert_eq!(spec.packs_snapshot.len(), 1);
    assert_eq!(spec.packs_snapshot[0].id, "pack.inn");
    assert_eq!(spec.packs_snapshot[0].version, "1.0.0");
    assert!(spec.packs_snapshot[0].trusted);
    assert_eq!(
        spec.source,
        ScanSpecSource::Fs {
            roots: vec![scan_root.clone()],
            include_globs: vec![String::from("*.txt")],
            exclude_globs: vec![String::from("ignored/**")],
            min_file_size_bytes: None,
            max_file_size_bytes: Some(256),
            follow_symlinks: false,
            one_file_system: false,
        }
    );

    // Ensure scan is in Paused state even if a fast machine completed before pause() ran.
    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir, &meta).expect("write paused meta");
    }

    // Add files while paused:
    // 1) PII inside ignored/** (must be excluded by restored exclude_globs)
    fs::write(ignored_dir.join("secret.txt"), "ignored inn 770708389312\n").expect("write ignored");
    // 2) PII in oversize file > 256 bytes (must be skipped by restored max_file_size)
    let mut big_content = String::from("oversize inn 770708389312 ");
    big_content.push_str(&"x".repeat(300));
    fs::write(scan_root.join("oversize.txt"), big_content).expect("write oversize");
    // 3) PII in non-.txt file (must be excluded by restored include_globs = ["*.txt"])
    fs::write(scan_root.join("other.log"), "log inn 770708389312\n").expect("write log");
    // 4) Allowed new .txt file within max_file_size (must be scanned with restored store_context_radius = 12)
    let new_allowed = scan_root.join("resumed_new.txt");
    fs::write(&new_allowed, "prefix_ctx inn 770708389312 suffix_ctx\n").expect("write resumed_new");

    let resumed = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume scan")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed.final_state, ScanLifecycleState::Completed);

    let view = ws.scan_view();
    let page = view
        .query_objects(
            &scan_ulid,
            &ObjectPageRequest {
                limit: 200,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    let uris: Vec<&str> = page.rows.iter().map(|r| r.uri.as_str()).collect();
    assert!(
        uris.iter().any(|u| u.ends_with("/resumed_new.txt")),
        "expected resumed_new.txt to be scanned, got {uris:?}"
    );
    assert!(
        !uris.iter().any(|u| u.contains("/ignored/")),
        "ignored/** must not be scanned after resume, got {uris:?}"
    );
    assert!(
        !uris.iter().any(|u| u.ends_with("/oversize.txt")),
        "oversize.txt (> max_file_size) must not be scanned after resume, got {uris:?}"
    );
    assert!(
        !uris.iter().any(|u| u.ends_with("/other.log")),
        "other.log (excluded by include_globs) must not be scanned after resume, got {uris:?}"
    );

    // Verify store_context_radius=12 was restored from scan_spec.json for resumed_new.txt
    let new_row = page
        .rows
        .iter()
        .find(|r| r.uri.ends_with("/resumed_new.txt"))
        .expect("resumed_new row");
    let findings = view
        .object_findings(&scan_ulid, new_row.object_id)
        .expect("resumed_new findings");
    assert_eq!(findings.len(), 1);
    assert!(
        findings[0].sanitized_context.is_some(),
        "expected store_context_radius from scan_spec.json to persist sanitized_context"
    );

    let overview = view.show_scan(&scan_ulid).expect("show scan");
    assert_eq!(overview.meta.job_id.as_deref(), Some("job-fs-filters"));
    assert_eq!(overview.meta.trigger, ScanTrigger::Cli);
}

#[test]
fn resume_scan_rejects_non_resumable_sources_and_supports_legacy_missing_scan_spec() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("legacy_corpus");
    fs::create_dir_all(&scan_root).expect("mkdir");
    fs::write(scan_root.join("doc.txt"), "inn 770708389312\n").expect("write doc");

    let sk = signing_key(42);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    // 1. Legacy M2 scan without scan_spec.json still resumes via targets in index.json/meta.json.
    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start legacy scan");
    session.pause();
    let out = session.wait().expect("wait legacy");
    let legacy_ulid = out.scan_ulid.expect("legacy ulid");
    let legacy_dir = out.scan_dir.expect("legacy dir");
    if !matches!(out.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&legacy_dir).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&legacy_dir, &meta).expect("write paused meta");
    }
    fs::remove_file(legacy_dir.join(SCAN_SPEC_FILE_NAME)).expect("remove scan_spec.json");
    let resumed_legacy = resume_scan(&ws, &legacy_ulid, ResumeScanOptions::default())
        .expect("resume legacy without scan_spec.json")
        .wait()
        .expect("wait legacy resume");
    assert_eq!(resumed_legacy.final_state, ScanLifecycleState::Completed);
    assert_eq!(resumed_legacy.summary.affected_objects, 1);

    // 2. Stdin, Connector, and non-Fs Custom scan_spec.json fail resume without override.
    let create_paused_with_spec = |ulid: &str, source: ScanSpecSource| {
        let store = ads_store::ScanStore::create(
            ws.paths().data_dir(),
            ads_store::ScanStoreConfig {
                scan_ulid: Some(ulid.to_owned()),
                started_at_ns: 1_700_000_000,
                key_id: ws.active_key_id_opt().expect("active key"),
                plan_fingerprint: ws.plan_fingerprint(),
                read_plan: ads_app::ReadPlan::Full,
                scan_profile: ws.active_profile().id,
                include_raw_values: false,
                distinct_spill_threshold_bytes: 0,
                detector_manifest: ads_app::detector_manifest_from_plan(&ws.plan()),
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                targets: Vec::new(),
                job_id: None,
                trigger: ScanTrigger::Manual,
                active_analyzers: Vec::new(),
                active_engines: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
            Arc::clone(ws.governor()),
        )
        .expect("create paused store");
        store
            .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
            .expect("pause transition");
        store.close();
        ws.store()
            .save_scan_spec(
                ulid,
                &ScanSpec {
                    schema_version: SCAN_SPEC_SCHEMA_VERSION,
                    source,
                    profile_snapshot: ws.active_profile(),
                    packs_snapshot: Vec::new(),
                    untrusted_packs_allowed: false,
                    read_plan: ads_app::ReadPlan::Full,
                    include_raw_values: false,
                    store_context_radius: None,
                    object_stall_timeout_secs: None,
                    distinct_spill_threshold_bytes: 1_048_576,
                    job_id: None,
                    trigger: ScanTrigger::Manual,
                    disabled_packs: Vec::new(),
                    ocr_enabled: None,
                    load_profile: None,
                },
            )
            .expect("save scan_spec");
    };

    create_paused_with_spec("01ARZ3NDEKTSV4RRFFQ69STDN1", ScanSpecSource::Stdin);
    assert!(matches!(
        resume_scan(
            &ws,
            "01ARZ3NDEKTSV4RRFFQ69STDN1",
            ResumeScanOptions::default()
        ),
        Err(AppError::InvalidInput(_))
    ));

    create_paused_with_spec(
        "01ARZ3NDEKTSV4RRFFQ69CONN1",
        ScanSpecSource::Connector {
            plugin_id: String::from("ads.connector.s3"),
            connection_id: String::from("prod"),
            config_redacted: serde_json::json!({"bucket": "test"}),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
    );
    assert!(matches!(
        resume_scan(
            &ws,
            "01ARZ3NDEKTSV4RRFFQ69CONN1",
            ResumeScanOptions::default()
        ),
        Err(AppError::ConnectionNotFound { ref id }) if id == "prod"
    ));

    create_paused_with_spec(
        "01ARZ3NDEKTSV4RRFFQ69CUST1",
        ScanSpecSource::Custom {
            targets: vec![String::from("s3://bucket/prefix")],
        },
    );
    assert!(matches!(
        resume_scan(
            &ws,
            "01ARZ3NDEKTSV4RRFFQ69CUST1",
            ResumeScanOptions::default()
        ),
        Err(AppError::InvalidInput(_))
    ));
}

#[test]
fn scan_spec_packs_snapshot_uses_loaded_memory_state_without_disk_reread_and_preserves_subsecond_stall_timeout()
 {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let scan_root = tmp.path().join("corpus");
    fs::create_dir_all(&scan_root).expect("mkdir corpus");
    fs::write(scan_root.join("doc.txt"), "inn 770708389312\n").expect("write doc");

    let sk = signing_key(43);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let expected_snapshot = ws.plan_state().packs_snapshot.clone();
    assert_eq!(expected_snapshot.len(), 1);
    assert_eq!(expected_snapshot[0].digest_sha256.len(), 64);

    // Tamper with and then delete the .adspack file on disk without reload_packs().
    let pack_path = ws.paths().packs_dir().join("inn.adspack");
    fs::write(&pack_path, b"tampered-unverified-bytes").expect("overwrite pack on disk");

    let out_tampered = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root.clone()]),
        StartScanOptions {
            object_stall_timeout: StallTimeoutOverride::Seconds(1),
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan after disk tamper")
    .wait()
    .expect("wait tampered");
    let tampered_ulid = out_tampered.scan_ulid.expect("tampered ulid");
    let spec_tampered = ws
        .store()
        .load_scan_spec(&tampered_ulid)
        .expect("load tampered spec");
    assert_eq!(spec_tampered.packs_snapshot, expected_snapshot);
    assert_eq!(spec_tampered.object_stall_timeout_secs, Some(1));

    // Delete the .adspack file completely and start another scan with sub-second timeout.
    fs::remove_file(&pack_path).expect("remove pack file");
    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root]),
        StartScanOptions {
            object_stall_timeout: StallTimeoutOverride::Seconds(1),
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan after pack removal");
    session.pause();
    let paused = session.wait().expect("wait paused");
    let paused_ulid = paused.scan_ulid.expect("paused ulid");
    let paused_dir = paused.scan_dir.expect("paused dir");
    let spec_deleted = ws
        .store()
        .load_scan_spec(&paused_ulid)
        .expect("load deleted spec");
    assert_eq!(spec_deleted.packs_snapshot, expected_snapshot);
    assert_eq!(spec_deleted.object_stall_timeout_secs, Some(1));

    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&paused_dir).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&paused_dir, &meta).expect("write paused meta");
    }

    // Resuming must NOT stall immediately with Duration::ZERO; scan completes cleanly.
    let resumed = resume_scan(
        &ws,
        &paused_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume scan with 1s rounded stall timeout")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed.final_state, ScanLifecycleState::Completed);
    assert_eq!(resumed.errored_objects, 0);
}

#[test]
fn scan_view_from_workspace_store_works_without_opening_workspace_or_keystore() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_passphrase");
    let scan_root = tmp.path().join("corpus");
    fs::create_dir_all(&scan_root).expect("mkdir corpus");
    fs::write(scan_root.join("doc.txt"), "inn 770708389312\n").expect("write doc");

    let sk = signing_key(51);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    // Require a passphrase in config.toml so Workspace::open without passphrase fails.
    let mut cfg = ws.store().load_or_default_config().expect("load config");
    cfg.key_provider = KeyProviderSetting::Passphrase { meta_path: None };
    ws.store().save_config(&cfg).expect("save config");
    drop(ws);

    assert!(
        Workspace::open(WorkspaceOpenOptions::portable(&ws_dir)).is_err(),
        "Workspace::open without passphrase must fail"
    );

    // ScanView over WorkspaceStore works without opening Workspace or unlocking KeyStore.
    let store = WorkspaceStore::portable(&ws_dir);
    let view = ScanView::new(&store);
    let view_alt = ScanView::from_workspace_store(&store);

    let list = view.list_scans().expect("list scans");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].scan_ulid, scan_ulid);

    let overview = view_alt.show_scan(&scan_ulid).expect("show scan");
    assert_eq!(overview.summary.affected_objects, 1);

    let page = view
        .query_objects(
            &scan_ulid,
            &ObjectPageRequest {
                limit: 20,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(page.rows.len(), 1);
    let object_id = page.rows[0].object_id;
    assert!(
        view.object_summary(&scan_ulid, object_id)
            .expect("summary")
            .is_some()
    );
    assert_eq!(
        view.object_findings(&scan_ulid, object_id)
            .expect("findings")
            .len(),
        1
    );

    assert!(view.delete_scan(&scan_ulid).expect("delete scan"));
    assert_eq!(view.list_scans().expect("list after delete"), Vec::new());
}

#[test]
fn reconcile_interrupted_scans_rebuilds_index_preserves_targets_and_skips_active_or_terminal_scans()
{
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_reconcile");
    let sk = signing_key(52);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let make_store = |ulid: &str, targets: Vec<String>| {
        ScanStore::create(
            ws.paths().data_dir(),
            ads_store::ScanStoreConfig {
                scan_ulid: Some(ulid.to_owned()),
                started_at_ns: 1_700_000_000,
                key_id: ws.active_key_id_opt().expect("active key"),
                plan_fingerprint: ws.plan_fingerprint(),
                read_plan: ads_app::ReadPlan::Full,
                scan_profile: ws.active_profile().id,
                include_raw_values: false,
                distinct_spill_threshold_bytes: 0,
                detector_manifest: ads_app::detector_manifest_from_plan(&ws.plan()),
                untrusted_packs_allowed: false,
                untrusted_pack_ids: Vec::new(),
                targets,
                job_id: None,
                trigger: ScanTrigger::Manual,
                active_analyzers: Vec::new(),
                active_engines: Vec::new(),
                display_name: None,
                retry_of_scan_ulid: None,
            },
            Arc::clone(ws.governor()),
        )
        .expect("create store")
    };

    // 1. Crashed Running scan (epoch 0) with empty meta.targets -> targets recovered from scan_spec.json
    let crashed_running_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON1";
    let crashed_running = make_store(crashed_running_ulid, Vec::new());
    let spec_root = tmp.path().join("recovered_root");
    fs::create_dir_all(&spec_root).expect("mkdir recovered_root");
    ws.store()
        .save_scan_spec(
            crashed_running_ulid,
            &ScanSpec {
                schema_version: SCAN_SPEC_SCHEMA_VERSION,
                source: ScanSpecSource::Fs {
                    roots: vec![spec_root.clone()],
                    include_globs: Vec::new(),
                    exclude_globs: Vec::new(),
                    min_file_size_bytes: None,
                    max_file_size_bytes: None,
                    follow_symlinks: false,
                    one_file_system: false,
                },
                profile_snapshot: ws.active_profile(),
                packs_snapshot: Vec::new(),
                untrusted_packs_allowed: false,
                read_plan: ads_app::ReadPlan::Full,
                include_raw_values: false,
                store_context_radius: None,
                object_stall_timeout_secs: None,
                distinct_spill_threshold_bytes: 1_048_576,
                job_id: None,
                trigger: ScanTrigger::Manual,
                disabled_packs: Vec::new(),
                ocr_enabled: None,
                load_profile: None,
            },
        )
        .expect("save spec");
    crashed_running.close();
    drop(crashed_running);

    // 2. Crashed Resumed { epoch: 1 } scan with lock released
    let crashed_resumed_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON2";
    let crashed_resumed = make_store(
        crashed_resumed_ulid,
        vec![String::from("/tmp/resumed_target")],
    );
    crashed_resumed
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    crashed_resumed.close();
    drop(crashed_resumed);
    let crashed_resumed_dir = ws.paths().scan_dir(crashed_resumed_ulid).expect("scan_dir");
    let reopened_resumed =
        ScanStore::open_for_resume(&crashed_resumed_dir, Arc::clone(ws.governor()))
            .expect("open for resume");
    assert_eq!(
        reopened_resumed.meta().status,
        ScanLifecycleState::Resumed { epoch: 1 }
    );
    reopened_resumed.close();
    drop(reopened_resumed);

    // 3. Actively running scan still holding scan.lock -> MUST NOT be touched
    let active_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON3";
    let active_store = make_store(active_ulid, vec![String::from("/tmp/active_target")]);

    // 4. Terminal / Paused scans -> MUST NOT be touched
    let failed_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON4";
    let failed_store = make_store(failed_ulid, vec![String::from("/tmp/failed_target")]);
    failed_store
        .record_state_transition(ScanLifecycleState::Failed)
        .expect("fail");
    failed_store.close();
    drop(failed_store);

    let paused_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON5";
    let paused_store = make_store(paused_ulid, vec![String::from("/tmp/paused_target")]);
    paused_store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 0 })
        .expect("pause");
    paused_store.close();
    drop(paused_store);

    let completed_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON6";
    let completed_store = make_store(completed_ulid, vec![String::from("/tmp/completed_target")]);
    completed_store.finalize().expect("finalize");
    completed_store.close();
    drop(completed_store);

    let cancelled_ulid = "01ARZ3NDEKTSV4RRFFQ69RECON7";
    let cancelled_store = make_store(cancelled_ulid, vec![String::from("/tmp/cancelled_target")]);
    cancelled_store
        .record_state_transition(ScanLifecycleState::Cancelled)
        .expect("cancel");
    cancelled_store.close();
    drop(cancelled_store);

    // Corrupt/delete scans/index.json to verify auto-rebuild + target recovery.
    let index_path = ws.paths().scan_index_file();
    fs::write(&index_path, b"{corrupt-json").expect("corrupt index.json");

    let store_only = WorkspaceStore::portable(&ws_dir);
    let reconciled = reconcile_interrupted_scans(&store_only).expect("reconcile scans");
    assert_eq!(
        reconciled, 2,
        "only the 2 unlocked Running/Resumed scans should be reconciled"
    );

    let running_entry = store_only
        .get_scan(crashed_running_ulid)
        .expect("get running")
        .expect("running entry");
    assert_eq!(
        running_entry.status,
        ScanLifecycleState::Interrupted { epoch: 0 }
    );
    assert_eq!(
        running_entry.targets,
        vec![spec_root.to_string_lossy().into_owned()]
    );

    let resumed_entry = store_only
        .get_scan(crashed_resumed_ulid)
        .expect("get resumed")
        .expect("resumed entry");
    assert_eq!(
        resumed_entry.status,
        ScanLifecycleState::Interrupted { epoch: 1 }
    );
    assert_eq!(
        resumed_entry.targets,
        vec![String::from("/tmp/resumed_target")]
    );

    let active_entry = store_only
        .get_scan(active_ulid)
        .expect("get active")
        .expect("active entry");
    assert_eq!(active_entry.status, ScanLifecycleState::Running);

    assert_eq!(
        store_only
            .get_scan(failed_ulid)
            .expect("get failed")
            .expect("failed entry")
            .status,
        ScanLifecycleState::Failed
    );
    assert_eq!(
        store_only
            .get_scan(paused_ulid)
            .expect("get paused")
            .expect("paused entry")
            .status,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(
        store_only
            .get_scan(completed_ulid)
            .expect("get completed")
            .expect("completed entry")
            .status,
        ScanLifecycleState::Completed
    );
    assert_eq!(
        store_only
            .get_scan(cancelled_ulid)
            .expect("get cancelled")
            .expect("cancelled entry")
            .status,
        ScanLifecycleState::Cancelled
    );

    // Idempotent via Workspace::reconcile_interrupted_scans(&self) while active_store is still locked.
    assert_eq!(
        ws.reconcile_interrupted_scans().expect("reconcile via ws"),
        0
    );

    // Release active_store lock; now Workspace::reconcile_interrupted_scans reconciles it.
    active_store.close();
    drop(active_store);
    assert_eq!(
        ws.reconcile_interrupted_scans()
            .expect("reconcile released"),
        1
    );
    assert_eq!(
        store_only
            .get_scan(active_ulid)
            .expect("get active after release")
            .expect("active entry")
            .status,
        ScanLifecycleState::Interrupted { epoch: 0 }
    );
}

#[test]
fn start_scan_disable_stall_timeout_persists_zero_and_inherit_resume_keeps_disabled() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_stall_disable");
    let scan_root = tmp.path().join("corpus");
    fs::create_dir_all(&scan_root).expect("mkdir corpus");
    fs::write(scan_root.join("doc.txt"), "inn 770708389312\n").expect("write doc");

    let sk = signing_key(53);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let mut profile = ws.active_profile();
    profile.stall_timeout_secs = Some(60);
    ws.reload_plan(None, Some(profile))
        .expect("reload profile with stall_timeout_secs=60");

    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root]),
        StartScanOptions {
            object_stall_timeout: StallTimeoutOverride::Disable,
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan");
    session.pause();
    let paused = session.wait().expect("wait paused");
    let scan_ulid = paused.scan_ulid.expect("scan_ulid");
    let scan_dir = paused.scan_dir.expect("scan_dir");

    let spec = ws
        .store()
        .load_scan_spec(&scan_ulid)
        .expect("load scan_spec.json");
    assert_eq!(spec.object_stall_timeout_secs, Some(0));

    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir, &meta).expect("write paused meta");
    }

    let resumed = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            object_stall_timeout: StallTimeoutOverride::Inherit,
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume scan")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed.final_state, ScanLifecycleState::Completed);
}

#[test]
fn scan_run_outcome_populates_distinct_values_for_store_and_none_for_streaming() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_distinct");
    let scan_root = tmp.path().join("corpus");
    fs::create_dir_all(&scan_root).expect("mkdir corpus");
    fs::write(
        scan_root.join("a.txt"),
        "inn 770708389312 and 770708389312 and 500100732259\n",
    )
    .expect("write a.txt");

    let sk = signing_key(54);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let store_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root.clone()]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start store scan")
    .wait()
    .expect("wait store scan");
    assert_eq!(store_outcome.summary.total_occurrences, 3);
    assert_eq!(store_outcome.distinct_values, Some(2));

    let stream_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root]),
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
    .expect("start streaming scan")
    .wait()
    .expect("wait streaming scan");
    assert_eq!(stream_outcome.summary.total_occurrences, 3);
    assert_eq!(stream_outcome.distinct_values, None);
}

#[test]
fn mask_char_override_preserves_detector_strategy_and_overrides_explicit_config() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_mask_char");
    let scan_root = tmp.path().join("corpus");
    fs::create_dir_all(&scan_root).expect("mkdir corpus");
    let src_file = scan_root.join("doc.txt");
    fs::write(&src_file, "inn 770708389312 end\n").expect("write doc");

    let sk = signing_key(55);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![scan_root]),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let mask_svc = ws.mask_service();

    // 1. DryRun with mask_char_override = Some('#') and mask_config = None
    let mut dry_opts = MaskRequestOptions::new(MaskMode::DryRun);
    dry_opts.mask_char_override = Some('#');
    let dry_report = mask_svc.mask_scan(&scan_ulid, &dry_opts).expect("dry run");
    assert_eq!(dry_report.masked_objects, 1);
    assert_eq!(dry_report.total_replaced, 1);

    // 2. Out with mask_char_override = Some('#') and mask_config = None:
    //    make_inn_detector has PreserveFormat(keep_first=2, keep_last=2, mask_char='*')
    //    -> must preserve "77########12" (keeping first 2 and last 2!).
    let out_dir = tmp.path().join("masked_out");
    let mut out_opts = MaskRequestOptions::new(MaskMode::Out {
        path: out_dir.clone(),
        force: false,
    });
    out_opts.mask_char_override = Some('#');
    let out_report = mask_svc.mask_scan(&scan_ulid, &out_opts).expect("out mask");
    assert_eq!(out_report.masked_objects, 1);
    let out_path = out_report.objects[0]
        .output_path
        .as_ref()
        .expect("output path");
    let masked_content = fs::read_to_string(out_path).expect("read masked file");
    assert_eq!(masked_content, "inn 77########12 end\n");

    // 3. Explicit mask_config + mask_char_override overrides cfg.mask_char.
    let single_out = tmp.path().join("single_override.txt");
    let mut cfg_opts = MaskRequestOptions::new(MaskMode::Out {
        path: single_out.clone(),
        force: false,
    });
    cfg_opts.mask_config = Some(MaskConfig::keep_first(3, '*'));
    cfg_opts.mask_char_override = Some('!');
    let single_res = mask_svc
        .mask_object_in_scan(&scan_ulid, out_report.objects[0].object_id, &cfg_opts)
        .expect("mask_object_in_scan");
    assert!(matches!(
        single_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 1,
            ..
        })
    ));
    let single_content = fs::read_to_string(&single_out).expect("read single masked file");
    assert_eq!(single_content, "inn 770!!!!!!!!! end\n");
}

#[test]
fn reconcile_interrupted_scans_syncs_stale_index_entry_when_meta_already_non_active() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_reconcile_sync");
    let sk = signing_key(56);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let store_only = WorkspaceStore::portable(&ws_dir);
    let active_store = ScanStore::create(
        ws.paths().data_dir(),
        ads_store::ScanStoreConfig {
            scan_ulid: Some(String::from("01ARZ3NDEKTSV4RRFFQ69RECON8")),
            started_at_ns: 1_700_000_000,
            key_id: ws.active_key_id_opt().expect("active key"),
            plan_fingerprint: ws.plan_fingerprint(),
            read_plan: ads_app::ReadPlan::Full,
            scan_profile: ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: ads_app::detector_manifest_from_plan(&ws.plan()),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![String::from("/tmp/final_target")],
            job_id: None,
            trigger: ScanTrigger::Manual,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        Arc::clone(ws.governor()),
    )
    .expect("create store");
    active_store.finalize().expect("finalize store");
    let expected_meta = active_store.meta();
    assert_eq!(expected_meta.status, ScanLifecycleState::Completed);
    active_store.close();
    drop(active_store);

    // Simulate stale scans/index.json still showing Running with empty targets and no finished_at_ns.
    let ulid = "01ARZ3NDEKTSV4RRFFQ69RECON8";
    let mut stale_entry = store_only
        .get_scan(ulid)
        .expect("get entry")
        .expect("entry exists");
    stale_entry.status = ScanLifecycleState::Running;
    stale_entry.finished_at_ns = None;
    stale_entry.epoch = 99;
    stale_entry.targets.clear();
    store_only
        .upsert_scan(stale_entry)
        .expect("write stale index entry");

    let reconciled = reconcile_interrupted_scans(&store_only).expect("reconcile scans");
    assert_eq!(
        reconciled, 0,
        "already-Completed meta.json must NOT be counted as interrupted reconciliation"
    );

    let synced_entry = store_only
        .get_scan(ulid)
        .expect("get synced entry")
        .expect("synced entry exists");
    assert_eq!(synced_entry.status, ScanLifecycleState::Completed);
    assert_eq!(synced_entry.finished_at_ns, expected_meta.finished_at_ns);
    assert_eq!(synced_entry.epoch, expected_meta.epoch);
    assert_eq!(
        synced_entry.targets,
        vec![String::from("/tmp/final_target")]
    );
}

#[test]
fn resume_scan_targets_override_preserves_fs_filters_from_scan_spec() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_targets_override_filters");
    let root_a = tmp.path().join("root_a");
    let root_b = tmp.path().join("root_b");
    let ignored_b = root_b.join("ignored");
    fs::create_dir_all(&root_a).expect("mkdir root_a");
    fs::create_dir_all(&ignored_b).expect("mkdir ignored_b");
    fs::write(root_a.join("seed.txt"), "seed inn 770708389312\n").expect("write seed");

    let sk = signing_key(57);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );

    let fs_cfg = FsDiscoveryConfig::new(vec![root_a.clone()])
        .with_include_globs(["*.txt"])
        .with_exclude_globs(["ignored/**"])
        .with_max_file_size(Some(256))
        .with_follow_symlinks(false);

    let session = start_scan(
        &ws,
        ScanSource::Fs(fs_cfg),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start fs scan");
    session.pause();
    let paused = session.wait().expect("wait paused");
    let scan_ulid = paused.scan_ulid.expect("scan_ulid");
    let scan_dir = paused.scan_dir.expect("scan_dir");

    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir, &meta).expect("write paused meta");
    }

    // Populate root_b with files that should be filtered out + one allowed .txt file.
    fs::write(ignored_b.join("secret.txt"), "ignored inn 770708389312\n").expect("write ignored");
    let mut big_content = String::from("oversize inn 770708389312 ");
    big_content.push_str(&"x".repeat(300));
    fs::write(root_b.join("oversize.txt"), big_content).expect("write oversize");
    fs::write(root_b.join("other.log"), "log inn 770708389312\n").expect("write log");
    fs::write(root_b.join("allowed.txt"), "allowed inn 770708389312\n").expect("write allowed");

    let resumed = resume_scan(
        &ws,
        &scan_ulid,
        ResumeScanOptions {
            targets_override: Some(vec![root_b]),
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume scan with targets_override")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed.final_state, ScanLifecycleState::Completed);

    let view = ws.scan_view();
    let page = view
        .query_objects(
            &scan_ulid,
            &ObjectPageRequest {
                limit: 200,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    let uris: Vec<&str> = page.rows.iter().map(|r| r.uri.as_str()).collect();
    assert!(
        uris.iter().any(|u| u.ends_with("/allowed.txt")),
        "expected allowed.txt to be scanned under targets_override, got {uris:?}"
    );
    assert!(
        !uris.iter().any(|u| u.contains("/ignored/")),
        "ignored/** from scan_spec.json must be preserved with targets_override, got {uris:?}"
    );
    assert!(
        !uris.iter().any(|u| u.ends_with("/oversize.txt")),
        "max_file_size from scan_spec.json must be preserved with targets_override, got {uris:?}"
    );
    assert!(
        !uris.iter().any(|u| u.ends_with("/other.log")),
        "include_globs from scan_spec.json must be preserved with targets_override, got {uris:?}"
    );
}

#[test]
fn bench_key_file_toml_config_opens_workspace_without_keystore() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_bench_keyfile");
    fs::create_dir_all(&ws_dir).expect("mkdir ws_dir");

    let key_path = ws_dir.join("bench_master.key");
    let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    fs::write(&key_path, hex_key).expect("write key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    let escaped_path = serde_json::to_string(&key_path).expect("escape key path");
    let config_toml = format!(
        "schema_version = 1\n\n[key_provider]\nmode = \"key_file\"\npath = {escaped_path}\n"
    );
    fs::write(ws_dir.join("config.toml"), config_toml).expect("write config.toml");

    let store = WorkspaceStore::portable(&ws_dir);
    let cfg = store.load_or_default_config().expect("load config.toml");
    assert_eq!(cfg.schema_version, 1);
    assert_eq!(
        cfg.key_provider,
        KeyProviderSetting::KeyFile {
            path: key_path.clone()
        }
    );

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with explicit key_file");
    assert_eq!(
        ws.key_source_opt(),
        Some(ads_app::KeySource::ExplicitKeyFile)
    );
}

#[test]
fn workspace_open_options_passes_candidate_backends_through_open_and_reloads() {
    use ads_detect::{
        CandidateBackend, CandidateProgram, CandidateRule, DetectError, RustCandidateBackend,
    };

    struct CountingAsciiBackend {
        claimed_keys: Mutex<Vec<String>>,
        compile_calls: AtomicUsize,
    }

    impl CandidateBackend for CountingAsciiBackend {
        fn backend_id(&self) -> &'static str {
            "counting-ascii"
        }

        fn supported_capabilities(&self) -> &[&str] {
            &[]
        }

        fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
            match rule {
                CandidateRule::Pack(resolved) => resolved
                    .detector
                    .pattern
                    .as_linear()
                    .is_some_and(|p| p.as_str().is_ascii() && !p.as_str().contains("\\p{")),
                CandidateRule::UserRegex(_) => false,
            }
        }

        fn compile(
            &self,
            rules: &[CandidateRule<'_>],
        ) -> Result<Box<dyn CandidateProgram>, DetectError> {
            self.compile_calls.fetch_add(1, Ordering::SeqCst);
            let mut claimed = self.claimed_keys.lock().expect("lock claimed");
            for &rule in rules {
                claimed.push(rule.key().to_owned());
            }
            RustCandidateBackend::new().compile(rules)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_candidate_backends");
    let packs_dir = ws_dir.join("packs");
    let target_dir = tmp.path().join("scan_target");
    fs::create_dir_all(&packs_dir).expect("mkdir packs");
    fs::create_dir_all(&target_dir).expect("mkdir target");

    let sk = signing_key(91);
    let vk_hex = hex::encode(sk.verifying_key().as_bytes());
    let ascii_det = cbor_detector(
        "app.ascii_id",
        "1.0.0",
        r"APP-[0-9]{4}",
        "WordAscii",
        "WordAscii",
        "high",
        "Raw",
    );
    let cyr_det = cbor_detector(
        "app.cyr_ref",
        "1.0.0",
        r"[\p{Cyrillic}]{4}-[0-9]{4}",
        "WordUnicode",
        "WordUnicode",
        "high",
        "Raw",
    );
    let pack_bytes = build_signed_pack_bytes(
        &sk,
        "app.hybrid",
        "1.0.0",
        &[ascii_det, cyr_det],
        &BTreeMap::new(),
    );
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init workspace dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![vk_hex],
        })
        .expect("save trust");
    fs::write(
        store.paths().packs_dir().join("hybrid.adspack"),
        &pack_bytes,
    )
    .expect("write adspack");
    fs::write(target_dir.join("sample.txt"), "APP-4242 дело-7777\n").expect("write target");

    let backend = Arc::new(CountingAsciiBackend {
        claimed_keys: Mutex::new(Vec::new()),
        compile_calls: AtomicUsize::new(0),
    });

    let mut opts = WorkspaceOpenOptions::portable(&ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.candidate_backends = vec![Arc::clone(&backend) as Arc<dyn CandidateBackend>];

    let ws = Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with candidate_backends");
    assert_eq!(ws.candidate_backends().len(), 1);
    assert_eq!(ws.candidate_backends()[0].backend_id(), "counting-ascii");
    assert_eq!(backend.compile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *backend.claimed_keys.lock().expect("lock"),
        vec![String::from("app.ascii_id")]
    );

    let outcome = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![target_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);

    let ulid = outcome.scan_ulid.as_deref().expect("scan_ulid");
    let view = ws.scan_view();
    let objs = view
        .query_objects(
            ulid,
            &ObjectPageRequest {
                limit: 100,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(objs.rows.len(), 1);
    let findings = view
        .object_findings(ulid, objs.rows[0].object_id)
        .expect("query findings");
    assert_eq!(findings.len(), 2);

    store
        .save_profile(&ScanProfileConfig {
            id: String::from("custom"),
            ..ScanProfileConfig::default()
        })
        .expect("save custom profile");
    ws.reload_packs().expect("reload_packs preserves backends");
    assert_eq!(backend.compile_calls.load(Ordering::SeqCst), 2);
    ws.reload_profile("custom")
        .expect("reload_profile preserves backends");
    assert_eq!(backend.compile_calls.load(Ordering::SeqCst), 3);
}

#[test]
fn plan_fingerprint_preserves_legacy_for_default_external_llr_weight_and_changes_on_custom() {
    let sk = signing_key(44);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(sk.verifying_key().as_bytes());
    let trust = TrustStore::new(false, &[pk]).expect("trust store");
    let limits = PackLoadLimits::default();
    let locales = BTreeMap::new();
    let caps = BTreeSet::new();
    let opts = PlanOptions::default();

    let make_det = |weight_opt: Option<f64>| {
        let mut det = cbor_detector(
            "ner.test",
            "1.0.0",
            r"NER-\d{4}",
            "WordUnicode",
            "WordUnicode",
            "high",
            "Raw",
        );
        if let Some(w) = weight_opt {
            let map = det.as_map_mut().expect("map");
            let idx = map
                .iter()
                .position(|(k, _)| k.as_text() == Some("scoring"))
                .expect("scoring");
            map[idx].1.as_map_mut().expect("scoring map").push((
                ciborium::Value::Text(String::from("external_llr_weight")),
                ciborium::Value::Float(w),
            ));
        }
        det
    };

    let bytes_legacy =
        build_signed_pack_bytes(&sk, "pack.ner", "1.0.0", &[make_det(None)], &locales);
    let bytes_default =
        build_signed_pack_bytes(&sk, "pack.ner", "1.0.0", &[make_det(Some(1.0))], &locales);
    let bytes_custom =
        build_signed_pack_bytes(&sk, "pack.ner", "1.0.0", &[make_det(Some(1.5))], &locales);

    let pack_legacy = Arc::new(Pack::from_bytes(&bytes_legacy, &trust, &limits).expect("legacy"));
    let pack_default =
        Arc::new(Pack::from_bytes(&bytes_default, &trust, &limits).expect("default"));
    let pack_custom = Arc::new(Pack::from_bytes(&bytes_custom, &trust, &limits).expect("custom"));

    let plan_legacy = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack_legacy)],
        &caps,
        &opts,
    )
    .expect("plan_legacy");
    let plan_default = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack_default)],
        &caps,
        &opts,
    )
    .expect("plan_default");
    let plan_custom = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack_custom)],
        &caps,
        &opts,
    )
    .expect("plan_custom");

    let fp_legacy = compute_plan_fingerprint(&plan_legacy, &opts, ScanProfile::Balanced);
    let fp_default = compute_plan_fingerprint(&plan_default, &opts, ScanProfile::Balanced);
    let fp_custom = compute_plan_fingerprint(&plan_custom, &opts, ScanProfile::Balanced);

    assert_eq!(
        fp_legacy, fp_default,
        "external_llr_weight == 1.0 must keep plan_fingerprint bit-identical to m2-5a..c"
    );
    assert_ne!(
        fp_legacy, fp_custom,
        "external_llr_weight != 1.0 must change plan_fingerprint"
    );
}

#[test]
fn plan_fingerprint_with_analyzers_preserves_m3a_parity_and_persists_active_analyzers() {
    use ads_app::{
        AnalyzerFingerprintMeta, IncrementalMode, compute_profile_plan_fingerprint_with_analyzers,
        plan_options_from_profile,
    };

    struct MockMetaAnalyzer {
        meta: AnalyzerFingerprintMeta,
    }

    impl AnalyzerBackend for MockMetaAnalyzer {
        fn backend_id(&self) -> &str {
            &self.meta.plugin_id
        }

        fn fingerprint_meta(&self) -> Option<AnalyzerFingerprintMeta> {
            Some(self.meta.clone())
        }

        fn analyze_text(&self, _text: &str) -> ads_app::AnalyzerOutput {
            ads_app::AnalyzerOutput::default()
        }
    }

    let sk = signing_key(45);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(sk.verifying_key().as_bytes());
    let trust = TrustStore::new(false, &[pk]).expect("trust store");
    let limits = PackLoadLimits::default();
    let locales = BTreeMap::new();
    let caps = BTreeSet::new();

    let make_det = |external_opt: Option<(bool, f64)>| {
        let mut det = cbor_detector(
            "ru.full_name",
            "1.0.0",
            r"NER-\d{4}",
            "WordUnicode",
            "WordUnicode",
            "high",
            "Raw",
        );
        if let Some((allow_standalone, threshold)) = external_opt {
            det.as_map_mut().expect("map").push((
                ciborium::Value::Text(String::from("external")),
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text(String::from("allow_standalone")),
                        ciborium::Value::Bool(allow_standalone),
                    ),
                    (
                        ciborium::Value::Text(String::from("standalone_threshold_override")),
                        ciborium::Value::Float(threshold),
                    ),
                ]),
            ));
        }
        det
    };

    let bytes_no_ext =
        build_signed_pack_bytes(&sk, "pack.ner.fp", "1.0.0", &[make_det(None)], &locales);
    let bytes_ext_a = build_signed_pack_bytes(
        &sk,
        "pack.ner.fp",
        "1.0.0",
        &[make_det(Some((true, 0.85)))],
        &locales,
    );
    let bytes_ext_b = build_signed_pack_bytes(
        &sk,
        "pack.ner.fp",
        "1.0.0",
        &[make_det(Some((false, 0.95)))],
        &locales,
    );

    let pack_no_ext = Arc::new(Pack::from_bytes(&bytes_no_ext, &trust, &limits).expect("no_ext"));
    let pack_ext_a = Arc::new(Pack::from_bytes(&bytes_ext_a, &trust, &limits).expect("ext_a"));
    let pack_ext_b = Arc::new(Pack::from_bytes(&bytes_ext_b, &trust, &limits).expect("ext_b"));

    let profile = ScanProfileConfig::default();
    let opts = plan_options_from_profile(&profile);
    let plan_no_ext = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack_no_ext)],
        &caps,
        &opts,
    )
    .expect("plan_no_ext");
    let plan_ext_a = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack_ext_a)],
        &caps,
        &opts,
    )
    .expect("plan_ext_a");
    let plan_ext_b = ads_detect::DetectionPlan::from_sources_with_options(
        [(PackSourceKind::External, pack_ext_b)],
        &caps,
        &opts,
    )
    .expect("plan_ext_b");

    // 1. Empty active_analyzers on v2 pack with ExternalPolicy MUST match no-external bit-for-bit.
    let fp_no_ext = compute_profile_plan_fingerprint(&plan_no_ext, &opts, &profile);
    let fp_ext_empty =
        compute_profile_plan_fingerprint_with_analyzers(&plan_ext_a, &opts, &profile, &[]);
    assert_eq!(fp_no_ext, fp_ext_empty);
    assert_eq!(
        fp_ext_empty,
        compute_profile_plan_fingerprint(&plan_ext_a, &opts, &profile)
    );

    // 2. Non-empty active_analyzers hashes ExternalPolicy + config_sha256 + companion_digest_sha256.
    let meta_boost = AnalyzerFingerprintMeta {
        plugin_id: String::from("ads-analyzer-onnx-ner"),
        version: String::from("1.0.0"),
        config_sha256: String::from(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        companion_digest_sha256: String::from(
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
    };
    let meta_standalone = AnalyzerFingerprintMeta {
        config_sha256: String::from(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        ..meta_boost.clone()
    };
    let meta_other_model = AnalyzerFingerprintMeta {
        companion_digest_sha256: String::from(
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
        ..meta_boost.clone()
    };

    let fp_boost = compute_profile_plan_fingerprint_with_analyzers(
        &plan_ext_a,
        &opts,
        &profile,
        std::slice::from_ref(&meta_boost),
    );
    let fp_standalone = compute_profile_plan_fingerprint_with_analyzers(
        &plan_ext_a,
        &opts,
        &profile,
        std::slice::from_ref(&meta_standalone),
    );
    let fp_other_model = compute_profile_plan_fingerprint_with_analyzers(
        &plan_ext_a,
        &opts,
        &profile,
        std::slice::from_ref(&meta_other_model),
    );
    let fp_ext_b_boost = compute_profile_plan_fingerprint_with_analyzers(
        &plan_ext_b,
        &opts,
        &profile,
        std::slice::from_ref(&meta_boost),
    );

    assert_ne!(fp_ext_empty, fp_boost);
    assert_ne!(fp_boost, fp_standalone);
    assert_ne!(fp_boost, fp_other_model);
    assert_ne!(fp_boost, fp_ext_b_boost);

    // 3. Real scan persists ScanMeta.active_analyzers and invalidates UnchangedIncremental.
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws_inc");
    let target_dir = tmp.path().join("files");
    fs::create_dir_all(&target_dir).expect("mkdir");
    fs::write(target_dir.join("sample.txt"), "hello world").expect("write sample");

    let ws = Workspace::open(WorkspaceOpenOptions {
        mode: ads_app::WorkspaceMode::Portable { root: ws_root },
        init_dirs: true,
        keystore_backend: Some(Box::new(InMemoryKeystoreBackend::new())),
        disable_analyzers: true,
        ..WorkspaceOpenOptions::default()
    })
    .expect("open ws");

    let out_no_ml = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir.clone()]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start no-ml")
    .wait()
    .expect("wait no-ml");
    let scan_no_ml_id = out_no_ml.scan_ulid.as_deref().expect("scan ulid");
    let meta_no_ml = ads_store::ScanMeta::read(&ws.paths().scan_dir(scan_no_ml_id).unwrap())
        .expect("read meta_no_ml");
    assert_eq!(meta_no_ml.active_analyzers, Vec::new());

    let out_with_ml = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_dir]),
        StartScanOptions {
            output: ScanOutputTarget::Store,
            incremental: IncrementalMode::LatestCompleted,
            analyzer_backends: Some(vec![Arc::new(MockMetaAnalyzer {
                meta: meta_boost.clone(),
            })]),
            ..StartScanOptions::default()
        },
    )
    .expect("start with-ml")
    .wait()
    .expect("wait with-ml");
    assert_eq!(out_with_ml.summary.skipped_objects, 0);
    let scan_ml_id = out_with_ml.scan_ulid.as_deref().expect("ml scan ulid");
    let meta_ml =
        ads_store::ScanMeta::read(&ws.paths().scan_dir(scan_ml_id).unwrap()).expect("read meta_ml");
    assert_eq!(meta_ml.active_analyzers.len(), 1);
    assert_eq!(meta_ml.active_analyzers[0].plugin_id, meta_boost.plugin_id);
    assert_eq!(
        meta_ml.active_analyzers[0].config_sha256,
        meta_boost.config_sha256
    );
    assert_eq!(
        meta_ml.active_analyzers[0].companion_digest_sha256,
        meta_boost.companion_digest_sha256
    );
    assert_ne!(meta_no_ml.plan_fingerprint, meta_ml.plan_fingerprint);

    // 4. resume_scan MUST check pre_meta.plan_fingerprint against effective fingerprint with options.analyzer_backends.
    let paused_dir = tmp.path().join("paused_files");
    fs::create_dir_all(&paused_dir).expect("mkdir paused");
    fs::write(paused_dir.join("a.txt"), "hello").expect("write a");
    let pause_scan_id = "01JRESANALYZERTEST00000001";
    let paused_out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![paused_dir]),
        StartScanOptions {
            scan_ulid: Some(String::from(pause_scan_id)),
            output: ScanOutputTarget::Store,
            analyzer_backends: Some(vec![Arc::new(MockMetaAnalyzer {
                meta: meta_boost.clone(),
            })]),
            ..StartScanOptions::default()
        },
    )
    .expect("start ml scan")
    .wait()
    .expect("wait ml scan");
    assert_eq!(paused_out.scan_ulid.as_deref(), Some(pause_scan_id));

    // Mark scan Paused in meta.json so resume_scan exercises the fingerprint gate.
    let paused_scan_dir = ws.paths().scan_dir(pause_scan_id).unwrap();
    let mut paused_meta = ads_store::ScanMeta::read(&paused_scan_dir).expect("read paused meta");
    paused_meta.status = ScanLifecycleState::Paused { epoch: 0 };
    ads_store::ScanMeta::write_atomic(&paused_scan_dir, &paused_meta).expect("write paused meta");

    // Resuming WITHOUT analyzer_backends (mismatched) MUST fail with InvalidInput.
    let err_no_ml_resume = resume_scan(
        &ws,
        pause_scan_id,
        ResumeScanOptions {
            analyzer_backends: Some(Vec::new()),
            ..ResumeScanOptions::default()
        },
    )
    .expect_err("resuming ML scan without analyzer must fail fingerprint check");
    assert!(
        matches!(err_no_ml_resume, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err_no_ml_resume:?}"
    );

    // Resuming with DIFFERENT analyzer config_sha256 MUST also fail.
    let err_diff_cfg_resume = resume_scan(
        &ws,
        pause_scan_id,
        ResumeScanOptions {
            analyzer_backends: Some(vec![Arc::new(MockMetaAnalyzer {
                meta: meta_standalone,
            })]),
            ..ResumeScanOptions::default()
        },
    )
    .expect_err("resuming ML scan with changed analyzer config must fail");
    assert!(
        matches!(err_diff_cfg_resume, AppError::InvalidInput(_)),
        "expected InvalidInput, got {err_diff_cfg_resume:?}"
    );

    // Resuming with MATCHING analyzer_backends MUST succeed!
    let resumed_out = resume_scan(
        &ws,
        pause_scan_id,
        ResumeScanOptions {
            analyzer_backends: Some(vec![Arc::new(MockMetaAnalyzer { meta: meta_boost })]),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resuming ML scan with matching analyzer must succeed")
    .wait()
    .expect("wait resumed ml scan");
    assert_eq!(
        resumed_out.report.lifecycle_state,
        ScanLifecycleState::Completed
    );
}

#[test]
fn workspace_and_start_scan_analyzer_backends_record_findings_and_faults_in_store() {
    struct MockNerAnalyzer {
        id: &'static str,
        plugin_id: &'static str,
        needle: &'static str,
        error_msg: &'static str,
    }

    impl AnalyzerBackend for MockNerAnalyzer {
        fn backend_id(&self) -> &str {
            self.id
        }

        fn analyze_text(&self, text: &str) -> AnalyzerOutput {
            let signals = text
                .find(self.needle)
                .map(|pos| ExternalSpanSignal {
                    detector_key: String::from("ner.entity"),
                    start: pos,
                    end: pos + self.needle.len(),
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                })
                .into_iter()
                .collect();
            AnalyzerOutput {
                signals,
                fault: Some(PluginFaultSummary {
                    plugin_id: String::from(self.plugin_id),
                    fault_count: 2,
                    disabled_faulted: true,
                    last_error: Some(String::from(self.error_msg)),
                }),
            }
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let target_dir = tmp.path().join("data");
    fs::create_dir_all(&target_dir).expect("mkdir data");

    let sk = signing_key(45);
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut ner_det = cbor_detector(
        "ner.entity",
        "1.0.0",
        r"NEVER_MATCH_REGEX",
        "None",
        "None",
        "high",
        "Raw",
    );
    {
        let map = ner_det.as_map_mut().expect("map");
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("scoring"))
            .expect("scoring");
        let scoring_map = map[idx].1.as_map_mut().expect("scoring map");
        scoring_map.push((
            ciborium::Value::Text(String::from("external_llr_weight")),
            ciborium::Value::Float(1.5),
        ));
        map.push((
            ciborium::Value::Text(String::from("external")),
            ciborium::Value::serialized(&ads_pack::ExternalPolicy {
                allow_standalone: true,
                ..ads_pack::ExternalPolicy::default()
            })
            .expect("external"),
        ));
    }

    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.ner.e2e", "1.0.0", &[ner_det], &BTreeMap::new());
    fs::write(store.paths().packs_dir().join("ner.adspack"), &pack_bytes).expect("write pack");
    fs::write(
        target_dir.join("note.txt"),
        "contact: Alice Smith / Bob Jones\n",
    )
    .expect("write target");

    let ws_analyzer = Arc::new(MockNerAnalyzer {
        id: "ws-ner",
        plugin_id: "ner.workspace_plugin",
        needle: "Alice Smith",
        error_msg: "workspace ner OOM",
    });

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_dir);
    open_opts.pack_discovery.env_packs_dir_override = Some(None);
    open_opts.pack_discovery.binary_packs_dir_override = Some(None);
    open_opts.analyzer_backends = vec![ws_analyzer];

    let ws = Workspace::open_with_keystore(open_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with analyzer_backends");
    assert_eq!(ws.analyzer_backends().len(), 1);
    assert_eq!(ws.analyzer_backends()[0].backend_id(), "ws-ner");

    // 1. Scan inheriting workspace analyzer_backends
    let outcome_ws = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![target_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan workspace analyzer")
    .wait()
    .expect("wait workspace analyzer");
    assert_eq!(outcome_ws.final_state, ScanLifecycleState::Completed);

    let ulid_ws = outcome_ws.scan_ulid.as_deref().expect("scan_ulid");
    let view = ws.scan_view();
    let objs_ws = view
        .query_objects(
            ulid_ws,
            &ObjectPageRequest {
                limit: 10,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(objs_ws.rows.len(), 1);
    let findings_ws = view
        .object_findings(ulid_ws, objs_ws.rows[0].object_id)
        .expect("object findings");
    assert_eq!(findings_ws.len(), 1);
    assert_eq!(findings_ws[0].detector_key, "ner.entity");

    let scan_store_ws =
        ScanStore::open_readonly(outcome_ws.scan_dir.as_ref().expect("scan_dir")).expect("open ro");
    let faults_ws = scan_store_ws.plugin_faults();
    assert_eq!(faults_ws.len(), 1);
    assert_eq!(faults_ws[0].plugin_id, "ner.workspace_plugin");
    assert_eq!(faults_ws[0].fault_count, 2);
    assert!(faults_ws[0].disabled_faulted);
    assert_eq!(
        faults_ws[0].last_error.as_deref(),
        Some("workspace ner OOM")
    );

    // 2. Scan with per-scan StartScanOptions.analyzer_backends override
    let override_analyzer = Arc::new(MockNerAnalyzer {
        id: "scan-override-ner",
        plugin_id: "ner.override_plugin",
        needle: "Bob Jones",
        error_msg: "override ner timeout",
    });
    let outcome_override = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![target_dir])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            analyzer_backends: Some(vec![override_analyzer]),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan override analyzer")
    .wait()
    .expect("wait override analyzer");
    assert_eq!(outcome_override.final_state, ScanLifecycleState::Completed);

    let scan_store_override =
        ScanStore::open_readonly(outcome_override.scan_dir.as_ref().expect("scan_dir"))
            .expect("open ro override");
    let faults_override = scan_store_override.plugin_faults();
    assert_eq!(faults_override.len(), 1);
    assert_eq!(faults_override[0].plugin_id, "ner.override_plugin");
    assert_eq!(
        faults_override[0].last_error.as_deref(),
        Some("override ner timeout")
    );
}

#[test]
fn resume_scan_inherits_and_overrides_analyzer_backends() {
    struct ResumeNerAnalyzer {
        id: &'static str,
        plugin_id: &'static str,
        needle: &'static str,
        error_msg: &'static str,
    }

    impl AnalyzerBackend for ResumeNerAnalyzer {
        fn backend_id(&self) -> &str {
            self.id
        }

        fn analyze_text(&self, text: &str) -> AnalyzerOutput {
            let signals = text
                .find(self.needle)
                .map(|pos| ExternalSpanSignal {
                    detector_key: String::from("ner.entity"),
                    start: pos,
                    end: pos + self.needle.len(),
                    field_index: None,
                    confidence_bp: 9000,
                    external_llr: 3.0,
                    boost_only: false,
                })
                .into_iter()
                .collect();
            AnalyzerOutput {
                signals,
                fault: Some(PluginFaultSummary {
                    plugin_id: String::from(self.plugin_id),
                    fault_count: 1,
                    disabled_faulted: false,
                    last_error: Some(String::from(self.error_msg)),
                }),
            }
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let target_dir = tmp.path().join("data");
    fs::create_dir_all(&target_dir).expect("mkdir data");

    let sk = signing_key(46);
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut ner_det = cbor_detector(
        "ner.entity",
        "1.0.0",
        r"NEVER_MATCH_REGEX",
        "None",
        "None",
        "high",
        "Raw",
    );
    {
        let map = ner_det.as_map_mut().expect("map");
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("scoring"))
            .expect("scoring");
        map[idx].1.as_map_mut().expect("scoring map").push((
            ciborium::Value::Text(String::from("external_llr_weight")),
            ciborium::Value::Float(1.5),
        ));
        map.push((
            ciborium::Value::Text(String::from("external")),
            ciborium::Value::serialized(&ads_pack::ExternalPolicy {
                allow_standalone: true,
                ..ads_pack::ExternalPolicy::default()
            })
            .expect("external"),
        ));
    }

    let pack_bytes = build_signed_pack_bytes(
        &sk,
        "pack.ner.resume",
        "1.0.0",
        &[ner_det],
        &BTreeMap::new(),
    );
    fs::write(store.paths().packs_dir().join("ner.adspack"), &pack_bytes).expect("write pack");
    fs::write(target_dir.join("part1.txt"), "first: AlphaEntity\n").expect("write part1");

    let ws_analyzer = Arc::new(ResumeNerAnalyzer {
        id: "ws-resume-ner",
        plugin_id: "ner.resume_ws",
        needle: "AlphaEntity",
        error_msg: "ws resume warning",
    });

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_dir);
    open_opts.pack_discovery.env_packs_dir_override = Some(None);
    open_opts.pack_discovery.binary_packs_dir_override = Some(None);
    open_opts.analyzer_backends = vec![ws_analyzer];

    let ws = Workspace::open_with_keystore(open_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    // 1. Start and pause a scan (inheriting workspace analyzer_backends on resume)
    let session = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![target_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan");
    let ulid_inherit = session.scan_ulid().expect("ulid").to_owned();
    let scan_dir_inherit = session.scan_dir().expect("scan_dir").clone();
    session.pause();
    let paused = session.wait().expect("wait pause");
    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir_inherit).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir_inherit, &meta).expect("write paused meta");
    }

    fs::write(target_dir.join("part2.txt"), "second: AlphaEntity\n").expect("write part2");
    let resumed_inherit = resume_scan(
        &ws,
        &ulid_inherit,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            analyzer_backends: None,
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume inherit")
    .wait()
    .expect("wait resume inherit");
    assert_eq!(resumed_inherit.final_state, ScanLifecycleState::Completed);

    let store_inherit = ScanStore::open_readonly(&scan_dir_inherit).expect("open ro inherit");
    let faults_inherit = store_inherit.plugin_faults();
    assert_eq!(faults_inherit.len(), 1);
    assert_eq!(faults_inherit[0].plugin_id, "ner.resume_ws");
    assert_eq!(
        faults_inherit[0].last_error.as_deref(),
        Some("ws resume warning")
    );

    // 2. Start a second scan with empty per-scan analyzer_backends (so no fault yet), pause,
    //    then resume with an explicit ResumeScanOptions.analyzer_backends override.
    let session2 = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![target_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            analyzer_backends: Some(Vec::new()),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan 2");
    let ulid_override = session2.scan_ulid().expect("ulid2").to_owned();
    let scan_dir_override = session2.scan_dir().expect("scan_dir2").clone();
    session2.pause();
    let paused2 = session2.wait().expect("wait pause 2");
    if !matches!(paused2.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir_override).expect("read meta 2");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir_override, &meta).expect("write paused meta 2");
    }

    fs::write(target_dir.join("part3.txt"), "third: BetaOverride\n").expect("write part3");
    let resume_override_analyzer = Arc::new(ResumeNerAnalyzer {
        id: "resume-override-ner",
        plugin_id: "ner.resume_override",
        needle: "BetaOverride",
        error_msg: "resume override error",
    });
    let resumed_override = resume_scan(
        &ws,
        &ulid_override,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            analyzer_backends: Some(vec![resume_override_analyzer]),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume override")
    .wait()
    .expect("wait resume override");
    assert_eq!(resumed_override.final_state, ScanLifecycleState::Completed);

    let store_override = ScanStore::open_readonly(&scan_dir_override).expect("open ro override");
    let faults_override = store_override.plugin_faults();
    assert_eq!(faults_override.len(), 1);
    assert_eq!(faults_override[0].plugin_id, "ner.resume_override");
    assert_eq!(
        faults_override[0].last_error.as_deref(),
        Some("resume override error")
    );
    let view = ws.scan_view();
    let objs = view
        .query_objects(
            &ulid_override,
            &ObjectPageRequest {
                limit: 20,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    let part3 = objs
        .rows
        .iter()
        .find(|r| r.uri.ends_with("/part3.txt"))
        .expect("part3 row");
    let part3_findings = view
        .object_findings(&ulid_override, part3.object_id)
        .expect("part3 findings");
    assert_eq!(part3_findings.len(), 1);
    assert_eq!(part3_findings[0].detector_key, "ner.entity");
}

#[test]
fn profile_user_regexes_scan_reveal_mask_manifest_and_fingerprint_stability() {
    use ads_config::{UserRegexConfig, UserSigBoundarySetting};
    use ads_detect::{UserRegexRule, UserSigBoundary};
    use ads_reveal::ContextDisplayMode;
    use ads_types::Normalizer;

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_user_regex");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    let target_file = data_dir.join("employees.txt");
    fs::write(
        &target_file,
        "bad xemp-123456 ok emp-123456 and EMP-123456 plus BADGE-4242 tail\n",
    )
    .expect("write target");

    let sk = signing_key(99);
    let ws = setup_workspace_with_pack(
        &ws_dir,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    );
    let fp_empty = ws.plan_fingerprint();
    let base_plan = ws.plan();
    let base_opts = PlanOptions::default();
    assert_eq!(
        compute_plan_fingerprint(&base_plan, &base_opts, ScanProfile::Balanced),
        fp_empty
    );

    // Profile with user_regexes (no new .adspack needed)
    let regex_profile = ScanProfileConfig {
        id: String::from("emp-regex"),
        store_context_radius: Some(16),
        user_regexes: vec![
            UserRegexConfig {
                key: String::from("user.emp_id"),
                pattern: String::from(r"EMP-\d{6}"),
                severity: Severity::High,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::keep_first(4, '#'),
                enabled: true,
            },
            UserRegexConfig {
                key: String::from("user.dept_code"),
                pattern: String::from(r"DEPT-\d{3}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            },
            UserRegexConfig {
                key: String::from("user.badge_lbl"),
                pattern: String::from(r"BADGE-\d{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundarySetting::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact_label(),
                enabled: true,
            },
        ],
        ..ScanProfileConfig::default()
    };
    ws.store()
        .save_profile(&regex_profile)
        .expect("save regex_profile");
    let state_regex = ws
        .reload_profile("emp-regex")
        .expect("reload emp-regex profile");
    assert_ne!(state_regex.plan_fingerprint, fp_empty);

    // Order-invariant user_regexes fingerprint
    let reordered_opts = PlanOptions {
        user_regexes: vec![
            UserRegexRule {
                key: String::from("user.badge_lbl"),
                pattern: String::from(r"BADGE-\d{4}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact_label(),
            },
            UserRegexRule {
                key: String::from("user.dept_code"),
                pattern: String::from(r"DEPT-\d{3}"),
                severity: Severity::Medium,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::redact('*'),
            },
            UserRegexRule {
                key: String::from("user.emp_id"),
                pattern: String::from(r"EMP-\d{6}"),
                severity: Severity::High,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: true,
                mask_default: MaskConfig::keep_first(4, '#'),
            },
        ],
        ..PlanOptions::default()
    };
    assert_eq!(
        compute_profile_plan_fingerprint(&state_regex.plan, &reordered_opts, &regex_profile),
        state_regex.plan_fingerprint
    );

    // detector_manifest_from_plan emits category "user_regex" and normalizers AsciiLower/Raw
    let manifest = ads_app::detector_manifest_from_plan(&state_regex.plan);
    let emp_entry = manifest
        .iter()
        .find(|e| e.key == "user.emp_id")
        .expect("emp_id manifest entry");
    assert_eq!(emp_entry.category, "user_regex");
    assert_eq!(emp_entry.normalizer, Normalizer::AsciiLower);
    let dept_entry = manifest
        .iter()
        .find(|e| e.key == "user.dept_code")
        .expect("dept_code manifest entry");
    assert_eq!(dept_entry.category, "user_regex");
    assert_eq!(dept_entry.normalizer, Normalizer::Raw);

    // End-to-end scan -> reveal -> mask via Workspace
    let session = start_scan(
        &ws,
        ScanSource::fs_paths(vec![target_file.clone()]),
        StartScanOptions::default(),
    )
    .expect("start_scan");
    let outcome = session.wait().expect("wait scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    let scan_ulid = outcome.scan_ulid.as_deref().expect("scan_ulid");

    let view = ws.scan_view();
    let objs = view
        .query_objects(
            scan_ulid,
            &ObjectPageRequest {
                limit: 20,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(objs.rows.len(), 1);
    let findings = view
        .object_findings(scan_ulid, objs.rows[0].object_id)
        .expect("object findings");
    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].detector_key, "user.emp_id");
    assert_eq!(findings[0].normalizer, Normalizer::AsciiLower);
    assert_eq!(findings[0].masked_preview.as_str(), "emp-######");
    assert_eq!(findings[1].detector_key, "user.emp_id");
    assert_eq!(findings[1].normalizer, Normalizer::AsciiLower);
    assert_eq!(findings[1].masked_preview.as_str(), "EMP-######");
    assert_eq!(findings[0].value_hmac, findings[1].value_hmac);
    assert_eq!(outcome.distinct_values, Some(2));
    assert_eq!(findings[2].detector_key, "user.badge_lbl");
    assert_eq!(findings[2].masked_preview.as_str(), "[USER_BADGE_LBL]");
    assert!(
        findings[2]
            .sanitized_context
            .as_deref()
            .is_some_and(|ctx| ctx.contains("[USER_BADGE_LBL]") && ctx.contains("EMP-######")),
        "expected sanitized_context to mask both EMP-###### and [USER_BADGE_LBL], got {:?}",
        findings[2].sanitized_context
    );

    // Reveal via RevealContextService for both lowercase and uppercase matches
    let reveal_svc = ws.reveal_service();
    for (finding, expected_raw, expected_preview) in [
        (&findings[0], "emp-123456", "emp-######"),
        (&findings[1], "EMP-123456", "EMP-######"),
    ] {
        let reveal_out = reveal_svc
            .reveal_finding_in_scan(
                scan_ulid,
                objs.rows[0].object_id,
                finding,
                &RevealContextOptions {
                    mode: ContextDisplayMode::Raw,
                    ..RevealContextOptions::default()
                },
            )
            .expect("reveal_finding_in_scan");
        match reveal_out {
            RevealContextOutcome::Revealed {
                matched_value,
                masked_preview,
                status,
                ..
            } => {
                assert_eq!(status, ads_app::SpanVerifyStatus::Verified);
                assert_eq!(
                    matched_value.as_deref().map(String::as_str),
                    Some(expected_raw)
                );
                assert_eq!(masked_preview, expected_preview);
            }
            other => panic!("expected Revealed for {expected_raw}, got {other:?}"),
        }
    }

    // Mask via MaskService
    let mask_svc = ws.mask_service();
    let mask_report = mask_svc
        .mask_scan(
            scan_ulid,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: None,
                fallback_out: None,
            }),
        )
        .expect("mask_scan");
    assert_eq!(mask_report.masked_objects, 1);
    assert_eq!(mask_report.total_replaced, 3);
    assert_eq!(
        fs::read_to_string(&target_file).expect("read masked file"),
        "bad xemp-123456 ok emp-###### and EMP-###### plus [USER_BADGE_LBL] tail\n"
    );
}

#[test]
fn workspace_custom_validator_inherited_and_overridden_in_start_and_resume_scan() {
    use ads_app::{CustomValidator, Verdict};
    use ads_validate::ValidatorSpec;

    struct QuietPassValidator;

    impl CustomValidator for QuietPassValidator {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            _candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            out_verdicts.fill(Verdict::Pass);
        }
    }

    struct MockAppValidator {
        plugin_id: &'static str,
        calls: AtomicUsize,
        fail_prefix: &'static [u8],
        error_msg: &'static str,
    }

    impl CustomValidator for MockAppValidator {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            for (cand, out) in candidates.iter().zip(out_verdicts.iter_mut()) {
                if cand.starts_with(self.fail_prefix) {
                    *out = Verdict::Fail;
                } else if cand.starts_with(b"CORP-1") {
                    *out = Verdict::Pass;
                } else {
                    *out = Verdict::Unknown;
                }
            }
        }

        fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
            (plugin_id == self.plugin_id).then(|| PluginFaultSummary {
                plugin_id: String::from(self.plugin_id),
                fault_count: 1,
                disabled_faulted: true,
                last_error: Some(String::from(self.error_msg)),
            })
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_cv");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::write(
        data_dir.join("part1.txt"),
        "a=CORP-100001 b=CORP-900002 c=CORP-500003\n",
    )
    .expect("write part1");

    let sk = signing_key(77);
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut det = cbor_detector(
        "corp.token",
        "1.0.0",
        r"CORP-[0-9]{6}",
        "Alnum",
        "Alnum",
        "high",
        "Raw",
    );
    {
        let map = det.as_map_mut().expect("map");
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("validators"))
            .expect("validators");
        map[idx].1 = ciborium::Value::serialized(&vec![ValidatorSpec::CustomValidator {
            plugin_id: String::from("val.corp"),
        }])
        .expect("serialize validators");
    }
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.corp.cv", "1.0.0", &[det], &BTreeMap::new());
    fs::write(store.paths().packs_dir().join("corp.adspack"), &pack_bytes).expect("write pack");

    let ws_validator = Arc::new(MockAppValidator {
        plugin_id: "val.corp",
        calls: AtomicUsize::new(0),
        fail_prefix: b"CORP-9",
        error_msg: "ws shm timeout",
    });

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_dir);
    open_opts.pack_discovery.env_packs_dir_override = Some(None);
    open_opts.pack_discovery.binary_packs_dir_override = Some(None);
    open_opts.custom_validator =
        Some(Arc::clone(&ws_validator) as Arc<dyn CustomValidator + Send + Sync>);

    let ws = Workspace::open_with_keystore(open_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with custom_validator");
    assert!(ws.custom_validator().is_some());

    // 1. StartScanOptions inheriting workspace custom_validator
    let out_ws = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan inherit")
    .wait()
    .expect("wait inherit");
    assert_eq!(out_ws.final_state, ScanLifecycleState::Completed);
    assert_eq!(out_ws.summary.total_occurrences, 2);
    assert_eq!(ws_validator.calls.load(Ordering::Relaxed), 1);

    let store_ws =
        ScanStore::open_readonly(out_ws.scan_dir.as_ref().expect("scan_dir")).expect("open ro");
    let faults_ws = store_ws.plugin_faults();
    assert_eq!(faults_ws.len(), 1);
    assert_eq!(faults_ws[0].plugin_id, "val.corp");
    assert!(faults_ws[0].disabled_faulted);
    assert_eq!(faults_ws[0].last_error.as_deref(), Some("ws shm timeout"));

    // 2. StartScanOptions overriding custom_validator
    let start_override_validator = Arc::new(MockAppValidator {
        plugin_id: "val.corp",
        calls: AtomicUsize::new(0),
        fail_prefix: b"CORP-5",
        error_msg: "start override shm timeout",
    });
    let out_start_override = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: Some(
                Arc::clone(&start_override_validator) as Arc<dyn CustomValidator + Send + Sync>
            ),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan override")
    .wait()
    .expect("wait override");
    assert_eq!(
        out_start_override.final_state,
        ScanLifecycleState::Completed
    );
    assert_eq!(out_start_override.summary.total_occurrences, 2);
    assert_eq!(ws_validator.calls.load(Ordering::Relaxed), 1);
    assert_eq!(start_override_validator.calls.load(Ordering::Relaxed), 1);

    let store_start_override =
        ScanStore::open_readonly(out_start_override.scan_dir.as_ref().expect("scan_dir"))
            .expect("open ro override");
    let faults_start_override = store_start_override.plugin_faults();
    assert_eq!(faults_start_override.len(), 1);
    assert_eq!(faults_start_override[0].plugin_id, "val.corp");
    assert!(faults_start_override[0].disabled_faulted);
    assert_eq!(
        faults_start_override[0].last_error.as_deref(),
        Some("start override shm timeout")
    );

    // 3. ResumeScanOptions inheriting workspace custom_validator
    let session_inherit = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: Some(Arc::new(QuietPassValidator)),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan for resume inherit");
    let ulid_resume_inherit = session_inherit.scan_ulid().expect("ulid").to_owned();
    let scan_dir_resume_inherit = session_inherit.scan_dir().expect("scan_dir").clone();
    session_inherit.pause();
    let paused = session_inherit.wait().expect("wait pause");
    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir_resume_inherit).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir_resume_inherit, &meta)
            .expect("write paused meta");
    }

    fs::write(
        data_dir.join("part2.txt"),
        "d=CORP-100004 e=CORP-900005 f=CORP-500006\n",
    )
    .expect("write part2");
    let calls_before_resume_inherit = ws_validator.calls.load(Ordering::Relaxed);
    let resumed_inherit = resume_scan(
        &ws,
        &ulid_resume_inherit,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: None,
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume inherit")
    .wait()
    .expect("wait resume inherit");
    assert_eq!(resumed_inherit.final_state, ScanLifecycleState::Completed);
    assert!(ws_validator.calls.load(Ordering::Relaxed) > calls_before_resume_inherit);

    let store_resume_inherit =
        ScanStore::open_readonly(&scan_dir_resume_inherit).expect("open ro resume inherit");
    let faults_resume_inherit = store_resume_inherit.plugin_faults();
    assert_eq!(faults_resume_inherit.len(), 1);
    assert_eq!(faults_resume_inherit[0].plugin_id, "val.corp");
    assert!(faults_resume_inherit[0].disabled_faulted);
    assert_eq!(
        faults_resume_inherit[0].last_error.as_deref(),
        Some("ws shm timeout")
    );

    // 4. ResumeScanOptions overriding custom_validator
    let session_override = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: Some(Arc::new(QuietPassValidator)),
            ..StartScanOptions::default()
        },
    )
    .expect("start scan for resume override");
    let ulid_resume_override = session_override.scan_ulid().expect("ulid2").to_owned();
    let scan_dir_resume_override = session_override.scan_dir().expect("scan_dir2").clone();
    session_override.pause();
    let paused2 = session_override.wait().expect("wait pause 2");
    if !matches!(paused2.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&scan_dir_resume_override).expect("read meta 2");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&scan_dir_resume_override, &meta)
            .expect("write paused meta 2");
    }

    fs::write(
        data_dir.join("part3.txt"),
        "g=CORP-100007 h=CORP-500008 i=CORP-900009\n",
    )
    .expect("write part3");
    let calls_before_resume_override = ws_validator.calls.load(Ordering::Relaxed);
    let resume_override_validator = Arc::new(MockAppValidator {
        plugin_id: "val.corp",
        calls: AtomicUsize::new(0),
        fail_prefix: b"CORP-5",
        error_msg: "resume override shm timeout",
    });
    let resumed_override = resume_scan(
        &ws,
        &ulid_resume_override,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            custom_validator: Some(
                Arc::clone(&resume_override_validator) as Arc<dyn CustomValidator + Send + Sync>
            ),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume override")
    .wait()
    .expect("wait resume override");
    assert_eq!(resumed_override.final_state, ScanLifecycleState::Completed);
    assert_eq!(
        ws_validator.calls.load(Ordering::Relaxed),
        calls_before_resume_override
    );
    assert!(resume_override_validator.calls.load(Ordering::Relaxed) >= 1);

    let view = ws.scan_view();
    let objs = view
        .query_objects(
            &ulid_resume_override,
            &ObjectPageRequest {
                limit: 20,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    let part3 = objs
        .rows
        .iter()
        .find(|r| r.uri.ends_with("/part3.txt"))
        .expect("part3 row");
    let part3_findings = view
        .object_findings(&ulid_resume_override, part3.object_id)
        .expect("part3 findings");
    assert_eq!(part3_findings.len(), 2);
    assert!(
        part3_findings
            .iter()
            .all(|f| f.detector_key == "corp.token")
    );

    let store_resume_override =
        ScanStore::open_readonly(&scan_dir_resume_override).expect("open ro resume override");
    let faults_resume_override = store_resume_override.plugin_faults();
    assert_eq!(faults_resume_override.len(), 1);
    assert_eq!(faults_resume_override[0].plugin_id, "val.corp");
    assert!(faults_resume_override[0].disabled_faulted);
    assert_eq!(
        faults_resume_override[0].last_error.as_deref(),
        Some("resume override shm timeout")
    );
}

#[test]
fn workspace_and_scan_options_inject_extractor_registry_and_attempt_observer() {
    use std::borrow::Cow;

    use ads_types::LocatorSegment;

    struct AppMockPdfTier1Escalate;

    impl FormatExtractor for AppMockPdfTier1Escalate {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.app.pdf.tier1", "pdf", ExtractorTier::BuiltinFast)
                .with_priority(10)
                .with_extensions(["pdf"])
                .with_mime_types(["application/pdf"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") {
                ProbeMatch::Magic
            } else if info.effective_extension() == Some("pdf") {
                ProbeMatch::ExtensionOnly
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            _input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed("CORP-999999\n"),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                base_offset: Some(0),
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            Ok(ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly))
        }
    }

    struct AppMockPdfium {
        id: &'static str,
        emitted: &'static str,
        calls: AtomicUsize,
    }

    impl FormatExtractor for AppMockPdfium {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(self.id, "pdf", ExtractorTier::PluginNative)
                .with_priority(100)
                .with_extensions(["pdf"])
                .with_mime_types(["application/pdf"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") {
                ProbeMatch::Magic
            } else if info.effective_extension() == Some("pdf") {
                ProbeMatch::ExtensionOnly
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            _input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed(self.emitted),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                base_offset: Some(0),
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("UTF-8")),
                detected_format: None,
            })
        }
    }

    #[derive(Default)]
    struct AppRecordingObserver {
        events: Mutex<Vec<String>>,
    }

    impl AttemptObserver for AppRecordingObserver {
        fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
            self.events
                .lock()
                .expect("lock")
                .push(format!("before:{}", caps.id));
            true
        }

        fn on_completed(&self, caps: &ExtractorCapabilities) {
            self.events
                .lock()
                .expect("lock")
                .push(format!("completed:{}", caps.id));
        }

        fn on_escalate(&self, caps: &ExtractorCapabilities, _reason: &EscalateReason) {
            self.events
                .lock()
                .expect("lock")
                .push(format!("escalate:{}", caps.id));
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_ext");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    // 1. Direct PDF + ZIP containing sibling1.txt and sibling2.pdf
    fs::write(data_dir.join("direct.pdf"), b"%PDF-1.7\n%ws-direct").expect("write pdf");
    let mut zip_writer = ZipWriter::new(Cursor::new(Vec::new()));
    zip_writer
        .write_deflated_bytes("01_sibling.txt", None, b"CORP-111111\n")
        .unwrap();
    zip_writer
        .write_deflated_bytes("02_nested.pdf", None, b"%PDF-1.7\n%nested-escalate")
        .unwrap();
    fs::write(
        data_dir.join("bundle.zip"),
        zip_writer.finish().unwrap().into_inner(),
    )
    .expect("write zip");

    let sk = signing_key(88);
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");
    let det = cbor_detector(
        "corp.token",
        "1.0.0",
        r"CORP-[0-9]{6}",
        "Alnum",
        "Alnum",
        "high",
        "Raw",
    );
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.corp.ext", "1.0.0", &[det], &BTreeMap::new());
    fs::write(store.paths().packs_dir().join("corp.adspack"), &pack_bytes).expect("write pack");

    let mut ws_registry = ExtractorRegistry::with_builtin_extractors();
    assert!(ws_registry.disable("builtin.pdf.fast"));
    ws_registry.register(Arc::new(AppMockPdfTier1Escalate));
    let ws_pdfium = Arc::new(AppMockPdfium {
        id: "plugin.pdfium.ws",
        emitted: "CORP-222222\n",
        calls: AtomicUsize::new(0),
    });
    ws_registry.register(Arc::clone(&ws_pdfium) as Arc<dyn FormatExtractor>);
    let ws_observer = Arc::new(AppRecordingObserver::default());

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_dir);
    open_opts.pack_discovery.env_packs_dir_override = Some(None);
    open_opts.pack_discovery.binary_packs_dir_override = Some(None);
    open_opts.extractor_registry = Some(Arc::new(ws_registry));
    open_opts.attempt_observer =
        Some(Arc::clone(&ws_observer) as Arc<dyn AttemptObserver + Send + Sync>);

    let ws = Workspace::open_with_keystore(open_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with extractor_registry & attempt_observer");
    assert!(ws.extractor_registry().is_some());
    assert!(ws.attempt_observer().is_some());

    // Run inherited workspace scan with multi-threaded workers.
    let out_ws = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir.clone()])),
        StartScanOptions {
            io_threads: Some(2),
            cpu_threads: Some(2),
            include_raw_values: Some(true),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan inherit")
    .wait()
    .expect("wait inherit");

    assert_eq!(out_ws.final_state, ScanLifecycleState::Completed);
    assert_eq!(out_ws.summary.total_occurrences, 3);
    assert_eq!(ws_pdfium.calls.load(Ordering::SeqCst), 2);

    let view = ws.scan_view();
    let scan_ulid = out_ws.scan_ulid.as_deref().expect("ulid");
    let objs = view
        .query_objects(
            scan_ulid,
            &ObjectPageRequest {
                limit: 20,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    let zip_row = objs
        .rows
        .iter()
        .find(|r| r.uri.ends_with("/bundle.zip"))
        .expect("zip row");
    let zip_findings = view
        .object_findings(scan_ulid, zip_row.object_id)
        .expect("zip findings");
    let zip_raws: BTreeSet<String> = zip_findings
        .iter()
        .filter_map(|f| f.raw_value.clone())
        .collect();
    assert_eq!(
        zip_raws,
        BTreeSet::from([String::from("CORP-111111"), String::from("CORP-222222")])
    );

    let ws_obs_events = ws_observer.events.lock().expect("lock").clone();
    assert!(ws_obs_events.iter().any(|e| e == "before:builtin.zip"));
    assert!(ws_obs_events.iter().any(|e| e == "completed:builtin.text"));
    assert!(
        ws_obs_events
            .iter()
            .any(|e| e == "escalate:mock.app.pdf.tier1")
    );
    assert!(
        ws_obs_events
            .iter()
            .any(|e| e == "completed:plugin.pdfium.ws")
    );

    // Per-scan StartScanOptions override uses a separate registry & observer.
    let mut scan_registry = ExtractorRegistry::with_builtin_extractors();
    assert!(scan_registry.disable("builtin.pdf.fast"));
    let scan_pdfium = Arc::new(AppMockPdfium {
        id: "plugin.pdfium.override",
        emitted: "CORP-333333\n",
        calls: AtomicUsize::new(0),
    });
    scan_registry.register(Arc::clone(&scan_pdfium) as Arc<dyn FormatExtractor>);
    let scan_observer = Arc::new(AppRecordingObserver::default());

    let out_override = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![data_dir])),
        StartScanOptions {
            io_threads: Some(2),
            cpu_threads: Some(2),
            include_raw_values: Some(true),
            extractor_registry: Some(Arc::new(scan_registry)),
            attempt_observer: Some(
                Arc::clone(&scan_observer) as Arc<dyn AttemptObserver + Send + Sync>
            ),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan override")
    .wait()
    .expect("wait override");
    assert_eq!(out_override.final_state, ScanLifecycleState::Completed);
    assert_eq!(scan_pdfium.calls.load(Ordering::SeqCst), 2);
    assert_eq!(ws_pdfium.calls.load(Ordering::SeqCst), 2);
    assert!(
        scan_observer
            .events
            .lock()
            .expect("lock")
            .iter()
            .any(|e| e == "completed:plugin.pdfium.override")
    );

    // Per-scan ResumeScanOptions override uses the resumed registry & observer.
    let resume_dir = tmp.path().join("data_resume");
    fs::create_dir_all(&resume_dir).expect("mkdir data_resume");
    fs::write(resume_dir.join("part1.pdf"), b"%PDF-1.7\n%resume-p1").expect("write p1");
    let pause_sess = start_scan(
        &ws,
        ScanSource::Fs(FsDiscoveryConfig::new(vec![resume_dir.clone()])),
        StartScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            include_raw_values: Some(true),
            ..StartScanOptions::default()
        },
    )
    .expect("start pause scan");
    let resume_ulid = pause_sess.scan_ulid().expect("ulid").to_owned();
    let resume_scan_dir = pause_sess.scan_dir().expect("scan_dir").clone();
    pause_sess.pause();
    let paused = pause_sess.wait().expect("wait pause");
    if !matches!(paused.final_state, ScanLifecycleState::Paused { .. }) {
        let mut meta = ads_store::ScanMeta::read(&resume_scan_dir).expect("read meta");
        meta.status = ScanLifecycleState::Paused { epoch: 0 };
        ads_store::ScanMeta::write_atomic(&resume_scan_dir, &meta).expect("write paused meta");
    }

    fs::write(resume_dir.join("part2.pdf"), b"%PDF-1.7\n%resume-p2").expect("write p2");
    let mut resume_registry = ExtractorRegistry::with_builtin_extractors();
    assert!(resume_registry.disable("builtin.pdf.fast"));
    let resume_pdfium = Arc::new(AppMockPdfium {
        id: "plugin.pdfium.resume",
        emitted: "CORP-444444\n",
        calls: AtomicUsize::new(0),
    });
    resume_registry.register(Arc::clone(&resume_pdfium) as Arc<dyn FormatExtractor>);
    let resume_observer = Arc::new(AppRecordingObserver::default());

    let out_resume = resume_scan(
        &ws,
        &resume_ulid,
        ResumeScanOptions {
            io_threads: Some(1),
            cpu_threads: Some(1),
            extractor_registry: Some(Arc::new(resume_registry)),
            attempt_observer: Some(
                Arc::clone(&resume_observer) as Arc<dyn AttemptObserver + Send + Sync>
            ),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume_scan override")
    .wait()
    .expect("wait resume override");
    assert_eq!(out_resume.final_state, ScanLifecycleState::Completed);
    assert!(resume_pdfium.calls.load(Ordering::SeqCst) >= 1);
    assert!(
        resume_observer
            .events
            .lock()
            .expect("lock")
            .iter()
            .any(|e| e == "completed:plugin.pdfium.resume")
    );
}

#[test]
fn non_fs_source_providers_locator_delegates_custom_validator_and_mixed_mask_scan() {
    use ads_app::{
        CustomValidator, LocatorResolverDelegate, MaskObjectDisposition, SourceLocatorProvider,
        SourceProviderError, SourceSlice, Verdict,
    };
    use ads_extract::ExtractContext;
    use ads_extract::source::RandomAccessSource;
    use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink};
    use ads_store::{ScanStore, ScanStoreConfig};
    use ads_types::{
        DetectorId, FindingFlags, Locator, LocatorSegment, NORMALIZER_VERSION_V1, ReadPlan,
    };
    use ads_validate::ValidatorSpec;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingValidator {
        calls: AtomicUsize,
    }
    impl CustomValidator for CountingValidator {
        fn validate_batch(
            &self,
            plugin_id: &str,
            _detector_key: &str,
            values: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            if plugin_id == "val.corp" {
                self.calls.fetch_add(values.len(), Ordering::SeqCst);
                out_verdicts.fill(Verdict::Pass);
            } else {
                out_verdicts.fill(Verdict::Unknown);
            }
        }
    }

    struct MockPgSourceProvider {
        calls: AtomicUsize,
        row_text: String,
    }
    impl SourceLocatorProvider for MockPgSourceProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "mock-postgres"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri.starts_with("postgres://")
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DbRecord { .. } | LocatorSegment::FileByteRange { .. }]
                )
        }

        fn read_locator_slice(
            &self,
            uri: &str,
            locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            if !self.supports(uri, locator) {
                return Err(SourceProviderError::UnsupportedLocator);
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SourceSlice::from_text(self.row_text.clone()))
        }
    }

    struct MockDocDelegate {
        calls: AtomicUsize,
        page_text: String,
    }
    impl LocatorResolverDelegate for MockDocDelegate {
        #[allow(clippy::unnecessary_literal_bound)]
        fn delegate_name(&self) -> &str {
            "mock-pdf-delegate"
        }

        fn supports(&self, file_path: &Path, locator: &Locator) -> bool {
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DocumentPage { .. }]
                )
        }

        fn resolve_document_page_text(
            &self,
            _source: &Arc<dyn RandomAccessSource>,
            _name_hint: Option<&str>,
            page: u32,
            _ctx: &ExtractContext<'_>,
        ) -> Result<Option<String>, ads_extract::ExtractError> {
            if page == 3 {
                self.calls.fetch_add(1, Ordering::SeqCst);
                return Ok(Some(self.page_text.clone()));
            }
            Ok(None)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let store = WorkspaceStore::portable(&ws_dir);
    store.init_dirs().expect("init dirs");
    let sk = signing_key(91);
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let mut det = cbor_detector(
        "corp.custom.id",
        "1.0.0",
        r"CORP-[0-9]{6}",
        "Alnum",
        "Alnum",
        "high",
        "Raw",
    );
    {
        let map = det.as_map_mut().expect("map");
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("validators"))
            .expect("validators");
        map[idx].1 = ciborium::Value::serialized(&vec![ValidatorSpec::CustomValidator {
            plugin_id: String::from("val.corp"),
        }])
        .expect("serialize validators");
    }
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.corp.m25d", "1.0.0", &[det], &BTreeMap::new());
    fs::write(store.paths().packs_dir().join("corp.adspack"), pack_bytes).expect("write pack");

    let validator = Arc::new(CountingValidator {
        calls: AtomicUsize::new(0),
    });
    let pg_text = "pg row: CORP-111111 and CORP-222222";
    let pg_provider = Arc::new(MockPgSourceProvider {
        calls: AtomicUsize::new(0),
        row_text: String::from(pg_text),
    });
    let doc_delegate = Arc::new(MockDocDelegate {
        calls: AtomicUsize::new(0),
        page_text: String::from("page 3: CORP-333333"),
    });

    let mut open_opts = WorkspaceOpenOptions::portable(&ws_dir);
    open_opts.pack_discovery.env_packs_dir_override = Some(None);
    open_opts.pack_discovery.binary_packs_dir_override = Some(None);
    open_opts.custom_validator =
        Some(Arc::clone(&validator) as Arc<dyn CustomValidator + Send + Sync>);
    open_opts.source_locator_providers =
        vec![Arc::clone(&pg_provider) as Arc<dyn SourceLocatorProvider>];
    open_opts.locator_delegates =
        vec![Arc::clone(&doc_delegate) as Arc<dyn LocatorResolverDelegate>];

    let ws = Workspace::open_with_keystore(open_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with M3 hooks");
    assert_eq!(ws.source_locator_providers().len(), 1);
    assert_eq!(ws.locator_delegates().len(), 1);

    let key = ws.try_active_key().expect("active key");
    let key_id = *key.key_id();
    let plan = ws.plan();
    let det_id = plan
        .find_detector("corp.custom.id")
        .unwrap_or(DetectorId(0));
    let hmac1 = key.compute_value_hmac("corp.custom.id", NORMALIZER_VERSION_V1, b"CORP-111111");
    let hmac2 = key.compute_value_hmac("corp.custom.id", NORMALIZER_VERSION_V1, b"CORP-222222");
    let hmac3 = key.compute_value_hmac("corp.custom.id", NORMALIZER_VERSION_V1, b"CORP-333333");

    // Local file + synthetic PDF file for M2 reveal_finding_at_path + delegate
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    let a_path = data_dir.join("a.txt");
    let a_text = "local CORP-111111 end";
    fs::write(&a_path, a_text.as_bytes()).expect("write a.txt");
    let a_uri = format!("file://{}", a_path.display());
    let a_start = a_text.find("CORP-111111").unwrap() as u64;
    let a_end = a_start + "CORP-111111".len() as u64;

    let pdf_path = data_dir.join("delegated.pdf");
    fs::write(&pdf_path, b"%PDF-1.7\n%stub").expect("write pdf");

    let pg_uri = "postgres://db/app#public.users";
    let pg_first_start = pg_text.find("CORP-111111").unwrap() as u64;
    let pg_first_end = pg_first_start + "CORP-111111".len() as u64;
    let pg_second_start = pg_text.find("CORP-222222").unwrap() as u64;
    let pg_second_end = pg_second_start + "CORP-222222".len() as u64;

    let make_finding =
        |object_id: u64, value_hmac: ads_types::Hmac256, locator: Locator| FindingRecord {
            object_id,
            detector_id: det_id,
            severity: Severity::High,
            flags: FindingFlags::default(),
            value_hmac,
            masked_preview: ads_types::MaskedPreview::from("CORP-******"),
            locator,
            confidence_bp: 10_000,
            detector_key: String::from("corp.custom.id"),
            normalizer: ads_types::Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: None,
            sanitized_context: None,
        };

    // Persist a mixed scan (file:// object_id=1 + postgres:// object_id=2 with 2 findings + delegated.pdf object_id=3)
    let scan_ulid = "01JMIXEDSCANM25D0000000001";
    let scan_store = ScanStore::create(
        ws.paths().data_dir(),
        ScanStoreConfig {
            scan_ulid: Some(String::from(scan_ulid)),
            started_at_ns: 1_700_000_000,
            key_id,
            plan_fingerprint: ws.plan_fingerprint(),
            read_plan: ReadPlan::Full,
            scan_profile: ws.active_profile().id,
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: ads_app::detector_manifest_from_plan(&plan),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![data_dir.display().to_string(), String::from(pg_uri)],
            job_id: None,
            trigger: ads_app::ScanTrigger::Cli,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        },
        Arc::clone(ws.governor()),
    )
    .expect("create mixed scan");

    let mut w = scan_store.open_worker_writer(0).expect("open writer");
    let mut sum1 = ObjectScanSummary::new(1, &a_uri, ObjectStatus::Affected);
    sum1.occurrence_count = 1;
    sum1.distinct_value_count = 1;
    let f1 = make_finding(1, hmac1, Locator::file_byte_range(&a_uri, a_start, a_end));

    let mut sum2 = ObjectScanSummary::new(2, pg_uri, ObjectStatus::Affected);
    sum2.occurrence_count = 2;
    sum2.distinct_value_count = 2;
    let f2a = make_finding(
        2,
        hmac1,
        Locator::new(
            pg_uri,
            vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("notes"),
                byte_range: Some((pg_first_start, pg_first_end)),
            }],
        ),
    );
    let f2b = make_finding(
        2,
        hmac2,
        Locator::new(
            pg_uri,
            vec![LocatorSegment::DbRecord {
                schema: Some(String::from("public")),
                table: String::from("users"),
                row_locator: String::from("id=1"),
                column: String::from("notes"),
                byte_range: Some((pg_second_start, pg_second_end)),
            }],
        ),
    );

    let pdf_uri = format!("file://{}", pdf_path.display());
    let mut sum3 = ObjectScanSummary::new(3, &pdf_uri, ObjectStatus::Affected);
    sum3.occurrence_count = 1;
    sum3.distinct_value_count = 1;
    let f_pdf_in_scan = make_finding(
        3,
        hmac3,
        Locator::new(&pdf_uri, vec![LocatorSegment::DocumentPage { page: 3 }]),
    );

    w.emit_batch(FindingBatch::new(
        vec![f1, f2a.clone(), f2b.clone(), f_pdf_in_scan],
        vec![sum1, sum2, sum3],
        Vec::new(),
    ))
    .expect("emit mixed batch");
    w.flush().expect("flush");
    scan_store
        .record_state_transition(ScanLifecycleState::Completed)
        .expect("complete");
    scan_store.finalize().expect("finalize");
    drop(scan_store);

    // 1. RevealContextService: reveal_finding_for_source on postgres:// + file:// + reveal_finding_at_path with delegate & inherited custom_validator
    let reveal_svc = ws.reveal_service();
    let raw_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        ..RevealContextOptions::default()
    };

    match reveal_svc
        .reveal_finding_for_source(pg_uri, &f2a, key_id, None, &raw_opts)
        .expect("reveal pg f2a")
    {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("CORP-111111")
            );
        }
        other => panic!("expected Verified pg reveal, got {other:?}"),
    }
    assert!(
        validator.calls.load(Ordering::SeqCst) >= 1,
        "must inherit workspace.custom_validator()"
    );
    assert_eq!(pg_provider.calls.load(Ordering::SeqCst), 1);

    // reveal_finding_for_source on file:// URI
    let f_local = make_finding(1, hmac1, Locator::file_byte_range(&a_uri, a_start, a_end));
    match reveal_svc
        .reveal_finding_for_source(&a_uri, &f_local, key_id, None, &raw_opts)
        .expect("reveal file:// via for_source")
    {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("CORP-111111")
            );
        }
        other => panic!("expected Verified file:// reveal, got {other:?}"),
    }

    // M2 reveal_finding_at_path + FormatLocatorResolver delegate
    let f_pdf = make_finding(
        3,
        hmac3,
        Locator::new(
            "file:///delegated.pdf",
            vec![LocatorSegment::DocumentPage { page: 3 }],
        ),
    );
    match reveal_svc
        .reveal_finding_at_path(&pdf_path, &f_pdf, key_id, None, &raw_opts)
        .expect("reveal_finding_at_path with delegate")
    {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(status, SpanVerifyStatus::Verified);
            assert_eq!(
                matched_value.as_deref().map(String::as_str),
                Some("CORP-333333")
            );
        }
        other => panic!("expected Verified delegated pdf reveal, got {other:?}"),
    }
    assert_eq!(doc_delegate.calls.load(Ordering::SeqCst), 1);

    // Unregistered non-file:// URI in reveal_finding_for_source -> UnsupportedLocator (no InvalidFileUri)
    let s3_unreg = reveal_svc
        .reveal_finding_for_source("s3://unregistered/obj", &f2a, key_id, None, &raw_opts)
        .expect("unregistered non-file URI must not error with InvalidFileUri");
    assert_eq!(s3_unreg, RevealContextOutcome::UnsupportedLocator);

    // 2. ExportService --reveal-on-export uses source_locator_providers + locator_delegates + custom_validator
    let mut exported = Vec::new();
    ws.export_service()
        .export_scan_to_writer(
            scan_ulid,
            &mut exported,
            &ExportScanOptions {
                format: ExportFormat::Jsonl,
                include_raw_values: true,
                reveal_on_export: true,
                ..ExportScanOptions::default()
            },
        )
        .expect("export with reveal_on_export");
    let exported_str = String::from_utf8(exported).expect("utf8");
    assert!(exported_str.contains("CORP-111111"));
    assert!(exported_str.contains("CORP-222222"));
    assert!(exported_str.contains("CORP-333333"));
    assert_eq!(doc_delegate.calls.load(Ordering::SeqCst), 2);

    // 3. Mixed batch mask_scan: masks file://, marks postgres:// as UnsupportedSource without failing
    let before_mask_validator_calls = validator.calls.load(Ordering::SeqCst);
    let out_dir = tmp.path().join("masked_out");
    let mut mask_opts = MaskRequestOptions::new(ads_app::MaskMode::Out {
        path: out_dir.clone(),
        force: false,
    });
    mask_opts.object_ids = vec![1, 2];
    let mask_report = ws
        .mask_service()
        .mask_scan(scan_ulid, &mask_opts)
        .expect("mixed mask_scan must succeed");

    assert!(
        validator.calls.load(Ordering::SeqCst) > before_mask_validator_calls,
        "mask_scan must inherit workspace.custom_validator()"
    );
    assert_eq!(mask_report.masked_objects, 1);
    assert_eq!(mask_report.total_replaced, 1);
    assert_eq!(mask_report.aborted_objects, 0);
    assert_eq!(mask_report.unsupported_sources, 1);
    assert_eq!(mask_report.objects.len(), 2);

    let file_res = mask_report
        .objects
        .iter()
        .find(|o| o.object_id == 1)
        .expect("file obj");
    assert_eq!(file_res.source_uri, a_uri);
    assert_eq!(file_res.source_path, a_path);
    assert!(matches!(
        file_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 1,
            ..
        })
    ));
    let masked_out_path = file_res.output_path.as_ref().expect("out path");
    assert_eq!(
        fs::read_to_string(masked_out_path).expect("read masked out"),
        "local CO**-****11 end"
    );

    let pg_res = mask_report
        .objects
        .iter()
        .find(|o| o.object_id == 2)
        .expect("pg obj");
    assert_eq!(pg_res.source_uri, pg_uri);
    assert!(pg_res.source_path.as_os_str().is_empty());
    assert!(pg_res.output_path.is_none());
    assert!(matches!(
        pg_res.disposition,
        MaskObjectDisposition::UnsupportedSource { ref uri, .. } if uri == pg_uri
    ));
}

#[test]
fn workspace_exporter_registry_supports_plugin_selector_and_preserves_builtin_format() {
    struct MockAppParquetExporter;

    impl PostScanExporter for MockAppParquetExporter {
        #[allow(clippy::unnecessary_literal_bound)]
        fn format_id(&self) -> &str {
            "parquet"
        }

        fn supports_streaming(&self) -> bool {
            false
        }

        fn export_post_scan(
            &self,
            store: &ScanStore,
            writer: &mut dyn std::io::Write,
            options: &PostScanExportOptions<'_>,
        ) -> Result<(), ExportError> {
            let meta = store.meta();
            let table = ads_export::stage_b::ManifestMetaTable::build(&meta, options);
            let mut count = 0usize;
            ads_export::stage_b::for_each_affected_finding(store, |row, summary, finding| {
                let dto = ads_export::stage_b::build_export_finding_dto(
                    &meta, row, summary, finding, &table, options,
                );
                assert!(dto.raw_value.is_none());
                count += 1;
                Ok(())
            })?;
            write!(writer, "PARQUET_MOCK:{count}")?;
            Ok(())
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    fs::write(data_dir.join("sample.txt"), "ИНН 500100732259").expect("write sample");

    let sk = signing_key(91);
    drop(setup_workspace_with_pack(
        &ws_root,
        &sk,
        "inn.adspack",
        "pack.inn",
        &[make_inn_detector()],
    ));

    let mut registry = ExporterRegistry::with_builtin_exporters();
    registry.register(Arc::new(MockAppParquetExporter));
    let registry = Arc::new(registry);

    let mut ws_opts = WorkspaceOpenOptions {
        exporter_registry: Some(Arc::clone(&registry)),
        ..WorkspaceOpenOptions::portable(&ws_root)
    };
    ws_opts.pack_discovery.env_packs_dir_override = Some(None);
    ws_opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(ws_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace with custom exporter_registry");

    assert!(ws.exporter_registry().get("parquet").is_some());

    let scan_out = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = scan_out.scan_ulid.expect("scan_ulid");

    let export_svc = ws.export_service();

    // 1. Plugin format via ExportFormatSelector::Plugin
    let mut plugin_buf = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_ulid,
            &mut plugin_buf,
            &ExportScanOptions {
                format_selector: Some(ExportFormatSelector::Plugin(String::from("parquet"))),
                ..ExportScanOptions::default()
            },
        )
        .expect("export plugin parquet to writer");
    assert_eq!(String::from_utf8(plugin_buf).unwrap(), "PARQUET_MOCK:1");

    let parquet_path = tmp.path().join("out.parquet");
    export_svc
        .export_scan_to_path(
            &scan_ulid,
            &parquet_path,
            &ExportScanOptions {
                format_selector: Some(ExportFormatSelector::Plugin(String::from("parquet"))),
                ..ExportScanOptions::default()
            },
        )
        .expect("export plugin parquet to path");
    assert_eq!(fs::read_to_string(&parquet_path).unwrap(), "PARQUET_MOCK:1");

    // 2. Backwards-compatible ExportScanOptions.format without format_selector
    let mut jsonl_buf = Vec::new();
    export_svc
        .export_scan_to_writer(
            &scan_ulid,
            &mut jsonl_buf,
            &ExportScanOptions {
                format: ExportFormat::Jsonl,
                ..ExportScanOptions::default()
            },
        )
        .expect("export builtin jsonl via legacy format field");
    assert!(String::from_utf8(jsonl_buf).unwrap().contains("test.inn"));

    // 3. Unknown format returns AppError::Export(ExportError::UnsupportedExportFormat)
    let err = export_svc
        .export_scan_to_writer(
            &scan_ulid,
            Vec::new(),
            &ExportScanOptions {
                format_selector: Some(ExportFormatSelector::Plugin(String::from("unknownfmt"))),
                ..ExportScanOptions::default()
            },
        )
        .expect_err("unknownfmt must fail");
    match err {
        AppError::Export(ExportError::UnsupportedExportFormat { format, available }) => {
            assert_eq!(format, "unknownfmt");
            assert!(available.contains(&String::from("parquet")));
            assert!(available.contains(&String::from("jsonl")));
        }
        other => panic!("expected UnsupportedExportFormat, got {other:?}"),
    }
}

#[test]
fn object_telemetry_and_skipped_by_reason_work_without_stream_out() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws");
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(data_dir.join("clean.txt"), b"hello world").unwrap();
    fs::write(data_dir.join("hit.txt"), b"INN 500100732259").unwrap();
    {
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let off1 = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let off2 = pdf.len();
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
        let off3 = pdf.len();
        pdf.extend_from_slice(
            b"3 0 obj\n<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>\nendobj\n",
        );
        let xref_off = pdf.len();
        let xref = format!(
            "xref\n0 4\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n{off3:010} 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
        );
        pdf.extend_from_slice(xref.as_bytes());
        fs::write(data_dir.join("bad.pdf"), &pdf).unwrap();
    }

    let sk = signing_key(91);
    let vk = sk.verifying_key();
    let ws_store = WorkspaceStore::portable(&ws_root);
    ws_store.init_dirs().unwrap();
    let trust = TrustConfig {
        schema_version: 1,
        use_builtin_keys: false,
        trusted_pubkeys: vec![hex::encode(vk.as_bytes())],
    };
    ws_store.save_trust(&trust).unwrap();

    let inn_det = cbor_detector(
        "test.inn", "1.0.0", r"\d{12}", "Digit", "Digit", "high", "Raw",
    );
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.test.inn", "1.0.0", &[inn_det], &BTreeMap::new());
    fs::write(ws_store.paths().packs_dir().join("inn.adspack"), pack_bytes).unwrap();

    let mut ws_opts = WorkspaceOpenOptions::portable(&ws_root);
    ws_opts.pack_discovery.env_packs_dir_override = Some(None);
    ws_opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(ws_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    let telem_path = tmp.path().join("telem.jsonl");
    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions {
            object_telemetry_path: Some(telem_path.clone()),
            ..StartScanOptions::default()
        },
    )
    .expect("start_scan")
    .wait()
    .expect("wait");

    assert_eq!(outcome.summary.skipped_objects, 1);
    assert_eq!(
        outcome.summary.skipped_by_reason.values().sum::<u64>(),
        outcome.summary.skipped_objects
    );
    assert_eq!(
        outcome
            .summary
            .skipped_by_reason
            .get("escalation_unavailable:pdf:encrypted"),
        Some(&1)
    );

    let ulid = outcome.scan_ulid.expect("scan_ulid");
    let overview = ScanView::new(&ws).show_scan(&ulid).expect("show_scan");
    assert_eq!(
        overview.summary.skipped_by_reason,
        outcome.summary.skipped_by_reason
    );

    let telem_body = fs::read_to_string(&telem_path).expect("telem.jsonl");
    assert!(!telem_body.contains("500100732259"));
    assert!(!telem_body.contains("error_message"));
    let parsed: Vec<serde_json::Value> = telem_body
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();
    assert_eq!(parsed.len(), 3);
    assert!(parsed.iter().any(|v| {
        v["status"] == "Skipped" && v["skip_reason"] == "escalation_unavailable:pdf:encrypted"
    }));
}

struct PauseUnblockGuard(Option<crossbeam_channel::Sender<()>>);

impl Drop for PauseUnblockGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

#[test]
fn object_telemetry_preserves_epoch0_entries_on_pause_and_resume() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_root = tmp.path().join("ws_resume_telem");
    let scan_root = tmp.path().join("data_resume_telem");
    fs::create_dir_all(&scan_root).unwrap();

    let (sk, vk) = {
        let sk = signing_key(92);
        let vk = sk.verifying_key();
        (sk, vk)
    };
    let ws_store = WorkspaceStore::portable(&ws_root);
    ws_store.init_dirs().unwrap();
    ws_store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(vk.as_bytes())],
        })
        .unwrap();
    let inn_det = cbor_detector(
        "test.inn", "1.0.0", r"\d{12}", "Digit", "Digit", "high", "Raw",
    );
    let pack_bytes =
        build_signed_pack_bytes(&sk, "pack.test.inn", "1.0.0", &[inn_det], &BTreeMap::new());
    fs::write(ws_store.paths().packs_dir().join("inn.adspack"), pack_bytes).unwrap();

    let mut ws_opts = WorkspaceOpenOptions::portable(&ws_root);
    ws_opts.pack_discovery.env_packs_dir_override = Some(None);
    ws_opts.pack_discovery.binary_packs_dir_override = Some(None);
    let ws = Workspace::open_with_keystore(ws_opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace");

    let files = vec![
        (scan_root.join("01_first.txt"), b"clean first file".to_vec()),
        (
            scan_root.join("02_second.txt"),
            b"clean second file".to_vec(),
        ),
    ];

    let telem_path = tmp.path().join("shared_telem.jsonl");
    let (pause_req_tx, pause_req_rx) = crossbeam_channel::bounded::<()>(1);
    let (pause_done_tx, pause_done_rx) = crossbeam_channel::bounded::<()>(1);
    let pausing_source = PacingMemorySource {
        files: files.clone(),
        delay_per_file: Duration::from_millis(20),
        pausing_after_n: Some((
            1,
            Arc::new(move || {
                let _ = pause_req_tx.send(());
                let _ = pause_done_rx.recv();
            }),
        )),
        emitted: AtomicUsize::new(0),
    };

    let session_p = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(pausing_source),
            targets: vec![scan_root.to_string_lossy().into_owned()],
        },
        StartScanOptions {
            memory_profile: Some(MemoryProfile::Balanced),
            io_threads: Some(1),
            cpu_threads: Some(1),
            object_telemetry_path: Some(telem_path.clone()),
            ..StartScanOptions::default()
        },
    )
    .expect("start pausing scan");

    let mut pause_done_guard = PauseUnblockGuard(Some(pause_done_tx));

    pause_req_rx.recv().expect("wait for first file hook");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while session_p.progress_snapshot().stats.completed_scanned.count == 0
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        session_p.progress_snapshot().stats.completed_scanned.count,
        1
    );
    session_p.pause();
    pause_done_guard
        .0
        .take()
        .expect("pause_done_tx")
        .send(())
        .expect("allow discovery to see pause");
    let paused_out = session_p.wait().expect("wait paused");
    assert_eq!(
        paused_out.final_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(paused_out.summary.clean_objects, 1);
    let paused_telem = fs::read_to_string(&telem_path).expect("paused telem");
    assert_eq!(paused_telem.lines().count(), 1);
    let ulid = paused_out.scan_ulid.expect("paused ulid");

    let resume_source = PacingMemorySource {
        files,
        delay_per_file: Duration::ZERO,
        pausing_after_n: None,
        emitted: AtomicUsize::new(0),
    };
    let resumed_out = resume_scan(
        &ws,
        &ulid,
        ResumeScanOptions {
            custom_source: Some(Box::new(resume_source)),
            memory_profile: Some(MemoryProfile::Balanced),
            io_threads: Some(1),
            cpu_threads: Some(1),
            object_telemetry_path: Some(telem_path.clone()),
            ..ResumeScanOptions::default()
        },
    )
    .expect("resume_scan")
    .wait()
    .expect("wait resumed");
    assert_eq!(resumed_out.final_state, ScanLifecycleState::Completed);

    let telem_body = fs::read_to_string(&telem_path).expect("telem file");
    let uris: Vec<String> = telem_body
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).expect("valid json")["source_uri"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        uris.len(),
        2,
        "expected both epochs in telemetry: {telem_body}"
    );
    assert!(uris.iter().any(|u| u.ends_with("01_first.txt")));
    assert!(uris.iter().any(|u| u.ends_with("02_second.txt")));
}

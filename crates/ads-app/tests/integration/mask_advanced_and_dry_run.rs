#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_app::{
    AppError, ConnectionConfig, ConnectorFactory, InMemoryKeystoreBackend, MaskDryRunObjectSummary,
    MaskDryRunSummary, MaskMode, MaskObjectDisposition, MaskOutcome, MaskPreviewSample,
    MaskRequestOptions, MaskWarning, ObjectFilter, ObjectPageRequest, ObjectSort,
    SCAN_SPEC_SCHEMA_VERSION, ScanLifecycleState, ScanRegistry, ScanSource, ScanSpec,
    ScanSpecSource, ScanTrigger, Severity, StartScanOptions, TrustConfig, Workspace,
    WorkspaceOpenOptions, WorkspaceStore, start_scan,
};
use ads_extract::{OwnedRecordField, ZipWriter};
use ads_flow::{DiscoveredObject, DiscoveryEvent};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_plugin::{
    ADS_CONNECTOR_CAP_BYTE_READ, ADS_CONNECTOR_CAP_RANDOM_ACCESS, ADS_CONNECTOR_CAP_RECORD_STREAM,
    ConnectorCategory, ConnectorManifestMetadata,
};
use ads_plugin_runtime::{
    ConnectorCapabilities, ConnectorDiscoverContext, ConnectorObjectMeta, ConnectorOpError,
    ConnectorOpenMode, ConnectorOpenOptions, ConnectorRecordBatch, ConnectorRuntimeBackend,
    ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult, PluginConnectorAdapter,
};
use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink};
use ads_store::{ScanStore, ScanStoreConfig, WalRecord};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, Normalizer,
    ObjectFlags, ReadPlan, SourceFingerprint,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use serde_json::json;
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

fn setup_workspace_with_factories(
    ws_dir: &Path,
    seed: u8,
    factories: BTreeMap<String, Arc<dyn ConnectorFactory>>,
) -> Workspace {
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

    let detectors = vec![
        cbor_detector(
            "global.payment.card",
            "1.0.0",
            r"\d{4}-\d{4}-\d{4}-\d{4}",
            "Digit",
            "Digit",
            "high",
            "DigitsOnly",
        ),
        cbor_detector(
            "test.inn",
            "1.0.0",
            r"\d{12}",
            "Digit",
            "Digit",
            "medium",
            "DigitsOnly",
        ),
    ];

    let mut locales = BTreeMap::new();
    locales.insert(
        "en",
        "detector-test-inn-name = Test INN\ndetector-global-payment-card-name = Card\n",
    );

    let pack_bytes = build_signed_pack_bytes(&sk, "test.mask.pack", "1.0.0", &detectors, &locales);
    fs::write(store.paths().packs_dir().join("mask.adspack"), pack_bytes).expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    opts.connector_factories = factories;
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

fn setup_workspace(ws_dir: &Path, seed: u8) -> Workspace {
    setup_workspace_with_factories(ws_dir, seed, BTreeMap::new())
}

fn make_connector_scan_spec(ws: &Workspace, plugin_id: &str, connection_id: &str) -> ScanSpec {
    ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: plugin_id.to_owned(),
            connection_id: connection_id.to_owned(),
            config_redacted: json!({}),
            scope_override: None,
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ws.active_profile(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1_048_576,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    }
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

fn build_signed_docx_bytes(body_text: &str) -> Vec<u8> {
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{body_text}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/>
</Relationships>"#;
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    build_zip_bytes(&[
        ("word/document.xml", doc_xml.as_bytes()),
        ("_rels/.rels", root_rels),
        ("[Content_Types].xml", content_types),
        ("_xmlsignatures/sig1.xml", b"<Signature/>"),
    ])
}

#[test]
fn selective_finding_indices_and_excluded_indices_with_expected_hmac_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws"), 41);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    let inns = [
        "770708389311",
        "770708389312",
        "770708389313",
        "770708389314",
        "770708389315",
        "770708389316",
    ];
    let file_path = data_dir.join("six_inns.txt");
    let original = format!(
        "a={} b={} c={} d={} e={} f={}\n",
        inns[0], inns[1], inns[2], inns[3], inns[4], inns[5]
    );
    fs::write(&file_path, &original).expect("write file");

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let store = ScanStore::open_readonly(ws.scan_dir(&scan_ulid).unwrap()).expect("open ro");
    let findings = store.read_object_findings(1).expect("read findings");
    assert_eq!(findings.len(), 6);

    let mask_svc = ws.mask_service();

    // 1. excluded_finding_indices = [2] with valid expected_value_hmacs -> masks 5, leaves index 2 untouched
    let out_excl = tmp.path().join("excl_out.txt");
    let mut opts_excl = MaskRequestOptions::new(MaskMode::Out {
        path: out_excl.clone(),
        force: true,
    });
    opts_excl.excluded_finding_indices = vec![2];
    opts_excl
        .expected_value_hmacs
        .insert(2, findings[2].value_hmac);

    let res_excl = mask_svc
        .mask_object_in_scan(&scan_ulid, 1, &opts_excl)
        .expect("mask with excluded_finding_indices");
    assert!(matches!(
        res_excl.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 5,
            ..
        })
    ));
    let masked_excl = fs::read_to_string(&out_excl).expect("read out_excl");
    assert!(
        masked_excl.contains(inns[2]),
        "excluded finding index 2 must remain unmasked"
    );
    for (idx, inn) in inns.iter().enumerate() {
        if idx != 2 {
            assert!(
                !masked_excl.contains(inn),
                "finding index {idx} ({inn}) should have been masked"
            );
        }
    }

    // 2. finding_indices = [1, 2, 3] + excluded_finding_indices = [2] -> set difference [1, 3]
    let out_diff = tmp.path().join("diff_out.txt");
    let mut opts_diff = MaskRequestOptions::new(MaskMode::Out {
        path: out_diff.clone(),
        force: true,
    });
    opts_diff.finding_indices = vec![1, 2, 3];
    opts_diff.excluded_finding_indices = vec![2];
    for idx in [1usize, 2, 3] {
        opts_diff
            .expected_value_hmacs
            .insert(idx, findings[idx].value_hmac);
    }

    let res_diff = mask_svc
        .mask_object_in_scan(&scan_ulid, 1, &opts_diff)
        .expect("mask with set difference");
    assert!(matches!(
        res_diff.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count: 2,
            ..
        })
    ));
    let masked_diff = fs::read_to_string(&out_diff).expect("read out_diff");
    assert!(!masked_diff.contains(inns[1]));
    assert!(!masked_diff.contains(inns[3]));
    for idx in [0usize, 2, 4, 5] {
        assert!(
            masked_diff.contains(inns[idx]),
            "index {idx} must remain untouched"
        );
    }

    // 3. Missing expected_value_hmacs -> Err(AppError::InvalidInput), file untouched
    let mut opts_missing_hmac = MaskRequestOptions::new(MaskMode::InPlace {
        backup_ext: None,
        fallback_out: None,
    });
    opts_missing_hmac.excluded_finding_indices = vec![2];
    let err_missing = mask_svc
        .mask_object_in_scan(&scan_ulid, 1, &opts_missing_hmac)
        .expect_err("missing expected_value_hmac must fail closed");
    assert!(matches!(err_missing, AppError::InvalidInput(_)));
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);

    // 4. Mismatched expected_value_hmac -> Err(AppError::InvalidInput), file untouched
    let mut opts_bad_hmac = MaskRequestOptions::new(MaskMode::InPlace {
        backup_ext: None,
        fallback_out: None,
    });
    opts_bad_hmac.finding_indices = vec![1];
    opts_bad_hmac
        .expected_value_hmacs
        .insert(1, Hmac256([0xEE; 32]));
    let err_bad = mask_svc
        .mask_object_in_scan(&scan_ulid, 1, &opts_bad_hmac)
        .expect_err("mismatched expected_value_hmac must fail closed");
    assert!(matches!(err_bad, AppError::InvalidInput(_)));
    assert_eq!(fs::read_to_string(&file_path).unwrap(), original);
}

#[test]
fn value_hmacs_mask_everywhere_and_fail_closed_on_incomplete_and_truncated() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws"), 42);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    let target_card = "4276-3800-1234-5679";
    let other_card = "5469-1111-2222-3333";
    let other_inn = "770708389312";

    let mut file_paths = Vec::new();
    for i in 0..5 {
        let p = data_dir.join(format!("doc_{i}.txt"));
        fs::write(
            &p,
            format!("card={target_card} alt={other_card} inn={other_inn} idx={i}\n"),
        )
        .expect("write doc");
        file_paths.push(p);
    }

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let store = ScanStore::open_readonly(ws.scan_dir(&scan_ulid).unwrap()).expect("open ro");
    let f1 = store.read_object_findings(1).expect("read findings");
    let hm_card = f1
        .iter()
        .find(|f| {
            f.detector_key == "global.payment.card" && f.masked_preview.as_str().ends_with("79")
        })
        .map(|f| f.value_hmac)
        .expect("find target_card hmac");

    // 1. Mask everywhere by value_hmacs across all 5 files
    let out_dir = tmp.path().join("hmac_out");
    let mut opts = MaskRequestOptions::new(MaskMode::Out {
        path: out_dir.clone(),
        force: true,
    });
    opts.value_hmacs = vec![hm_card];

    let report = ws
        .mask_service()
        .mask_scan(&scan_ulid, &opts)
        .expect("mask_scan by value_hmacs");
    assert_eq!(report.masked_objects, 5);
    assert_eq!(report.total_replaced, 5);
    for obj in &report.objects {
        let dest = obj.output_path.as_ref().expect("out path");
        let text = fs::read_to_string(dest).expect("read masked");
        assert!(!text.contains(target_card), "target_card must be masked");
        assert!(
            text.contains(other_card),
            "other_card must remain untouched"
        );
        assert!(text.contains(other_inn), "other_inn must remain untouched");
    }

    // 2. Multi-object mask_scan with finding_indices -> Err(AppError::InvalidInput)
    let mut opts_multi_idx = MaskRequestOptions::new(MaskMode::DryRun);
    opts_multi_idx.finding_indices = vec![0];
    opts_multi_idx.expected_value_hmacs.insert(0, hm_card);
    let err_multi = ws
        .mask_service()
        .mask_scan(&scan_ulid, &opts_multi_idx)
        .expect_err("multi-object finding_indices must be rejected");
    assert!(matches!(err_multi, AppError::InvalidInput(_)));

    // 3. Synthetic Paused scan -> value_hmacs rejected with Err(AppError::InvalidInput)
    let paused_ulid = "01TEST00000000000000000001";
    let key_id = ws.active_key_id_opt().expect("active key");
    let cfg = ScanStoreConfig {
        scan_ulid: Some(paused_ulid.to_owned()),
        started_at_ns: 1,
        key_id,
        plan_fingerprint: [0x11; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 0,
        detector_manifest: Vec::new(),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let paused_store = ScanStore::create(ws.paths().data_dir(), cfg, Arc::clone(ws.governor()))
        .expect("create paused store");
    paused_store
        .record_state_transition(ScanLifecycleState::Paused { epoch: 1 })
        .expect("transition paused");
    drop(paused_store);

    let err_paused = ws
        .mask_service()
        .mask_scan(paused_ulid, &opts)
        .expect_err("value_hmacs on Paused scan must fail closed");
    assert!(matches!(err_paused, AppError::InvalidInput(_)));

    // F3: object_filter.value_hmac on Paused scan must also fail closed
    let mut opts_filter_hmac = MaskRequestOptions::new(MaskMode::DryRun);
    opts_filter_hmac.object_filter = Some(ObjectFilter {
        value_hmac: Some(hm_card),
        ..Default::default()
    });
    let err_paused_filter = ws
        .mask_service()
        .dry_run_scan(paused_ulid, &opts_filter_hmac)
        .expect_err("object_filter.value_hmac on Paused scan must fail closed");
    assert!(matches!(err_paused_filter, AppError::InvalidInput(_)));

    // 4. Completed scan with LOCATORS_TRUNCATED object ->
    //    (a) value_hmacs returns AbortedTruncatedForHmac
    //    (b) finding_indices / excluded_finding_indices returns Err(AppError::InvalidInput)
    let trunc_ulid = "01TEST00000000000000000002";
    let trunc_file = tmp.path().join("trunc.txt");
    fs::write(&trunc_file, format!("card={target_card}\n")).expect("write trunc file");
    let trunc_uri = format!("file://{}", trunc_file.display());
    let trunc_cfg = ScanStoreConfig {
        scan_ulid: Some(trunc_ulid.to_owned()),
        started_at_ns: 1,
        key_id,
        plan_fingerprint: [0x22; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 0,
        detector_manifest: Vec::new(),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let trunc_store =
        ScanStore::create(ws.paths().data_dir(), trunc_cfg, Arc::clone(ws.governor()))
            .expect("create trunc store");
    let mut writer = trunc_store.open_worker_writer(0).expect("open writer");
    let mut summary = ObjectScanSummary::new(1, &trunc_uri, ObjectStatus::Affected);
    summary.occurrence_count = 1;
    summary.distinct_value_count = 1;
    summary.object_flags = ObjectFlags::LOCATORS_TRUNCATED;
    summary.total_bytes = fs::metadata(&trunc_file).unwrap().len();
    let finding = FindingRecord {
        object_id: 1,
        detector_id: DetectorId(1),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: hm_card,
        masked_preview: MaskedPreview::from("42**************79"),
        locator: Locator {
            source_uri: trunc_uri.clone(),
            segments: vec![LocatorSegment::FileByteRange {
                start: 5,
                end: 5 + target_card.len() as u64,
            }],
        },
        confidence_bp: 9000,
        detector_key: String::from("global.payment.card"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    };
    writer
        .emit_batch(FindingBatch::new(vec![finding], vec![summary], Vec::new()))
        .expect("emit trunc batch");
    writer.flush().expect("flush trunc");
    drop(writer);
    trunc_store
        .record_state_transition(ScanLifecycleState::Completed)
        .expect("complete trunc");
    trunc_store.finalize().expect("finalize trunc store");
    drop(trunc_store);

    let trunc_res = ws
        .mask_service()
        .mask_object_in_scan(trunc_ulid, 1, &opts)
        .expect("mask truncated with value_hmacs");
    assert_eq!(
        trunc_res.disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedTruncatedForHmac)
    );

    let trunc_scan_report = ws
        .mask_service()
        .mask_scan(trunc_ulid, &opts)
        .expect("mask_scan truncated with value_hmacs");
    assert_eq!(trunc_scan_report.aborted_objects, 1);
    assert_eq!(
        trunc_scan_report.objects[0].disposition,
        MaskObjectDisposition::Processed(MaskOutcome::AbortedTruncatedForHmac)
    );

    let mut opts_trunc_idx = MaskRequestOptions::new(MaskMode::DryRun);
    opts_trunc_idx.finding_indices = vec![0];
    opts_trunc_idx.expected_value_hmacs.insert(0, hm_card);
    let err_trunc_idx = ws
        .mask_service()
        .mask_object_in_scan(trunc_ulid, 1, &opts_trunc_idx)
        .expect_err("selective indices on LOCATORS_TRUNCATED must fail closed");
    assert!(matches!(err_trunc_idx, AppError::InvalidInput(_)));

    // F2: simultaneous value_hmacs + selective indices on LOCATORS_TRUNCATED must consistently
    // reject with Err(AppError::InvalidInput) across mask_object_in_scan, mask_scan, and dry_run_object.
    let mut opts_both = MaskRequestOptions::new(MaskMode::Out {
        path: tmp.path().join("trunc_both_out"),
        force: true,
    });
    opts_both.value_hmacs = vec![hm_card];
    opts_both.finding_indices = vec![0];
    opts_both.expected_value_hmacs.insert(0, hm_card);
    assert!(matches!(
        ws.mask_service()
            .mask_object_in_scan(trunc_ulid, 1, &opts_both),
        Err(AppError::InvalidInput(_))
    ));
    assert!(matches!(
        ws.mask_service().mask_scan(trunc_ulid, &opts_both),
        Err(AppError::InvalidInput(_))
    ));
    assert!(matches!(
        ws.mask_service().dry_run_object(trunc_ulid, 1, &opts_both),
        Err(AppError::InvalidInput(_))
    ));
}

#[test]
fn object_filter_with_excluded_object_ids_and_flags_combines_with_detector_and_severity() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws"), 43);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    let card = "4276-3800-1234-5679";
    let inn = "770708389312";
    let f1 = data_dir.join("a.txt");
    let f2 = data_dir.join("b.txt");
    let f3 = data_dir.join("c.docx");
    fs::write(&f1, format!("card={card} inn={inn}\n")).unwrap();
    fs::write(&f2, format!("card={card} inn={inn}\n")).unwrap();
    fs::write(&f3, build_signed_docx_bytes(card)).unwrap();

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = outcome.scan_ulid.expect("scan_ulid");

    let store = ScanStore::open_readonly(ws.scan_dir(&scan_ulid).unwrap()).expect("open ro");
    let rows = store
        .query_objects(&ObjectPageRequest {
            sort: ObjectSort::ObjectIdAsc,
            limit: 10,
            ..Default::default()
        })
        .rows;
    assert_eq!(rows.len(), 3);
    let a_id = rows
        .iter()
        .find(|r| r.uri.ends_with("a.txt"))
        .unwrap()
        .object_id;
    let b_id = rows
        .iter()
        .find(|r| r.uri.ends_with("b.txt"))
        .unwrap()
        .object_id;
    let c_id = rows
        .iter()
        .find(|r| r.uri.ends_with("c.docx"))
        .unwrap()
        .object_id;

    // 1. object_filter with excluded_object_ids = [b_id, c_id] AND detector_keys = ["test.inn"]
    let out_dir = tmp.path().join("filtered_out");
    let mut opts = MaskRequestOptions::new(MaskMode::Out {
        path: out_dir,
        force: true,
    });
    opts.object_filter = Some(ObjectFilter {
        excluded_object_ids: vec![b_id, c_id],
        ..Default::default()
    });
    opts.detector_keys = vec![String::from("test.inn")];
    opts.severities = vec![Severity::Medium];

    let report = ws
        .mask_service()
        .mask_scan(&scan_ulid, &opts)
        .expect("filtered mask_scan");
    assert_eq!(report.objects.len(), 1);
    assert_eq!(report.objects[0].object_id, a_id);
    assert_eq!(report.masked_objects, 1);
    assert_eq!(report.total_replaced, 1);
    let dest = report.objects[0].output_path.as_ref().unwrap();
    let masked = fs::read_to_string(dest).unwrap();
    assert!(!masked.contains(inn), "test.inn should be masked");
    assert!(
        masked.contains(card),
        "card should be untouched by detector filter"
    );

    // 2. object_filter with object_flags_all = DIGITALLY_SIGNED -> selects only c.docx
    let mut opts_flags = MaskRequestOptions::new(MaskMode::DryRun);
    opts_flags.object_filter = Some(ObjectFilter {
        object_flags_all: Some(ObjectFlags::DIGITALLY_SIGNED),
        ..Default::default()
    });
    let flag_report = ws
        .mask_service()
        .dry_run_scan(&scan_ulid, &opts_flags)
        .expect("dry_run_scan with object_flags_all");
    assert_eq!(flag_report.objects.len(), 1);
    assert_eq!(flag_report.objects[0].object_id, c_id);
    assert!(flag_report.objects[0].signed);
    assert!(
        flag_report.objects[0]
            .blockers
            .contains(&MaskOutcome::AbortedDigitallySigned)
    );

    // F8: signed object with filters matching 0 findings must keep signed=true without AbortedDigitallySigned blocker
    let mut opts_signed_no_match = MaskRequestOptions::new(MaskMode::DryRun);
    opts_signed_no_match.detector_keys = vec![String::from("test.inn")];
    let signed_no_match = ws
        .mask_service()
        .dry_run_object(&scan_ulid, c_id, &opts_signed_no_match)
        .expect("dry_run_object signed no match");
    assert!(signed_no_match.signed);
    assert_eq!(signed_no_match.planned_replacements, 0);
    assert_eq!(signed_no_match.blockers, Vec::<MaskOutcome>::new());
}

struct MockDryRunConnector {
    caps: ConnectorCapabilities,
    objects: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    tabular_rows: Mutex<BTreeMap<String, Vec<Vec<OwnedRecordField>>>>,
    open_object_calls: Arc<AtomicUsize>,
    downloaded_bytes: Arc<AtomicU64>,
}

struct MockByteHandle {
    data: Vec<u8>,
    pos: usize,
    downloaded_bytes: Arc<AtomicU64>,
}

impl ConnectorRuntimeHandle for MockByteHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Ok(ConnectorObjectMeta {
            total_len: Some(self.data.len() as u64),
            mtime_ns: None,
            supports_random_access: true,
            etag_or_inode: None,
            content_type: Some(String::from("text/plain")),
        })
    }

    fn read_bytes(&mut self, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let n = (self.data.len().saturating_sub(self.pos)).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        self.downloaded_bytes.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn read_bytes_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        let off = usize::try_from(offset).unwrap_or(self.data.len());
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        self.downloaded_bytes.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("not tabular")))
    }
}

struct MockRecordHandle {
    rows: Option<Vec<Vec<OwnedRecordField>>>,
}

impl ConnectorRuntimeHandle for MockRecordHandle {
    fn get_object_meta(&mut self) -> Result<ConnectorObjectMeta, ConnectorOpError> {
        Ok(ConnectorObjectMeta::default())
    }

    fn read_bytes(&mut self, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("tabular")))
    }

    fn read_bytes_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("tabular")))
    }

    fn next_row_batch(&mut self) -> Result<Option<ConnectorRecordBatch>, ConnectorOpError> {
        Ok(self
            .rows
            .take()
            .map(|rows| ConnectorRecordBatch { rows, cursor: None }))
    }
}

impl ConnectorRuntimeBackend for MockDryRunConnector {
    fn capabilities(&self) -> &ConnectorCapabilities {
        &self.caps
    }

    fn test_connection(
        &self,
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<String, ConnectorOpError> {
        Ok(String::from("ok"))
    }

    fn discover(
        &self,
        _ctx: &ConnectorDiscoverContext,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ConnectorOpError> {
        let items: Vec<(String, String, Vec<u8>)> = self
            .objects
            .lock()
            .unwrap()
            .iter()
            .map(|(k, (u, b))| (k.clone(), u.clone(), b.clone()))
            .collect();
        for (opaque_key, uri, bytes) in items {
            let discovered = DiscoveredObject {
                source_id: String::new(),
                uri,
                opaque_key,
                file_name: Some(String::from("remote.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: bytes.len() as u64,
                source_fingerprint: Some(SourceFingerprint {
                    size_bytes: bytes.len() as u64,
                    mtime_ns: None,
                    etag_or_inode: None,
                    content_sha256: None,
                }),
            };
            if !emit(DiscoveryEvent::Object(discovered)) {
                break;
            }
        }
        Ok(())
    }

    fn open_object(
        &self,
        opaque_key: &str,
        opts: &ConnectorOpenOptions,
    ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
        self.open_object_calls.fetch_add(1, Ordering::SeqCst);
        if opts.mode == ConnectorOpenMode::RecordStream {
            let rows = self
                .tabular_rows
                .lock()
                .unwrap()
                .get(opaque_key)
                .cloned()
                .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
            return Ok(Box::new(MockRecordHandle { rows: Some(rows) }));
        }
        let (_, bytes) = self
            .objects
            .lock()
            .unwrap()
            .get(opaque_key)
            .cloned()
            .ok_or_else(|| ConnectorOpError::NotFound(opaque_key.to_owned()))?;
        Ok(Box::new(MockByteHandle {
            data: bytes,
            pos: 0,
            downloaded_bytes: Arc::clone(&self.downloaded_bytes),
        }))
    }

    fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
        for (k, (u, _)) in self.objects.lock().unwrap().iter() {
            if u == uri {
                return Ok(k.clone());
            }
        }
        Err(ConnectorOpError::NotFound(uri.to_owned()))
    }

    fn fetch_locator_slice(
        &self,
        _uri: &str,
        _segments_json: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
        Ok(None)
    }

    fn write_object(
        &self,
        _req: &ConnectorWriteRequest,
        _reader: &mut (dyn std::io::Read + Send),
        _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorWriteResult, ConnectorOpError> {
        Err(ConnectorOpError::Unsupported(String::from("read-only")))
    }
}

struct MockDryRunFactory {
    backend: Arc<MockDryRunConnector>,
    category: ConnectorCategory,
}

impl ConnectorFactory for MockDryRunFactory {
    fn open(
        &self,
        plugin_id: &str,
        connection_id: &str,
        _runtime_config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
        Ok(Arc::new(PluginConnectorAdapter::new(
            format!("{plugin_id}:{connection_id}"),
            Arc::clone(&self.backend) as Arc<dyn ConnectorRuntimeBackend>,
        )))
    }

    fn metadata(&self) -> Option<ConnectorManifestMetadata> {
        Some(ConnectorManifestMetadata {
            category: self.category,
            uri_schemes: self.backend.caps.uri_schemes.clone(),
            supports_write_back: self.backend.caps.supports_write_back(),
            supports_cursor_resume: self.backend.caps.supports_cursor_resume(),
            supports_random_access: self.backend.caps.supports_random_access(),
            supports_test_connection: true,
        })
    }
}

#[test]
fn honest_dry_run_detects_signed_stale_unverified_truncated_and_remote_without_downloading() {
    let tmp = TempDir::new().expect("tempdir");
    let raw_card = "4276-3800-1234-5679";
    let raw_inn = "770708389312";

    let remote_open_calls = Arc::new(AtomicUsize::new(0));
    let remote_downloaded = Arc::new(AtomicU64::new(0));
    let remote_backend = Arc::new(MockDryRunConnector {
        caps: ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("s3")],
        },
        objects: Mutex::new(BTreeMap::from([(
            String::from("k1"),
            (
                String::from("s3://bucket/remote.txt"),
                format!("card={raw_card} inn={raw_inn}\n").into_bytes(),
            ),
        )])),
        tabular_rows: Mutex::new(BTreeMap::new()),
        open_object_calls: Arc::clone(&remote_open_calls),
        downloaded_bytes: Arc::clone(&remote_downloaded),
    });

    let db_open_calls = Arc::new(AtomicUsize::new(0));
    let db_backend = Arc::new(MockDryRunConnector {
        caps: ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("postgres")],
        },
        objects: Mutex::new(BTreeMap::new()),
        tabular_rows: Mutex::new(BTreeMap::new()),
        open_object_calls: Arc::clone(&db_open_calls),
        downloaded_bytes: Arc::new(AtomicU64::new(0)),
    });

    let mut factories: BTreeMap<String, Arc<dyn ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("mock.s3.ro"),
        Arc::new(MockDryRunFactory {
            backend: Arc::clone(&remote_backend),
            category: ConnectorCategory::FileObject,
        }),
    );
    factories.insert(
        String::from("mock.pg.ro"),
        Arc::new(MockDryRunFactory {
            backend: Arc::clone(&db_backend),
            category: ConnectorCategory::Tabular,
        }),
    );

    let ws = setup_workspace_with_factories(&tmp.path().join("ws"), 44, factories);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    // 1. Signed DOCX
    let signed_docx_path = data_dir.join("signed.docx");
    let signed_docx_bytes = build_signed_docx_bytes(raw_card);
    fs::write(&signed_docx_path, &signed_docx_bytes).unwrap();

    // 2. Local file that will be modified after scan (stale)
    let stale_path = data_dir.join("stale.txt");
    fs::write(&stale_path, format!("inn={raw_inn}\n")).unwrap();

    // 3. Normal eligible file with 5 findings (test preview cap <= 3 and zero raw PII)
    let multi_path = data_dir.join("multi.txt");
    fs::write(
        &multi_path,
        "a=770708389311 b=770708389312 c=770708389313 d=770708389314 e=770708389315\n",
    )
    .unwrap();

    let scan_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = scan_outcome.scan_ulid.expect("scan_ulid");

    // Mutate stale_path after scan so it becomes stale!
    fs::write(&stale_path, "inn=000000000000 changed!\n").unwrap();

    let store = ScanStore::open_readonly(ws.scan_dir(&scan_ulid).unwrap()).expect("open ro");
    let rows = store
        .query_objects(&ObjectPageRequest {
            sort: ObjectSort::ObjectIdAsc,
            limit: 10,
            ..Default::default()
        })
        .rows;
    let signed_id = rows
        .iter()
        .find(|r| r.uri.ends_with("signed.docx"))
        .unwrap()
        .object_id;
    let stale_id = rows
        .iter()
        .find(|r| r.uri.ends_with("stale.txt"))
        .unwrap()
        .object_id;
    let multi_id = rows
        .iter()
        .find(|r| r.uri.ends_with("multi.txt"))
        .unwrap()
        .object_id;

    let dry_summary: MaskDryRunSummary = ws
        .mask_service()
        .dry_run_scan(&scan_ulid, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry_run_scan");

    assert_eq!(dry_summary.total_objects, 3);
    assert_eq!(dry_summary.eligible_objects, 1);
    assert_eq!(dry_summary.blocked_objects, 2);
    assert_eq!(dry_summary.signed_objects, 1);
    assert_eq!(dry_summary.stale_objects, 1);

    let signed_obj: &MaskDryRunObjectSummary = dry_summary
        .objects
        .iter()
        .find(|o| o.object_id == signed_id)
        .unwrap();
    assert!(signed_obj.signed);
    assert!(
        signed_obj
            .blockers
            .contains(&MaskOutcome::AbortedDigitallySigned)
    );
    assert_eq!(fs::read(&signed_docx_path).unwrap(), signed_docx_bytes);

    let stale_obj = dry_summary
        .objects
        .iter()
        .find(|o| o.object_id == stale_id)
        .unwrap();
    assert!(stale_obj.stale);
    assert!(
        stale_obj
            .blockers
            .contains(&MaskOutcome::AbortedSourceModified)
    );

    let multi_obj = dry_summary
        .objects
        .iter()
        .find(|o| o.object_id == multi_id)
        .unwrap();
    assert_eq!(multi_obj.blockers, Vec::<MaskOutcome>::new());
    assert_eq!(multi_obj.planned_replacements, 5);
    assert!(
        multi_obj.preview_samples.len() <= 3 && !multi_obj.preview_samples.is_empty(),
        "preview_samples must be capped at 3"
    );
    let sample: &MaskPreviewSample = &multi_obj.preview_samples[0];
    assert_eq!(sample.detector_key, "test.inn");
    assert_eq!(sample.before_preview, "77********11");
    assert_eq!(sample.masked_preview, "77********11");

    // F1: mask_char_override = Some('#') on local PreserveFormat must produce "77########11", not "##********##"
    let mut hash_opts = MaskRequestOptions::new(MaskMode::DryRun);
    hash_opts.mask_char_override = Some('#');
    let multi_hash_dry = ws
        .mask_service()
        .dry_run_object(&scan_ulid, multi_id, &hash_opts)
        .expect("dry_run_object with mask_char_override");
    assert_eq!(multi_hash_dry.preview_samples.len(), 3);
    assert_eq!(
        multi_hash_dry.preview_samples[0].before_preview,
        "77********11"
    );
    assert_eq!(
        multi_hash_dry.preview_samples[0].masked_preview,
        "77########11"
    );

    // F10: multiply_linked detection on Unix hard-linked file
    #[cfg(unix)]
    {
        let hl_path = tmp.path().join("multi_hardlink.txt");
        fs::hard_link(&multi_path, &hl_path).expect("hard_link");
        let hl_dry = ws
            .mask_service()
            .dry_run_object(
                &scan_ulid,
                multi_id,
                &MaskRequestOptions::new(MaskMode::InPlace {
                    backup_ext: None,
                    fallback_out: None,
                }),
            )
            .expect("dry_run_object hardlink");
        assert!(hl_dry.multiply_linked);
        assert!(
            hl_dry
                .blockers
                .contains(&MaskOutcome::AbortedMultiplyLinked)
        );
        let _ = fs::remove_file(&hl_path);
    }

    // Zero raw PII in serialized JSON of MaskDryRunSummary!
    let json_text = serde_json::to_string(&dry_summary).expect("serialize dry_summary");
    for raw in [
        raw_card,
        raw_inn,
        "770708389311",
        "770708389313",
        "770708389314",
        "770708389315",
    ] {
        assert!(
            !json_text.contains(raw),
            "MaskDryRunSummary JSON leaked raw PII '{raw}': {json_text}"
        );
    }

    // 4. Synthetic scan with UNVERIFIED_PLUGIN_ERROR + LOCATORS_TRUNCATED
    let syn_ulid = "01TEST00000000000000000003";
    let syn_file = tmp.path().join("syn.txt");
    fs::write(&syn_file, format!("card={raw_card}\n")).unwrap();
    let syn_uri = format!("file://{}", syn_file.display());
    let key_id = ws.active_key_id_opt().expect("active key");
    let syn_cfg = ScanStoreConfig {
        scan_ulid: Some(syn_ulid.to_owned()),
        started_at_ns: 1,
        key_id,
        plan_fingerprint: [0x33; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 0,
        detector_manifest: Vec::new(),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let syn_store =
        ScanStore::create(ws.paths().data_dir(), syn_cfg, Arc::clone(ws.governor())).unwrap();
    let mut writer = syn_store.open_worker_writer(0).unwrap();
    let mut sum = ObjectScanSummary::new(1, &syn_uri, ObjectStatus::Affected);
    sum.occurrence_count = 1;
    sum.distinct_value_count = 1;
    sum.object_flags = ObjectFlags::LOCATORS_TRUNCATED | ObjectFlags::HAS_UNVERIFIED_FINDINGS;
    sum.total_bytes = fs::metadata(&syn_file).unwrap().len();
    writer
        .emit_batch(FindingBatch::new(
            vec![FindingRecord {
                object_id: 1,
                detector_id: DetectorId(1),
                severity: Severity::High,
                flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
                value_hmac: Hmac256([0xAA; 32]),
                masked_preview: MaskedPreview::from("42**************79"),
                locator: Locator {
                    source_uri: syn_uri.clone(),
                    segments: vec![LocatorSegment::FileByteRange {
                        start: 5,
                        end: 5 + raw_card.len() as u64,
                    }],
                },
                confidence_bp: 9000,
                detector_key: String::from("global.payment.card"),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
                raw_value: None,
                sanitized_context: None,
            }],
            vec![sum],
            Vec::new(),
        ))
        .unwrap();
    writer.flush().unwrap();
    drop(writer);
    syn_store
        .record_state_transition(ScanLifecycleState::Completed)
        .unwrap();
    syn_store.finalize().unwrap();
    drop(syn_store);

    let syn_dry = ws
        .mask_service()
        .dry_run_object(syn_ulid, 1, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry_run_object flags");
    assert_eq!(syn_dry.unverified_count, 1);
    assert!(syn_dry.truncated_locators);

    // 5. Remote FileObject connector with preview_remote = false -> open_object_calls == 0!
    ws.connections()
        .save(&ConnectionConfig {
            schema_version: 1,
            id: String::from("s3-ro-conn"),
            name: None,
            plugin_id: String::from("mock.s3.ro"),
            description: None,
            config: BTreeMap::new(),
            secrets: BTreeMap::new(),
        })
        .expect("save s3-ro-conn");

    let remote_scan_ulid = "01TEST00000000000000000004";
    let remote_cfg = ScanStoreConfig {
        scan_ulid: Some(remote_scan_ulid.to_owned()),
        started_at_ns: 1,
        key_id,
        plan_fingerprint: [0x44; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 0,
        detector_manifest: Vec::new(),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let remote_store =
        ScanStore::create(ws.paths().data_dir(), remote_cfg, Arc::clone(ws.governor())).unwrap();
    let mut rwriter = remote_store.open_worker_writer(0).unwrap();
    let remote_uri = String::from("s3://bucket/remote.txt");
    let mut rsum = ObjectScanSummary::new(1, &remote_uri, ObjectStatus::Affected);
    rsum.occurrence_count = 2;
    rsum.distinct_value_count = 2;
    rsum.total_bytes = 64;
    rwriter
        .emit_batch(FindingBatch::new(
            vec![
                FindingRecord {
                    object_id: 1,
                    detector_id: DetectorId(1),
                    severity: Severity::High,
                    flags: FindingFlags::EMPTY,
                    value_hmac: Hmac256([0x11; 32]),
                    masked_preview: MaskedPreview::from("42**************79"),
                    locator: Locator {
                        source_uri: remote_uri.clone(),
                        segments: vec![LocatorSegment::FileByteRange { start: 5, end: 24 }],
                    },
                    confidence_bp: 9000,
                    detector_key: String::from("global.payment.card"),
                    normalizer: Normalizer::DigitsOnly,
                    normalizer_version: 1,
                    raw_value: None,
                    sanitized_context: None,
                },
                FindingRecord {
                    object_id: 1,
                    detector_id: DetectorId(2),
                    severity: Severity::Medium,
                    flags: FindingFlags::EMPTY,
                    value_hmac: Hmac256([0x22; 32]),
                    masked_preview: MaskedPreview::from("77********12"),
                    locator: Locator {
                        source_uri: remote_uri.clone(),
                        segments: vec![LocatorSegment::FileByteRange { start: 29, end: 41 }],
                    },
                    confidence_bp: 9000,
                    detector_key: String::from("test.inn"),
                    normalizer: Normalizer::DigitsOnly,
                    normalizer_version: 1,
                    raw_value: None,
                    sanitized_context: None,
                },
            ],
            vec![rsum],
            Vec::new(),
        ))
        .unwrap();
    rwriter.flush().unwrap();
    drop(rwriter);
    remote_store
        .record_state_transition(ScanLifecycleState::Completed)
        .unwrap();
    remote_store.finalize().unwrap();
    drop(remote_store);

    ws.store()
        .save_scan_spec(
            remote_scan_ulid,
            &make_connector_scan_spec(&ws, "mock.s3.ro", "s3-ro-conn"),
        )
        .expect("save remote spec");

    let mut remote_dry_opts = MaskRequestOptions::new(MaskMode::DryRun);
    assert!(
        !remote_dry_opts.preview_remote,
        "default preview_remote must be false"
    );
    remote_dry_opts.preview_remote = false;

    let remote_dry = ws
        .mask_service()
        .dry_run_object(remote_scan_ulid, 1, &remote_dry_opts)
        .expect("dry_run_object remote");
    assert_eq!(
        remote_open_calls.load(Ordering::SeqCst),
        0,
        "preview_remote=false must NOT download remote object"
    );
    assert_eq!(remote_downloaded.load(Ordering::SeqCst), 0);
    assert!(!remote_dry.supports_write_back);
    assert!(!remote_dry.unsupported_format);
    assert_eq!(remote_dry.planned_replacements, 2);
    assert_eq!(remote_dry.preview_samples.len(), 2);
    assert_eq!(
        remote_dry.preview_samples[0].masked_preview,
        "42**************79"
    );
    let remote_json = serde_json::to_string(&remote_dry).expect("serialize remote_dry");
    assert!(!remote_json.contains(raw_card));
    assert!(!remote_json.contains(raw_inn));

    // F1: remote with preview_remote = false + mask_char_override must NOT corrupt PreserveFormat preview
    let mut remote_hash_opts = MaskRequestOptions::new(MaskMode::DryRun);
    remote_hash_opts.mask_char_override = Some('#');
    let remote_hash_dry = ws
        .mask_service()
        .dry_run_object(remote_scan_ulid, 1, &remote_hash_opts)
        .expect("remote dry_run_object with mask_char_override");
    assert_eq!(remote_open_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        remote_hash_dry.preview_samples[0].masked_preview,
        "42**************79"
    );

    // F6 + F10: exceeds_remote_stage_limit (metadata preflight with preview_remote = false)
    let mut remote_limit_opts = MaskRequestOptions::new(MaskMode::DryRun);
    remote_limit_opts.max_remote_stage_bytes = Some(10);
    let remote_limit_dry = ws
        .mask_service()
        .dry_run_object(remote_scan_ulid, 1, &remote_limit_opts)
        .expect("remote dry_run_object stage limit");
    assert_eq!(remote_open_calls.load(Ordering::SeqCst), 0);
    assert!(remote_limit_dry.exceeds_remote_stage_limit);
    assert!(
        remote_limit_dry
            .blockers
            .iter()
            .any(|b| matches!(b, MaskOutcome::IoError(_)))
    );

    // F6 + F10: exceeds_remote_stage_limit during live preview_remote = true download
    // (summary.total_bytes = 64 <= max_remote_stage_bytes = 100, but live object grew to > 100 bytes)
    {
        let mut objects = remote_backend.objects.lock().unwrap();
        let entry = objects.get_mut("k1").expect("k1 exists");
        entry.1 = vec![b'A'; 200];
    }
    let mut remote_live_limit_opts = MaskRequestOptions::new(MaskMode::DryRun);
    remote_live_limit_opts.preview_remote = true;
    remote_live_limit_opts.max_remote_stage_bytes = Some(100);
    let remote_live_limit_dry = ws
        .mask_service()
        .dry_run_object(remote_scan_ulid, 1, &remote_live_limit_opts)
        .expect("remote dry_run_object live stage limit");
    assert_eq!(
        remote_open_calls.load(Ordering::SeqCst),
        1,
        "preview_remote=true must invoke connector download when metadata fits stage limit"
    );
    assert!(remote_live_limit_dry.exceeds_remote_stage_limit);
    assert!(
        remote_live_limit_dry
            .blockers
            .iter()
            .any(|b| matches!(b, MaskOutcome::IoError(_)))
    );

    // F7: invalid remote backup_ext reported as AbortedInvalidOptions in dry_run
    let remote_bad_bak = ws
        .mask_service()
        .dry_run_object(
            remote_scan_ulid,
            1,
            &MaskRequestOptions::new(MaskMode::InPlace {
                backup_ext: Some(String::from("../bad")),
                fallback_out: Some(tmp.path().join("fb")),
            }),
        )
        .expect("remote dry_run_object bad backup_ext");
    assert!(
        remote_bad_bak
            .blockers
            .iter()
            .any(|b| matches!(b, MaskOutcome::AbortedInvalidOptions(_)))
    );

    // N2: remote dry_run with 0 matching items must stay symmetric with process_remote_object (no preflight blockers)
    let mut remote_no_match_opts = MaskRequestOptions::new(MaskMode::InPlace {
        backup_ext: Some(String::from("../bad")),
        fallback_out: None,
    });
    remote_no_match_opts.detector_keys = vec![String::from("nonexistent.detector")];
    let remote_no_match_dry = ws
        .mask_service()
        .dry_run_object(remote_scan_ulid, 1, &remote_no_match_opts)
        .expect("remote dry_run_object no match");
    assert_eq!(remote_no_match_dry.planned_replacements, 0);
    assert_eq!(remote_no_match_dry.blockers, Vec::<MaskOutcome>::new());

    // 6. Read-only Tabular DB connector -> supports_write_back == false, unsupported_format == true
    ws.connections()
        .save(&ConnectionConfig {
            schema_version: 1,
            id: String::from("pg-ro-conn"),
            name: None,
            plugin_id: String::from("mock.pg.ro"),
            description: None,
            config: BTreeMap::new(),
            secrets: BTreeMap::new(),
        })
        .expect("save pg-ro-conn");

    let db_scan_ulid = "01TEST00000000000000000005";
    let db_cfg = ScanStoreConfig {
        scan_ulid: Some(db_scan_ulid.to_owned()),
        started_at_ns: 1,
        key_id,
        plan_fingerprint: [0x55; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 0,
        detector_manifest: Vec::new(),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let db_store =
        ScanStore::create(ws.paths().data_dir(), db_cfg, Arc::clone(ws.governor())).unwrap();
    let mut dwriter = db_store.open_worker_writer(0).unwrap();
    let db_uri = String::from("postgres://db/public/users");
    let mut dsum = ObjectScanSummary::new(1, &db_uri, ObjectStatus::Affected);
    dsum.occurrence_count = 1;
    dsum.distinct_value_count = 1;
    dwriter
        .emit_batch(FindingBatch::new(
            vec![FindingRecord {
                object_id: 1,
                detector_id: DetectorId(1),
                severity: Severity::High,
                flags: FindingFlags::EMPTY,
                value_hmac: Hmac256([0x33; 32]),
                masked_preview: MaskedPreview::from("42**************79"),
                locator: Locator {
                    source_uri: db_uri.clone(),
                    segments: vec![LocatorSegment::DbCell {
                        table: String::from("public.users"),
                        pk_hash: [0u8; 16],
                        column: String::from("card"),
                    }],
                },
                confidence_bp: 9000,
                detector_key: String::from("global.payment.card"),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
                raw_value: None,
                sanitized_context: None,
            }],
            vec![dsum],
            Vec::new(),
        ))
        .unwrap();
    dwriter.flush().unwrap();
    drop(dwriter);
    db_store
        .record_state_transition(ScanLifecycleState::Completed)
        .unwrap();
    db_store.finalize().unwrap();
    drop(db_store);

    ws.store()
        .save_scan_spec(
            db_scan_ulid,
            &make_connector_scan_spec(&ws, "mock.pg.ro", "pg-ro-conn"),
        )
        .expect("save db spec");

    let db_dry = ws
        .mask_service()
        .dry_run_object(db_scan_ulid, 1, &MaskRequestOptions::new(MaskMode::DryRun))
        .expect("dry_run_object db");
    assert_eq!(db_open_calls.load(Ordering::SeqCst), 0);
    assert!(!db_dry.supports_write_back);
    assert!(db_dry.unsupported_format);
    assert!(db_dry.blockers.contains(&MaskOutcome::UnsupportedLocator));
}

#[test]
fn enriched_remediation_event_recorded_in_wal_and_object_row_count() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws"), 45);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    // Signed DOCX with 2 cards + 1 INN so we can test:
    // backup_ext + excluded_finding_indices + strip_digital_signatures = true
    let card1 = "4276-3800-1234-5679";
    let card2 = "5469-1111-2222-3333";
    let inn = "770708389312";
    let docx_path = data_dir.join("signed_enriched.docx");
    fs::write(
        &docx_path,
        build_signed_docx_bytes(&format!("c1={card1} c2={card2} inn={inn}")),
    )
    .unwrap();

    let scan_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = scan_outcome.scan_ulid.expect("scan_ulid");

    let scan_dir = ws.scan_dir(&scan_ulid).unwrap();
    let store_before = ScanStore::open_readonly(&scan_dir).unwrap();
    let findings = store_before.read_object_findings(1).unwrap();
    assert_eq!(findings.len(), 3);

    // Exclude index 1 (second finding)
    let mut opts = MaskRequestOptions::new(MaskMode::InPlace {
        backup_ext: Some(String::from(".bak")),
        fallback_out: None,
    });
    opts.strip_digital_signatures = true;
    opts.excluded_finding_indices = vec![1];
    opts.expected_value_hmacs.insert(1, findings[1].value_hmac);

    let res = ws
        .mask_service()
        .mask_object_in_scan(&scan_ulid, 1, &opts)
        .expect("in_place mask signed docx");
    assert!(res.remediation_recorded);
    match &res.disposition {
        MaskObjectDisposition::Processed(MaskOutcome::Masked {
            replaced_count,
            warnings,
            ..
        }) => {
            assert_eq!(*replaced_count, 2);
            assert!(warnings.contains(&MaskWarning::DigitalSignatureStripped));
            assert!(
                warnings
                    .iter()
                    .any(|w| matches!(w, MaskWarning::BackupContainsRawPii { .. }))
            );
        }
        other => panic!("expected Masked, got {other:?}"),
    }

    let store_after = ScanStore::open_readonly(&scan_dir).unwrap();
    let events = store_after.remediation_events();
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.object_id, 1);
    assert_eq!(ev.replaced_count, 2);
    assert_eq!(ev.mode.as_deref(), Some("in_place"));
    assert_eq!(ev.excluded_count, 1);
    assert_eq!(ev.value_hmac_count, 2);
    assert!(ev.backup_created);
    assert!(ev.signatures_stripped);
    let mut expected_keys: Vec<String> = findings
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != 1)
        .map(|(_, f)| f.detector_key.clone())
        .collect();
    expected_keys.sort();
    expected_keys.dedup();
    assert_eq!(ev.detector_keys, expected_keys);

    // Verify WAL record itself carries the enriched fields
    let wal_has_enriched = store_after.wal_records().unwrap().iter().any(|r| {
        matches!(
            r,
            WalRecord::RemediationEvent {
                object_id: 1,
                mode: Some(m),
                excluded_count: 1,
                value_hmac_count: 2,
                backup_created: true,
                signatures_stripped: true,
                ..
            } if m == "in_place"
        )
    });
    assert!(
        wal_has_enriched,
        "WAL must contain enriched RemediationEvent"
    );

    // Verify ObjectRow.remediation_count >= 1
    let page = store_after.query_objects(&ObjectPageRequest {
        limit: 10,
        ..Default::default()
    });
    assert_eq!(page.rows.len(), 1);
    assert!(page.rows[0].remediation_count >= 1);
}

#[test]
fn dry_run_stale_local_file_with_zero_matching_findings_has_no_blockers() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws"), 46);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");

    let stale_path = data_dir.join("stale_filtered.txt");
    fs::write(&stale_path, "inn=770708389312\n").expect("write stale_filtered.txt");

    let scan_outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan");
    let scan_ulid = scan_outcome.scan_ulid.expect("scan_ulid");

    // Modify file after scan so it is stale.
    fs::write(&stale_path, "inn=000000000000 modified\n").expect("modify stale_filtered.txt");

    // Filter to a detector that matches 0 findings in this object.
    let mut opts = MaskRequestOptions::new(MaskMode::DryRun);
    opts.detector_keys = vec![String::from("test.card")];

    let obj = ws
        .mask_service()
        .dry_run_object(&scan_ulid, 1, &opts)
        .expect("dry_run_object");
    assert!(obj.stale, "stale informational flag must remain true");
    assert_eq!(obj.planned_replacements, 0);
    assert!(
        obj.blockers.is_empty(),
        "stale local file with 0 matching findings must not emit blockers, got {:?}",
        obj.blockers
    );

    let summary = ws
        .mask_service()
        .dry_run_scan(&scan_ulid, &opts)
        .expect("dry_run_scan");
    assert_eq!(summary.blocked_objects, 0);
    assert_eq!(summary.stale_objects, 1);
}

#[test]
fn mask_service_rejects_control_mask_char_in_override_and_config() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = setup_workspace(&tmp.path().join("ws_ctrl_char"), 47);
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    let file_path = data_dir.join("sample.txt");
    fs::write(&file_path, "inn=770708389312\n").expect("write sample.txt");

    let scan_ulid = start_scan(
        &ws,
        ScanSource::fs_paths(vec![data_dir]),
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan")
    .scan_ulid
    .expect("scan_ulid");

    let svc = ws.mask_service();

    for bad_ch in ['\0', '\n', '\r', '\x1b'] {
        let mut override_opts = MaskRequestOptions::new(MaskMode::DryRun);
        override_opts.mask_char_override = Some(bad_ch);
        assert!(matches!(
            svc.dry_run_object(&scan_ulid, 1, &override_opts),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            svc.dry_run_scan(&scan_ulid, &override_opts),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            svc.mask_object_in_scan(&scan_ulid, 1, &override_opts),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            svc.mask_scan(&scan_ulid, &override_opts),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            svc.mask_file(
                &file_path,
                &[],
                ads_types::ObjectFlags::default(),
                None,
                &override_opts
            ),
            Err(AppError::InvalidInput(_))
        ));

        let mut cfg_opts = MaskRequestOptions::new(MaskMode::DryRun);
        cfg_opts.mask_config = Some(ads_mask::MaskConfig {
            mask_char: bad_ch,
            ..ads_mask::MaskConfig::default()
        });
        assert!(matches!(
            svc.dry_run_object(&scan_ulid, 1, &cfg_opts),
            Err(AppError::InvalidInput(_))
        ));
    }
}

#[test]
fn dry_run_remote_object_with_zero_matching_findings_has_no_blockers_and_does_not_open_connector() {
    struct CountingOpenFactory {
        inner: MockDryRunFactory,
        factory_open_calls: Arc<AtomicUsize>,
    }

    impl ConnectorFactory for CountingOpenFactory {
        fn open(
            &self,
            plugin_id: &str,
            connection_id: &str,
            runtime_config_json: &[u8],
        ) -> Result<Arc<PluginConnectorAdapter>, AppError> {
            self.factory_open_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .open(plugin_id, connection_id, runtime_config_json)
        }

        fn metadata(&self) -> Option<ConnectorManifestMetadata> {
            self.inner.metadata()
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let factory_open_calls = Arc::new(AtomicUsize::new(0));
    let remote_backend = Arc::new(MockDryRunConnector {
        caps: ConnectorCapabilities {
            cap_flags: ADS_CONNECTOR_CAP_BYTE_READ | ADS_CONNECTOR_CAP_RANDOM_ACCESS,
            max_concurrent_opens: 4,
            uri_schemes: vec![String::from("s3")],
        },
        objects: Mutex::new(BTreeMap::from([(
            String::from("k1"),
            (
                String::from("s3://bucket/doc.txt"),
                b"inn=770708389312\n".to_vec(),
            ),
        )])),
        tabular_rows: Mutex::new(BTreeMap::new()),
        open_object_calls: Arc::new(AtomicUsize::new(0)),
        downloaded_bytes: Arc::new(AtomicU64::new(0)),
    });

    let mut factories: BTreeMap<String, Arc<dyn ConnectorFactory>> = BTreeMap::new();
    factories.insert(
        String::from("ads-connector-s3"),
        Arc::new(CountingOpenFactory {
            inner: MockDryRunFactory {
                backend: Arc::clone(&remote_backend),
                category: ConnectorCategory::FileObject,
            },
            factory_open_calls: Arc::clone(&factory_open_calls),
        }),
    );

    let ws_root = tmp.path().join("ws_remote_empty");
    let ws = setup_workspace_with_factories(&ws_root, 48, factories);
    ws.connections()
        .create(&ads_config::ConnectionConfig {
            schema_version: ads_config::CONFIG_SCHEMA_VERSION,
            id: String::from("s3_empty_test"),
            name: None,
            description: None,
            plugin_id: String::from("ads-connector-s3"),
            config: BTreeMap::new(),
            secrets: BTreeMap::new(),
        })
        .expect("create connection");

    let scan_ulid = start_scan(
        &ws,
        ScanSource::Connector {
            connection_id: String::from("s3_empty_test"),
            scope_override: None,
        },
        StartScanOptions::default(),
    )
    .expect("start scan")
    .wait()
    .expect("wait scan")
    .scan_ulid
    .expect("scan_ulid");
    assert_eq!(
        factory_open_calls.load(Ordering::SeqCst),
        1,
        "scan itself opens connector once"
    );

    // Filter to a detector with 0 matching findings -> dry_run_remote_object must NOT open connector
    // and must NOT emit blockers.
    let mut opts = MaskRequestOptions::new(MaskMode::DryRun);
    opts.detector_keys = vec![String::from("test.card")];

    let obj = ws
        .mask_service()
        .dry_run_object(&scan_ulid, 1, &opts)
        .expect("dry_run_object");
    assert_eq!(obj.planned_replacements, 0);
    assert!(
        obj.blockers.is_empty(),
        "remote connector object with 0 matching findings must not emit blockers, got {:?}",
        obj.blockers
    );
    assert_eq!(
        factory_open_calls.load(Ordering::SeqCst),
        1,
        "dry_run_object with items.is_empty() must not open the connector"
    );
}

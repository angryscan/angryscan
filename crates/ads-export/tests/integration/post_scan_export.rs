use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_config::Localizer;
use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
use ads_export::stage_b::{
    ExportDistinctValueDto as StageBExportDistinctValueDto,
    ExportFindingDto as StageBExportFindingDto, ManifestMetaTable, build_export_distinct_dto,
    build_export_finding_dto, completed_distinct_count, for_each_affected_finding,
    for_each_affected_object,
};
use ads_export::{
    ExportDistinctValueDto, ExportError, ExportFindingDto, ExportFormat, ExportFormatSelector,
    ExportGroupBy, ExporterRegistry, PostScanExportOptions, PostScanExporter, RevealExportStatus,
    RevealOnExportContext, XLSX_MAX_ROWS_PER_SHEET, export_scan_to_path, export_scan_to_writer,
};
use ads_extract::ExtractorRegistry;
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::ZipArchive;
use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{DetectionPlanCatalog, FlatFileLocatorResolver, KeyStore, LedgerMasterKey};
use ads_sink::{
    DiscoveryStats, ErrorKind, FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus,
    ResultSink, ScanLifecycleState, TelemetryTracker,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, DistinctStreamError, ScanStore,
    ScanStoreConfig,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment, MaskedPreview,
    Normalizer, PluginFaultSummary, ReadPlan, Severity, compute_key_id, compute_value_hmac,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

const RAW_CARD: &str = "4276-3800-1234-5679";
const TEST_MASTER_KEY: [u8; 32] = [0x5Au8; 32];

fn test_governor() -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 8 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 2 * 1024 * 1024,
            chunk_slab_arena: 2 * 1024 * 1024,
            container_state: 1024 * 1024,
            findings_stream: 1024 * 1024,
        },
        container_admission_slots: 2,
        cpu_threads: 2,
        io_threads: 1,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn load_test_pack() -> Pack {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();

    let scoring = ScoringConfig {
        prior: -2.0,
        report_threshold: 0.5,
        pattern_llr: 4.5,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 0,
        right_ctx: 0,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    };
    let boundary = BoundaryRule::symmetric(BoundarySpec::Digit);
    let normalizer = Normalizer::DigitsOnly;
    let validators: Vec<ValidatorSpec> = Vec::new();
    let recognizer = RecognizerSpec::Regex;
    let mask_val = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::PreserveFormat,
        keep_first: 4,
        keep_last: 4,
        mask_char: '*',
    })
    .unwrap();

    let card_det = cbor!({
        "key" => "payment.card",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "financial",
        "jurisdiction" => "global",
        "pattern" => r"(?:\d[ -]?){16}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&validators).unwrap(),
        "recognizer" => ciborium::Value::serialized(&recognizer).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => mask_val
    })
    .unwrap();

    let mut locales = BTreeMap::new();
    locales.insert(
        "en",
        "detector-payment-card-name = Payment Card\ndetector-payment-card-description = Detects 16-digit payment card numbers.\n",
    );
    locales.insert(
        "ru",
        "detector-payment-card-name = Банковская карта\ndetector-payment-card-description = Выявляет 16-значные номера банковских карт.\n",
    );

    let payload = cbor!({
        "pack_id" => "ads.test.export",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [card_det],
        "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
        "locales" => locales
    })
    .unwrap();

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut sign_input = Vec::with_capacity(header.len() + compressed.len());
    sign_input.extend_from_slice(&header);
    sign_input.extend_from_slice(&compressed);
    let sig = sk.sign(&sign_input);

    let mut pack_bytes = Vec::with_capacity(sign_input.len() + 64);
    pack_bytes.extend_from_slice(&header);
    pack_bytes.extend_from_slice(&sig.to_bytes());
    pack_bytes.extend_from_slice(&compressed);

    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap()
}

fn build_test_plan() -> (Arc<DetectionPlan>, &'static [Pack]) {
    static CACHED: std::sync::OnceLock<(Arc<DetectionPlan>, Vec<Pack>)> =
        std::sync::OnceLock::new();
    let (plan, packs) = CACHED.get_or_init(|| {
        let plan_pack = Arc::new(load_test_pack());
        let extra_pack = load_test_pack();
        let opts = PlanOptions {
            user_signatures: vec![UserSignature {
                key: String::from("custom.token"),
                literal: String::from("SECRET_TOKEN_XYZ"),
                severity: Severity::Critical,
                boundary_mode: UserSigBoundary::WholeWord,
                case_insensitive: false,
                mask_default: MaskConfig::default(),
            }],
            ..PlanOptions::default()
        };
        let plan = DetectionPlan::from_sources_with_options(
            [(ads_pack::PackSourceKind::Builtin, plan_pack)],
            &BTreeSet::new(),
            &opts,
        )
        .unwrap();
        (Arc::new(plan), vec![extra_pack])
    });
    (Arc::clone(plan), packs.as_slice())
}

fn detector_manifest() -> Vec<DetectorManifestEntry> {
    vec![DetectorManifestEntry {
        detector_id: DetectorId(0),
        key: String::from("payment.card"),
        category: String::from("financial"),
        severity: Severity::High,
        jurisdiction: Some(String::from("global")),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
    }]
}

fn hmac_hex(hmac: &Hmac256) -> String {
    let mut s = String::with_capacity(64);
    for b in hmac.0 {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn card_hmac() -> Hmac256 {
    let key_id = compute_key_id(&TEST_MASTER_KEY);
    compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "payment.card",
        1,
        b"4276380012345679",
    )
}

fn make_store_config(include_raw_values: bool) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&TEST_MASTER_KEY),
        plan_fingerprint: [0xCD; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest: detector_manifest(),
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

fn make_card_finding(
    object_id: u64,
    uri: &str,
    segments: Vec<LocatorSegment>,
    raw_value: Option<&str>,
) -> FindingRecord {
    FindingRecord {
        object_id,
        detector_id: DetectorId(0),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: card_hmac(),
        masked_preview: MaskedPreview::new("4276-****-****-5679"),
        locator: Locator::new(uri, segments),
        confidence_bp: 9900,
        detector_key: String::from("payment.card"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: raw_value.map(String::from),
        sanitized_context: Some(String::from("card=4276-****-****-5679")),
    }
}

fn read_zip_entries(xlsx_bytes: Vec<u8>) -> BTreeMap<String, String> {
    let src: Arc<dyn RandomAccessSource> = Arc::new(xlsx_bytes);
    let archive = ZipArchive::open(src).unwrap();
    let mut map = BTreeMap::new();
    for meta in archive.entries() {
        let mut reader = archive.open_entry_reader(meta).unwrap();
        let mut content = Vec::new();
        reader.read_to_end(&mut content).unwrap();
        if let Ok(text) = String::from_utf8(content) {
            map.insert(meta.name.clone(), text);
        }
    }
    map
}

#[test]
fn post_scan_jsonl_occurrence_and_group_by_value_exclude_hmac_and_raw() {
    let tmp = TempDir::new().unwrap();
    let store_dir = tmp.path().join("scans");
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let store = ScanStore::create(&store_dir, make_store_config(false), Arc::clone(&gov)).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let f1 = make_card_finding(
        1,
        "file:///tmp/a.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        Some(RAW_CARD),
    );
    let f2 = make_card_finding(
        1,
        "file:///tmp/a.txt",
        vec![LocatorSegment::FileByteRange { start: 25, end: 44 }],
        Some(RAW_CARD),
    );
    let f3 = make_card_finding(
        2,
        "file:///tmp/b.txt",
        vec![LocatorSegment::FileByteRange { start: 5, end: 24 }],
        Some(RAW_CARD),
    );

    let mut s1 = ObjectScanSummary::new(1, "file:///tmp/a.txt", ObjectStatus::Affected);
    s1.occurrence_count = 2;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);
    s1.format = Some(String::from("text"));

    let mut s2 = ObjectScanSummary::new(2, "file:///tmp/b.txt", ObjectStatus::Affected);
    s2.occurrence_count = 1;
    s2.distinct_value_count = 1;
    s2.max_severity = Some(Severity::High);
    s2.format = Some(String::from("text"));

    w.emit_batch(FindingBatch::new(vec![f1, f2, f3], vec![s1, s2], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let hmac_str = hmac_hex(&card_hmac());

    // Occurrence mode
    let mut occ_buf = Vec::new();
    let occ_opts = PostScanExportOptions {
        format: ExportFormat::Jsonl,
        group_by: ExportGroupBy::Occurrence,
        localizer: Localizer::new("ru"),
        packs,
        ..PostScanExportOptions::default()
    };
    export_scan_to_writer(&ro, &mut occ_buf, &occ_opts).unwrap();
    let occ_text = String::from_utf8(occ_buf).unwrap();
    assert!(!occ_text.contains("value_hmac"));
    assert!(!occ_text.contains(&hmac_str));
    assert!(!occ_text.contains(RAW_CARD));
    assert_eq!(occ_text.lines().count(), 3);
    for line in occ_text.lines() {
        let dto: ExportFindingDto = serde_json::from_str(line).unwrap();
        assert_eq!(dto.detector_name, "Банковская карта");
        assert_eq!(dto.raw_value, None);
    }

    // Group-by value mode
    let mut val_buf = Vec::new();
    let val_opts = PostScanExportOptions {
        format: ExportFormat::Jsonl,
        group_by: ExportGroupBy::Value,
        localizer: Localizer::new("en"),
        packs,
        ..PostScanExportOptions::default()
    };
    export_scan_to_writer(&ro, &mut val_buf, &val_opts).unwrap();
    let val_text = String::from_utf8(val_buf).unwrap();
    assert!(!val_text.contains("value_hmac"));
    assert!(!val_text.contains(&hmac_str));
    assert!(!val_text.contains(RAW_CARD));
    assert_eq!(val_text.lines().count(), 1);
    let distinct: ExportDistinctValueDto =
        serde_json::from_str(val_text.lines().next().unwrap()).unwrap();
    assert_eq!(distinct.detector_name, "Payment Card");
    assert_eq!(distinct.total_count, 3);
    assert_eq!(distinct.affected_object_count, 2);
    assert_eq!(distinct.raw_value, None);
}

#[test]
fn post_scan_csv_localized_bom_formula_escape_and_group_by_value() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let store = ScanStore::create(tmp.path(), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let formula_uri = "=CMD|' /C calc'!A0";
    let f1 = make_card_finding(
        1,
        formula_uri,
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        Some(RAW_CARD),
    );
    let mut s1 = ObjectScanSummary::new(1, formula_uri, ObjectStatus::Affected);
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f1], vec![s1], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let hmac_str = hmac_hex(&card_hmac());

    let mut csv_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut csv_buf,
        &PostScanExportOptions {
            format: ExportFormat::Csv,
            group_by: ExportGroupBy::Occurrence,
            localizer: Localizer::new("ru"),
            packs,
            excel_bom: true,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    assert!(csv_buf.starts_with(&[0xEF, 0xBB, 0xBF]));
    let text = std::str::from_utf8(&csv_buf[3..]).unwrap();
    assert!(!text.contains("value_hmac"));
    assert!(!text.contains(&hmac_str));
    assert!(!text.contains(RAW_CARD));
    let mut lines = text.lines();
    let header = lines.next().unwrap();
    let row = lines.next().unwrap();
    assert!(header.contains("Детектор"));
    assert!(row.contains("'=CMD|' /C calc'!A0"));
    assert!(row.contains("Банковская карта"));

    // Distinct CSV
    let mut val_csv = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut val_csv,
        &PostScanExportOptions {
            format: ExportFormat::Csv,
            group_by: ExportGroupBy::Value,
            localizer: Localizer::new("en"),
            packs,
            excel_bom: false,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let val_text = String::from_utf8(val_csv).unwrap();
    assert!(!val_text.contains(RAW_CARD));
    assert!(!val_text.contains(&hmac_str));
    assert_eq!(val_text.lines().count(), 2);
}

fn path_to_file_uri(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let slash = raw.replace('\\', "/");
    if let Some(unc) = slash.strip_prefix("//") {
        format!("file://{unc}")
    } else if slash.starts_with('/') {
        format!("file://{slash}")
    } else {
        format!("file:///{slash}")
    }
}

fn setup_sarif_test_store(tmp: &TempDir) -> (std::path::PathBuf, u64, u64) {
    let gov = test_governor();
    let file_path = tmp.path().join("multi #1.txt");
    let content = format!("first line\nsecond line: {RAW_CARD}\nthird\n    {RAW_CARD}\n");
    fs::write(&file_path, &content).unwrap();

    let first_offset = content.find(RAW_CARD).unwrap() as u64;
    let second_offset = content.rfind(RAW_CARD).unwrap() as u64;
    let file_uri = path_to_file_uri(&file_path);

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let f1 = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: first_offset,
            end: first_offset + 19,
        }],
        None,
    );
    let f2 = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: second_offset,
            end: second_offset + 19,
        }],
        None,
    );
    let f_missing = make_card_finding(
        2,
        "file:///nonexistent_removed_file_12345.txt",
        vec![LocatorSegment::FileByteRange { start: 10, end: 29 }],
        None,
    );
    let f_logical = make_card_finding(
        3,
        "file:///tmp/report.xlsx",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 4,
                col: 2,
            },
        ],
        None,
    );

    let mut s1 = ObjectScanSummary::new(1, &file_uri, ObjectStatus::Affected);
    s1.occurrence_count = 2;
    s1.max_severity = Some(Severity::High);
    let mut s2 = ObjectScanSummary::new(
        2,
        "file:///nonexistent_removed_file_12345.txt",
        ObjectStatus::Affected,
    );
    s2.occurrence_count = 1;
    let mut s3 = ObjectScanSummary::new(3, "file:///tmp/report.xlsx", ObjectStatus::Affected);
    s3.occurrence_count = 1;

    w.emit_batch(FindingBatch::new(
        vec![f1, f2, f_missing, f_logical],
        vec![s1, s2, s3],
        vec![],
    ))
    .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    (scan_dir, first_offset, second_offset)
}

#[test]
fn post_scan_sarif_computes_lazy_line_col_and_logical_locations() {
    let tmp = TempDir::new().unwrap();
    let (_, packs) = build_test_plan();
    let (scan_dir, first_offset, _second_offset) = setup_sarif_test_store(&tmp);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let mut buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut buf,
        &PostScanExportOptions {
            format: ExportFormat::Sarif,
            localizer: Localizer::new("en"),
            packs,
            tool_version: String::from("0.1.0"),
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let raw = String::from_utf8(buf).unwrap();
    assert!(!raw.contains("value_hmac"));
    assert!(!raw.contains(RAW_CARD));

    let sarif: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert_eq!(rules[0]["shortDescription"]["text"], "Payment Card");

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);

    let r0_region = &results[0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r0_region["byteOffset"], first_offset);
    assert_eq!(r0_region["byteLength"], 19);
    assert_eq!(r0_region["startLine"], 2);
    assert_eq!(r0_region["startColumn"], 14);

    let r1_region = &results[1]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r1_region["startLine"], 4);
    assert_eq!(r1_region["startColumn"], 5);

    let r2_region = &results[2]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r2_region["byteOffset"], 10);
    assert_eq!(r2_region["byteLength"], 19);
    assert!(r2_region.get("startLine").is_none());

    let r3_logical = results[3]["locations"][0]["logicalLocations"]
        .as_array()
        .unwrap();
    assert_eq!(r3_logical.len(), 2);
    assert_eq!(r3_logical[0]["kind"], "archive-entry");
    assert_eq!(r3_logical[1]["kind"], "spreadsheet-cell");
}

#[test]
fn post_scan_html_is_100_percent_offline_with_kpi_svg_and_escaping() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let store = ScanStore::create(tmp.path(), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    store
        .record_discovery_checkpoint(DiscoveryStats {
            discovered_total: ads_sink::CountBytes::new(5, 500),
            selected_for_scan: ads_sink::CountBytes::new(4, 400),
            skipped_pre_scan: ads_sink::CountBytes::new(1, 100),
            completed_scanned: ads_sink::CountBytes::new(3, 300),
            skipped_during_scan: ads_sink::CountBytes::ZERO,
            errored_during_scan: ads_sink::CountBytes::new(1, 100),
            discovery_finished: true,
        })
        .unwrap();

    let mut w = store.open_worker_writer(0).unwrap();
    let xss_uri = "file:///tmp/<script>alert(1)</script>.txt";
    let f1 = make_card_finding(
        1,
        xss_uri,
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        Some(RAW_CARD),
    );
    let mut s1 = ObjectScanSummary::new(1, xss_uri, ObjectStatus::Affected);
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);

    let s_clean = ObjectScanSummary::new(2, "file:///tmp/clean.txt", ObjectStatus::Clean);
    let mut s_err = ObjectScanSummary::new(3, "file:///tmp/err.txt", ObjectStatus::Errored);
    s_err.error_kind = Some(ErrorKind::Io);

    let fault = PluginFaultSummary {
        plugin_id: String::from("ocr.plugin"),
        fault_count: 1,
        disabled_faulted: false,
        last_error: Some(String::from("timeout")),
    };

    w.emit_batch(FindingBatch::new(
        vec![f1],
        vec![s1, s_clean, s_err],
        vec![fault],
    ))
    .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let hmac_str = hmac_hex(&card_hmac());
    let mut html_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut html_buf,
        &PostScanExportOptions {
            format: ExportFormat::Html,
            localizer: Localizer::new("ru"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let html = String::from_utf8(html_buf).unwrap();
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link href="));
    assert!(!html.contains("value_hmac"));
    assert!(!html.contains(&hmac_str));
    assert!(!html.contains(RAW_CARD));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("<svg"));
    assert!(html.contains("Отчёт Angry Data Scanner"));
    assert!(html.contains("Банковская карта"));
    assert!(html.contains("ocr.plugin"));
}

#[test]
fn post_scan_xlsx_has_four_localized_sheets_and_handles_overflow() {
    assert_eq!(XLSX_MAX_ROWS_PER_SHEET, 1_048_576);
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let mut findings = Vec::new();
    for i in 0..7u64 {
        findings.push(make_card_finding(
            1,
            "file:///tmp/cards.txt",
            vec![LocatorSegment::FileByteRange {
                start: i * 30,
                end: i * 30 + 19,
            }],
            Some(RAW_CARD),
        ));
    }
    let mut s1 = ObjectScanSummary::new(1, "file:///tmp/cards.txt", ObjectStatus::Affected);
    s1.occurrence_count = 7;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);
    s1.format = Some(String::from("text"));
    s1.encoding = Some(String::from("utf-8"));

    w.emit_batch(FindingBatch::new(findings, vec![s1], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let out_path = tmp.path().join("report.xlsx");
    export_scan_to_path(
        &ro,
        &out_path,
        &PostScanExportOptions {
            format: ExportFormat::Xlsx,
            localizer: Localizer::new("ru"),
            packs,
            xlsx_max_rows_per_sheet: 4, // 1 header + 3 data rows per Findings sheet => 3 sheets for 7 findings
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let xlsx_bytes = fs::read(&out_path).unwrap();
    let entries = read_zip_entries(xlsx_bytes);
    let workbook_xml = entries.get("xl/workbook.xml").unwrap();
    assert!(workbook_xml.contains(r#"name="Сводка""#));
    assert!(workbook_xml.contains(r#"name="Затронутые объекты""#));
    assert!(workbook_xml.contains(r#"name="Уникальные значения""#));
    assert!(workbook_xml.contains(r#"name="Находки""#));
    assert!(workbook_xml.contains(r#"name="Находки (2)""#));
    assert!(workbook_xml.contains(r#"name="Находки (3)""#));

    let hmac_str = hmac_hex(&card_hmac());
    for (name, xml) in &entries {
        assert!(!xml.contains("value_hmac"), "leak in {name}");
        assert!(!xml.contains(&hmac_str), "hmac leak in {name}");
        assert!(!xml.contains(RAW_CARD), "raw value leak in {name}");
    }

    let sheet_findings_3 = entries.get("xl/worksheets/sheet6.xml").unwrap();
    assert!(sheet_findings_3.contains("Банковская карта"));
    assert!(sheet_findings_3.contains("4276-****-****-5679"));
}

#[test]
fn post_scan_paused_scan_behavior_for_jsonl_csv_and_xlsx() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let store = ScanStore::create(tmp.path(), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let f1 = make_card_finding(
        1,
        "file:///tmp/paused.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        None,
    );
    let mut s1 = ObjectScanSummary::new(1, "file:///tmp/paused.txt", ObjectStatus::Affected);
    s1.occurrence_count = 1;
    s1.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f1], vec![s1], vec![]))
        .unwrap();
    w.flush().unwrap();
    store
        .record_state_transition_at(ScanLifecycleState::Paused { epoch: 0 }, 1_750_000_001_000)
        .unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let localizer = Localizer::new("ru");

    for format in [ExportFormat::Jsonl, ExportFormat::Csv] {
        let mut buf = Vec::new();
        let err = export_scan_to_writer(
            &ro,
            &mut buf,
            &PostScanExportOptions {
                format,
                group_by: ExportGroupBy::Value,
                localizer: localizer.clone(),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .expect_err("paused scan group-by value must fail");
        assert!(matches!(
            err,
            ExportError::PausedDistinctUnavailable(DistinctStreamError::NotFinalized)
        ));
        assert_eq!(
            err.localized_hint(&localizer).as_deref(),
            Some(localizer.t("cli-hint-resume-scan").as_str())
        );
    }

    // XLSX must succeed on paused scan and put paused note on Distinct Values sheet
    let mut xlsx_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut xlsx_buf,
        &PostScanExportOptions {
            format: ExportFormat::Xlsx,
            localizer: localizer.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let entries = read_zip_entries(xlsx_buf);
    let distinct_sheet = entries.get("xl/worksheets/sheet3.xml").unwrap();
    assert!(distinct_sheet.contains(&localizer.t("report-distinct-paused-note")));
    let findings_sheet = entries.get("xl/worksheets/sheet4.xml").unwrap();
    assert!(findings_sheet.contains("4276-****-****-5679"));
}

fn run_reveal_test_scan(
    tmp: &TempDir,
) -> (std::path::PathBuf, Arc<DetectionPlan>, &'static [Pack]) {
    let gov = test_governor();
    let (plan, packs) = build_test_plan();

    let intact_path = tmp.path().join("intact.txt");
    let modified_path = tmp.path().join("modified.txt");
    let deleted_path = tmp.path().join("deleted.txt");
    let text_body = format!("card={RAW_CARD}\n");
    fs::write(&intact_path, &text_body).unwrap();
    fs::write(&modified_path, &text_body).unwrap();
    fs::write(&deleted_path, &text_body).unwrap();

    let store = ScanStore::create(
        tmp.path().join("scans"),
        make_store_config(false),
        Arc::clone(&gov),
    )
    .unwrap();
    let scan_dir = store.scan_dir().to_path_buf();

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![
        intact_path,
        modified_path.clone(),
        deleted_path.clone(),
    ]))
    .unwrap();
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let telemetry = Arc::new(TelemetryTracker::new());
    let cancel = Arc::new(AtomicBool::new(false));
    let pipeline = ScanPipeline::new(PipelineConfig {
        include_raw_values: IncludeRawValues::Disabled,
        master_key: TEST_MASTER_KEY,
        cpu_threads: 1,
        io_threads: 1,
        ..PipelineConfig::default()
    });
    let store_arc = Arc::new(store);
    let sink: Arc<dyn ResultSink> = Arc::clone(&store_arc) as Arc<dyn ResultSink>;
    pipeline
        .run(
            &source,
            Arc::clone(&plan),
            registry,
            gov,
            sink,
            telemetry,
            cancel,
        )
        .unwrap();
    store_arc.finalize().unwrap();

    fs::write(&modified_path, "card=4276-3800-9999-5679\n").unwrap();
    fs::remove_file(&deleted_path).unwrap();
    (scan_dir, plan, packs)
}

#[test]
fn post_scan_include_raw_values_errors_without_key_or_reveal_context() {
    let tmp = TempDir::new().unwrap();
    let (scan_dir, plan, packs) = run_reveal_test_scan(&tmp);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let localizer = Localizer::new("en");

    let err = export_scan_to_writer(
        &ro,
        Vec::new(),
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            include_raw_values: true,
            reveal_on_export: None,
            localizer: localizer.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .expect_err("raw values not persisted must error without reveal_on_export");
    assert!(matches!(err, ExportError::RawValuesNotPersisted(_)));

    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let empty_keys = KeyStore::default();
    let resolver = FlatFileLocatorResolver;
    let err = export_scan_to_writer(
        &ro,
        Vec::new(),
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &empty_keys,
                resolver: &resolver,
                custom_validator: None,
                source_provider: None,
            }),
            localizer,
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .expect_err("missing key must fail with KeyUnavailable");
    assert!(matches!(err, ExportError::KeyUnavailable(_)));
}

#[test]
fn post_scan_reveal_on_export_resolves_intact_and_marks_changed_or_missing() {
    let tmp = TempDir::new().unwrap();
    let (scan_dir, plan, packs) = run_reveal_test_scan(&tmp);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let localizer = Localizer::new("en");
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let resolver = FlatFileLocatorResolver;
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let ctx = RevealOnExportContext {
        catalog: &catalog,
        keys: &valid_key,
        resolver: &resolver,
        custom_validator: None,
        source_provider: None,
    };

    let mut out_jsonl = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out_jsonl,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: localizer.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let text = String::from_utf8(out_jsonl).unwrap();
    let dtos: Vec<ExportFindingDto> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(dtos.len(), 3);

    let intact_dto = dtos
        .iter()
        .find(|d| d.source_uri.ends_with("intact.txt"))
        .unwrap();
    assert_eq!(intact_dto.raw_value.as_deref(), Some(RAW_CARD));
    assert_eq!(intact_dto.reveal_status, Some(RevealExportStatus::Revealed));

    let mod_dto = dtos
        .iter()
        .find(|d| d.source_uri.ends_with("modified.txt"))
        .unwrap();
    assert_eq!(mod_dto.raw_value, None);
    assert_eq!(
        mod_dto.reveal_status,
        Some(RevealExportStatus::ValueChanged)
    );
    assert_eq!(mod_dto.masked_preview, "4276-****-****-5679");

    let del_dto = dtos
        .iter()
        .find(|d| d.source_uri.ends_with("deleted.txt"))
        .unwrap();
    assert_eq!(del_dto.raw_value, None);
    assert_eq!(
        del_dto.reveal_status,
        Some(RevealExportStatus::SourceMissing)
    );
    assert_eq!(del_dto.masked_preview, "4276-****-****-5679");
}

#[test]
fn post_scan_reveal_on_export_supports_distinct_jsonl_and_csv_columns() {
    let tmp = TempDir::new().unwrap();
    let (scan_dir, plan, packs) = run_reveal_test_scan(&tmp);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let localizer = Localizer::new("en");
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let resolver = FlatFileLocatorResolver;
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let ctx = RevealOnExportContext {
        catalog: &catalog,
        keys: &valid_key,
        resolver: &resolver,
        custom_validator: None,
        source_provider: None,
    };

    let mut distinct_jsonl = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut distinct_jsonl,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Value,
            include_raw_values: true,
            reveal_on_export: Some(ctx.clone()),
            localizer: localizer.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let distinct_dto: ExportDistinctValueDto =
        serde_json::from_str(std::str::from_utf8(&distinct_jsonl).unwrap().trim()).unwrap();
    assert_eq!(distinct_dto.raw_value.as_deref(), Some(RAW_CARD));
    assert_eq!(
        distinct_dto.reveal_status,
        Some(RevealExportStatus::Revealed)
    );

    let mut csv_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut csv_buf,
        &PostScanExportOptions {
            format: ExportFormat::Csv,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer,
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let csv_text = String::from_utf8(csv_buf).unwrap();
    let header = csv_text.lines().next().unwrap();
    assert!(header.contains("Value"));
    assert!(header.contains("Reveal Status"));
    assert!(csv_text.contains(RAW_CARD));
    assert!(csv_text.contains("source_missing"));
    assert!(csv_text.contains("value_changed"));
}

#[test]
fn default_include_raw_values_false_never_emits_persisted_raw_in_any_format() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    // Even when store was created with include_raw_values: true and FindingRecord carries raw_value!
    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(true), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f = make_card_finding(
        1,
        "file:///tmp/secret.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        Some(RAW_CARD),
    );
    let mut s = ObjectScanSummary::new(1, "file:///tmp/secret.txt", ObjectStatus::Affected);
    s.occurrence_count = 1;
    s.distinct_value_count = 1;
    s.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let hmac_str = hmac_hex(&card_hmac());
    for format in [
        ExportFormat::Jsonl,
        ExportFormat::Csv,
        ExportFormat::Sarif,
        ExportFormat::Html,
        ExportFormat::Xlsx,
    ] {
        let mut out = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut out,
            &PostScanExportOptions {
                format,
                localizer: Localizer::new("en"),
                packs,
                include_raw_values: false,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        if format == ExportFormat::Xlsx {
            for (name, xml) in read_zip_entries(out) {
                assert!(!xml.contains(RAW_CARD), "raw value leaked in {name}");
                assert!(!xml.contains(&hmac_str), "hmac leaked in {name}");
            }
        } else {
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains(RAW_CARD), "raw value leaked in {format}");
            assert!(!text.contains(&hmac_str), "hmac leaked in {format}");
        }
    }
}

#[test]
fn f4_reveal_on_export_uses_manifest_detector_key_when_finding_key_is_empty() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_test_plan();

    let file_path = tmp.path().join("empty_key.txt");
    let text_body = format!("card={RAW_CARD}\n");
    fs::write(&file_path, &text_body).unwrap();
    let start = text_body.find(RAW_CARD).unwrap() as u64;
    let file_uri = path_to_file_uri(&file_path);

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let mut f = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start,
            end: start + 19,
        }],
        None,
    );
    f.detector_key.clear();
    let mut s = ObjectScanSummary::new(1, &file_uri, ObjectStatus::Affected);
    s.occurrence_count = 1;
    s.distinct_value_count = 1;
    s.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let resolver = FlatFileLocatorResolver;

    let mut out = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &valid_key,
                resolver: &resolver,
                custom_validator: None,
                source_provider: None,
            }),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let dto: ExportFindingDto =
        serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    assert_eq!(dto.detector_key, "payment.card");
    assert_eq!(dto.raw_value.as_deref(), Some(RAW_CARD));
    assert_eq!(dto.reveal_status, Some(RevealExportStatus::Revealed));
}

#[test]
fn f5_paused_scan_ignores_stale_distinct_index_in_html_and_xlsx_summary() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    // First create and finalize a scan so `distinct/index.bin` exists on disk,
    // then transition it back to `Paused` (simulating a resumed-then-paused scan with stale distinct/index.bin).
    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f = make_card_finding(
        1,
        "file:///tmp/paused_stale.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        None,
    );
    let mut s = ObjectScanSummary::new(1, "file:///tmp/paused_stale.txt", ObjectStatus::Affected);
    s.occurrence_count = 1;
    s.distinct_value_count = 1;
    s.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    store
        .record_state_transition_at(ScanLifecycleState::Paused { epoch: 1 }, 1_750_000_002_000)
        .unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let localizer = Localizer::new("en");

    let mut html_out = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut html_out,
        &PostScanExportOptions {
            format: ExportFormat::Html,
            localizer: localizer.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let html = String::from_utf8(html_out).unwrap();
    assert!(html.contains(&localizer.t("report-distinct-paused-note")));
    assert!(html.contains("Distinct Values</div><div class=\"v\">-</div>"));

    let mut xlsx_out = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut xlsx_out,
        &PostScanExportOptions {
            format: ExportFormat::Xlsx,
            localizer: localizer.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let entries = read_zip_entries(xlsx_out);
    let summary_sheet = entries.get("xl/worksheets/sheet1.xml").unwrap();
    assert!(summary_sheet.contains(&localizer.t("report-distinct-paused-note")));
}

#[test]
fn f6_reveal_distinct_tries_subsequent_occurrences_in_same_object() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_test_plan();

    let file_path = tmp.path().join("two_occurrences.txt");
    let original = format!("first={RAW_CARD}\nsecond={RAW_CARD}\n");
    fs::write(&file_path, &original).unwrap();
    let first_start = original.find(RAW_CARD).unwrap() as u64;
    let second_start = original.rfind(RAW_CARD).unwrap() as u64;
    let file_uri = path_to_file_uri(&file_path);

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f1 = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: first_start,
            end: first_start + 19,
        }],
        None,
    );
    let f2 = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: second_start,
            end: second_start + 19,
        }],
        None,
    );
    let mut s = ObjectScanSummary::new(1, &file_uri, ObjectStatus::Affected);
    s.occurrence_count = 2;
    s.distinct_value_count = 1;
    s.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f1, f2], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    // Mutate only the first occurrence; second occurrence remains intact with identical byte offsets
    let mutated = format!("first=4276-3800-9999-5679\nsecond={RAW_CARD}\n");
    fs::write(&file_path, &mutated).unwrap();

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let resolver = FlatFileLocatorResolver;

    let mut out = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Value,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &valid_key,
                resolver: &resolver,
                custom_validator: None,
                source_provider: None,
            }),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let dto: ExportDistinctValueDto =
        serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    assert_eq!(dto.raw_value.as_deref(), Some(RAW_CARD));
    assert_eq!(dto.reveal_status, Some(RevealExportStatus::Revealed));
}

#[test]
fn f1_sarif_utf8_columns_and_oob_omission_in_single_pass() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let file_path = tmp.path().join("utf8_multi.txt");
    let content = format!("строка 1\nкарта: {RAW_CARD} и {RAW_CARD}\nхвост\n");
    fs::write(&file_path, &content).unwrap();
    let first_start = content.find(RAW_CARD).unwrap() as u64;
    let second_start = content.rfind(RAW_CARD).unwrap() as u64;
    let file_uri = path_to_file_uri(&file_path);

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f1 = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: first_start,
            end: first_start + 19,
        }],
        None,
    );
    let f2 = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: second_start,
            end: second_start + 19,
        }],
        None,
    );
    let f_oob = make_card_finding(
        1,
        &file_uri,
        vec![LocatorSegment::FileByteRange {
            start: 999_999,
            end: 1_000_018,
        }],
        None,
    );
    let mut s = ObjectScanSummary::new(1, &file_uri, ObjectStatus::Affected);
    s.occurrence_count = 3;
    s.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f1, f2, f_oob], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let mut buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut buf,
        &PostScanExportOptions {
            format: ExportFormat::Sarif,
            localizer: Localizer::new("ru"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let sarif: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);

    // Line 2: "карта: " is 7 Unicode scalar chars -> 1-based startColumn = 8
    let r0 = &results[0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r0["startLine"], 2);
    assert_eq!(r0["startColumn"], 8);

    // "карта: " (7) + 19 (card) + " и " (3) = 29 chars -> 1-based startColumn = 30
    let r1 = &results[1]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r1["startLine"], 2);
    assert_eq!(r1["startColumn"], 30);

    // Out-of-bounds offset softly omits startLine/startColumn
    let r2 = &results[2]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r2["byteOffset"], 999_999);
    assert!(r2.get("startLine").is_none());
    assert!(r2.get("startColumn").is_none());
}

fn extract_obj_sequence(text: &str, prefix: &str, suffix: &str) -> Vec<u64> {
    let mut ids = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        if let Some(end) = after.find(suffix)
            && let Ok(id) = after[..end].parse::<u64>()
        {
            ids.push(id);
            rest = &after[end + suffix.len()..];
            continue;
        }
        rest = after;
    }
    ids
}

fn setup_1500_affected_objects_store(tmp: &TempDir, total_affected: u64) -> std::path::PathBuf {
    let gov = test_governor();
    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    // Emit affected objects in descending object_id order across multiple batches
    // so row_id order != object_id order, plus non-affected objects that must be skipped.
    let ids_desc: Vec<u64> = (1..=total_affected).rev().collect();
    for chunk in ids_desc.chunks(200) {
        let mut findings = Vec::with_capacity(chunk.len());
        let mut summaries = Vec::with_capacity(chunk.len());
        for &id in chunk {
            let uri = format!("file:///tmp/obj_{id:04}.txt");
            findings.push(make_card_finding(
                id,
                &uri,
                vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
                None,
            ));
            let mut s = ObjectScanSummary::new(id, &uri, ObjectStatus::Affected);
            s.occurrence_count = 1;
            s.distinct_value_count = 1;
            s.max_severity = Some(Severity::High);
            s.format = Some(String::from("text"));
            summaries.push(s);
        }
        w.emit_batch(FindingBatch::new(findings, summaries, vec![]))
            .unwrap();
    }
    w.emit_batch(FindingBatch::new(
        vec![],
        vec![
            ObjectScanSummary::new(10_001, "file:///tmp/clean_ignored.txt", ObjectStatus::Clean),
            ObjectScanSummary::new(
                10_002,
                "file:///tmp/skipped_ignored.txt",
                ObjectStatus::Skipped,
            ),
        ],
        vec![],
    ))
    .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    scan_dir
}

fn export_format_bytes(ro: &ScanStore, format: ExportFormat, packs: &[Pack]) -> Vec<u8> {
    let mut buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut buf,
        &PostScanExportOptions {
            format,
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    buf
}

#[test]
fn gate8_f1_exports_1500_affected_objects_in_object_id_asc_order_across_all_formats() {
    const TOTAL_AFFECTED: u64 = 1500;
    let tmp = TempDir::new().unwrap();
    let (_, packs) = build_test_plan();
    let scan_dir = setup_1500_affected_objects_store(&tmp, TOTAL_AFFECTED);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let expected_ids: Vec<u64> = (1..=TOTAL_AFFECTED).collect();

    // 1. JSONL
    let jsonl_buf = export_format_bytes(&ro, ExportFormat::Jsonl, packs);
    let jsonl_ids: Vec<u64> = String::from_utf8(jsonl_buf)
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str::<ExportFindingDto>(l)
                .unwrap()
                .object_id
        })
        .collect();
    assert_eq!(jsonl_ids, expected_ids);

    // 2. CSV
    let csv_buf = export_format_bytes(&ro, ExportFormat::Csv, packs);
    let csv_ids: Vec<u64> = String::from_utf8(csv_buf)
        .unwrap()
        .lines()
        .skip(1)
        .map(|line| line.split(',').next().unwrap().parse::<u64>().unwrap())
        .collect();
    assert_eq!(csv_ids, expected_ids);

    // 3. SARIF
    let sarif_buf = export_format_bytes(&ro, ExportFormat::Sarif, packs);
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_buf).unwrap();
    let sarif_ids: Vec<u64> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["properties"]["objectId"].as_u64().unwrap())
        .collect();
    assert_eq!(sarif_ids, expected_ids);

    // 4. HTML (both Affected Objects table and Findings table)
    let html_buf = export_format_bytes(&ro, ExportFormat::Html, packs);
    let html = String::from_utf8(html_buf).unwrap();
    assert!(!html.contains("clean_ignored.txt"));
    assert!(!html.contains("skipped_ignored.txt"));
    let html_ids = extract_obj_sequence(&html, "file:///tmp/obj_", ".txt");
    let mut expected_twice = expected_ids.clone();
    expected_twice.extend_from_slice(&expected_ids);
    assert_eq!(html_ids, expected_twice);

    // 5. XLSX (Affected Objects sheet + Findings sheet)
    let xlsx_buf = export_format_bytes(&ro, ExportFormat::Xlsx, packs);
    let entries = read_zip_entries(xlsx_buf);
    let affected_sheet = entries.get("xl/worksheets/sheet2.xml").unwrap();
    let findings_sheet = entries.get("xl/worksheets/sheet4.xml").unwrap();
    assert_eq!(
        extract_obj_sequence(affected_sheet, "file:///tmp/obj_", ".txt"),
        expected_ids
    );
    assert_eq!(
        extract_obj_sequence(findings_sheet, "file:///tmp/obj_", ".txt"),
        expected_ids
    );
}

fn setup_deleted_many_and_intact_one_store(tmp: &TempDir) -> std::path::PathBuf {
    let gov = test_governor();
    let deleted_path = tmp.path().join("01_deleted_many.txt");
    let intact_path = tmp.path().join("02_intact_one.txt");

    let mut deleted_body = String::new();
    for i in 0..10 {
        let _ = writeln!(deleted_body, "row{i}={RAW_CARD}");
    }
    fs::write(&deleted_path, &deleted_body).unwrap();
    let intact_body = format!("card={RAW_CARD}\n");
    fs::write(&intact_path, &intact_body).unwrap();

    let deleted_uri = path_to_file_uri(&deleted_path);
    let intact_uri = path_to_file_uri(&intact_path);

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let mut findings = Vec::new();
    let mut search_from = 0usize;
    for _ in 0..10 {
        let rel = deleted_body[search_from..].find(RAW_CARD).unwrap();
        let start_usize = search_from + rel;
        let start = start_usize as u64;
        findings.push(make_card_finding(
            1,
            &deleted_uri,
            vec![LocatorSegment::FileByteRange {
                start,
                end: start + RAW_CARD.len() as u64,
            }],
            None,
        ));
        search_from = start_usize + RAW_CARD.len();
    }
    let intact_start = intact_body.find(RAW_CARD).unwrap() as u64;
    findings.push(make_card_finding(
        2,
        &intact_uri,
        vec![LocatorSegment::FileByteRange {
            start: intact_start,
            end: intact_start + RAW_CARD.len() as u64,
        }],
        None,
    ));

    let mut s1 = ObjectScanSummary::new(1, &deleted_uri, ObjectStatus::Affected);
    s1.occurrence_count = 10;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);

    let mut s2 = ObjectScanSummary::new(2, &intact_uri, ObjectStatus::Affected);
    s2.occurrence_count = 1;
    s2.distinct_value_count = 1;
    s2.max_severity = Some(Severity::High);

    w.emit_batch(FindingBatch::new(findings, vec![s1, s2], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    fs::remove_file(&deleted_path).unwrap();
    scan_dir
}

#[test]
fn gate8_f2_distinct_reveal_skips_deleted_file_with_many_occurrences_to_intact_file() {
    let tmp = TempDir::new().unwrap();
    let (plan, packs) = build_test_plan();
    let scan_dir = setup_deleted_many_and_intact_one_store(&tmp);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let resolver = FlatFileLocatorResolver;
    let ctx = RevealOnExportContext {
        catalog: &catalog,
        keys: &valid_key,
        resolver: &resolver,
        custom_validator: None,
        source_provider: None,
    };

    let mut jsonl_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut jsonl_buf,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Value,
            include_raw_values: true,
            reveal_on_export: Some(ctx.clone()),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let dto: ExportDistinctValueDto =
        serde_json::from_str(std::str::from_utf8(&jsonl_buf).unwrap().trim()).unwrap();
    assert_eq!(dto.raw_value.as_deref(), Some(RAW_CARD));
    assert_eq!(dto.reveal_status, Some(RevealExportStatus::Revealed));

    let mut csv_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut csv_buf,
        &PostScanExportOptions {
            format: ExportFormat::Csv,
            group_by: ExportGroupBy::Value,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let csv_text = String::from_utf8(csv_buf).unwrap();
    assert!(csv_text.contains(RAW_CARD));
    assert!(csv_text.contains("revealed"));
}

#[test]
fn gate8_f3_reveal_on_export_succeeds_for_sarif_html_xlsx_and_csv() {
    let tmp = TempDir::new().unwrap();
    let (scan_dir, plan, packs) = run_reveal_test_scan(&tmp);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let resolver = FlatFileLocatorResolver;
    let ctx = RevealOnExportContext {
        catalog: &catalog,
        keys: &valid_key,
        resolver: &resolver,
        custom_validator: None,
        source_provider: None,
    };

    // SARIF
    let mut sarif_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut sarif_buf,
        &PostScanExportOptions {
            format: ExportFormat::Sarif,
            include_raw_values: true,
            reveal_on_export: Some(ctx.clone()),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let sarif_text = String::from_utf8(sarif_buf).unwrap();
    assert!(sarif_text.contains(RAW_CARD));
    assert!(sarif_text.contains("revealed"));
    assert!(sarif_text.contains("value_changed"));
    assert!(sarif_text.contains("source_missing"));

    // HTML
    let mut html_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut html_buf,
        &PostScanExportOptions {
            format: ExportFormat::Html,
            include_raw_values: true,
            reveal_on_export: Some(ctx.clone()),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let html_text = String::from_utf8(html_buf).unwrap();
    assert!(html_text.contains(RAW_CARD));
    assert!(html_text.contains("revealed"));
    assert!(html_text.contains("value_changed"));
    assert!(html_text.contains("source_missing"));

    // XLSX (Distinct Values + Findings sheets)
    let mut xlsx_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut xlsx_buf,
        &PostScanExportOptions {
            format: ExportFormat::Xlsx,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let entries = read_zip_entries(xlsx_buf);
    let distinct_sheet = entries.get("xl/worksheets/sheet3.xml").unwrap();
    assert!(distinct_sheet.contains(RAW_CARD));
    assert!(distinct_sheet.contains("revealed"));
    let findings_sheet = entries.get("xl/worksheets/sheet4.xml").unwrap();
    assert!(findings_sheet.contains(RAW_CARD));
    assert!(findings_sheet.contains("value_changed"));
    assert!(findings_sheet.contains("source_missing"));
}

#[test]
fn gate8_f2_distinct_reveal_returns_immediately_on_unsupported_detector() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_test_plan();

    let intact_path = tmp.path().join("intact_fallback.txt");
    let intact_body = format!("card={RAW_CARD}\n");
    fs::write(&intact_path, &intact_body).unwrap();
    let intact_uri = path_to_file_uri(&intact_path);
    let intact_start = intact_body.find(RAW_CARD).unwrap() as u64;

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    // First object has an unknown detector key -> UnsupportedDetector (global error),
    // second object is intact with valid detector key -> must not be reached.
    let mut f_unsupported = make_card_finding(
        1,
        &intact_uri,
        vec![LocatorSegment::FileByteRange {
            start: intact_start,
            end: intact_start + RAW_CARD.len() as u64,
        }],
        None,
    );
    f_unsupported.detector_key = String::from("unknown.detector");

    let f_valid = make_card_finding(
        2,
        &intact_uri,
        vec![LocatorSegment::FileByteRange {
            start: intact_start,
            end: intact_start + RAW_CARD.len() as u64,
        }],
        None,
    );

    let mut s1 = ObjectScanSummary::new(1, &intact_uri, ObjectStatus::Affected);
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    let mut s2 = ObjectScanSummary::new(2, "file:///tmp/second_valid.txt", ObjectStatus::Affected);
    s2.occurrence_count = 1;
    s2.distinct_value_count = 1;

    w.emit_batch(FindingBatch::new(
        vec![f_unsupported, f_valid],
        vec![s1, s2],
        vec![],
    ))
    .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let resolver = FlatFileLocatorResolver;

    let mut jsonl_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut jsonl_buf,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Value,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &valid_key,
                resolver: &resolver,
                custom_validator: None,
                source_provider: None,
            }),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let dto: ExportDistinctValueDto =
        serde_json::from_str(std::str::from_utf8(&jsonl_buf).unwrap().trim()).unwrap();
    assert_eq!(dto.raw_value, None);
    assert_eq!(
        dto.reveal_status,
        Some(RevealExportStatus::UnsupportedDetector)
    );
}

#[test]
fn post_scan_export_supports_shared_arc_packs() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, _) = build_test_plan();
    let shared_packs: Vec<Arc<Pack>> = vec![Arc::new(load_test_pack())];

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f = make_card_finding(
        1,
        "file:///tmp/shared_packs.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        None,
    );
    let mut s = ObjectScanSummary::new(1, "file:///tmp/shared_packs.txt", ObjectStatus::Affected);
    s.occurrence_count = 1;
    s.distinct_value_count = 1;
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    let _ = plan;
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let mut jsonl_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut jsonl_buf,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Occurrence,
            localizer: Localizer::new("ru"),
            shared_packs: &shared_packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let dto: ExportFindingDto =
        serde_json::from_str(std::str::from_utf8(&jsonl_buf).unwrap().trim()).unwrap();
    assert_eq!(dto.detector_name, "Банковская карта");
}

#[test]
#[allow(clippy::too_many_lines)]
fn post_scan_reveal_on_export_supports_non_file_uri_with_provider_and_marks_unsupported_without() {
    use ads_reveal::{SourceLocatorProvider, SourceProviderError, SourceSlice};

    struct PgExportProvider;

    impl SourceLocatorProvider for PgExportProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "pg-export-mock"
        }

        fn supports(&self, uri: &str, locator: &Locator) -> bool {
            uri.starts_with("postgres://")
                && matches!(
                    locator.segments.as_slice(),
                    [LocatorSegment::DbRecord { .. }]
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
            Ok(SourceSlice::from_text("pan 4276 3800 1234 5679"))
        }
    }

    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_test_plan();
    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let pg_uri = "postgres://db/app#public.users";
    let f = make_card_finding(
        1,
        pg_uri,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("users"),
            row_locator: String::from("id=1"),
            column: String::from("pan"),
            byte_range: Some((4, 23)),
        }],
        None,
    );
    let mut s = ObjectScanSummary::new(1, pg_uri, ObjectStatus::Affected);
    s.occurrence_count = 1;
    s.distinct_value_count = 1;
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let resolver = FlatFileLocatorResolver;
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);

    // 1. Without provider -> UnsupportedLocator in reveal_status, raw_value = None
    let mut out_no_provider = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out_no_provider,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Occurrence,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &valid_key,
                resolver: &resolver,
                custom_validator: None,
                source_provider: None,
            }),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let dto_no_prov: ExportFindingDto =
        serde_json::from_str(std::str::from_utf8(&out_no_provider).unwrap().trim()).unwrap();
    assert_eq!(dto_no_prov.raw_value, None);
    assert_eq!(
        dto_no_prov.reveal_status,
        Some(RevealExportStatus::UnsupportedLocator)
    );

    // 2. With SourceLocatorProvider -> Revealed + exact raw_value
    let mut out_with_provider = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out_with_provider,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Occurrence,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &valid_key,
                resolver: &resolver,
                custom_validator: None,
                source_provider: Some(Arc::new(PgExportProvider)),
            }),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let dto_with_prov: ExportFindingDto =
        serde_json::from_str(std::str::from_utf8(&out_with_provider).unwrap().trim()).unwrap();
    assert_eq!(
        dto_with_prov.raw_value.as_deref(),
        Some("4276 3800 1234 5679")
    );
    assert_eq!(
        dto_with_prov.reveal_status,
        Some(RevealExportStatus::Revealed)
    );
}

struct MockParquetExporter;

impl PostScanExporter for MockParquetExporter {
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
        let table = ManifestMetaTable::build(&meta, options);
        let distinct_count = completed_distinct_count(store, &meta);

        let mut object_ids = Vec::new();
        for_each_affected_object(store, |row, _summary| {
            object_ids.push(row.object_id);
            Ok(())
        })?;

        let mut finding_dtos: Vec<StageBExportFindingDto> = Vec::new();
        for_each_affected_finding(store, |row, summary, finding| {
            let dto = build_export_finding_dto(&meta, row, summary, finding, &table, options);
            finding_dtos.push(dto);
            Ok(())
        })?;

        let mut distinct_dtos: Vec<StageBExportDistinctValueDto> = Vec::new();
        if distinct_count.is_some() {
            for item in store.iter_distinct_values_streaming()? {
                let distinct = item?;
                let dto = build_export_distinct_dto(store, &meta, &distinct, &table, options)?;
                distinct_dtos.push(dto);
            }
        }

        let payload = serde_json::json!({
            "format": "mock-parquet",
            "distinct_count": distinct_count,
            "affected_object_ids": object_ids,
            "findings": finding_dtos,
            "distinct_values": distinct_dtos,
        });
        serde_json::to_writer(writer, &payload)?;
        Ok(())
    }
}

fn create_completed_card_scan_dir(store_dir: &std::path::Path) -> std::path::PathBuf {
    let gov = test_governor();
    let store = ScanStore::create(store_dir, make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let findings = vec![
        make_card_finding(
            1,
            "file:///tmp/a.txt",
            vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
            Some(RAW_CARD),
        ),
        make_card_finding(
            1,
            "file:///tmp/a.txt",
            vec![LocatorSegment::FileByteRange { start: 25, end: 44 }],
            Some(RAW_CARD),
        ),
        make_card_finding(
            2,
            "file:///tmp/b.txt",
            vec![LocatorSegment::FileByteRange { start: 5, end: 24 }],
            Some(RAW_CARD),
        ),
    ];
    let mut s1 = ObjectScanSummary::new(1, "file:///tmp/a.txt", ObjectStatus::Affected);
    s1.occurrence_count = 2;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);

    let mut s2 = ObjectScanSummary::new(2, "file:///tmp/b.txt", ObjectStatus::Affected);
    s2.occurrence_count = 1;
    s2.distinct_value_count = 1;
    s2.max_severity = Some(Severity::High);

    w.emit_batch(FindingBatch::new(findings, vec![s1, s2], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    scan_dir
}

#[test]
fn extensible_post_scan_exporter_registry_and_stage_b_helpers_zero_hmac() {
    let tmp = TempDir::new().unwrap();
    let (_, packs) = build_test_plan();
    let scan_dir = create_completed_card_scan_dir(&tmp.path().join("scans"));
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();

    let mut registry = ExporterRegistry::default();
    for builtin in ["jsonl", "csv", "sarif", "html", "xlsx"] {
        assert!(
            registry.get(builtin).is_some(),
            "missing built-in exporter '{builtin}'"
        );
    }
    assert!(registry.get("jsonl").unwrap().supports_streaming());
    assert!(!registry.get("xlsx").unwrap().supports_streaming());

    registry.register(Arc::new(MockParquetExporter));
    assert!(registry.get("PARQUET").is_some());
    assert!(!registry.get("parquet").unwrap().supports_streaming());
    let available = registry.available_formats();
    assert!(available.contains(&String::from("parquet")));
    assert!(available.contains(&String::from("jsonl")));

    let opts = PostScanExportOptions {
        localizer: Localizer::new("en"),
        packs,
        include_raw_values: false,
        ..PostScanExportOptions::default()
    };

    let selector = ExportFormatSelector::parse_or_plugin("parquet");
    assert_eq!(
        selector,
        ExportFormatSelector::Plugin(String::from("parquet"))
    );

    let mut buf = Vec::new();
    registry
        .export_to_writer(&ro, &selector, &mut buf, &opts)
        .unwrap();
    let json_text = String::from_utf8(buf).unwrap();
    assert!(!json_text.contains("value_hmac"));
    assert!(!json_text.contains(&hmac_hex(&card_hmac())));
    assert!(!json_text.contains(RAW_CARD));

    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["distinct_count"], 1);
    assert_eq!(parsed["affected_object_ids"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["findings"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["distinct_values"].as_array().unwrap().len(), 1);
    assert!(parsed["findings"][0]["raw_value"].is_null());
    assert!(parsed["distinct_values"][0]["raw_value"].is_null());

    let out_path = tmp.path().join("report.parquet");
    registry
        .export_to_path(&ro, &selector, &out_path, &opts)
        .unwrap();
    assert!(out_path.is_file());

    let unknown_err = registry
        .export_to_writer(
            &ro,
            &ExportFormatSelector::Plugin(String::from("unknownfmt")),
            &mut Vec::new(),
            &opts,
        )
        .unwrap_err();
    match unknown_err {
        ExportError::UnsupportedExportFormat { format, available } => {
            assert_eq!(format, "unknownfmt");
            for expected in ["csv", "html", "jsonl", "parquet", "sarif", "xlsx"] {
                assert!(
                    available.iter().any(|f| f == expected),
                    "expected '{expected}' in available: {available:?}"
                );
            }
        }
        other => panic!("expected UnsupportedExportFormat, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn post_scan_include_value_hmac_opt_in_across_all_5_formats() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (_, packs) = build_test_plan();

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let f1 = make_card_finding(
        1,
        "file:///tmp/cards.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        None,
    );
    let mut s1 = ObjectScanSummary::new(1, "file:///tmp/cards.txt", ObjectStatus::Affected);
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    s1.max_severity = Some(Severity::High);
    s1.format = Some(String::from("text"));
    s1.encoding = Some(String::from("utf-8"));

    w.emit_batch(FindingBatch::new(vec![f1], vec![s1], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let expected_hmac = hmac_hex(&card_hmac());
    assert_eq!(expected_hmac.len(), 64);

    // 1. JSONL occurrence & distinct
    {
        let mut occ_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut occ_buf,
            &PostScanExportOptions {
                format: ExportFormat::Jsonl,
                group_by: ExportGroupBy::Occurrence,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: Localizer::new("en"),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let dto: ExportFindingDto =
            serde_json::from_str(std::str::from_utf8(&occ_buf).unwrap().trim()).unwrap();
        assert_eq!(dto.value_hmac.as_deref(), Some(expected_hmac.as_str()));
        assert_eq!(dto.raw_value, None);

        let mut val_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut val_buf,
            &PostScanExportOptions {
                format: ExportFormat::Jsonl,
                group_by: ExportGroupBy::Value,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: Localizer::new("en"),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let distinct_dto: ExportDistinctValueDto =
            serde_json::from_str(std::str::from_utf8(&val_buf).unwrap().trim()).unwrap();
        assert_eq!(
            distinct_dto.value_hmac.as_deref(),
            Some(expected_hmac.as_str())
        );
        assert_eq!(distinct_dto.raw_value, None);
    }

    // 2. CSV occurrence & distinct (strictly trailing column)
    {
        let l_ru = Localizer::new("ru");
        let mut csv_occ = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut csv_occ,
            &PostScanExportOptions {
                format: ExportFormat::Csv,
                group_by: ExportGroupBy::Occurrence,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: l_ru.clone(),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let occ_str = std::str::from_utf8(&csv_occ).unwrap();
        let mut lines = occ_str.lines();
        let occ_hdr: Vec<&str> = lines.next().unwrap().split(',').collect();
        let occ_row: Vec<&str> = lines.next().unwrap().split(',').collect();
        assert_eq!(
            occ_hdr.last().copied(),
            Some(l_ru.t("report-col-value-hmac").as_str())
        );
        assert_eq!(occ_row.last().copied(), Some(expected_hmac.as_str()));

        let mut csv_val = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut csv_val,
            &PostScanExportOptions {
                format: ExportFormat::Csv,
                group_by: ExportGroupBy::Value,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: Localizer::new("en"),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let val_str = std::str::from_utf8(&csv_val).unwrap();
        let mut v_lines = val_str.lines();
        let val_hdr: Vec<&str> = v_lines.next().unwrap().split(',').collect();
        let val_row: Vec<&str> = v_lines.next().unwrap().split(',').collect();
        assert_eq!(val_hdr.last().copied(), Some("Value HMAC"));
        assert_eq!(val_row.last().copied(), Some(expected_hmac.as_str()));
    }

    // 3. SARIF (`valueHmac` without `rawValue`)
    {
        let mut sarif_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut sarif_buf,
            &PostScanExportOptions {
                format: ExportFormat::Sarif,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: Localizer::new("en"),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let sarif: serde_json::Value = serde_json::from_slice(&sarif_buf).unwrap();
        let props = &sarif["runs"][0]["results"][0]["properties"];
        assert_eq!(props["valueHmac"], expected_hmac);
        assert!(props.get("rawValue").is_none());
    }

    // 4. HTML (trailing `Value HMAC` header + cell)
    {
        let mut html_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut html_buf,
            &PostScanExportOptions {
                format: ExportFormat::Html,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: Localizer::new("en"),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let html = String::from_utf8(html_buf).unwrap();
        assert!(html.contains("<th>Value HMAC</th></tr>"));
        assert!(html.contains(&format!("<td><code>{expected_hmac}</code></td></tr>")));
    }

    // 5. XLSX (both Distinct Values and Findings sheets)
    {
        let mut xlsx_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut xlsx_buf,
            &PostScanExportOptions {
                format: ExportFormat::Xlsx,
                include_raw_values: false,
                include_value_hmac: true,
                localizer: Localizer::new("en"),
                packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let entries = read_zip_entries(xlsx_buf);
        let distinct_sheet = entries.get("xl/worksheets/sheet3.xml").unwrap();
        assert!(distinct_sheet.contains("Value HMAC"));
        assert!(distinct_sheet.contains(&expected_hmac));
        let findings_sheet = entries.get("xl/worksheets/sheet4.xml").unwrap();
        assert!(findings_sheet.contains("Value HMAC"));
        assert!(findings_sheet.contains(&expected_hmac));
    }
}

#[test]
fn stage_b_for_each_scanned_object_iterates_all_statuses() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();

    let mut w = store.open_worker_writer(0).unwrap();

    // 1. Affected
    let f = make_card_finding(
        1,
        "file:///a.txt",
        vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        None,
    );
    let mut s1 = ObjectScanSummary::new(1, "file:///a.txt", ObjectStatus::Affected);
    s1.total_bytes = 128;
    s1.scanned_bytes = 128;
    s1.occurrence_count = 1;
    s1.distinct_value_count = 1;
    s1.format = Some(String::from("text"));

    // 2. Clean
    let mut s2 = ObjectScanSummary::new(2, "file:///clean.txt", ObjectStatus::Clean);
    s2.total_bytes = 64;
    s2.scanned_bytes = 64;
    s2.format = Some(String::from("text"));

    // 3. Skipped
    let mut s3 = ObjectScanSummary::new(3, "file:///locked.7z", ObjectStatus::Skipped);
    s3.total_bytes = 256;
    s3.skip_reason = Some(ads_sink::SkipReason::Encrypted);

    // 4. Errored
    let mut s4 = ObjectScanSummary::new(4, "file:///broken.bin", ObjectStatus::Errored);
    s4.total_bytes = 512;
    s4.error_kind = Some(ads_sink::ErrorKind::CorruptFormat);
    s4.error_message = Some(String::from("corrupt header"));

    w.emit_batch(FindingBatch::new(vec![f], vec![s1, s2, s3, s4], vec![]))
        .unwrap();
    w.flush().unwrap();
    drop(w);
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let mut seen = Vec::new();
    ads_export::stage_b::for_each_scanned_object(&ro, |row, summary| {
        seen.push((
            row.object_id,
            row.status,
            row.skip_reason.clone(),
            summary.and_then(|s| s.error_message.clone()),
        ));
        Ok(())
    })
    .unwrap();

    assert_eq!(seen.len(), 4);
    assert_eq!(seen[0].0, 1);
    assert_eq!(seen[0].1, ObjectStatus::Affected);
    assert_eq!(seen[1].0, 2);
    assert_eq!(seen[1].1, ObjectStatus::Clean);
    assert_eq!(seen[2].0, 3);
    assert_eq!(seen[2].1, ObjectStatus::Skipped);
    assert_eq!(seen[2].2, Some(ads_sink::SkipReason::Encrypted));
    assert_eq!(seen[3].0, 4);
    assert_eq!(seen[3].1, ObjectStatus::Errored);
    assert_eq!(seen[3].3.as_deref(), Some("corrupt header"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn utf8_span_formatting_and_reveal_on_export_external_analyzer_statuses() {
    use ads_export::{format_locator, locator_to_sarif_location};
    use ads_pack::{Detector, ExternalPolicy};
    use ads_pattern::{LinearPattern, PatternSpec};
    use ads_reveal::InMemoryDetectorCatalog;

    // 1. format_locator & locator_to_sarif_location with Utf8Span
    let loc_utf8 = Locator::new(
        "file:///tmp/doc.xlsx",
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 2,
                col: 1,
            },
            LocatorSegment::Utf8Span { start: 4, end: 24 },
        ],
    );
    assert_eq!(
        format_locator(&loc_utf8),
        "entry:xl/worksheets/sheet1.xml > Sheet1!R2C1 > utf8 4..24"
    );
    let sarif_loc = locator_to_sarif_location(&loc_utf8);
    assert_eq!(sarif_loc.logical_locations.len(), 2);
    assert_eq!(sarif_loc.logical_locations[1].kind, "spreadsheet-cell");

    // 2. reveal_on_export for EXTERNAL_ANALYZER (400 B > rule_max_match_bytes) + Unverifiable / BoundaryBroken / ValueChanged
    let tmp = TempDir::new().unwrap();
    let long_entity = format!("Alice {}", "Z".repeat(394));
    assert_eq!(long_entity.len(), 400);
    let txt_path = tmp.path().join("ml_export.txt");
    let content = format!("Owner: {long_entity} ok");
    fs::write(&txt_path, &content).unwrap();
    let uri = format!("file://{}", txt_path.display());
    let start = content.find(&long_entity).unwrap() as u64;
    let end = start + long_entity.len() as u64;

    let ml_det = Detector {
        id: DetectorId(1),
        key: String::from("ml.person.name"),
        version: "1.0.0".parse().unwrap(),
        severity: Severity::High,
        category: String::from("pii"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(LinearPattern::parse(r"TINY[0-9]{2}").unwrap()),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: 1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: MaskConfig::redact_label(),
        external: Some(ExternalPolicy {
            allow_standalone: true,
            ..ExternalPolicy::default()
        }),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(ml_det);
    let master_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let hmac = master_key.compute_value_hmac("ml.person.name", 1, long_entity.as_bytes());

    let gov = test_governor();
    let mut store_cfg = make_store_config(false);
    store_cfg.scan_ulid = Some(String::from("01JEXPMLEXPORT000000000001"));
    store_cfg.key_id = *master_key.key_id();
    store_cfg.detector_manifest = vec![DetectorManifestEntry {
        detector_id: DetectorId(1),
        key: String::from("ml.person.name"),
        category: String::from("pii"),
        jurisdiction: Some(String::from("global")),
        severity: Severity::High,
        normalizer: Normalizer::Raw,
        normalizer_version: 1,
    }];
    let store = ScanStore::create(tmp.path().join("scans_ml"), store_cfg, gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let make_ml_finding = |locator: Locator, value_hmac: Hmac256| FindingRecord {
        object_id: 1,
        detector_id: DetectorId(1),
        severity: Severity::High,
        flags: FindingFlags::EXTERNAL_ANALYZER,
        value_hmac,
        masked_preview: MaskedPreview::from("[ML_PERSON_NAME]"),
        locator,
        confidence_bp: 9000,
        detector_key: String::from("ml.person.name"),
        normalizer: Normalizer::Raw,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    };

    // Finding 0: valid 400 B ML span -> Revealed
    let f_ok = make_ml_finding(Locator::file_byte_range(&uri, start, end), hmac);

    // Finding 1: out-of-bounds ML span -> Unverifiable
    let f_unverifiable = make_ml_finding(Locator::file_byte_range(&uri, 9999, 10020), hmac);

    // Finding 2: changed value (wrong HMAC) -> ValueChanged
    let f_changed = make_ml_finding(
        Locator::file_byte_range(&uri, start, end),
        Hmac256([0xAAu8; 32]),
    );

    let mut summary = ObjectScanSummary::new(1, &uri, ObjectStatus::Affected);
    summary.occurrence_count = 3;
    summary.detector_ids = vec![DetectorId(1)];
    w.emit_batch(FindingBatch::new(
        vec![f_ok, f_unverifiable, f_changed],
        vec![summary],
        Vec::new(),
    ))
    .unwrap();
    w.flush().unwrap();
    drop(w);
    store
        .record_state_transition(ScanLifecycleState::Completed)
        .unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let mut out = Vec::new();
    let opts = PostScanExportOptions {
        format: ExportFormat::Jsonl,
        include_raw_values: true,
        reveal_on_export: Some(RevealOnExportContext {
            catalog: &catalog,
            keys: &master_key,
            resolver: &FlatFileLocatorResolver,
            custom_validator: None,
            source_provider: None,
        }),
        ..PostScanExportOptions::default()
    };
    export_scan_to_writer(&ro, &mut out, &opts).unwrap();
    let lines: Vec<ExportFindingDto> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0].reveal_status, Some(RevealExportStatus::Revealed));
    assert_eq!(lines[0].raw_value.as_deref(), Some(long_entity.as_str()));
    assert_eq!(
        lines[1].reveal_status,
        Some(RevealExportStatus::Unverifiable)
    );
    assert_eq!(lines[1].raw_value, None);
    assert_eq!(
        lines[2].reveal_status,
        Some(RevealExportStatus::ValueChanged)
    );
    assert_eq!(lines[2].raw_value, None);
    assert_eq!(RevealExportStatus::Unverifiable.to_string(), "unverifiable");
}

#[test]
#[allow(clippy::too_many_lines)]
fn post_scan_rejects_malformed_and_bare_file_uris_and_accepts_canonical_forms() {
    use ads_reveal::CompositeSourceLocatorProvider;

    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_test_plan();

    let intact_path = tmp.path().join("canonical_intact.txt");
    let content = format!("header line\ncard: {RAW_CARD}\n");
    fs::write(&intact_path, &content).unwrap();
    let card_offset = content.find(RAW_CARD).unwrap() as u64;
    let span_seg = vec![LocatorSegment::FileByteRange {
        start: card_offset,
        end: card_offset + RAW_CARD.len() as u64,
    }];

    let canonical_uri = path_to_file_uri(&intact_path);
    let localhost_uri = canonical_uri.replacen("file:///", "file://localhost/", 1);
    assert!(
        localhost_uri.starts_with("file://localhost/"),
        "expected file://localhost/ prefix, got {localhost_uri}"
    );
    let bare_existing_path = intact_path.to_string_lossy().into_owned();

    let rejected_uris: Vec<&str> = vec![
        "file://localhost",
        "file://serveronly",
        "file:///tmp/foo\0bar",
        "file:relative/path",
        "../secret",
        "../foo",
        bare_existing_path.as_str(),
    ];

    let store = ScanStore::create(tmp.path().join("scans"), make_store_config(false), gov).unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let mut findings = Vec::new();
    let mut summaries = Vec::new();

    for (idx, &bad_uri) in rejected_uris.iter().enumerate() {
        let obj_id = (idx as u64) + 1;
        findings.push(make_card_finding(obj_id, bad_uri, span_seg.clone(), None));
        let mut s = ObjectScanSummary::new(obj_id, bad_uri, ObjectStatus::Affected);
        s.occurrence_count = 1;
        s.distinct_value_count = 1;
        summaries.push(s);
    }

    let ok_root_id = (rejected_uris.len() as u64) + 1;
    findings.push(make_card_finding(
        ok_root_id,
        &canonical_uri,
        span_seg.clone(),
        None,
    ));
    let mut s_root = ObjectScanSummary::new(ok_root_id, &canonical_uri, ObjectStatus::Affected);
    s_root.occurrence_count = 1;
    s_root.distinct_value_count = 1;
    summaries.push(s_root);

    let ok_localhost_id = ok_root_id + 1;
    findings.push(make_card_finding(
        ok_localhost_id,
        &localhost_uri,
        span_seg,
        None,
    ));
    let mut s_localhost =
        ObjectScanSummary::new(ok_localhost_id, &localhost_uri, ObjectStatus::Affected);
    s_localhost.occurrence_count = 1;
    s_localhost.distinct_value_count = 1;
    summaries.push(s_localhost);

    w.emit_batch(FindingBatch::new(findings, summaries, vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let resolver = FlatFileLocatorResolver;
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);
    let provider = Arc::new(CompositeSourceLocatorProvider::with_local_file_provider());

    // 1. JSONL with reveal_on_export: rejected URIs must never resolve or touch disk
    let mut out_jsonl = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out_jsonl,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            include_raw_values: true,
            reveal_on_export: Some(RevealOnExportContext {
                catalog: &catalog,
                keys: &valid_key,
                resolver: &resolver,
                custom_validator: None,
                source_provider: Some(provider),
            }),
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let dtos: Vec<ExportFindingDto> = String::from_utf8(out_jsonl)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(dtos.len(), rejected_uris.len() + 2);

    for (idx, &bad_uri) in rejected_uris.iter().enumerate() {
        let dto = &dtos[idx];
        assert_eq!(dto.object_id, (idx as u64) + 1);
        assert_eq!(dto.source_uri, bad_uri);
        assert_eq!(
            dto.raw_value, None,
            "rejected URI must not reveal raw_value: {bad_uri:?}"
        );
        assert_eq!(
            dto.reveal_status,
            Some(RevealExportStatus::UnsupportedLocator),
            "rejected URI must map to UnsupportedLocator: {bad_uri:?}"
        );
    }

    for &ok_id in &[ok_root_id, ok_localhost_id] {
        let dto = dtos.iter().find(|d| d.object_id == ok_id).unwrap();
        assert_eq!(dto.raw_value.as_deref(), Some(RAW_CARD));
        assert_eq!(dto.reveal_status, Some(RevealExportStatus::Revealed));
    }

    // 2. SARIF lazy line/col pass: rejected URIs (including bare path to existing file) must not open files
    let mut out_sarif = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut out_sarif,
        &PostScanExportOptions {
            format: ExportFormat::Sarif,
            localizer: Localizer::new("en"),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();

    let sarif: serde_json::Value = serde_json::from_slice(&out_sarif).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), rejected_uris.len() + 2);

    for (idx, &bad_uri) in rejected_uris.iter().enumerate() {
        let res = &results[idx];
        assert_eq!(res["properties"]["objectId"], (idx as u64) + 1);
        let region = &res["locations"][0]["physicalLocation"]["region"];
        assert!(
            region.get("startLine").is_none(),
            "SARIF must not open local file to compute startLine for rejected URI: {bad_uri:?}"
        );
        assert!(
            region.get("startColumn").is_none(),
            "SARIF must not open local file to compute startColumn for rejected URI: {bad_uri:?}"
        );
    }

    for &ok_id in &[ok_root_id, ok_localhost_id] {
        let res = results
            .iter()
            .find(|r| r["properties"]["objectId"] == ok_id)
            .unwrap();
        let region = &res["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["startLine"], 2);
        assert_eq!(region["startColumn"], 7);
    }
}

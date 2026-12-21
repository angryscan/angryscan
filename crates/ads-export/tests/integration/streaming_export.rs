use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;

use ads_config::Localizer;
use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
use ads_export::{
    ExportDistinctValueDto, ExportError, ExportFindingDto, ExportFormat, RevealExportStatus,
    StreamExportFormat, StreamingExportConfig, StreamingExportSink, escape_csv_formula,
    percent_encode_sarif_uri, severity_to_sarif_level, write_csv_row,
};
use ads_extract::ExtractorRegistry;
use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink, TelemetryTracker,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment, MaskedPreview,
    Normalizer, PluginFaultSummary, Severity,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

#[derive(Clone)]
struct SharedBufferWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl SharedBufferWriter {
    fn new() -> (Self, Arc<Mutex<Vec<u8>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                buf: Arc::clone(&buf),
            },
            buf,
        )
    }
}

impl Write for SharedBufferWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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

fn build_localized_pack_bytes() -> Vec<u8> {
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
    pack_bytes
}

fn load_test_pack() -> Pack {
    let bytes = build_localized_pack_bytes();
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap()
}

fn build_test_plan() -> (Arc<DetectionPlan>, Vec<Pack>) {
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
}

fn sample_hmac() -> (Hmac256, String) {
    let bytes = [0xABu8; 32];
    let mut hex_str = String::with_capacity(64);
    for b in bytes {
        let _ = write!(hex_str, "{b:02x}");
    }
    (Hmac256(bytes), hex_str)
}

fn sample_card_finding(object_id: u64, uri: &str, segments: Vec<LocatorSegment>) -> FindingRecord {
    let (hmac, _) = sample_hmac();
    FindingRecord {
        object_id,
        detector_id: DetectorId(0),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: hmac,
        masked_preview: MaskedPreview::new("4276-****-****-5679"),
        locator: Locator::new(uri, segments),
        confidence_bp: 9850,
        detector_key: String::from("payment.card"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: Some(String::from("4276-3800-1234-5679")),
        sanitized_context: Some(String::from("card=4276-****-****-5679")),
    }
}

#[test]
fn format_parsing_and_stream_rejection_for_html_and_xlsx() {
    assert_eq!(
        "jsonl".parse::<ExportFormat>().unwrap(),
        ExportFormat::Jsonl
    );
    assert_eq!("CSV".parse::<ExportFormat>().unwrap(), ExportFormat::Csv);
    assert_eq!(
        "sarif".parse::<ExportFormat>().unwrap(),
        ExportFormat::Sarif
    );
    assert_eq!("html".parse::<ExportFormat>().unwrap(), ExportFormat::Html);
    assert_eq!("XLSX".parse::<ExportFormat>().unwrap(), ExportFormat::Xlsx);

    assert!(matches!(
        "parquet".parse::<ExportFormat>(),
        Err(ExportError::InvalidFormat(_))
    ));
    assert!(matches!(
        StreamExportFormat::try_from(ExportFormat::Html),
        Err(ExportError::UnsupportedStreamFormat {
            format: ExportFormat::Html,
            ..
        })
    ));

    let (plan, packs) = build_test_plan();
    let gov = test_governor();

    for locale in ["en", "ru"] {
        let localizer = Localizer::new(locale);
        let expected_hint = localizer.t("cli-hint-stream-export-post-scan");
        for unsupported in [ExportFormat::Html, ExportFormat::Xlsx] {
            let (writer, _) = SharedBufferWriter::new();
            let config = StreamingExportConfig {
                localizer: localizer.clone(),
                ..StreamingExportConfig::default()
            };
            let err = StreamingExportSink::from_export_format(
                Box::new(writer),
                &plan,
                &packs,
                Arc::clone(&gov),
                unsupported,
                config,
            )
            .expect_err("html and xlsx must be rejected in streaming mode");
            match err {
                ExportError::UnsupportedStreamFormat { format, message } => {
                    assert_eq!(format, unsupported);
                    assert_eq!(message, expected_hint);
                }
                other => panic!("unexpected error variant: {other:?}"),
            }
        }
    }
}

#[test]
fn helper_uri_csv_and_sarif_level_conversions() {
    assert_eq!(
        percent_encode_sarif_uri("file:///tmp/мои документы/test #1?q=a%[x].txt"),
        "file:///tmp/%D0%BC%D0%BE%D0%B8%20%D0%B4%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D1%8B/test%20%231%3Fq%3Da%25%5Bx%5D.txt"
    );
    assert_eq!(
        percent_encode_sarif_uri("file:///C:/Users/Иван/file #1.txt"),
        "file:///C:/Users/%D0%98%D0%B2%D0%B0%D0%BD/file%20%231.txt"
    );
    assert_eq!(
        percent_encode_sarif_uri("file://server/share/my file.txt"),
        "file://server/share/my%20file.txt"
    );
    assert_eq!(
        percent_encode_sarif_uri("file:///tmp/plain-name_1.0~a.txt"),
        "file:///tmp/plain-name_1.0~a.txt"
    );

    for prefix in ['=', '+', '-', '@', '\t', '\r'] {
        let input = format!("{prefix}CMD|' /C calc'!A0");
        let escaped = escape_csv_formula(&input);
        assert!(escaped.starts_with('\''), "missing prefix for {prefix:?}");
        assert_eq!(escaped.as_ref(), format!("'{input}"));
    }
    assert_eq!(escape_csv_formula("normal_value").as_ref(), "normal_value");

    let mut row = Vec::new();
    write_csv_row(&mut row, &["=1+1", "a,\"b\"", "ok"]).unwrap();
    let row_str = String::from_utf8(row).unwrap();
    assert_eq!(row_str, "'=1+1,\"a,\"\"b\"\"\",ok\n");

    assert_eq!(severity_to_sarif_level(Severity::Critical), "error");
    assert_eq!(severity_to_sarif_level(Severity::High), "error");
    assert_eq!(severity_to_sarif_level(Severity::Medium), "warning");
    assert_eq!(severity_to_sarif_level(Severity::Low), "note");
}

#[test]
fn dto_never_contains_value_hmac_field() {
    let dto = ExportFindingDto {
        object_id: 1,
        source_uri: String::from("file:///tmp/a.txt"),
        format: Some(String::from("text")),
        detector_key: String::from("payment.card"),
        detector_name: String::from("Payment Card"),
        category: String::from("financial"),
        jurisdiction: Some(String::from("global")),
        severity: Severity::High,
        confidence_bp: 9800,
        masked_preview: String::from("4276-****-****-5679"),
        locator: String::from("bytes 0..19"),
        sanitized_context: None,
        raw_value: None,
        reveal_status: Some(RevealExportStatus::NotRequested),
        value_hmac: None,
    };
    let json = serde_json::to_string(&dto).unwrap();
    assert!(!json.contains("value_hmac"));
    assert!(!json.contains("raw_value"));

    let distinct = ExportDistinctValueDto {
        detector_key: String::from("payment.card"),
        detector_name: String::from("Payment Card"),
        category: String::from("financial"),
        severity: Severity::High,
        masked_preview: String::from("4276-****-****-5679"),
        total_count: 3,
        affected_object_count: 2,
        raw_value: None,
        reveal_status: None,
        value_hmac: None,
    };
    let distinct_json = serde_json::to_string(&distinct).unwrap();
    assert!(!distinct_json.contains("value_hmac"));
    assert!(!distinct_json.contains("raw_value"));
}

#[test]
fn streaming_jsonl_excludes_value_hmac_and_respects_include_raw_values() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();
    let (_, hmac_hex) = sample_hmac();
    let raw_pan = "4276-3800-1234-5679";

    // Default: include_raw_values = false (even if FindingRecord carried raw_value!)
    {
        let (writer, buf) = SharedBufferWriter::new();
        let config = StreamingExportConfig {
            format: StreamExportFormat::Jsonl,
            localizer: Localizer::new("ru"),
            include_raw_values: false,
            include_value_hmac: false,
            excel_bom: false,
            tool_version: String::from("0.1.0"),
        };
        let sink =
            StreamingExportSink::new(Box::new(writer), &plan, &packs, Arc::clone(&gov), config)
                .unwrap();

        let mut w = sink.open_worker_writer(0).unwrap();
        let finding = sample_card_finding(
            1,
            "file:///tmp/cards.txt",
            vec![LocatorSegment::FileByteRange { start: 10, end: 29 }],
        );
        let mut summary =
            ObjectScanSummary::new(1, "file:///tmp/cards.txt", ObjectStatus::Affected);
        summary.occurrence_count = 1;
        summary.format = Some(String::from("text"));
        w.emit_batch(FindingBatch::new(vec![finding], vec![summary], vec![]))
            .unwrap();
        w.flush().unwrap();
        let scan_summary = sink.finalize().unwrap();
        assert_eq!(scan_summary.affected_objects, 1);
        assert_eq!(scan_summary.total_occurrences, 1);

        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("value_hmac"));
        assert!(!text.contains(&hmac_hex));
        assert!(!text.contains(raw_pan));
        assert!(!text.contains("raw_value"));

        let line = text.lines().next().unwrap();
        let parsed: ExportFindingDto = serde_json::from_str(line).unwrap();
        assert_eq!(parsed.detector_key, "payment.card");
        assert_eq!(parsed.detector_name, "Банковская карта");
        assert_eq!(parsed.masked_preview, "4276-****-****-5679");
        assert_eq!(parsed.raw_value, None);
    }

    // Opt-in: include_raw_values = true
    {
        let (writer, buf) = SharedBufferWriter::new();
        let config = StreamingExportConfig {
            format: StreamExportFormat::Jsonl,
            localizer: Localizer::new("en"),
            include_raw_values: true,
            include_value_hmac: false,
            excel_bom: false,
            tool_version: String::from("0.1.0"),
        };
        let sink =
            StreamingExportSink::new(Box::new(writer), &plan, &packs, Arc::clone(&gov), config)
                .unwrap();

        let mut w = sink.open_worker_writer(0).unwrap();
        let finding = sample_card_finding(
            1,
            "file:///tmp/cards.txt",
            vec![LocatorSegment::FileByteRange { start: 10, end: 29 }],
        );
        w.emit_batch(FindingBatch::new(vec![finding], vec![], vec![]))
            .unwrap();
        w.flush().unwrap();
        sink.finalize().unwrap();

        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("value_hmac"));
        assert!(!text.contains(&hmac_hex));
        let parsed: ExportFindingDto = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(parsed.detector_name, "Payment Card");
        assert_eq!(parsed.raw_value.as_deref(), Some(raw_pan));
    }
}

#[test]
fn streaming_csv_localizes_headers_adds_bom_and_escapes_formulas() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();
    let (_, hmac_hex) = sample_hmac();
    let raw_pan = "4276-3800-1234-5679";

    for (locale, expected_detector_col, expected_severity) in
        [("en", "Detector", "High"), ("ru", "Детектор", "Высокий")]
    {
        let localizer = Localizer::new(locale);
        let (writer, buf) = SharedBufferWriter::new();
        let config = StreamingExportConfig {
            format: StreamExportFormat::Csv,
            localizer: localizer.clone(),
            include_raw_values: false,
            include_value_hmac: false,
            excel_bom: true,
            tool_version: String::from("0.1.0"),
        };
        let sink =
            StreamingExportSink::new(Box::new(writer), &plan, &packs, Arc::clone(&gov), config)
                .unwrap();

        let mut w = sink.open_worker_writer(0).unwrap();
        let formula_uri = "=CMD|' /C calc'!A0";
        let finding = sample_card_finding(
            7,
            formula_uri,
            vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        );
        w.emit_batch(FindingBatch::new(vec![finding], vec![], vec![]))
            .unwrap();
        w.flush().unwrap();
        sink.finalize().unwrap();

        let raw_bytes = buf.lock().unwrap().clone();
        assert!(
            raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "CSV with excel_bom must start with UTF-8 BOM"
        );
        let without_bom = std::str::from_utf8(&raw_bytes[3..]).unwrap();
        assert!(!without_bom.contains("value_hmac"));
        assert!(!without_bom.contains(&hmac_hex));
        assert!(!without_bom.contains(raw_pan));

        let mut lines = without_bom.lines();
        let header = lines.next().unwrap();
        let row = lines.next().unwrap();

        assert!(header.contains(expected_detector_col));
        assert!(header.contains(&localizer.t("report-col-preview")));
        assert!(header.contains(&localizer.t("report-col-locator")));
        assert!(row.contains("'=CMD|' /C calc'!A0"));
        assert!(row.contains(expected_severity));
    }
}

#[test]
fn streaming_sarif_is_valid_with_rules_encoded_uri_byte_region_and_logical_locations() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();
    let (_, hmac_hex) = sample_hmac();
    let raw_pan = "4276-3800-1234-5679";

    let (writer, buf) = SharedBufferWriter::new();
    let config = StreamingExportConfig {
        format: StreamExportFormat::Sarif,
        localizer: Localizer::new("ru"),
        include_raw_values: false,
        include_value_hmac: false,
        excel_bom: false,
        tool_version: String::from("0.1.0-test"),
    };
    let sink = StreamingExportSink::new(Box::new(writer), &plan, &packs, Arc::clone(&gov), config)
        .unwrap();

    let mut w = sink.open_worker_writer(0).unwrap();
    let f1 = sample_card_finding(
        1,
        "file:///tmp/отчёт 2026/файл #1?v=2.txt",
        vec![LocatorSegment::FileByteRange {
            start: 100,
            end: 119,
        }],
    );
    let f2 = sample_card_finding(
        2,
        "file:///tmp/archive.zip",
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
    );
    w.emit_batch(FindingBatch::new(vec![f1, f2], vec![], vec![]))
        .unwrap();
    w.flush().unwrap();
    sink.finalize().unwrap();

    let raw_bytes = buf.lock().unwrap().clone();
    let text = String::from_utf8(raw_bytes.clone()).unwrap();
    assert!(!text.contains("value_hmac"));
    assert!(!text.contains(&hmac_hex));
    assert!(!text.contains(raw_pan));

    let sarif: serde_json::Value = serde_json::from_slice(&raw_bytes).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let driver = &sarif["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "Angry Data Scanner");
    assert_eq!(driver["version"], "0.1.0-test");

    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    let card_rule = rules.iter().find(|r| r["id"] == "payment.card").unwrap();
    assert_eq!(card_rule["shortDescription"]["text"], "Банковская карта");
    assert_eq!(
        card_rule["fullDescription"]["text"],
        "Выявляет 16-значные номера банковских карт."
    );
    assert_eq!(card_rule["defaultConfiguration"]["level"], "error");

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);

    // Result 0: percent-encoded URI + byteOffset/byteLength without startLine/startColumn
    let r0 = &results[0];
    assert_eq!(r0["ruleId"], "payment.card");
    assert_eq!(r0["level"], "error");
    assert!(
        r0["message"]["text"]
            .as_str()
            .unwrap()
            .contains("4276-****-****-5679")
    );
    let loc0 = &r0["locations"][0];
    assert_eq!(
        loc0["physicalLocation"]["artifactLocation"]["uri"],
        "file:///tmp/%D0%BE%D1%82%D1%87%D1%91%D1%82%202026/%D1%84%D0%B0%D0%B9%D0%BB%20%231%3Fv%3D2.txt"
    );
    let region0 = &loc0["physicalLocation"]["region"];
    assert_eq!(region0["byteOffset"], 100);
    assert_eq!(region0["byteLength"], 19);
    assert!(region0.get("startLine").is_none());
    assert!(region0.get("startColumn").is_none());

    // Result 1: logicalLocations for [ArchiveEntry, SpreadsheetCell]
    let r1 = &results[1];
    let logical = r1["locations"][0]["logicalLocations"].as_array().unwrap();
    assert_eq!(logical.len(), 2);
    assert_eq!(logical[0]["kind"], "archive-entry");
    assert_eq!(logical[0]["name"], "xl/worksheets/sheet1.xml");
    assert_eq!(logical[1]["kind"], "spreadsheet-cell");
    assert!(
        logical[1]["fullyQualifiedName"]
            .as_str()
            .unwrap()
            .contains("xl/worksheets/sheet1.xml")
    );
}

#[test]
fn end_to_end_scan_pipeline_streaming_export() {
    let (plan, _packs) = build_test_plan();
    let gov = test_governor();
    let temp = TempDir::new().unwrap();

    fs::write(
        temp.path().join("clean.txt"),
        "nothing sensitive in this plain document\n",
    )
    .unwrap();
    fs::write(
        temp.path().join("affected #1.txt"),
        "customer card 4276-3800-1234-5679 and SECRET_TOKEN_XYZ\n",
    )
    .unwrap();

    for format in [
        StreamExportFormat::Jsonl,
        StreamExportFormat::Csv,
        StreamExportFormat::Sarif,
    ] {
        let source =
            FsDataSource::new(FsDiscoveryConfig::new(vec![temp.path().to_path_buf()])).unwrap();
        let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
        let telemetry = Arc::new(TelemetryTracker::new());
        let cancel = Arc::new(AtomicBool::new(false));

        let (writer, buf) = SharedBufferWriter::new();
        let config = StreamingExportConfig {
            format,
            localizer: Localizer::new("en"),
            include_raw_values: false,
            include_value_hmac: false,
            excel_bom: false,
            tool_version: String::from("0.1.0"),
        };
        let sink = Arc::new(
            StreamingExportSink::with_telemetry(
                Box::new(writer),
                &plan,
                &[],
                Arc::clone(&gov),
                Arc::clone(&telemetry),
                config,
            )
            .unwrap(),
        );

        let pipeline = ScanPipeline::new(PipelineConfig {
            include_raw_values: IncludeRawValues::Disabled,
            cpu_threads: 2,
            io_threads: 1,
            ..PipelineConfig::default()
        });
        let report = pipeline
            .run(
                &source,
                Arc::clone(&plan),
                registry,
                Arc::clone(&gov),
                sink.clone(),
                Arc::clone(&telemetry),
                cancel,
            )
            .unwrap();
        assert_eq!(report.objects_processed, 2);
        assert!(report.findings_emitted >= 2);

        let summary = sink.finalize().unwrap();
        assert_eq!(summary.affected_objects, 1);
        assert_eq!(summary.clean_objects, 1);
        assert_eq!(summary.errored_objects, 0);
        assert_eq!(summary.total_occurrences, report.findings_emitted);

        let output = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("value_hmac"));
        assert!(!output.contains("4276-3800-1234-5679"));
        assert!(!output.contains("SECRET_TOKEN_XYZ"));
        if format == StreamExportFormat::Sarif {
            let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
            assert_eq!(parsed["version"], "2.1.0");
            assert_eq!(
                parsed["runs"][0]["results"].as_array().unwrap().len(),
                usize::try_from(summary.total_occurrences).unwrap()
            );
        }
    }
}

#[test]
fn multithreaded_streaming_export_with_plugin_faults_and_empty_sarif() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();

    // Empty SARIF scan must still produce valid JSON
    {
        let (writer, buf) = SharedBufferWriter::new();
        let sink = StreamingExportSink::new(
            Box::new(writer),
            &plan,
            &packs,
            Arc::clone(&gov),
            StreamingExportConfig {
                format: StreamExportFormat::Sarif,
                ..StreamingExportConfig::default()
            },
        )
        .unwrap();
        let summary = sink.finalize().unwrap();
        assert_eq!(summary.total_occurrences, 0);
        let parsed: serde_json::Value = serde_json::from_slice(&buf.lock().unwrap()).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(
            parsed["runs"][0]["results"].as_array().unwrap().as_slice(),
            &[] as &[serde_json::Value]
        );
    }

    // Multi-threaded concurrent worker writes + plugin fault aggregation
    let (writer, buf) = SharedBufferWriter::new();
    let sink = Arc::new(
        StreamingExportSink::new(
            Box::new(writer),
            &plan,
            &packs,
            Arc::clone(&gov),
            StreamingExportConfig {
                format: StreamExportFormat::Jsonl,
                ..StreamingExportConfig::default()
            },
        )
        .unwrap(),
    );

    let mut handles = Vec::new();
    for worker_id in 0..4usize {
        let s = Arc::clone(&sink);
        handles.push(thread::spawn(move || {
            let mut w = s.open_worker_writer(worker_id).unwrap();
            for j in 0..5u64 {
                let obj_id = (worker_id as u64) * 100 + j;
                let rec = sample_card_finding(
                    obj_id,
                    &format!("file:///tmp/w{worker_id}_{j}.txt"),
                    vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
                );
                let mut sum = ObjectScanSummary::new(
                    obj_id,
                    format!("file:///tmp/w{worker_id}_{j}.txt"),
                    ObjectStatus::Affected,
                );
                sum.occurrence_count = 1;
                w.emit_batch(FindingBatch::new(vec![rec], vec![sum], vec![]))
                    .unwrap();
            }
            w.flush().unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    sink.report_plugin_fault(PluginFaultSummary {
        plugin_id: String::from("test.plugin"),
        fault_count: 2,
        disabled_faulted: false,
        last_error: Some(String::from("timeout")),
    })
    .unwrap();

    let summary = sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 20);
    assert_eq!(summary.total_occurrences, 20);
    assert_eq!(summary.plugin_faults.len(), 1);
    assert_eq!(summary.plugin_faults[0].fault_count, 2);

    let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 20);
    for line in text.lines() {
        let dto: ExportFindingDto = serde_json::from_str(line).unwrap();
        assert_eq!(dto.raw_value, None);
    }

    sink.close();
    assert!(sink.open_worker_writer(0).is_err());
    assert!(sink.finalize().is_err());
}

fn build_pack_with_card_labels(name_en: &str, name_ru: &str, desc_en: &str, desc_ru: &str) -> Pack {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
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
        format!("detector-payment-card-name = {name_en}\ndetector-payment-card-description = {desc_en}\n"),
    );
    locales.insert(
        "ru",
        format!("detector-payment-card-name = {name_ru}\ndetector-payment-card-description = {desc_ru}\n"),
    );

    let payload = cbor!({
        "pack_id" => "ads.test.override",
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

#[test]
fn f1_source_pack_localization_takes_precedence_over_fallback_packs() {
    let source_pack = Arc::new(load_test_pack());
    let fallback_pack = build_pack_with_card_labels(
        "Fallback Card",
        "Резервная карта",
        "Fallback desc",
        "Резервное описание",
    );
    let plan = DetectionPlan::from_sources_with_options(
        [(ads_pack::PackSourceKind::Builtin, source_pack)],
        &BTreeSet::new(),
        &PlanOptions::default(),
    )
    .unwrap();
    let gov = test_governor();
    let (writer, buf) = SharedBufferWriter::new();
    let sink = StreamingExportSink::new(
        Box::new(writer),
        &plan,
        &[fallback_pack],
        gov,
        StreamingExportConfig {
            format: StreamExportFormat::Sarif,
            localizer: Localizer::new("ru"),
            ..StreamingExportConfig::default()
        },
    )
    .unwrap();
    sink.finalize().unwrap();
    let sarif: serde_json::Value = serde_json::from_slice(&buf.lock().unwrap()).unwrap();
    let rule = &sarif["runs"][0]["tool"]["driver"]["rules"][0];
    assert_eq!(rule["shortDescription"]["text"], "Банковская карта");
    assert_eq!(
        rule["fullDescription"]["text"],
        "Выявляет 16-значные номера банковских карт."
    );
}

#[test]
fn f2_csv_context_header_matches_russian_subtag_only() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();

    for (locale, expected_ctx) in [
        ("run", "Context"),
        ("ru-RU", "Контекст"),
        ("ru", "Контекст"),
    ] {
        let (writer, buf) = SharedBufferWriter::new();
        let sink = StreamingExportSink::new(
            Box::new(writer),
            &plan,
            &packs,
            Arc::clone(&gov),
            StreamingExportConfig {
                format: StreamExportFormat::Csv,
                localizer: Localizer::new(locale),
                ..StreamingExportConfig::default()
            },
        )
        .unwrap();
        sink.finalize().unwrap();
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        let header = text.lines().next().unwrap();
        assert!(
            header.ends_with(&format!(",{expected_ctx}")),
            "locale={locale} produced unexpected header: {header}"
        );
    }
}

#[test]
fn f3_percent_encode_sarif_uri_preserves_authority_colon_and_at() {
    assert_eq!(
        percent_encode_sarif_uri("https://user@example.com:8443/my folder/file #1.txt"),
        "https://user@example.com:8443/my%20folder/file%20%231.txt"
    );
    assert_eq!(
        percent_encode_sarif_uri("s3://bucket-name/folder with spaces/a:b.csv"),
        "s3://bucket-name/folder%20with%20spaces/a%3Ab.csv"
    );
    assert_eq!(
        percent_encode_sarif_uri("http://localhost:8080"),
        "http://localhost:8080"
    );
}

#[test]
fn streaming_sink_accepts_arc_packs_slice() {
    let (plan, packs) = build_test_plan();
    let shared_packs: Vec<Arc<Pack>> = packs.into_iter().map(Arc::new).collect();
    let gov = test_governor();
    let (writer, buf) = SharedBufferWriter::new();
    let sink = StreamingExportSink::new_with_packs(
        Box::new(writer),
        &plan,
        &shared_packs,
        gov,
        StreamingExportConfig {
            format: StreamExportFormat::Sarif,
            localizer: Localizer::new("ru"),
            ..StreamingExportConfig::default()
        },
    )
    .unwrap();
    sink.finalize().unwrap();
    let sarif: serde_json::Value = serde_json::from_slice(&buf.lock().unwrap()).unwrap();
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["shortDescription"]["text"],
        "Банковская карта"
    );
}

#[test]
fn streaming_include_value_hmac_opt_in_and_skipped_by_reason() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();
    let (_, hmac_hex) = sample_hmac();
    assert_eq!(hmac_hex.len(), 64);

    for fmt in [
        StreamExportFormat::Jsonl,
        StreamExportFormat::Csv,
        StreamExportFormat::Sarif,
    ] {
        let (writer, buf) = SharedBufferWriter::new();
        let config = StreamingExportConfig {
            format: fmt,
            localizer: Localizer::new("en"),
            include_raw_values: false,
            include_value_hmac: true,
            excel_bom: false,
            tool_version: String::from("0.1.0"),
        };
        let sink =
            StreamingExportSink::new(Box::new(writer), &plan, &packs, Arc::clone(&gov), config)
                .unwrap();

        let mut w = sink.open_worker_writer(0).unwrap();
        let finding = sample_card_finding(
            1,
            "file:///tmp/cards.txt",
            vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        );
        let mut s_hit = ObjectScanSummary::new(1, "file:///tmp/cards.txt", ObjectStatus::Affected);
        s_hit.occurrence_count = 1;
        s_hit.format = Some(String::from("text"));

        let mut s_skip = ObjectScanSummary::new(2, "file:///tmp/locked.pdf", ObjectStatus::Skipped);
        s_skip.skip_reason = Some(ads_sink::SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("unmappable_font:/SecretFontName"),
            suggested_plugin: None,
        });

        w.emit_batch(FindingBatch::new(
            vec![finding],
            vec![s_hit, s_skip],
            vec![],
        ))
        .unwrap();
        w.flush().unwrap();

        let summary = sink.finalize().unwrap();
        assert_eq!(summary.skipped_objects, 1);
        assert_eq!(
            summary.skipped_by_reason.values().sum::<u64>(),
            summary.skipped_objects
        );
        assert_eq!(
            summary
                .skipped_by_reason
                .get("escalation_unavailable:pdf:unmappable_font"),
            Some(&1)
        );

        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains(&hmac_hex),
            "format={fmt:?} missing 64-hex value_hmac: {text}"
        );
        assert!(
            !text.contains("4276-3800-1234-5679"),
            "format={fmt:?} leaked raw value"
        );
        match fmt {
            StreamExportFormat::Jsonl => {
                let dto: ExportFindingDto =
                    serde_json::from_str(text.lines().next().unwrap()).unwrap();
                assert_eq!(dto.value_hmac.as_deref(), Some(hmac_hex.as_str()));
                assert_eq!(dto.raw_value, None);
            }
            StreamExportFormat::Csv => {
                let mut lines = text.lines();
                let header: Vec<&str> = lines.next().unwrap().split(',').collect();
                let row: Vec<&str> = lines.next().unwrap().split(',').collect();
                assert_eq!(header.last().copied(), Some("Value HMAC"));
                assert_eq!(row.last().copied(), Some(hmac_hex.as_str()));
            }
            StreamExportFormat::Sarif => {
                let sarif: serde_json::Value = serde_json::from_str(&text).unwrap();
                let props = &sarif["runs"][0]["results"][0]["properties"];
                assert_eq!(props["valueHmac"], hmac_hex);
                assert!(props.get("rawValue").is_none());
            }
        }
    }
}

#[test]
fn streaming_sink_accumulates_hybrid_gave_up_count() {
    let (plan, packs) = build_test_plan();
    let gov = test_governor();
    let (writer, _buf) = SharedBufferWriter::new();
    let sink = StreamingExportSink::new(
        Box::new(writer),
        &plan,
        &packs,
        gov,
        StreamingExportConfig {
            format: StreamExportFormat::Jsonl,
            ..StreamingExportConfig::default()
        },
    )
    .unwrap();

    sink.report_hybrid_gave_up(0).expect("zero delta");
    sink.report_hybrid_gave_up(6).expect("first delta");
    sink.report_hybrid_gave_up(9).expect("second delta");

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.hybrid_gave_up_count, 15);

    sink.close();
    assert_eq!(
        sink.report_hybrid_gave_up(1),
        Err(ads_sink::SinkError::Closed)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn multithreaded_pipeline_propagates_hybrid_gave_up_to_streaming_export_sink() {
    use std::sync::atomic::AtomicBool;

    use ads_extract::ExtractorRegistry;
    use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
    use ads_mem::{MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_sink::TelemetryTracker;
    use tempfile::TempDir;

    let sk = SigningKey::from_bytes(&[14u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let scoring = ScoringConfig {
        prior: 0.0,
        report_threshold: 0.5,
        pattern_llr: 2.0,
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
    let mask_val = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::PreserveFormat,
        keep_first: 2,
        keep_last: 2,
        mask_char: '*',
    })
    .unwrap();
    let normalizer = ciborium::Value::serialized(&Normalizer::Raw).unwrap();
    let validators = ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap();
    let recognizer = ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap();
    let scoring_val = ciborium::Value::serialized(&scoring).unwrap();

    let mut owned_keys = Vec::with_capacity(66);
    let mut owned_pats = Vec::with_capacity(66);
    for i in 0..64 {
        owned_keys.push(format!("stress.rule.{i:02}"));
        if i == 0 {
            owned_pats.push(String::from(r"[ab]{1,18}a[ab]{1,18}Z"));
        } else {
            owned_pats.push(format!(r"R{i:02}[A-Z]{{4}}[0-9]{{4}}"));
        }
    }
    owned_keys.push(String::from("stress.dense.overlap"));
    owned_pats.push(String::from(r"\d{2,4}"));
    owned_keys.push(String::from("stress.card"));
    owned_pats.push(String::from(r"\d{4} \d{4} \d{4} \d{4}"));

    let mut detectors = Vec::with_capacity(66);
    for i in 0..owned_keys.len() {
        let boundary = if i == 65 {
            BoundaryRule::symmetric(BoundarySpec::Digit)
        } else {
            BoundaryRule::default()
        };
        detectors.push(
            cbor!({
                "key" => owned_keys[i].as_str(),
                "version" => "1.0.0",
                "severity" => "medium",
                "category" => "stress",
                "jurisdiction" => "global",
                "pattern" => owned_pats[i].as_str(),
                "capabilities_required" => [],
                "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
                "normalizer" => normalizer.clone(),
                "normalizer_version" => 1u64,
                "validators" => validators.clone(),
                "recognizer" => recognizer.clone(),
                "scoring" => scoring_val.clone(),
                "mask_default" => mask_val.clone(),
            })
            .unwrap(),
        );
    }

    let payload = cbor!({
        "pack_id" => "ads.stress.export",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => detectors,
        "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
        "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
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
    let pack = Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
    let plan = Arc::new(DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new()).unwrap());

    let mut thrash = String::with_capacity(140_000);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for idx in 0..120_000 {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        thrash.push(if (rng >> 63) == 1 { 'a' } else { 'b' });
        if idx > 0 && idx % 30_000 == 0 {
            thrash.push('Z');
        }
    }
    thrash.push('Z');

    let input_dir = TempDir::new().unwrap();
    std::fs::write(input_dir.path().join("thrash_a.txt"), &thrash).unwrap();
    std::fs::write(input_dir.path().join("thrash_b.txt"), &thrash).unwrap();

    let caps = PoolCapacities {
        compute_scratch: 16 * 1024 * 1024,
        chunk_slab_arena: 16 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        findings_stream: 16 * 1024 * 1024,
    };
    let total =
        caps.compute_scratch + caps.chunk_slab_arena + caps.container_state + caps.findings_stream;
    let gov = Arc::new(MemoryGovernor::from_plan(MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: total.max(64 * 1024 * 1024),
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: total.max(64 * 1024 * 1024),
        total_budget_bytes: total,
        pools: caps,
        container_admission_slots: 2,
        io_threads: 1,
        cpu_threads: 2,
    }));
    let telemetry = Arc::new(TelemetryTracker::new());
    let (writer, _buf) = SharedBufferWriter::new();
    let sink = Arc::new(
        StreamingExportSink::with_telemetry_packs(
            Box::new(writer),
            &plan,
            &[pack],
            Arc::clone(&gov),
            Arc::clone(&telemetry),
            StreamingExportConfig {
                format: StreamExportFormat::Jsonl,
                ..StreamingExportConfig::default()
            },
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![input_dir.path().to_path_buf()]))
        .expect("fs source");
    let pipeline = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        ..PipelineConfig::default()
    });
    let report = pipeline
        .run(
            &source,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            Arc::clone(&gov),
            Arc::clone(&sink) as Arc<dyn ResultSink>,
            Arc::clone(&telemetry),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("multithreaded streaming run");

    assert!(
        report.hybrid_gave_up_count > 0,
        "expected multithreaded streaming run to trigger HybridDfa GaveUp"
    );
    let summary = sink.finalize().expect("finalize streaming sink");
    assert_eq!(summary.hybrid_gave_up_count, report.hybrid_gave_up_count);
}

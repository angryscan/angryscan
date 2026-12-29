use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ads_config::Localizer;
use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
use ads_export::{
    ExportDistinctValueDto, ExportError, ExportFindingDto, ExportFormat, ExportGroupBy,
    PostScanExportOptions, RevealExportStatus, RevealOnExportContext, StreamExportFormat,
    StreamingExportConfig, StreamingExportSink, export_scan_to_writer,
};
use ads_extract::ExtractorRegistry;
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::ZipArchive;
use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{DetectionPlanCatalog, FlatFileLocatorResolver, KeyStore, LedgerMasterKey};
use ads_sink::{
    FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink, ScanLifecycleState,
    TelemetryTracker,
};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, DistinctStreamError, ScanStore,
    ScanStoreConfig,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment, MaskedPreview,
    NORMALIZER_VERSION_V1, Normalizer, ReadPlan, Severity, compute_key_id, compute_value_hmac,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

const RAW_CARD: &str = "4276-3800-1234-5679";
const RAW_CARD_DIGITS: &str = "4276380012345679";
const RAW_TOKEN: &str = "MySecretToken-998877";
const MASKED_CARD: &str = "4276-****-****-5679";
const MASKED_TOKEN: &str = "********************";
const TEST_MASTER_KEY: [u8; 32] = [0x5Au8; 32];

const FORMULA_TRIGGERS: [&str; 6] = [
    "=CMD|' /C calc'!A0",
    "+1+1",
    "-2+3",
    "@SUM(1+1)*cmd|' /C calc'!A0",
    "\t=1+1",
    "\r=1+1",
];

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

fn sign_pack_cbor(sk: &SigningKey, payload: &ciborium::Value) -> Pack {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(payload, &mut cbor_bytes).unwrap();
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

fn default_test_scoring() -> ScoringConfig {
    ScoringConfig {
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
    }
}

fn load_card_test_pack() -> Pack {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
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
        "scoring" => ciborium::Value::serialized(&default_test_scoring()).unwrap(),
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
        "pack_id" => "ads.test.privacy",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [card_det],
        "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
        "locales" => locales
    })
    .unwrap();

    sign_pack_cbor(&sk, &payload)
}

fn build_card_and_token_plan() -> (Arc<DetectionPlan>, Vec<Pack>) {
    let plan_pack = Arc::new(load_card_test_pack());
    let extra_pack = load_card_test_pack();
    let opts = PlanOptions {
        user_signatures: vec![UserSignature {
            key: String::from("custom.secret_token"),
            literal: String::from(RAW_TOKEN),
            severity: Severity::Critical,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::default(),
        }],
        ..PlanOptions::default()
    };
    let plan = DetectionPlan::from_sources_with_options(
        [(PackSourceKind::Builtin, plan_pack)],
        &BTreeSet::new(),
        &opts,
    )
    .unwrap();
    (Arc::new(plan), vec![extra_pack])
}

fn build_manifest_from_plan(plan: &DetectionPlan) -> Vec<DetectorManifestEntry> {
    let mut manifest: Vec<DetectorManifestEntry> = plan
        .detectors()
        .iter()
        .map(|resolved| DetectorManifestEntry {
            detector_id: resolved.id,
            key: resolved.detector.key.clone(),
            category: resolved.detector.category.clone(),
            severity: resolved.detector.severity,
            jurisdiction: Some(resolved.detector.jurisdiction.clone()),
            normalizer: resolved.detector.normalizer,
            normalizer_version: resolved.detector.normalizer_version,
        })
        .collect();
    for (idx, sig) in plan.user_signatures().iter().enumerate() {
        let detector_id = DetectorId(u16::try_from(plan.detectors().len() + idx).unwrap());
        manifest.push(DetectorManifestEntry {
            detector_id,
            key: sig.key.clone(),
            category: String::from("user_signature"),
            severity: sig.severity,
            jurisdiction: None,
            normalizer: if sig.case_insensitive {
                Normalizer::UnicodeLowerCollapseWs
            } else {
                Normalizer::Raw
            },
            normalizer_version: NORMALIZER_VERSION_V1,
        });
    }
    manifest
}

fn make_store_config(plan: &DetectionPlan, include_raw_values: bool) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&TEST_MASTER_KEY),
        plan_fingerprint: [0xCD; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest: build_manifest_from_plan(plan),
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

fn hmac_hex_lower(hmac: &Hmac256) -> String {
    let mut s = String::with_capacity(64);
    for b in hmac.0 {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hmac_hex_upper(hmac: &Hmac256) -> String {
    let mut s = String::with_capacity(64);
    for b in hmac.0 {
        let _ = write!(s, "{b:02X}");
    }
    s
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|window| {
        window
            .iter()
            .zip(needle_lower.iter())
            .all(|(b, n)| b.to_ascii_lowercase() == *n)
    })
}

fn assert_bytes_clean(bytes: &[u8], hmacs: &[Hmac256], context: &str) {
    assert!(
        !contains_ascii_case_insensitive(bytes, b"value_hmac"),
        "{context}: leaked 'value_hmac' substring"
    );
    assert!(
        !bytes
            .windows(RAW_CARD.len())
            .any(|w| w == RAW_CARD.as_bytes()),
        "{context}: leaked raw card {RAW_CARD}"
    );
    assert!(
        !bytes
            .windows(RAW_CARD_DIGITS.len())
            .any(|w| w == RAW_CARD_DIGITS.as_bytes()),
        "{context}: leaked normalized card digits {RAW_CARD_DIGITS}"
    );
    assert!(
        !bytes
            .windows(RAW_TOKEN.len())
            .any(|w| w == RAW_TOKEN.as_bytes()),
        "{context}: leaked raw token {RAW_TOKEN}"
    );

    for hmac in hmacs {
        let lower = hmac_hex_lower(hmac);
        let upper = hmac_hex_upper(hmac);
        assert!(
            !bytes.windows(32).any(|w| w == hmac.0),
            "{context}: leaked 32 raw bytes of value_hmac"
        );
        assert!(
            !bytes.windows(64).any(|w| w == lower.as_bytes()),
            "{context}: leaked lowercase hex digest of value_hmac ({lower})"
        );
        assert!(
            !bytes.windows(64).any(|w| w == upper.as_bytes()),
            "{context}: leaked uppercase hex digest of value_hmac ({upper})"
        );
    }
}

fn read_all_zip_entries(xlsx_bytes: Vec<u8>) -> BTreeMap<String, Vec<u8>> {
    let src: Arc<dyn RandomAccessSource> = Arc::new(xlsx_bytes);
    let archive = ZipArchive::open(src).unwrap();
    let mut map = BTreeMap::new();
    for meta in archive.entries() {
        let mut reader = archive.open_entry_reader(meta).unwrap();
        let mut content = Vec::new();
        reader.read_to_end(&mut content).unwrap();
        map.insert(meta.name.clone(), content);
    }
    map
}

fn assert_xlsx_clean(
    xlsx_bytes: Vec<u8>,
    hmacs: &[Hmac256],
    context: &str,
) -> BTreeMap<String, String> {
    assert_bytes_clean(
        &xlsx_bytes,
        hmacs,
        &format!("{context} (raw zip container)"),
    );
    let entries = read_all_zip_entries(xlsx_bytes);
    assert!(
        entries.contains_key("xl/workbook.xml"),
        "{context}: missing xl/workbook.xml"
    );
    assert!(
        entries.keys().any(|k| k.starts_with("xl/worksheets/")),
        "{context}: missing xl/worksheets/*"
    );
    assert!(
        entries.keys().any(|k| k.starts_with("docProps/")),
        "{context}: missing docProps/*"
    );

    let mut xml_map = BTreeMap::new();
    for (name, raw) in entries {
        assert_bytes_clean(&raw, hmacs, &format!("{context} -> zip entry {name}"));
        if let Ok(text) = String::from_utf8(raw) {
            xml_map.insert(name, text);
        }
    }
    xml_map
}

fn path_to_file_uri(path: &Path) -> String {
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

fn collect_store_hmacs(store: &ScanStore) -> Vec<Hmac256> {
    let snapshot = store.live_index_snapshot();
    let mut hmacs = Vec::new();
    for (_seg_idx, seg) in snapshot.iter_segments() {
        for &obj_id in &seg.object_ids {
            let findings = store.read_object_findings(obj_id).unwrap();
            for f in findings {
                if !hmacs.contains(&f.value_hmac) {
                    hmacs.push(f.value_hmac);
                }
            }
        }
    }
    hmacs
}

fn run_corpus_store_scan(
    scan_input_dir: &Path,
    scans_root: &Path,
    plan: &Arc<DetectionPlan>,
    gov: &Arc<MemoryGovernor>,
    include_raw_in_store: IncludeRawValues,
) -> PathBuf {
    let store_bool = include_raw_in_store == IncludeRawValues::Enabled;
    let store = Arc::new(
        ScanStore::create(
            scans_root,
            make_store_config(plan, store_bool),
            Arc::clone(gov),
        )
        .unwrap(),
    );
    let scan_dir = store.scan_dir().to_path_buf();

    let source =
        FsDataSource::new(FsDiscoveryConfig::new(vec![scan_input_dir.to_path_buf()])).unwrap();
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let telemetry = Arc::new(TelemetryTracker::new());
    let cancel = Arc::new(AtomicBool::new(false));
    let pipeline = ScanPipeline::new(PipelineConfig {
        include_raw_values: include_raw_in_store,
        master_key: TEST_MASTER_KEY,
        cpu_threads: 2,
        io_threads: 1,
        ..PipelineConfig::default()
    });
    let sink: Arc<dyn ResultSink> = Arc::clone(&store) as Arc<dyn ResultSink>;
    let report = pipeline
        .run(
            &source,
            Arc::clone(plan),
            registry,
            Arc::clone(gov),
            sink,
            telemetry,
            cancel,
        )
        .unwrap();
    assert_eq!(report.objects_processed, 3);
    assert_eq!(report.findings_emitted, 3);
    store.finalize().unwrap();
    scan_dir
}

fn audit_post_scan_formats_for_locale(
    ro: &ScanStore,
    packs: &[Pack],
    hmacs: &[Hmac256],
    locale: &str,
    store_bool: bool,
) {
    let localizer = Localizer::new(locale);
    let tag = format!("store_raw={store_bool}, locale={locale}");
    audit_post_scan_text_formats(ro, packs, hmacs, &localizer, &tag);
    audit_post_scan_rich_formats(ro, packs, hmacs, localizer, &tag);
}

fn audit_post_scan_text_formats(
    ro: &ScanStore,
    packs: &[Pack],
    hmacs: &[Hmac256],
    localizer: &Localizer,
    tag: &str,
) {
    for group_by in [ExportGroupBy::Occurrence, ExportGroupBy::Value] {
        let mut buf = Vec::new();
        export_scan_to_writer(
            ro,
            &mut buf,
            &PostScanExportOptions {
                format: ExportFormat::Jsonl,
                group_by,
                localizer: localizer.clone(),
                packs,
                include_raw_values: false,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        assert_bytes_clean(&buf, hmacs, &format!("JSONL ({group_by:?}, {tag})"));
        let text = String::from_utf8(buf).unwrap();
        let expected_lines = match group_by {
            ExportGroupBy::Occurrence => 3,
            ExportGroupBy::Value => 2,
        };
        assert_eq!(text.lines().count(), expected_lines);
        assert!(text.contains(MASKED_CARD));
        assert!(text.contains(MASKED_TOKEN));
    }

    for group_by in [ExportGroupBy::Occurrence, ExportGroupBy::Value] {
        let mut buf = Vec::new();
        export_scan_to_writer(
            ro,
            &mut buf,
            &PostScanExportOptions {
                format: ExportFormat::Csv,
                group_by,
                localizer: localizer.clone(),
                packs,
                include_raw_values: false,
                excel_bom: true,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        assert!(buf.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert_bytes_clean(&buf, hmacs, &format!("CSV ({group_by:?}, {tag})"));
        let text = std::str::from_utf8(&buf[3..]).unwrap();
        let expected_lines = match group_by {
            ExportGroupBy::Occurrence => 4,
            ExportGroupBy::Value => 3,
        };
        assert_eq!(text.lines().count(), expected_lines);
        assert!(text.contains(MASKED_CARD));
        assert!(text.contains(MASKED_TOKEN));
    }
}

fn audit_post_scan_rich_formats(
    ro: &ScanStore,
    packs: &[Pack],
    hmacs: &[Hmac256],
    localizer: Localizer,
    tag: &str,
) {
    let mut sarif_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut sarif_buf,
        &PostScanExportOptions {
            format: ExportFormat::Sarif,
            localizer: localizer.clone(),
            packs,
            include_raw_values: false,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    assert_bytes_clean(&sarif_buf, hmacs, &format!("SARIF ({tag})"));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_buf).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 3);

    let mut html_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut html_buf,
        &PostScanExportOptions {
            format: ExportFormat::Html,
            localizer: localizer.clone(),
            packs,
            include_raw_values: false,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    assert_bytes_clean(&html_buf, hmacs, &format!("HTML ({tag})"));
    let html = String::from_utf8(html_buf).unwrap();
    let html_lower = html.to_ascii_lowercase();
    assert!(
        !html_lower.contains("http://"),
        "HTML must have 0 http:// links"
    );
    assert!(
        !html_lower.contains("https://"),
        "HTML must have 0 https:// links"
    );
    assert!(html.contains("<svg"), "HTML must contain inline SVG charts");
    assert!(
        html.contains("class=\"kpis\""),
        "HTML must contain KPI section"
    );
    assert!(
        html.contains("class=\"card\""),
        "HTML must contain KPI cards"
    );
    assert!(html.contains(MASKED_CARD));
    assert!(html.contains(MASKED_TOKEN));

    let mut xlsx_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut xlsx_buf,
        &PostScanExportOptions {
            format: ExportFormat::Xlsx,
            localizer,
            packs,
            include_raw_values: false,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let xml_entries = assert_xlsx_clean(xlsx_buf, hmacs, &format!("XLSX ({tag})"));
    let sheet_findings = xml_entries.get("xl/worksheets/sheet4.xml").unwrap();
    assert!(sheet_findings.contains(MASKED_CARD));
    assert!(sheet_findings.contains(MASKED_TOKEN));
}

fn audit_streaming_formats(
    scan_input_dir: &Path,
    plan: &Arc<DetectionPlan>,
    packs: &[Pack],
    gov: &Arc<MemoryGovernor>,
    hmacs: &[Hmac256],
) {
    for include_raw_in_pipeline in [IncludeRawValues::Disabled, IncludeRawValues::Enabled] {
        for locale in ["en", "ru"] {
            for format in [
                StreamExportFormat::Jsonl,
                StreamExportFormat::Csv,
                StreamExportFormat::Sarif,
            ] {
                let (writer, buf) = SharedBufferWriter::new();
                let sink = Arc::new(
                    StreamingExportSink::new(
                        Box::new(writer),
                        plan,
                        packs,
                        Arc::clone(gov),
                        StreamingExportConfig {
                            format,
                            localizer: Localizer::new(locale),
                            include_raw_values: false,
                            include_value_hmac: false,
                            excel_bom: format == StreamExportFormat::Csv,
                            tool_version: String::from("0.1.0"),
                        },
                    )
                    .unwrap(),
                );
                let source =
                    FsDataSource::new(FsDiscoveryConfig::new(vec![scan_input_dir.to_path_buf()]))
                        .unwrap();
                let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
                let telemetry = Arc::new(TelemetryTracker::new());
                let cancel = Arc::new(AtomicBool::new(false));
                let pipeline = ScanPipeline::new(PipelineConfig {
                    include_raw_values: include_raw_in_pipeline,
                    master_key: TEST_MASTER_KEY,
                    cpu_threads: 2,
                    io_threads: 1,
                    ..PipelineConfig::default()
                });
                let report = pipeline
                    .run(
                        &source,
                        Arc::clone(plan),
                        registry,
                        Arc::clone(gov),
                        sink.clone(),
                        telemetry,
                        cancel,
                    )
                    .unwrap();
                assert_eq!(report.findings_emitted, 3);
                let summary = sink.finalize().unwrap();
                assert_eq!(summary.total_occurrences, 3);

                let bytes = buf.lock().unwrap().clone();
                assert_bytes_clean(
                    &bytes,
                    hmacs,
                    &format!(
                        "Streaming {format:?} (pipeline_raw={include_raw_in_pipeline:?}, locale={locale})"
                    ),
                );
            }
        }
    }
}

#[test]
fn cross_exporter_privacy_audit_excludes_hmac_and_raw_by_default() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_card_and_token_plan();

    let scan_input_dir = tmp.path().join("corpus");
    fs::create_dir_all(&scan_input_dir).unwrap();
    fs::write(
        scan_input_dir.join("secrets_1.txt"),
        format!("primary card={RAW_CARD} token={RAW_TOKEN}\n"),
    )
    .unwrap();
    fs::write(
        scan_input_dir.join("secrets_2.txt"),
        format!("repeat card={RAW_CARD}\n"),
    )
    .unwrap();
    fs::write(
        scan_input_dir.join("clean.txt"),
        "nothing sensitive in this plain document\n",
    )
    .unwrap();

    let key_id = compute_key_id(&TEST_MASTER_KEY);
    let expected_card_hmac = compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "payment.card",
        1,
        RAW_CARD_DIGITS.as_bytes(),
    );
    let expected_token_hmac = compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "custom.secret_token",
        1,
        RAW_TOKEN.as_bytes(),
    );

    for include_raw_in_store in [IncludeRawValues::Disabled, IncludeRawValues::Enabled] {
        let store_bool = include_raw_in_store == IncludeRawValues::Enabled;
        let scans_root = tmp.path().join(if store_bool {
            "scans_raw_enabled"
        } else {
            "scans_raw_disabled"
        });
        let scan_dir = run_corpus_store_scan(
            &scan_input_dir,
            &scans_root,
            &plan,
            &gov,
            include_raw_in_store,
        );
        let ro = ScanStore::open_readonly(&scan_dir).unwrap();
        let hmacs = collect_store_hmacs(&ro);
        assert!(hmacs.contains(&expected_card_hmac));
        assert!(hmacs.contains(&expected_token_hmac));

        for locale in ["en", "ru"] {
            audit_post_scan_formats_for_locale(&ro, &packs, &hmacs, locale, store_bool);
        }
    }

    audit_streaming_formats(
        &scan_input_dir,
        &plan,
        &packs,
        &gov,
        &[expected_card_hmac, expected_token_hmac],
    );
}

fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, String> {
    let bytes = input.as_bytes();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut field_started_quoted = false;
    let mut at_field_start = true;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if in_quotes {
            if ch == '"' {
                let next_idx = i + ch_len;
                if next_idx < bytes.len() && bytes[next_idx] == b'"' {
                    field.push('"');
                    i = next_idx + 1;
                    continue;
                }
                in_quotes = false;
                i += ch_len;
                continue;
            }
            field.push(ch);
            i += ch_len;
            continue;
        }

        if at_field_start && ch == '"' {
            in_quotes = true;
            field_started_quoted = true;
            at_field_start = false;
            i += ch_len;
            continue;
        }

        if ch == ',' {
            current_row.push(std::mem::take(&mut field));
            field_started_quoted = false;
            at_field_start = true;
            i += ch_len;
            continue;
        }

        if ch == '\n' {
            current_row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut current_row));
            field_started_quoted = false;
            at_field_start = true;
            i += ch_len;
            continue;
        }

        if ch == '\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' && at_field_start {
            current_row.push(std::mem::take(&mut field));
            rows.push(std::mem::take(&mut current_row));
            field_started_quoted = false;
            at_field_start = true;
            i += 2;
            continue;
        }

        if field_started_quoted {
            return Err(format!(
                "unexpected char {ch:?} after closing quote at byte {i}"
            ));
        }
        field.push(ch);
        at_field_start = false;
        i += ch_len;
    }

    if in_quotes {
        return Err(String::from("unterminated quoted CSV field"));
    }
    if !at_field_start || !current_row.is_empty() || !field.is_empty() {
        current_row.push(field);
        rows.push(current_row);
    }
    Ok(rows)
}

fn build_formula_detector_pack() -> Pack {
    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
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

    let mut detectors = Vec::new();
    let mut ftl = String::new();
    let ftl_triggers = [
        "=CMD|' /C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(1+1)*cmd|' /C calc'!A0",
        r#"{"\u0009"}=1+1"#,
        r#"{"\u000D"}=1+1"#,
    ];
    for (idx, ftl_name) in ftl_triggers.iter().enumerate() {
        let key = format!("formula.det{idx}");
        let det = cbor!({
            "key" => key.as_str(),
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
            "scoring" => ciborium::Value::serialized(&default_test_scoring()).unwrap(),
            "mask_default" => mask_val.clone()
        })
        .unwrap();
        detectors.push(det);
        let _ = writeln!(ftl, "detector-formula-det{idx}-name = {ftl_name}");
    }

    let mut locales = BTreeMap::new();
    locales.insert("en", ftl.clone());
    locales.insert("ru", ftl);

    let payload = cbor!({
        "pack_id" => "ads.test.formula",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => detectors,
        "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
        "locales" => locales
    })
    .unwrap();
    sign_pack_cbor(&sk, &payload)
}

fn build_formula_records() -> (Vec<FindingRecord>, Vec<ObjectScanSummary>, Vec<Hmac256>) {
    let key_id = compute_key_id(&TEST_MASTER_KEY);
    let mut records = Vec::new();
    let mut summaries = Vec::new();
    let mut hmacs = Vec::new();

    for (idx, trigger) in FORMULA_TRIGGERS.iter().enumerate() {
        let det_key = format!("formula.det{idx}");
        let raw_val = if idx == 5 {
            String::from(RAW_CARD_DIGITS)
        } else {
            format!("427638001234567{idx}")
        };
        let hmac = compute_value_hmac(&TEST_MASTER_KEY, &key_id, &det_key, 1, raw_val.as_bytes());
        hmacs.push(hmac);

        let path_val = if idx == 0 {
            format!("{trigger}, \"quoted_path\"")
        } else {
            String::from(*trigger)
        };
        let preview_val = if idx == 1 {
            format!("{trigger}, \"quoted_preview\"")
        } else {
            String::from(*trigger)
        };
        let context_val = if idx == 2 {
            format!("{trigger}, \"quoted_ctx\"")
        } else {
            String::from(*trigger)
        };

        let obj_id = u64::try_from(idx + 1).unwrap();
        records.push(FindingRecord {
            object_id: obj_id,
            detector_id: DetectorId(u16::try_from(idx).unwrap()),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: hmac,
            masked_preview: MaskedPreview::new(&preview_val),
            locator: Locator::new(
                &path_val,
                vec![LocatorSegment::FileByteRange { start: 0, end: 16 }],
            ),
            confidence_bp: 9900,
            detector_key: det_key,
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
            raw_value: Some(RAW_CARD.to_owned()),
            sanitized_context: Some(context_val),
        });

        let mut summary = ObjectScanSummary::new(obj_id, &path_val, ObjectStatus::Affected);
        summary.occurrence_count = 1;
        summary.distinct_value_count = 1;
        summary.max_severity = Some(Severity::High);
        summaries.push(summary);
    }

    (records, summaries, hmacs)
}

fn assert_formula_occurrence_rows(rows: &[Vec<String>], tag: &str) {
    assert_eq!(rows.len(), 7, "{tag}: header + 6 trigger rows");
    let header_cols = rows[0].len();
    for (idx, row) in rows.iter().skip(1).enumerate() {
        assert_eq!(row.len(), header_cols);
        let trigger = FORMULA_TRIGGERS[idx];
        let expected_path = if idx == 0 {
            format!("'{trigger}, \"quoted_path\"")
        } else {
            format!("'{trigger}")
        };
        let expected_preview = if idx == 1 {
            format!("'{trigger}, \"quoted_preview\"")
        } else {
            format!("'{trigger}")
        };
        let expected_context = if idx == 2 {
            format!("'{trigger}, \"quoted_ctx\"")
        } else {
            format!("'{trigger}")
        };
        assert_eq!(row[1], expected_path, "{tag} path escaping idx={idx}");
        assert_eq!(
            row[3],
            format!("'{trigger}"),
            "{tag} detector name escaping idx={idx}"
        );
        assert_eq!(row[7], expected_preview, "{tag} preview escaping idx={idx}");
        assert_eq!(row[9], expected_context, "{tag} context escaping idx={idx}");
    }
}

fn assert_streaming_formula_csv(
    plan: &DetectionPlan,
    packs: &[Pack],
    gov: &Arc<MemoryGovernor>,
    records: &[FindingRecord],
    summaries: &[ObjectScanSummary],
    hmacs: &[Hmac256],
) {
    for excel_bom in [true, false] {
        let (writer, buf) = SharedBufferWriter::new();
        let sink = StreamingExportSink::new(
            Box::new(writer),
            plan,
            packs,
            Arc::clone(gov),
            StreamingExportConfig {
                format: StreamExportFormat::Csv,
                localizer: Localizer::new("en"),
                include_raw_values: false,
                include_value_hmac: false,
                excel_bom,
                tool_version: String::from("0.1.0"),
            },
        )
        .unwrap();
        let mut w = sink.open_worker_writer(0).unwrap();
        w.emit_batch(FindingBatch::new(
            records.to_vec(),
            summaries.to_vec(),
            vec![],
        ))
        .unwrap();
        w.flush().unwrap();
        sink.finalize().unwrap();

        let bytes = buf.lock().unwrap().clone();
        assert_bytes_clean(&bytes, hmacs, "streaming formula CSV");
        let csv_str = if excel_bom {
            assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
            std::str::from_utf8(&bytes[3..]).unwrap()
        } else {
            assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]));
            std::str::from_utf8(&bytes).unwrap()
        };
        let rows = parse_rfc4180_csv(csv_str).unwrap();
        assert_formula_occurrence_rows(&rows, "streaming CSV");
    }
}

#[test]
fn csv_formula_injection_all_prefixes_bom_and_rfc4180_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let pack = Arc::new(build_formula_detector_pack());
    let packs = vec![build_formula_detector_pack()];
    let plan = Arc::new(
        DetectionPlan::from_sources_with_options(
            [(PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap(),
    );

    let (records, summaries, hmacs) = build_formula_records();
    assert_streaming_formula_csv(&plan, &packs, &gov, &records, &summaries, &hmacs);

    let store = ScanStore::create(
        tmp.path().join("scans"),
        make_store_config(&plan, false),
        gov,
    )
    .unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    w.emit_batch(FindingBatch::new(records, summaries, vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    for locale in ["en", "ru"] {
        let mut occ_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut occ_buf,
            &PostScanExportOptions {
                format: ExportFormat::Csv,
                group_by: ExportGroupBy::Occurrence,
                localizer: Localizer::new(locale),
                packs: &packs,
                excel_bom: true,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        assert!(occ_buf.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert_bytes_clean(&occ_buf, &hmacs, "post-scan formula CSV occurrence");
        let rows = parse_rfc4180_csv(std::str::from_utf8(&occ_buf[3..]).unwrap()).unwrap();
        assert_formula_occurrence_rows(&rows, &format!("post-scan CSV ({locale})"));

        let mut distinct_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut distinct_buf,
            &PostScanExportOptions {
                format: ExportFormat::Csv,
                group_by: ExportGroupBy::Value,
                localizer: Localizer::new(locale),
                packs: &packs,
                excel_bom: true,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        assert!(distinct_buf.starts_with(&[0xEF, 0xBB, 0xBF]));
        assert_bytes_clean(&distinct_buf, &hmacs, "post-scan formula CSV distinct");
        let distinct_rows =
            parse_rfc4180_csv(std::str::from_utf8(&distinct_buf[3..]).unwrap()).unwrap();
        assert_eq!(distinct_rows.len(), 7);
        for row in distinct_rows.iter().skip(1) {
            assert_eq!(row.len(), distinct_rows[0].len());
            let det_idx: usize = row[0].strip_prefix("formula.det").unwrap().parse().unwrap();
            let trigger = FORMULA_TRIGGERS[det_idx];
            assert_eq!(row[1], format!("'{trigger}"));
            assert!(row[4].starts_with(&format!("'{trigger}")));
        }
    }
}

fn extract_sheet_names_from_workbook_xml(workbook_xml: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = workbook_xml;
    while let Some(pos) = rest.find("<sheet ") {
        let after = &rest[pos + "<sheet ".len()..];
        let tag_end = after.find('>').unwrap();
        let tag = &after[..tag_end];
        if let Some(name_pos) = tag.find("name=\"") {
            let after_name = &tag[name_pos + "name=\"".len()..];
            let quote_end = after_name.find('"').unwrap();
            names.push(after_name[..quote_end].to_owned());
        }
        rest = &after[tag_end..];
    }
    names
}

fn count_worksheet_rows(sheet_xml: &str) -> usize {
    sheet_xml.matches("<row ").count()
}

fn setup_ten_findings_store(tmp: &TempDir, plan: &DetectionPlan, card_hmac: Hmac256) -> PathBuf {
    let gov = test_governor();
    let store = ScanStore::create(
        tmp.path().join("scans"),
        make_store_config(plan, false),
        gov,
    )
    .unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();

    let mut findings = Vec::new();
    let mut summaries = Vec::new();
    for i in 0..10u64 {
        let obj_id = i + 1;
        let uri = format!("file:///tmp/finding_{i:02}.txt");
        findings.push(FindingRecord {
            object_id: obj_id,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: card_hmac,
            masked_preview: MaskedPreview::new(MASKED_CARD),
            locator: Locator::new(
                &uri,
                vec![LocatorSegment::FileByteRange {
                    start: i * 32,
                    end: i * 32 + 19,
                }],
            ),
            confidence_bp: 9900,
            detector_key: String::from("payment.card"),
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
            raw_value: Some(String::from(RAW_CARD)),
            sanitized_context: Some(format!("ctx_{i:02}")),
        });
        let mut s = ObjectScanSummary::new(obj_id, &uri, ObjectStatus::Affected);
        s.occurrence_count = 1;
        s.distinct_value_count = 1;
        s.max_severity = Some(Severity::High);
        s.format = Some(String::from("text"));
        summaries.push(s);
    }
    w.emit_batch(FindingBatch::new(findings, summaries, vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    scan_dir
}

#[test]
fn xlsx_overflow_creates_numbered_sheets_with_headers_and_zero_lost_rows() {
    let tmp = TempDir::new().unwrap();
    let (plan, packs) = build_card_and_token_plan();
    let key_id = compute_key_id(&TEST_MASTER_KEY);
    let card_hmac = compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "payment.card",
        1,
        RAW_CARD_DIGITS.as_bytes(),
    );

    let scan_dir = setup_ten_findings_store(&tmp, &plan, card_hmac);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();

    for (locale, expected_names) in [
        (
            "en",
            vec![
                "Summary",
                "Affected Objects",
                "Distinct Values",
                "Findings",
                "Findings (2)",
                "Findings (3)",
                "Findings (4)",
            ],
        ),
        (
            "ru",
            vec![
                "Сводка",
                "Затронутые объекты",
                "Уникальные значения",
                "Находки",
                "Находки (2)",
                "Находки (3)",
                "Находки (4)",
            ],
        ),
    ] {
        let localizer = Localizer::new(locale);
        let mut xlsx_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut xlsx_buf,
            &PostScanExportOptions {
                format: ExportFormat::Xlsx,
                localizer: localizer.clone(),
                packs: &packs,
                xlsx_max_rows_per_sheet: 4,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();

        let xml = assert_xlsx_clean(xlsx_buf, &[card_hmac], &format!("XLSX overflow {locale}"));
        let sheet_names =
            extract_sheet_names_from_workbook_xml(xml.get("xl/workbook.xml").unwrap());
        assert_eq!(sheet_names, expected_names);
        for name in &sheet_names {
            assert!(
                name.chars().count() <= 31,
                "sheet name '{name}' exceeds Excel 31-char limit"
            );
        }

        let mut total_data_rows = 0usize;
        let mut combined_findings_xml = String::new();
        for (sheet_idx, expected_data_rows) in [(4usize, 3usize), (5, 3), (6, 3), (7, 1)] {
            let key = format!("xl/worksheets/sheet{sheet_idx}.xml");
            let sheet_xml = xml.get(&key).unwrap();
            let row_count = count_worksheet_rows(sheet_xml);
            assert_eq!(
                row_count,
                expected_data_rows + 1,
                "row count mismatch on {key} ({locale})"
            );
            assert!(sheet_xml.contains(&localizer.t("report-col-object-id")));
            assert!(sheet_xml.contains(&localizer.t("report-col-path")));
            assert!(sheet_xml.contains(&localizer.t("report-col-locator")));
            total_data_rows += row_count - 1;
            combined_findings_xml.push_str(sheet_xml);
        }
        assert_eq!(total_data_rows, 10);
        for i in 0..10u64 {
            assert!(combined_findings_xml.contains(&format!("file:///tmp/finding_{i:02}.txt")));
        }
    }
}

fn setup_paused_scan_store(tmp: &TempDir, plan: &DetectionPlan, card_hmac: Hmac256) -> PathBuf {
    let gov = test_governor();
    let store = ScanStore::create(
        tmp.path().join("scans"),
        make_store_config(plan, false),
        gov,
    )
    .unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f = FindingRecord {
        object_id: 1,
        detector_id: DetectorId(0),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: card_hmac,
        masked_preview: MaskedPreview::new(MASKED_CARD),
        locator: Locator::new(
            "file:///tmp/paused_obj.txt",
            vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
        ),
        confidence_bp: 9900,
        detector_key: String::from("payment.card"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    };
    let mut s = ObjectScanSummary::new(1, "file:///tmp/paused_obj.txt", ObjectStatus::Affected);
    s.occurrence_count = 1;
    s.max_severity = Some(Severity::High);
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store
        .record_state_transition_at(ScanLifecycleState::Paused { epoch: 0 }, 1_750_000_001_000)
        .unwrap();
    scan_dir
}

#[test]
fn paused_scan_distinct_error_and_xlsx_localized_note_both_locales() {
    let tmp = TempDir::new().unwrap();
    let (plan, packs) = build_card_and_token_plan();
    let key_id = compute_key_id(&TEST_MASTER_KEY);
    let card_hmac = compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "payment.card",
        1,
        RAW_CARD_DIGITS.as_bytes(),
    );

    let scan_dir = setup_paused_scan_store(&tmp, &plan, card_hmac);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    for (locale, expected_sheets) in [
        (
            "en",
            vec!["Summary", "Affected Objects", "Distinct Values", "Findings"],
        ),
        (
            "ru",
            vec![
                "Сводка",
                "Затронутые объекты",
                "Уникальные значения",
                "Находки",
            ],
        ),
    ] {
        let localizer = Localizer::new(locale);
        for format in [ExportFormat::Jsonl, ExportFormat::Csv] {
            let err = export_scan_to_writer(
                &ro,
                Vec::new(),
                &PostScanExportOptions {
                    format,
                    group_by: ExportGroupBy::Value,
                    localizer: localizer.clone(),
                    packs: &packs,
                    ..PostScanExportOptions::default()
                },
            )
            .expect_err("paused scan distinct export must fail");
            assert!(matches!(
                err,
                ExportError::PausedDistinctUnavailable(DistinctStreamError::NotFinalized)
            ));
            assert_eq!(
                err.localized_hint(&localizer).as_deref(),
                Some(localizer.t("cli-hint-resume-scan").as_str())
            );
        }

        let mut xlsx_buf = Vec::new();
        export_scan_to_writer(
            &ro,
            &mut xlsx_buf,
            &PostScanExportOptions {
                format: ExportFormat::Xlsx,
                localizer: localizer.clone(),
                packs: &packs,
                ..PostScanExportOptions::default()
            },
        )
        .unwrap();
        let xml = assert_xlsx_clean(xlsx_buf, &[card_hmac], &format!("Paused XLSX {locale}"));
        let sheet_names =
            extract_sheet_names_from_workbook_xml(xml.get("xl/workbook.xml").unwrap());
        assert_eq!(sheet_names, expected_sheets);

        let summary_xml = xml.get("xl/worksheets/sheet1.xml").unwrap();
        assert!(summary_xml.contains(&localizer.t("scan-status-paused")));
        let affected_xml = xml.get("xl/worksheets/sheet2.xml").unwrap();
        assert!(affected_xml.contains("file:///tmp/paused_obj.txt"));
        let distinct_xml = xml.get("xl/worksheets/sheet3.xml").unwrap();
        assert!(distinct_xml.contains(&localizer.t("report-distinct-paused-note")));
        let findings_xml = xml.get("xl/worksheets/sheet4.xml").unwrap();
        assert!(findings_xml.contains("file:///tmp/paused_obj.txt"));
        assert!(findings_xml.contains(MASKED_CARD));
    }
}

fn setup_reveal_three_files_scan(
    tmp: &TempDir,
) -> (PathBuf, Arc<DetectionPlan>, Vec<Pack>, [Hmac256; 1]) {
    let gov = test_governor();
    let (plan, packs) = build_card_and_token_plan();

    let intact_path = tmp.path().join("01_intact.txt");
    let modified_path = tmp.path().join("02_modified.txt");
    let deleted_path = tmp.path().join("03_deleted.txt");
    let body = format!("card={RAW_CARD}\n");
    fs::write(&intact_path, &body).unwrap();
    fs::write(&modified_path, &body).unwrap();
    fs::write(&deleted_path, &body).unwrap();

    let store = Arc::new(
        ScanStore::create(
            tmp.path().join("scans"),
            make_store_config(&plan, false),
            Arc::clone(&gov),
        )
        .unwrap(),
    );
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
    let sink: Arc<dyn ResultSink> = Arc::clone(&store) as Arc<dyn ResultSink>;
    let report = pipeline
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
    assert_eq!(report.findings_emitted, 3);
    store.finalize().unwrap();
    drop(store);

    fs::write(&modified_path, "card=4276-3800-9999-5679\n").unwrap();
    fs::remove_file(&deleted_path).unwrap();

    let key_id = compute_key_id(&TEST_MASTER_KEY);
    let card_hmac = compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "payment.card",
        1,
        RAW_CARD_DIGITS.as_bytes(),
    );
    (scan_dir, plan, packs, [card_hmac])
}

fn assert_reveal_jsonl(
    ro: &ScanStore,
    packs: &[Pack],
    ctx: RevealOnExportContext<'_>,
    l: &Localizer,
) {
    let mut jsonl_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut jsonl_buf,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            include_raw_values: true,
            reveal_on_export: Some(ctx.clone()),
            localizer: l.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let dtos: Vec<ExportFindingDto> = std::str::from_utf8(&jsonl_buf)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(dtos.len(), 3);
    let intact = dtos
        .iter()
        .find(|d| d.source_uri.ends_with("01_intact.txt"))
        .unwrap();
    assert_eq!(intact.raw_value.as_deref(), Some(RAW_CARD));
    assert_eq!(intact.masked_preview, MASKED_CARD);
    assert_eq!(intact.reveal_status, Some(RevealExportStatus::Revealed));
    let modified = dtos
        .iter()
        .find(|d| d.source_uri.ends_with("02_modified.txt"))
        .unwrap();
    assert_eq!(modified.raw_value, None);
    assert_eq!(modified.masked_preview, MASKED_CARD);
    assert_eq!(
        modified.reveal_status,
        Some(RevealExportStatus::ValueChanged)
    );
    let deleted = dtos
        .iter()
        .find(|d| d.source_uri.ends_with("03_deleted.txt"))
        .unwrap();
    assert_eq!(deleted.raw_value, None);
    assert_eq!(deleted.masked_preview, MASKED_CARD);
    assert_eq!(
        deleted.reveal_status,
        Some(RevealExportStatus::SourceMissing)
    );
    assert!(!String::from_utf8(jsonl_buf).unwrap().contains("value_hmac"));

    let mut distinct_jsonl = Vec::new();
    export_scan_to_writer(
        ro,
        &mut distinct_jsonl,
        &PostScanExportOptions {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Value,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: l.clone(),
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
}

fn assert_reveal_csv(
    ro: &ScanStore,
    packs: &[Pack],
    ctx: RevealOnExportContext<'_>,
    l: &Localizer,
) {
    let mut csv_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut csv_buf,
        &PostScanExportOptions {
            format: ExportFormat::Csv,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: l.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let csv_rows = parse_rfc4180_csv(std::str::from_utf8(&csv_buf).unwrap()).unwrap();
    assert_eq!(csv_rows.len(), 4);
    assert_eq!(csv_rows[0][10], l.t("report-col-value"));
    assert_eq!(csv_rows[0][11], l.t("report-col-reveal-status"));
    let intact_row = csv_rows
        .iter()
        .find(|r| r[1].ends_with("01_intact.txt"))
        .unwrap();
    assert_eq!(intact_row[7], MASKED_CARD);
    assert_eq!(intact_row[10], RAW_CARD);
    assert_eq!(intact_row[11], "revealed");
    let mod_row = csv_rows
        .iter()
        .find(|r| r[1].ends_with("02_modified.txt"))
        .unwrap();
    assert_eq!(mod_row[7], MASKED_CARD);
    assert_eq!(mod_row[10], "");
    assert_eq!(mod_row[11], "value_changed");
    let del_row = csv_rows
        .iter()
        .find(|r| r[1].ends_with("03_deleted.txt"))
        .unwrap();
    assert_eq!(del_row[7], MASKED_CARD);
    assert_eq!(del_row[10], "");
    assert_eq!(del_row[11], "source_missing");
}

fn assert_reveal_jsonl_and_csv(
    ro: &ScanStore,
    packs: &[Pack],
    ctx: RevealOnExportContext<'_>,
    l: &Localizer,
) {
    assert_reveal_jsonl(ro, packs, ctx.clone(), l);
    assert_reveal_csv(ro, packs, ctx, l);
}

fn assert_reveal_sarif_and_html(
    ro: &ScanStore,
    packs: &[Pack],
    ctx: RevealOnExportContext<'_>,
    l: &Localizer,
) {
    let mut sarif_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut sarif_buf,
        &PostScanExportOptions {
            format: ExportFormat::Sarif,
            include_raw_values: true,
            reveal_on_export: Some(ctx.clone()),
            localizer: l.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_buf).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    for (suffix, expected_raw, expected_status) in [
        ("01_intact.txt", Some(RAW_CARD), "revealed"),
        ("02_modified.txt", None, "value_changed"),
        ("03_deleted.txt", None, "source_missing"),
    ] {
        let entry = results
            .iter()
            .find(|r| {
                r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap()
                    .ends_with(suffix)
            })
            .unwrap();
        assert_eq!(entry["properties"]["rawValue"].as_str(), expected_raw);
        assert_eq!(entry["properties"]["maskedPreview"], MASKED_CARD);
        assert_eq!(entry["properties"]["revealStatus"], expected_status);
    }

    let mut html_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut html_buf,
        &PostScanExportOptions {
            format: ExportFormat::Html,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: l.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let html = String::from_utf8(html_buf).unwrap();
    assert!(!html.to_ascii_lowercase().contains("value_hmac"));
    assert!(!html.to_ascii_lowercase().contains("http://"));
    assert!(!html.to_ascii_lowercase().contains("https://"));
    assert!(html.contains(&l.t("report-col-value")));
    assert!(html.contains(&l.t("report-col-reveal-status")));
    assert!(html.contains(RAW_CARD));
    assert!(html.contains(MASKED_CARD));
    assert!(html.contains("revealed"));
    assert!(html.contains("value_changed"));
    assert!(html.contains("source_missing"));
}

fn assert_reveal_sarif_html_xlsx(
    ro: &ScanStore,
    packs: &[Pack],
    hmacs: &[Hmac256],
    ctx: RevealOnExportContext<'_>,
    l: &Localizer,
) {
    assert_reveal_sarif_and_html(ro, packs, ctx.clone(), l);

    let mut xlsx_buf = Vec::new();
    export_scan_to_writer(
        ro,
        &mut xlsx_buf,
        &PostScanExportOptions {
            format: ExportFormat::Xlsx,
            include_raw_values: true,
            reveal_on_export: Some(ctx),
            localizer: l.clone(),
            packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    for (entry_name, raw_entry) in read_all_zip_entries(xlsx_buf) {
        assert!(
            !contains_ascii_case_insensitive(&raw_entry, b"value_hmac"),
            "value_hmac leak in {entry_name}"
        );
        for h in hmacs {
            assert!(!raw_entry.windows(32).any(|w| w == h.0));
            assert!(
                !raw_entry
                    .windows(64)
                    .any(|w| w == hmac_hex_lower(h).as_bytes())
            );
        }
        if entry_name == "xl/worksheets/sheet3.xml" {
            let text = std::str::from_utf8(&raw_entry).unwrap();
            assert!(text.contains(RAW_CARD));
            assert!(text.contains(MASKED_CARD));
            assert!(text.contains("revealed"));
        } else if entry_name == "xl/worksheets/sheet4.xml" {
            let text = std::str::from_utf8(&raw_entry).unwrap();
            assert!(text.contains(RAW_CARD));
            assert!(text.contains(MASKED_CARD));
            assert!(text.contains("revealed"));
            assert!(text.contains("value_changed"));
            assert!(text.contains("source_missing"));
        }
    }
}

#[test]
fn include_raw_values_and_reveal_on_export_across_all_five_formats() {
    let tmp = TempDir::new().unwrap();
    let (scan_dir, plan, packs, hmacs) = setup_reveal_three_files_scan(&tmp);
    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    let resolver = FlatFileLocatorResolver;
    let empty_keys = KeyStore::default();
    let valid_key = LedgerMasterKey::from_bytes(TEST_MASTER_KEY);

    let all_formats = [
        ExportFormat::Jsonl,
        ExportFormat::Csv,
        ExportFormat::Sarif,
        ExportFormat::Html,
        ExportFormat::Xlsx,
    ];

    let localizer_en = Localizer::new("en");
    for format in all_formats {
        let err = export_scan_to_writer(
            &ro,
            Vec::new(),
            &PostScanExportOptions {
                format,
                include_raw_values: true,
                reveal_on_export: None,
                localizer: localizer_en.clone(),
                packs: &packs,
                ..PostScanExportOptions::default()
            },
        )
        .expect_err("include_raw_values without reveal_on_export must fail on Disabled scan");
        assert!(matches!(err, ExportError::RawValuesNotPersisted(_)));
        assert_eq!(
            err.localized_hint(&localizer_en).as_deref(),
            Some(localizer_en.t("cli-hint-reveal-on-export").as_str())
        );

        let err_key = export_scan_to_writer(
            &ro,
            Vec::new(),
            &PostScanExportOptions {
                format,
                include_raw_values: true,
                reveal_on_export: Some(RevealOnExportContext {
                    catalog: &catalog,
                    keys: &empty_keys,
                    resolver: &resolver,
                    custom_validator: None,
                    source_provider: None,
                }),
                localizer: localizer_en.clone(),
                packs: &packs,
                ..PostScanExportOptions::default()
            },
        )
        .expect_err("reveal_on_export without matching key_id must fail");
        assert!(matches!(err_key, ExportError::KeyUnavailable(_)));
    }

    let ctx = RevealOnExportContext {
        catalog: &catalog,
        keys: &valid_key,
        resolver: &resolver,
        custom_validator: None,
        source_provider: None,
    };

    for locale in ["en", "ru"] {
        let l = Localizer::new(locale);
        assert_reveal_jsonl_and_csv(&ro, &packs, ctx.clone(), &l);
        assert_reveal_sarif_html_xlsx(&ro, &packs, &hmacs, ctx.clone(), &l);
    }
}

#[test]
fn html_raw_value_with_special_chars_is_escaped_via_streaming_writer() {
    let tmp = TempDir::new().unwrap();
    let gov = test_governor();
    let (plan, packs) = build_card_and_token_plan();
    let raw_payload = "secret<script>&\"'tag";
    let key_id = compute_key_id(&TEST_MASTER_KEY);
    let hmac = compute_value_hmac(
        &TEST_MASTER_KEY,
        &key_id,
        "custom.secret_token",
        1,
        raw_payload.as_bytes(),
    );

    let store = ScanStore::create(
        tmp.path().join("scans"),
        make_store_config(&plan, true),
        gov,
    )
    .unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    let mut w = store.open_worker_writer(0).unwrap();
    let f = FindingRecord {
        object_id: 1,
        detector_id: DetectorId(1),
        severity: Severity::Critical,
        flags: FindingFlags::EMPTY,
        value_hmac: hmac,
        masked_preview: MaskedPreview::new("********************"),
        locator: Locator::new(
            path_to_file_uri(&tmp.path().join("xss.txt")),
            vec![LocatorSegment::FileByteRange { start: 0, end: 21 }],
        ),
        confidence_bp: 9900,
        detector_key: String::from("custom.secret_token"),
        normalizer: Normalizer::Raw,
        normalizer_version: 1,
        raw_value: Some(String::from(raw_payload)),
        sanitized_context: None,
    };
    let mut s = ObjectScanSummary::new(
        1,
        path_to_file_uri(&tmp.path().join("xss.txt")),
        ObjectStatus::Affected,
    );
    s.occurrence_count = 1;
    s.distinct_value_count = 1;
    s.max_severity = Some(Severity::Critical);
    w.emit_batch(FindingBatch::new(vec![f], vec![s], vec![]))
        .unwrap();
    w.flush().unwrap();
    store.finalize().unwrap();
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let mut html_buf = Vec::new();
    export_scan_to_writer(
        &ro,
        &mut html_buf,
        &PostScanExportOptions {
            format: ExportFormat::Html,
            include_raw_values: true,
            localizer: Localizer::new("en"),
            packs: &packs,
            ..PostScanExportOptions::default()
        },
    )
    .unwrap();
    let html = String::from_utf8(html_buf).unwrap();
    assert!(!html.contains(raw_payload));
    assert!(html.contains("secret&lt;script&gt;&amp;&quot;&#x27;tag"));
}

#[test]
fn stream_out_rejects_html_and_xlsx_on_both_locales() {
    let (plan, packs) = build_card_and_token_plan();
    let gov = test_governor();

    for locale in ["en", "ru"] {
        let localizer = Localizer::new(locale);
        let expected_hint = localizer.t("cli-hint-stream-export-post-scan");
        for unsupported in [ExportFormat::Html, ExportFormat::Xlsx] {
            let err_conv = StreamExportFormat::try_from_with_localizer(unsupported, &localizer)
                .expect_err("StreamExportFormat must reject html/xlsx");
            match &err_conv {
                ExportError::UnsupportedStreamFormat { format, message } => {
                    assert_eq!(*format, unsupported);
                    assert_eq!(message, &expected_hint);
                }
                other => panic!("unexpected conversion error: {other:?}"),
            }
            assert_eq!(
                err_conv.localized_hint(&localizer).as_deref(),
                Some(expected_hint.as_str())
            );

            let (writer, _) = SharedBufferWriter::new();
            let err_sink = StreamingExportSink::from_export_format(
                Box::new(writer),
                &plan,
                &packs,
                Arc::clone(&gov),
                unsupported,
                StreamingExportConfig {
                    localizer: localizer.clone(),
                    ..StreamingExportConfig::default()
                },
            )
            .expect_err("StreamingExportSink must reject html/xlsx");
            match &err_sink {
                ExportError::UnsupportedStreamFormat { format, message } => {
                    assert_eq!(*format, unsupported);
                    assert_eq!(message, &expected_hint);
                }
                other => panic!("unexpected sink error: {other:?}"),
            }
            assert_eq!(
                err_sink.localized_hint(&localizer).as_deref(),
                Some(expected_hint.as_str())
            );
        }
    }
}

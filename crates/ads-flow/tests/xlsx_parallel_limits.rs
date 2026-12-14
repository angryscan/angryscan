#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

use ads_detect::{DetectionPlan, ScanProfile};
use ads_extract::{CpuThreadLimiter, ExtractorRegistry, ZipWriter};
use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{MemoryBackedResultSink, ResultSink, ScanLifecycleState, TelemetryTracker};
use ads_types::{IncludeRawValues, Normalizer};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[43u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.xlsx.limits",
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
    assert_eq!(header.len(), 64);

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

fn email_plan() -> Arc<DetectionPlan> {
    static PLAN: OnceLock<Arc<DetectionPlan>> = OnceLock::new();
    Arc::clone(PLAN.get_or_init(|| {
        let scoring = ScoringConfig {
            prior: -3.0,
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
        let boundary = BoundaryRule::symmetric(BoundarySpec::WordAscii);
        let normalizer = Normalizer::AsciiLower;
        let validators: Vec<ValidatorSpec> = Vec::new();
        let recognizer = RecognizerSpec::Regex;
        let mask_val = ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 3,
            keep_last: 0,
            mask_char: '*',
        })
        .unwrap();

        let det = cbor!({
            "key" => "pii.email",
            "version" => "1.0.0",
            "severity" => "high",
            "category" => "pii",
            "jurisdiction" => "global",
            "pattern" => r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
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

        let pack_bytes = build_signed_pack_bytes(&[det]);
        let sk = SigningKey::from_bytes(&[43u8; 32]);
        let vk = sk.verifying_key();
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }))
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer.write_deflated_bytes(name, None, data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn build_multisheet_xlsx(file_idx: usize, sheets: usize, rows_per_sheet: usize) -> Vec<u8> {
    let mut wb_sheets = String::new();
    let mut rels_entries = String::new();
    let mut sheet_xmls: Vec<(String, Vec<u8>)> = Vec::with_capacity(sheets);

    for s in 1..=sheets {
        let _ = write!(
            wb_sheets,
            r#"<sheet name="Sheet{s}" sheetId="{s}" r:id="rId{s}"/>"#
        );
        let _ = write!(
            rels_entries,
            r#"<Relationship Id="rId{s}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{s}.xml"/>"#
        );

        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
        );
        let _ = write!(
            xml,
            r#"<row r="1"><c r="A1" t="inlineStr"><is><t>email</t></is></c></row>"#
        );
        let _ = write!(
            xml,
            r#"<row r="2"><c r="A2" t="inlineStr"><is><t>u{file_idx}s{s}@example.com</t></is></c></row>"#
        );
        for r in 3..=(rows_per_sheet + 2) {
            let _ = write!(
                xml,
                r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>noise_{file_idx}_{s}_{r}</t></is></c></row>"#
            );
        }
        xml.push_str("</sheetData></worksheet>");
        sheet_xmls.push((format!("xl/worksheets/sheet{s}.xml"), xml.into_bytes()));
    }

    let wb = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{wb_sheets}</sheets></workbook>"#
    );
    let rels = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels_entries}</Relationships>"#
    );

    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", b"<Types/>"),
        ("xl/workbook.xml", wb.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
    ];
    for (name, bytes) in &sheet_xmls {
        entries.push((name.as_str(), bytes.as_slice()));
    }
    build_zip(&entries)
}

fn setup_four_xlsx_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    for file_idx in 0..4 {
        let bytes = build_multisheet_xlsx(file_idx, 6, 40);
        fs::write(dir.path().join(format!("book_{file_idx}.xlsx")), bytes).unwrap();
    }
    dir
}

fn run_four_xlsx_scan(
    profile: MemoryProfile,
    cores_in_governor: usize,
    pipeline_cpu_threads: usize,
    limiter: &Arc<CpuThreadLimiter>,
) -> (usize, BTreeSet<String>) {
    let dir = setup_four_xlsx_dir();
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let governor = Arc::new(MemoryGovernor::new(
        profile,
        16 * 1024 * 1024 * 1024,
        None,
        cores_in_governor,
    ));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: pipeline_cpu_threads,
        memory_profile: profile,
        scan_profile: ScanProfile::Balanced,
        include_raw_values: IncludeRawValues::Enabled,
        ..PipelineConfig::default()
    })
    .with_cpu_thread_limiter(Arc::clone(limiter))
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        mem_sink.clone(),
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(report.objects_processed, 4);

    let _summary = mem_sink.finalize().unwrap();
    let findings = mem_sink.indexed_findings();
    let found_emails: BTreeSet<String> = findings.into_iter().filter_map(|f| f.raw_value).collect();
    (limiter.peak_active_threads(), found_emails)
}

fn assert_all_24_emails_found(found: &BTreeSet<String>) {
    assert_eq!(
        found.len(),
        24,
        "expected 24 distinct emails, got {found:?}"
    );
    for file_idx in 0..4 {
        for sheet_idx in 1..=6 {
            let expected = format!("u{file_idx}s{sheet_idx}@example.com");
            assert!(found.contains(&expected), "missing {expected}");
        }
    }
}

#[test]
fn four_parallel_xlsx_quiet_on_16_cores_spawns_zero_nested_sheet_threads() {
    let limiter = Arc::new(CpuThreadLimiter::new(8));
    let (peak, found) = run_four_xlsx_scan(MemoryProfile::Quiet, 16, 4, &limiter);
    assert_eq!(peak, 0, "Quiet must spawn 0 nested sheet threads");
    assert_eq!(limiter.total_acquired(), 0);
    assert_all_24_emails_found(&found);
}

#[test]
fn four_parallel_xlsx_embedded_udf_spawns_zero_nested_sheet_threads() {
    let limiter = Arc::new(CpuThreadLimiter::new(8));
    let (peak, found) = run_four_xlsx_scan(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: None,
        },
        16,
        4,
        &limiter,
    );
    assert_eq!(peak, 0, "EmbeddedUdf must spawn 0 nested sheet threads");
    assert_eq!(limiter.total_acquired(), 0);
    assert_all_24_emails_found(&found);
}

#[test]
fn four_parallel_xlsx_balanced_explicit_cpu_threads_2_caps_peak_at_2() {
    // Governor has 16 cores (plan().cpu_threads == 8), but PipelineConfig.cpu_threads == 2
    let limiter = Arc::new(CpuThreadLimiter::new(8));
    let (peak, found) = run_four_xlsx_scan(MemoryProfile::Balanced, 16, 2, &limiter);
    assert!(peak <= 2, "peak active sheet threads {peak} exceeded 2");
    assert!(
        peak >= 1,
        "expected parallel sheet workers to run when tokens are free"
    );
    assert_eq!(limiter.active_threads(), 0);
    assert_all_24_emails_found(&found);
}

#[test]
fn four_parallel_xlsx_balanced_4_cpu_threads_caps_peak_at_4() {
    let limiter = Arc::new(CpuThreadLimiter::new(8));
    let (peak, found) = run_four_xlsx_scan(MemoryProfile::Balanced, 16, 4, &limiter);
    assert!(peak <= 4, "peak active sheet threads {peak} exceeded 4");
    assert!(peak >= 1);
    assert_eq!(limiter.active_threads(), 0);
    assert_all_24_emails_found(&found);
}

#[test]
fn four_parallel_xlsx_balanced_zero_cpu_threads_spawns_zero_nested_sheet_threads() {
    let limiter = Arc::new(CpuThreadLimiter::new(8));
    let (peak, found) = run_four_xlsx_scan(MemoryProfile::Balanced, 16, 0, &limiter);
    assert_eq!(peak, 0);
    assert_eq!(limiter.total_acquired(), 0);
    assert_all_24_emails_found(&found);
}

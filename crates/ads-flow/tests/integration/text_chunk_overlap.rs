#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use ads_detect::{DetectionPlan, PlanOptions};
use ads_extract::{
    AttemptEmitter, EscalateReason, ExtractContext, ExtractError, ExtractEvent, ExtractInput,
    ExtractOutcome, ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor,
    ProbeInfo, ProbeMatch,
};
use ads_extract_reveal::FormatLocatorResolver;
use ads_flow::{
    ContextStorePolicy, DataSource, FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{
    ContextDisplayMode, InMemoryDetectorCatalog, KeyStore, LedgerMasterKey, OnDemandReveal,
    RevealContextOutcome, RevealContextRequest, RevealContextService, RevealOutcome, RevealRequest,
    SpanVerifyStatus,
};
use ads_sink::{FindingRecord, ResultSink, ScanLifecycleState, TelemetryTracker};
use ads_store::{
    DetectorManifestEntry, ObjectFilter, ObjectPageRequest, ObjectSort, ScanStore, ScanStoreConfig,
};
use ads_types::{LocatorSegment, Normalizer, ReadPlan, compute_key_id};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

const TEST_CARD: &str = "4276-3800-1234-5679";
const TEST_SNILS: &str = "112-233-445 95";

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.text_chunk_overlap",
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
    pack_bytes
}

fn make_detector(
    key: &str,
    severity: &str,
    pattern: &str,
    boundary: &BoundaryRule,
    normalizer: Normalizer,
    validators: &[ValidatorSpec],
    mask_cfg: MaskConfig,
) -> ciborium::Value {
    let scoring = ScoringConfig {
        prior: -3.0,
        report_threshold: 0.5,
        pattern_llr: 5.0,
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
    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => severity,
        "category" => "pii",
        "jurisdiction" => "global",
        "pattern" => pattern,
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&validators.to_vec()).unwrap(),
        "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&mask_cfg).unwrap()
    })
    .unwrap()
}

fn overlap_plan() -> Arc<DetectionPlan> {
    static PLAN: OnceLock<Arc<DetectionPlan>> = OnceLock::new();
    Arc::clone(PLAN.get_or_init(|| {
        let card_det = make_detector(
            "card.pan",
            "critical",
            r"\d{4}-\d{4}-\d{4}-\d{4}",
            &BoundaryRule::symmetric(BoundarySpec::Digit),
            Normalizer::DigitsOnly,
            &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
            MaskConfig::preserve_format(4, 4, '*'),
        );
        let snils_det = make_detector(
            "ru.snils",
            "high",
            r"\d{3}-\d{3}-\d{3} \d{2}",
            &BoundaryRule::symmetric(BoundarySpec::Digit),
            Normalizer::DigitsOnly,
            &[],
            MaskConfig::redact('*'),
        );
        let email_det = make_detector(
            "pii.email",
            "high",
            r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
            &BoundaryRule::symmetric(BoundarySpec::WordAscii),
            Normalizer::AsciiLower,
            &[],
            MaskConfig {
                strategy: MaskStrategy::KeepFirst,
                keep_first: 3,
                keep_last: 0,
                mask_char: '*',
            },
        );
        let bytes = build_signed_pack_bytes(&[card_det, snils_det, email_det]);
        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let vk = sk.verifying_key();
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack = Arc::new(Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap());
        Arc::new(
            DetectionPlan::from_sources_with_options(
                vec![(PackSourceKind::Builtin, pack)],
                &BTreeSet::new(),
                &PlanOptions::default(),
            )
            .unwrap(),
        )
    }))
}

fn make_catalog_and_keys(
    plan: &DetectionPlan,
    master_key: [u8; 32],
) -> (InMemoryDetectorCatalog, KeyStore) {
    let mut catalog = InMemoryDetectorCatalog::new();
    for resolved in plan.detectors() {
        catalog.insert(resolved.detector.clone());
    }
    let mut keys = KeyStore::new();
    keys.insert(LedgerMasterKey::from_bytes(master_key));
    (catalog, keys)
}

fn make_governor() -> Arc<MemoryGovernor> {
    let caps = PoolCapacities {
        compute_scratch: 16 * 1024 * 1024,
        chunk_slab_arena: 16 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        findings_stream: 8 * 1024 * 1024,
    };
    let total =
        caps.compute_scratch + caps.chunk_slab_arena + caps.container_state + caps.findings_stream;
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: total.max(64 * 1024 * 1024),
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: total.max(64 * 1024 * 1024),
        total_budget_bytes: total,
        pools: caps,
        container_admission_slots: 2,
        cpu_threads: 1,
        io_threads: 1,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn build_manifest(plan: &DetectionPlan) -> Vec<DetectorManifestEntry> {
    plan.detectors()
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
        .collect()
}

fn run_scan_with_registry(
    source: &dyn DataSource,
    store_root: &Path,
    plan: Arc<DetectionPlan>,
    registry: Arc<ExtractorRegistry>,
    pipeline_cfg: PipelineConfig,
) -> (Vec<FindingRecord>, BTreeMap<u64, Option<String>>) {
    let master_key = pipeline_cfg.master_key;
    let config = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&master_key),
        plan_fingerprint: [0x55; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("balanced"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 64 * 1024,
        detector_manifest: build_manifest(&plan),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ads_store::ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };

    let governor = make_governor();
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            store_root,
            config,
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );

    let report = ScanPipeline::new(pipeline_cfg)
        .run(
            source,
            plan,
            registry,
            governor,
            Arc::clone(&store) as Arc<dyn ResultSink>,
            telemetry,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);

    let summary = store.finalize().unwrap();
    assert_eq!(summary.errored_objects, 0);
    let scan_dir = store.scan_dir().to_path_buf();
    store.close();

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 100,
        anchor_object_id: None,
        include_facets: false,
    });

    let mut all_findings = Vec::new();
    let mut encodings = BTreeMap::new();
    for item in &page.rows {
        let obj_sum = ro.object_summary(item.object_id).unwrap();
        encodings.insert(item.object_id, obj_sum.encoding);
        let mut object_findings = ro.read_object_findings(item.object_id).unwrap();
        all_findings.append(&mut object_findings);
    }
    (all_findings, encodings)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for &(name, data, deflate) in entries {
        let lfh_offset = out.len() as u32;
        let (method, compressed): (u16, Vec<u8>) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            (8, enc.finish().unwrap())
        } else {
            (0, data.to_vec())
        };
        let crc = crc32(data);
        let name_bytes = name.as_bytes();

        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn verify_context_reveal(
    plan: &Arc<DetectionPlan>,
    file_path: &Path,
    finding: &FindingRecord,
    master_key: [u8; 32],
    encoding: Option<String>,
) -> String {
    let key_id = compute_key_id(&master_key);
    let (_cat, keys) = make_catalog_and_keys(plan, master_key);
    let service = RevealContextService::new(Arc::clone(plan))
        .with_resolver(Box::new(FormatLocatorResolver::new()));
    let mut req = RevealContextRequest::new(
        file_path,
        &finding.locator,
        &finding.detector_key,
        key_id,
        finding.value_hmac,
    );
    req.encoding = encoding;
    req.mode = ContextDisplayMode::Raw;
    match service.reveal_context(&req, &keys) {
        RevealContextOutcome::Revealed {
            matched_value,
            status,
            ..
        } => {
            assert_eq!(
                status,
                SpanVerifyStatus::Verified,
                "expected Verified reveal for {:?}, got {status:?}",
                finding.locator
            );
            matched_value.expect("raw matched value").to_string()
        }
        other => panic!(
            "expected Revealed outcome for {:?}, got {other:?}",
            finding.locator
        ),
    }
}

#[test]
fn root_and_archive_utf8_text_256k_boundary_detects_once_and_reveals() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // Place card number directly across the 256 KiB (262144) TextExtractor chunk boundary.
    let mut content = "a".repeat(262_144 - 8);
    content.push_str(TEST_CARD);
    content.push_str(&"b".repeat(4096));

    let root_txt = corpus.join("root_256k.txt");
    fs::write(&root_txt, content.as_bytes()).unwrap();

    let zip_bytes = build_zip(&[("nested/arc_256k.txt", content.as_bytes(), true)]);
    let arc_zip = corpus.join("arc_256k.zip");
    fs::write(&arc_zip, &zip_bytes).unwrap();

    let plan = overlap_plan();
    let master_key = [0x11u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, encodings) = run_scan_with_registry(
        &source,
        &store_root,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            // Force TextExtractor path instead of parallel striping for root file.
            stripe_split_threshold_bytes: 1024 * 1024 * 1024,
            ..PipelineConfig::default()
        },
    );

    assert_eq!(
        findings.len(),
        2,
        "expected 1 root + 1 archive finding, got {findings:?}"
    );

    let (catalog, keys) = make_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);

    let root_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("root_256k.txt"))
        .expect("root finding");
    assert_eq!(root_f.detector_key, "card.pan");
    let [LocatorSegment::FileByteRange { start, end }] = root_f.locator.segments.as_slice() else {
        panic!("unexpected root locator {:?}", root_f.locator);
    };
    assert_eq!(
        (*start as usize, *end as usize),
        (262_144 - 8, 262_144 - 8 + TEST_CARD.len())
    );
    match OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &root_txt,
            source_uri: None,
            locator: &root_f.locator,
            detector_key: &root_f.detector_key,
            key_id,
            expected_value_hmac: root_f.value_hmac,
            encoding: encodings.get(&root_f.object_id).cloned().flatten(),
        },
        &catalog,
        &keys,
        None,
    ) {
        RevealOutcome::Revealed { value, status } => {
            assert_eq!(value.as_str(), TEST_CARD);
            assert_eq!(status, SpanVerifyStatus::Verified);
        }
        other => panic!("root reveal failed: {other:?}"),
    }

    let arc_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("arc_256k.zip"))
        .expect("archive finding");
    let matched = verify_context_reveal(
        &plan,
        &arc_zip,
        arc_f,
        master_key,
        encodings.get(&arc_f.object_id).cloned().flatten(),
    );
    assert_eq!(matched, TEST_CARD);
}

#[test]
fn root_and_archive_utf16le_256k_boundary_with_surrogates_detects_once_and_reveals() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // Build UTF-16LE text > 256 KiB raw where surrogate pairs ("😀") lie near both
    // the 256 KiB chunk split and the pending_tail split, and a card spans across 256 KiB raw.
    // Raw 256 KiB = 262144 bytes = 2 (BOM) + 131071 UTF-16 code units.
    // Use 125_000 ASCII chars + 3_032 "😀" (6064 UTF-16 units) -> 131_064 code units = 262_130 raw bytes.
    // Then card spans 262_130 .. 262_168 (crossing 262_144 raw byte boundary!).
    let mut text = "x".repeat(125_000);
    text.push_str(&"😀".repeat(3_032));
    text.push_str(TEST_CARD);
    text.push_str(&"😀".repeat(500));
    text.push_str(&"y".repeat(4_000));

    let raw = encode_utf16le_with_bom(&text);
    let root_u16 = corpus.join("root_u16.txt");
    fs::write(&root_u16, &raw).unwrap();

    let zip_bytes = build_zip(&[("nested/arc_u16.txt", &raw, true)]);
    let arc_zip = corpus.join("arc_u16.zip");
    fs::write(&arc_zip, &zip_bytes).unwrap();

    let plan = overlap_plan();
    let master_key = [0x22u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, encodings) = run_scan_with_registry(
        &source,
        &store_root,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            stripe_split_threshold_bytes: 1024 * 1024 * 1024,
            ..PipelineConfig::default()
        },
    );

    assert_eq!(
        findings.len(),
        2,
        "expected 1 root + 1 archive UTF-16LE finding, got {findings:?}"
    );

    let (catalog, keys) = make_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);

    let root_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("root_u16.txt"))
        .expect("root u16 finding");
    match OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &root_u16,
            source_uri: None,
            locator: &root_f.locator,
            detector_key: &root_f.detector_key,
            key_id,
            expected_value_hmac: root_f.value_hmac,
            encoding: encodings.get(&root_f.object_id).cloned().flatten(),
        },
        &catalog,
        &keys,
        None,
    ) {
        RevealOutcome::Revealed { value, status } => {
            assert_eq!(value.as_str(), TEST_CARD);
            assert_eq!(status, SpanVerifyStatus::Verified);
        }
        other => panic!("UTF-16LE root reveal failed: {other:?}"),
    }

    let arc_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("arc_u16.zip"))
        .expect("archive u16 finding");
    let matched = verify_context_reveal(
        &plan,
        &arc_zip,
        arc_f,
        master_key,
        encodings.get(&arc_f.object_id).cloned().flatten(),
    );
    assert_eq!(matched, TEST_CARD);
}

#[test]
fn root_and_archive_docx_64k_boundary_detects_once_and_reveals() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // CanonicalTextState in office.rs emits 64 KiB (65536) chunks.
    let mut body = "p".repeat(65_536 - 8);
    body.push_str(TEST_CARD);
    body.push_str(&"q".repeat(4_096));
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{body}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let docx_bytes = build_zip(&[("word/document.xml", doc_xml.as_bytes(), true)]);
    let root_docx = corpus.join("root.docx");
    fs::write(&root_docx, &docx_bytes).unwrap();

    let zip_bytes = build_zip(&[("nested/arc.docx", &docx_bytes, true)]);
    let arc_zip = corpus.join("arc_docx.zip");
    fs::write(&arc_zip, &zip_bytes).unwrap();

    let plan = overlap_plan();
    let master_key = [0x33u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, encodings) = run_scan_with_registry(
        &source,
        &store_root,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            ..PipelineConfig::default()
        },
    );

    assert_eq!(
        findings.len(),
        2,
        "expected 1 root + 1 archive DOCX finding, got {findings:?}"
    );

    let root_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("root.docx"))
        .expect("root docx finding");
    assert_eq!(
        verify_context_reveal(
            &plan,
            &root_docx,
            root_f,
            master_key,
            encodings.get(&root_f.object_id).cloned().flatten(),
        ),
        TEST_CARD
    );

    let arc_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("arc_docx.zip"))
        .expect("arc docx finding");
    assert_eq!(
        verify_context_reveal(
            &plan,
            &arc_zip,
            arc_f,
            master_key,
            encodings.get(&arc_f.object_id).cloned().flatten(),
        ),
        TEST_CARD
    );
}

#[test]
fn root_and_archive_html_64k_boundary_merges_file_range_and_reveals() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // HtmlExtractor flushes visible_text at >= 64 KiB (65536).
    // Split text tokens across <b> tags so the 64 KiB flush boundary lands inside TEST_CARD!
    let mut html = String::from("<html><body><p>");
    for _ in 0..8_191 {
        html.push_str("<span>abcdefgh</span>");
    }
    // 8191 * 8 = 65528 visible bytes, next <span> has first 8 bytes of card ("4276-380"),
    // flushing at 65536, and the following <span> has the rest ("0-1234-5679")!
    html.push_str("<span>4276-380</span><span>0-1234-5679</span>");
    html.push_str("<span> end prose padding</span></p></body></html>");

    let root_html = corpus.join("root.html");
    fs::write(&root_html, html.as_bytes()).unwrap();

    let zip_bytes = build_zip(&[("nested/arc.html", html.as_bytes(), true)]);
    let arc_zip = corpus.join("arc_html.zip");
    fs::write(&arc_zip, &zip_bytes).unwrap();

    let plan = overlap_plan();
    let master_key = [0x44u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, encodings) = run_scan_with_registry(
        &source,
        &store_root,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            ..PipelineConfig::default()
        },
    );

    assert_eq!(
        findings.len(),
        2,
        "expected 1 root + 1 archive HTML finding, got {findings:?}"
    );

    let root_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("root.html"))
        .expect("root html finding");
    let [LocatorSegment::FileByteRange { start, end }] = root_f.locator.segments.as_slice() else {
        panic!(
            "expected FileByteRange on HTML finding, got {:?}",
            root_f.locator
        );
    };
    assert!(*end - *start <= 256 * 1024);
    assert_eq!(
        verify_context_reveal(
            &plan,
            &root_html,
            root_f,
            master_key,
            encodings.get(&root_f.object_id).cloned().flatten(),
        ),
        TEST_CARD
    );

    let arc_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("arc_html.zip"))
        .expect("arc html finding");
    assert_eq!(
        verify_context_reveal(
            &plan,
            &arc_zip,
            arc_f,
            master_key,
            encodings.get(&arc_f.object_id).cloned().flatten(),
        ),
        TEST_CARD
    );

    // Also verify F2: single HTML text node > 256 KiB without inner tags narrows 1:1 FileByteRange
    // so OnDemandReveal still succeeds within the 256 KiB resolver cap.
    let tmp2 = TempDir::new().unwrap();
    let corpus2 = tmp2.path().join("corpus");
    let store2 = tmp2.path().join("store");
    fs::create_dir_all(&corpus2).unwrap();
    let mut big_html = String::from("<html><body><p>");
    big_html.push_str(&"a".repeat(280_000));
    big_html.push(' ');
    big_html.push_str(TEST_CARD);
    big_html.push_str(" </p></body></html>");
    let big_html_path = corpus2.join("single_node_300k.html");
    fs::write(&big_html_path, big_html.as_bytes()).unwrap();

    let source2 = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus2])).unwrap();
    let (findings2, encodings2) = run_scan_with_registry(
        &source2,
        &store2,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            ..PipelineConfig::default()
        },
    );
    assert_eq!(
        findings2.len(),
        1,
        "expected 1 finding in single-node 300K HTML"
    );
    let [LocatorSegment::FileByteRange { start, end }] = findings2[0].locator.segments.as_slice()
    else {
        panic!("expected FileByteRange, got {:?}", findings2[0].locator);
    };
    assert_eq!(
        (*end - *start) as usize,
        TEST_CARD.len(),
        "1:1 single-node HTML chunk must narrow FileByteRange to exact match"
    );
    assert_eq!(
        verify_context_reveal(
            &plan,
            &big_html_path,
            &findings2[0],
            master_key,
            encodings2.get(&findings2[0].object_id).cloned().flatten(),
        ),
        TEST_CARD
    );
}

#[test]
fn root_and_archive_json_64k_boundary_detects_once_and_reveals() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // JsonExtractor streams scalars > 64 KiB (65536) in 8192-byte reader iterations,
    // emitting the first TextChunk once buf.len() > 65536 (at 9 * 8192 = 73728 bytes).
    let mut scalar = "m".repeat(73_728 - 8);
    scalar.push_str(TEST_CARD);
    scalar.push_str(&"n".repeat(4_096));
    let json = format!(r#"{{"notes":"{scalar}"}}"#);

    let root_json = corpus.join("root.json");
    fs::write(&root_json, json.as_bytes()).unwrap();

    let zip_bytes = build_zip(&[("nested/arc.json", json.as_bytes(), true)]);
    let arc_zip = corpus.join("arc_json.zip");
    fs::write(&arc_zip, &zip_bytes).unwrap();

    let plan = overlap_plan();
    let master_key = [0x55u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, encodings) = run_scan_with_registry(
        &source,
        &store_root,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            ..PipelineConfig::default()
        },
    );

    assert_eq!(
        findings.len(),
        2,
        "expected 1 root + 1 archive JSON finding, got {findings:?}"
    );

    let root_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("root.json"))
        .expect("root json finding");
    assert_eq!(
        verify_context_reveal(
            &plan,
            &root_json,
            root_f,
            master_key,
            encodings.get(&root_f.object_id).cloned().flatten(),
        ),
        TEST_CARD
    );

    let arc_f = findings
        .iter()
        .find(|f| f.locator.source_uri.ends_with("arc_json.zip"))
        .expect("arc json finding");
    assert_eq!(
        verify_context_reveal(
            &plan,
            &arc_zip,
            arc_f,
            master_key,
            encodings.get(&arc_f.object_id).cloned().flatten(),
        ),
        TEST_CARD
    );
}

#[test]
fn sanitized_all_findings_mutually_redacts_neighbors_across_stitches() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // Place card before the 256 KiB split (262144) and SNILS immediately after (within ±64 chars),
    // AND an email straddling 256 KiB? Better: card crossing 256 KiB and SNILS 10 bytes after card!
    // Wait: also test two distinct PIIs on opposite sides of the core_range cut (262144 - 512)
    // AND opposite sides of 262144 so ContextSpanIndex across the full window covers both!
    let mut txt = "a".repeat(262_144 - 540);
    txt.push_str(TEST_CARD); // ends before 262_144 - 512
    txt.push_str(" mid ");
    txt.push_str(TEST_SNILS); // starts inside [262_144 - 512, 262_144)
    txt.push_str(" end ");
    txt.push_str(&"b".repeat(262_144 - txt.len() - 7));
    txt.push_str(" edge.user@example.com"); // crosses 262_144!
    txt.push_str(" tail ");
    txt.push_str(TEST_SNILS); // right after email within ±64 chars!
    txt.push_str(&"c".repeat(2048));
    fs::write(corpus.join("neighbors.txt"), txt.as_bytes()).unwrap();

    let plan = overlap_plan();
    let master_key = [0x66u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, _) = run_scan_with_registry(
        &source,
        &store_root,
        plan,
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            stripe_split_threshold_bytes: 1024 * 1024 * 1024,
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        },
    );

    assert_eq!(findings.len(), 4, "expected 4 findings, got {findings:?}");
    let email_f = findings
        .iter()
        .find(|f| f.detector_key == "pii.email")
        .expect("email finding");
    assert_eq!(
        email_f.masked_preview.as_str(),
        "edg******************",
        "email across 256 KiB boundary must match full `edge.user@example.com`, got {email_f:?}"
    );
    let email_ctx = email_f.sanitized_context.as_deref().expect("email ctx");
    assert!(
        email_ctx.contains("edg****************** tail **************"),
        "expected mutually redacted neighbor SNILS in `{email_ctx}`"
    );

    let card_f = findings
        .iter()
        .find(|f| f.detector_key == "card.pan")
        .expect("card finding");
    let card_ctx = card_f.sanitized_context.as_deref().expect("card ctx");
    assert!(
        card_ctx.contains("4276-****-****-5679 mid **************"),
        "expected neighbor SNILS across core_range cut to be redacted in `{card_ctx}`"
    );

    for f in &findings {
        let ctx = f.sanitized_context.as_deref().expect("sanitized_context");
        assert!(
            !ctx.contains("4276-3800-1234-5679"),
            "leaked card in `{ctx}`"
        );
        assert!(!ctx.contains("1234-5679"), "leaked card tail in `{ctx}`");
        assert!(!ctx.contains(TEST_SNILS), "leaked snils in `{ctx}`");
        assert!(
            !ctx.contains("edge.user@example.com"),
            "leaked email in `{ctx}`"
        );
    }

    // Also verify HTML 64 KiB stitch mutual redaction in SanitizedAllFindings.
    let tmp_html = TempDir::new().unwrap();
    let html_corpus = tmp_html.path().join("corpus");
    let html_store = tmp_html.path().join("store");
    fs::create_dir_all(&html_corpus).unwrap();
    let mut html = String::from("<html><body><p>");
    for _ in 0..8_191 {
        html.push_str("<span>abcdefgh</span>");
    }
    html.push_str("<span>4276-380</span><span>0-1234-5679</span> ");
    html.push_str("<span>");
    html.push_str(TEST_SNILS);
    html.push_str("</span></p></body></html>");
    fs::write(html_corpus.join("neighbors.html"), html.as_bytes()).unwrap();

    let html_source = FsDataSource::new(FsDiscoveryConfig::new(vec![html_corpus])).unwrap();
    let (html_findings, _) = run_scan_with_registry(
        &html_source,
        &html_store,
        overlap_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        },
    );
    assert_eq!(
        html_findings.len(),
        2,
        "expected card + snils in html, got {html_findings:?}"
    );
    let html_card = html_findings
        .iter()
        .find(|f| f.detector_key == "card.pan")
        .expect("html card");
    let html_card_ctx = html_card
        .sanitized_context
        .as_deref()
        .expect("html card ctx");
    assert!(
        html_card_ctx.contains("4276-****-****-5679 **************"),
        "expected mutual redaction across 64 KiB HTML stitch in `{html_card_ctx}`"
    );
    assert!(!html_card_ctx.contains(TEST_SNILS));
}

#[test]
fn archive_entries_document_pages_and_record_batches_never_glue() {
    struct SyntheticSplitExtractor;
    impl FormatExtractor for SyntheticSplitExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("test.split", "test_split", ExtractorTier::BuiltinStandard)
                .with_extensions(["spl"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"SPLITTEST") {
                ProbeMatch::Magic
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
            // 1. Two different DocumentPages whose concatenation would form TEST_CARD:
            emitter.emit(ExtractEvent::TextChunk {
                text: "4276-3800-".into(),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            emitter.emit(ExtractEvent::TextChunk {
                text: "1234-5679".into(),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 2 }],
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            // 2. TextChunk interrupted by RecordBatch:
            emitter.emit(ExtractEvent::TextChunk {
                text: "4276-3800-".into(),
                locator_segments: vec![LocatorSegment::JsonPath {
                    path: String::from("$.a"),
                }],
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            emitter.emit(ExtractEvent::RecordBatch { fields: Vec::new() })?;
            emitter.emit(ExtractEvent::TextChunk {
                text: "1234-5679".into(),
                locator_segments: vec![LocatorSegment::JsonPath {
                    path: String::from("$.a"),
                }],
                base_offset: None,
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

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // Archive entries whose halves would form TEST_CARD if falsely glued:
    let zip_bytes = build_zip(&[
        ("a.txt", b"4276-3800-", true),
        ("b.txt", b"1234-5679", true),
    ]);
    fs::write(corpus.join("split.zip"), &zip_bytes).unwrap();
    fs::write(corpus.join("pages.spl"), b"SPLITTEST").unwrap();

    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(Arc::new(SyntheticSplitExtractor));

    let plan = overlap_plan();
    let master_key = [0x77u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (findings, _) = run_scan_with_registry(
        &source,
        &store_root,
        plan,
        Arc::new(reg),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            ..PipelineConfig::default()
        },
    );

    assert!(
        findings.is_empty(),
        "expected 0 findings across different DocumentPages / ArchiveEntries / RecordBatch, got {findings:?}"
    );
}

#[test]
fn pause_and_escalation_discard_clear_pending_tail_without_leaks() {
    struct EscalateAfterBufferedChunk {
        pause_flag: Option<Arc<AtomicBool>>,
    }
    impl FormatExtractor for EscalateAfterBufferedChunk {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("test.esc", "test_esc", ExtractorTier::BuiltinStandard)
                .with_extensions(["esc"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"ESCTEST") {
                ProbeMatch::Magic
            } else {
                ProbeMatch::None
            }
        }
        fn extract(
            &self,
            _input: &mut ExtractInput<'_>,
            ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            emitter.mark_committed()?;
            // Small chunk <= 512 bytes: stays buffered in root_pending_tail!
            emitter.emit(ExtractEvent::TextChunk {
                text: format!("leaked {TEST_CARD} leaked").into(),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 33 }],
                base_offset: Some(0),
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            if let Some(flag) = &self.pause_flag {
                flag.store(true, Ordering::Release);
                ctx.check_cancelled()?;
            }
            Ok(ExtractOutcome::Escalate(EscalateReason::UnsupportedFilter(
                String::from("forced post-commit escalation"),
            )))
        }
    }

    struct FallbackCleanExtractor;
    impl FormatExtractor for FallbackCleanExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("test.fallback", "test_esc", ExtractorTier::PluginNative)
                .with_extensions(["esc"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"ESCTEST") {
                ProbeMatch::Magic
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
                text: "clean fallback text".into(),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 19 }],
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

    // 1. Escalation after mark_committed() -> on_discard_committed must clear root_pending_tail!
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(corpus.join("sample.esc"), b"ESCTEST").unwrap();

    let mut reg = ExtractorRegistry::new();
    reg.register(Arc::new(EscalateAfterBufferedChunk { pause_flag: None }));
    reg.register(Arc::new(FallbackCleanExtractor));

    let plan = overlap_plan();
    let master_key = [0x88u8; 32];
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus.clone()])).unwrap();
    let (findings, _) = run_scan_with_registry(
        &source,
        &store_root,
        Arc::clone(&plan),
        Arc::new(reg),
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key,
            ..PipelineConfig::default()
        },
    );
    assert!(
        findings.is_empty(),
        "on_discard_committed must discard root_pending_tail without scanning: {findings:?}"
    );

    // 2. Pause mid-stream -> must discard root_pending_tail without emitting findings!
    let store_root2 = tmp.path().join("store2");
    let pause_signal = Arc::new(AtomicBool::new(false));
    let mut reg2 = ExtractorRegistry::new();
    reg2.register(Arc::new(EscalateAfterBufferedChunk {
        pause_flag: Some(Arc::clone(&pause_signal)),
    }));
    let source2 = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let governor = make_governor();
    let telemetry = Arc::new(TelemetryTracker::new());
    let store_cfg = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&master_key),
        plan_fingerprint: [0x55; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("balanced"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 64 * 1024,
        detector_manifest: build_manifest(&plan),
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ads_store::ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    };
    let store2 = Arc::new(
        ScanStore::create_with_telemetry(
            &store_root2,
            store_cfg,
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        master_key,
        pause_signal: Some(pause_signal),
        ..PipelineConfig::default()
    })
    .run(
        &source2,
        plan,
        Arc::new(reg2),
        governor,
        Arc::clone(&store2) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert!(
        matches!(report.lifecycle_state, ScanLifecycleState::Paused { .. }),
        "expected Paused, got {:?}",
        report.lifecycle_state
    );
    let summary2 = store2.finalize().unwrap();
    assert_eq!(summary2.affected_objects, 0);
    let scan_dir2 = store2.scan_dir().to_path_buf();
    store2.close();
    let ro2 = ScanStore::open_readonly(&scan_dir2).unwrap();
    let page2 = ro2.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 100,
        anchor_object_id: None,
        include_facets: false,
    });
    assert!(page2.rows.is_empty(), "paused object must not be committed");
}

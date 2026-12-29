#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
use ads_extract::ExtractorRegistry;
use ads_flow::{FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{
    InMemoryDetectorCatalog, KeyStore, LedgerMasterKey, OnDemandReveal, RevealOutcome,
    RevealRequest, SpanVerifyStatus, UserSignatureSpec,
};
use ads_sink::{FindingRecord, ResultSink, ScanLifecycleState, TelemetryTracker};
use ads_store::{
    DetectorManifestEntry, ObjectFilter, ObjectPageRequest, ObjectSort, ScanStore, ScanStoreConfig,
};
use ads_types::{
    LocatorSegment, NORMALIZER_VERSION_V1, Normalizer, ReadPlan, Severity, compute_key_id,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[83u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.m2a_m2b",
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

fn build_test_pack() -> Arc<Pack> {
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

    let email_det = cbor!({
        "key" => "pii.email",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "jurisdiction" => "global",
        "pattern" => r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordAscii)).unwrap(),
        "normalizer" => ciborium::Value::serialized(&Normalizer::AsciiLower).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
        "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 3,
            keep_last: 0,
            mask_char: '*',
        }).unwrap()
    })
    .unwrap();

    let card_det = cbor!({
        "key" => "card.pan",
        "version" => "1.0.0",
        "severity" => "critical",
        "category" => "financial",
        "jurisdiction" => "global",
        "pattern" => r"[3-6][0-9]{15}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap(),
        "normalizer" => ciborium::Value::serialized(&Normalizer::DigitsOnly).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&vec![ValidatorSpec::Luhn]).unwrap(),
        "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::KeepLast,
            keep_first: 0,
            keep_last: 4,
            mask_char: '*',
        }).unwrap()
    })
    .unwrap();

    let bytes = build_signed_pack_bytes(&[email_det, card_det]);
    let sk = SigningKey::from_bytes(&[83u8; 32]);
    let vk = sk.verifying_key();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap())
}

fn build_plan(user_signatures: Vec<UserSignature>) -> Arc<DetectionPlan> {
    let pack = build_test_pack();
    let opts = PlanOptions {
        user_signatures,
        ..PlanOptions::default()
    };
    Arc::new(
        DetectionPlan::from_sources_with_options(
            vec![(PackSourceKind::Builtin, pack)],
            &BTreeSet::new(),
            &opts,
        )
        .unwrap(),
    )
}

fn build_catalog_and_keys(
    plan: &DetectionPlan,
    master_key: [u8; 32],
) -> (InMemoryDetectorCatalog, KeyStore) {
    let mut catalog = InMemoryDetectorCatalog::new();
    for resolved in plan.detectors() {
        catalog.insert(resolved.detector.clone());
    }
    for sig in plan.user_signatures() {
        let boundary_mode = match sig.boundary_mode {
            ads_detect::UserSigBoundary::Substring => ads_reveal::UserSigBoundary::Substring,
            ads_detect::UserSigBoundary::WordPrefix => ads_reveal::UserSigBoundary::WordPrefix,
            ads_detect::UserSigBoundary::WholeWord => ads_reveal::UserSigBoundary::WholeWord,
        };
        catalog.insert_user_signature(UserSignatureSpec {
            key: sig.key.clone(),
            literal: sig.literal.clone(),
            boundary_mode,
            case_insensitive: sig.case_insensitive,
            mask_default: sig.mask_default,
        });
    }
    let mut keys = KeyStore::new();
    keys.insert(LedgerMasterKey::from_bytes(master_key));
    (catalog, keys)
}

fn make_balanced_governor() -> Arc<MemoryGovernor> {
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
        cpu_threads: 2,
        io_threads: 1,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn run_scan_and_collect(
    corpus_dir: &Path,
    store_root: &Path,
    plan: Arc<DetectionPlan>,
    master_key: [u8; 32],
) -> (ScanStore, Vec<FindingRecord>) {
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
        let detector_id = ads_types::DetectorId(
            u16::try_from(plan.detectors().len() + idx).expect("detector id"),
        );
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

    let config = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&master_key),
        plan_fingerprint: [0x33; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("balanced"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: 64 * 1024,
        detector_manifest: manifest,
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

    let governor = make_balanced_governor();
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

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus_dir.to_path_buf()])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        plan,
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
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

    let ro = ScanStore::open_readonly(scan_dir).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 100,
        anchor_object_id: None,
        include_facets: false,
    });

    let mut all_findings = Vec::new();
    for item in &page.rows {
        let mut object_findings = ro.read_object_findings(item.object_id).unwrap();
        all_findings.append(&mut object_findings);
    }
    (ro, all_findings)
}

fn encode_cp1251(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '\u{0000}'..='\u{007F}' => ch as u8,
            'Ё' => 0xA8,
            'ё' => 0xB8,
            'А'..='Я' => 0xC0 + (ch as u32 - 'А' as u32) as u8,
            'а'..='я' => 0xE0 + (ch as u32 - 'а' as u32) as u8,
            '№' => 0xB9,
            other => panic!("unsupported CP1251 test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn encode_koi8r(s: &str) -> Vec<u8> {
    const KOI8R_LOWER: [u8; 32] = [
        0xC1, 0xC2, 0xD7, 0xC7, 0xC4, 0xC5, 0xD6, 0xDA, // а б в г д е ж з
        0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF, 0xD0, // и й к л м н о п
        0xD2, 0xD3, 0xD4, 0xD5, 0xC6, 0xC8, 0xC3, 0xDE, // р с т у ф х ц ч
        0xDB, 0xDD, 0xDF, 0xD9, 0xD8, 0xDC, 0xC0, 0xD1, // ш щ ъ ы ь э ю я
    ];
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '\u{0000}'..='\u{007F}' => ch as u8,
            'ё' => 0xA3,
            'Ё' => 0xB3,
            'А'..='Я' => KOI8R_LOWER[(ch as u32 - 'А' as u32) as usize] + 0x20,
            'а'..='я' => KOI8R_LOWER[(ch as u32 - 'а' as u32) as usize],
            other => panic!("unsupported KOI8-R test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn encode_windows1252(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '€' => 0x80,
            '\u{0000}'..='\u{007F}' | '\u{00A0}'..='\u{00FF}' => ch as u8,
            other => panic!("unsupported Windows-1252 test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn encode_utf16(s: &str, big_endian: bool, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(if big_endian {
            &[0xFE, 0xFF]
        } else {
            &[0xFF, 0xFE]
        });
    }
    for unit in s.encode_utf16() {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> String {
    assert_eq!(bytes.len() % 2, 0);
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if big_endian {
                u16::from_be_bytes([pair[0], pair[1]])
            } else {
                u16::from_le_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units).unwrap()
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

#[test]
fn cp1251_koi8r_win1252_text_exact_file_byte_range_and_reveal() {
    let dir = TempDir::new().unwrap();
    let corpus = dir.path().join("corpus");
    let store_root = dir.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    let cp1251_text = "Клиент: Иванов Иван Иванович, номер банковской карты 4532015112830366 и почта client.ru@example.com в договоре.\n";
    let cp1251_raw = encode_cp1251(cp1251_text);
    let cp1251_path = corpus.join("cp1251_notes.txt");
    fs::write(&cp1251_path, &cp1251_raw).unwrap();

    let koi8r_text = "Клиент: Петров Пётр Сергеевич, номер банковской карты 4532015112830366 и почта koi8.user@example.org в архиве.\n";
    let koi8r_raw = encode_koi8r(koi8r_text);
    let koi8r_path = corpus.join("koi8r_notes.txt");
    fs::write(&koi8r_path, &koi8r_raw).unwrap();

    let win1252_text = "Customer: José Müller, café résumé €100, Straße 12, email jose.muller@example.net in invoice.\n";
    let win1252_raw = encode_windows1252(win1252_text);
    let win1252_path = corpus.join("win1252_notes.txt");
    fs::write(&win1252_path, &win1252_raw).unwrap();

    let master_key = [0x42u8; 32];
    let plan = build_plan(Vec::new());
    let (catalog, keys) = build_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);
    let (ro, findings) = run_scan_and_collect(&corpus, &store_root, plan, master_key);

    assert_eq!(
        findings.len(),
        5,
        "expected 2 CP1251 + 2 KOI8-R + 1 Win1252 findings, got {findings:?}"
    );

    for finding in &findings {
        let (path, raw_bytes, expected_enc): (&Path, &[u8], &str) =
            if finding.locator.source_uri.ends_with("cp1251_notes.txt") {
                (&cp1251_path, &cp1251_raw, "windows-1251")
            } else if finding.locator.source_uri.ends_with("koi8r_notes.txt") {
                (&koi8r_path, &koi8r_raw, "KOI8-R")
            } else if finding.locator.source_uri.ends_with("win1252_notes.txt") {
                (&win1252_path, &win1252_raw, "windows-1252")
            } else {
                panic!("unexpected source_uri: {}", finding.locator.source_uri);
            };
        let obj_summary = ro.object_summary(finding.object_id).unwrap();
        assert_eq!(obj_summary.encoding.as_deref(), Some(expected_enc));

        let [LocatorSegment::FileByteRange { start, end }] = finding.locator.segments.as_slice()
        else {
            panic!(
                "expected single FileByteRange, got {:?}",
                finding.locator.segments
            );
        };
        let slice = &raw_bytes[*start as usize..*end as usize];
        let expected = match finding.detector_key.as_str() {
            "card.pan" => b"4532015112830366".as_slice(),
            "pii.email" if path == cp1251_path => b"client.ru@example.com".as_slice(),
            "pii.email" if path == koi8r_path => b"koi8.user@example.org".as_slice(),
            "pii.email" => b"jose.muller@example.net".as_slice(),
            other => panic!("unexpected detector_key {other}"),
        };
        assert_eq!(
            slice, expected,
            "raw FileByteRange must cover only the finding bytes"
        );

        let reveal = OnDemandReveal::reveal(
            &RevealRequest {
                file_path: path,
                source_uri: None,
                locator: &finding.locator,
                detector_key: &finding.detector_key,
                key_id,
                expected_value_hmac: finding.value_hmac,
                encoding: obj_summary.encoding.clone(),
            },
            &catalog,
            &keys,
            None,
        );
        match reveal {
            RevealOutcome::Revealed { value, status } => {
                assert_eq!(value.as_bytes(), expected);
                assert_eq!(status, SpanVerifyStatus::Verified);
            }
            other => panic!("expected Verified reveal, got {other:?}"),
        }
    }
}

#[test]
fn cp1251_koi8r_csv_exact_file_byte_range_reveal_and_escaped_quotes_preserved() {
    let dir = TempDir::new().unwrap();
    let corpus = dir.path().join("corpus");
    let store_root = dir.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    // Unquoted cell, plain quoted cell without "", and ""-escaped quoted cells (including
    // a CP1251 cell whose raw quoted length equals its unescaped UTF-8 byte length = 23).
    let cp1251_csv = "ФИО;Данные\r\n\
        Иванов Иван Петрович;Карта 4532015112830366 в строке\r\n\
        Петров Пётр;\"Почта ivan.petrov@example.ru в кавычках\"\r\n\
        Сидоров;\"Запись \"\"тест\"\" и 4532015112830366 внутри\"\r\n\
        Кузнецов;\"ООО\"\"4532015112830366\"\r\n";
    let cp1251_raw = encode_cp1251(cp1251_csv);
    let cp1251_path = corpus.join("clients_cp1251.csv");
    fs::write(&cp1251_path, &cp1251_raw).unwrap();

    let koi8r_csv = "ФИО;Почта\r\nСмирнов Алексей;Контакт koi8.csv@example.org проверен\r\n";
    let koi8r_raw = encode_koi8r(koi8r_csv);
    let koi8r_path = corpus.join("clients_koi8r.csv");
    fs::write(&koi8r_path, &koi8r_raw).unwrap();

    let win1252_csv = "Customer;Email\r\nJosé Müller;café résumé €100 Straße 12 contact win1252.csv@example.net paid\r\n";
    let win1252_raw = encode_windows1252(win1252_csv);
    let win1252_path = corpus.join("clients_win1252.csv");
    fs::write(&win1252_path, &win1252_raw).unwrap();

    let master_key = [0x43u8; 32];
    let plan = build_plan(Vec::new());
    let (catalog, keys) = build_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);
    let (ro, findings) = run_scan_and_collect(&corpus, &store_root, plan, master_key);

    assert_eq!(
        findings.len(),
        6,
        "expected 4 CP1251 CSV + 1 KOI8-R CSV + 1 Win1252 CSV findings, got {findings:?}"
    );

    let mut escaped_cells_checked = 0usize;
    let mut cp1251_revealed_count = 0usize;
    for finding in &findings {
        let obj_summary = ro.object_summary(finding.object_id).unwrap();
        if finding.locator.source_uri.ends_with("clients_koi8r.csv") {
            assert_eq!(obj_summary.encoding.as_deref(), Some("KOI8-R"));
            let [LocatorSegment::FileByteRange { start, end }] =
                finding.locator.segments.as_slice()
            else {
                panic!(
                    "expected single FileByteRange for unquoted KOI8-R CSV cell, got {:?}",
                    finding.locator.segments
                );
            };
            assert_eq!(
                &koi8r_raw[*start as usize..*end as usize],
                b"koi8.csv@example.org"
            );
            continue;
        }
        if finding.locator.source_uri.ends_with("clients_win1252.csv") {
            assert_eq!(obj_summary.encoding.as_deref(), Some("windows-1252"));
            let [LocatorSegment::FileByteRange { start, end }] =
                finding.locator.segments.as_slice()
            else {
                panic!(
                    "expected single FileByteRange for unquoted Win1252 CSV cell, got {:?}",
                    finding.locator.segments
                );
            };
            assert_eq!(
                &win1252_raw[*start as usize..*end as usize],
                b"win1252.csv@example.net"
            );
            continue;
        }
        assert!(
            finding.locator.source_uri.ends_with("clients_cp1251.csv"),
            "unexpected source_uri: {}",
            finding.locator.source_uri
        );
        assert_eq!(obj_summary.encoding.as_deref(), Some("windows-1251"));

        match finding.locator.segments.as_slice() {
            [LocatorSegment::FileByteRange { start, end }] => {
                let slice = &cp1251_raw[*start as usize..*end as usize];
                let expected = if finding.detector_key == "card.pan" {
                    b"4532015112830366".as_slice()
                } else {
                    b"ivan.petrov@example.ru".as_slice()
                };
                assert_eq!(slice, expected);

                let reveal = OnDemandReveal::reveal(
                    &RevealRequest {
                        file_path: &cp1251_path,
                        source_uri: None,
                        locator: &finding.locator,
                        detector_key: &finding.detector_key,
                        key_id,
                        expected_value_hmac: finding.value_hmac,
                        encoding: obj_summary.encoding.clone(),
                    },
                    &catalog,
                    &keys,
                    None,
                );
                match reveal {
                    RevealOutcome::Revealed { value, status } => {
                        assert_eq!(value.as_bytes(), expected);
                        assert_eq!(status, SpanVerifyStatus::Verified);
                    }
                    other => panic!("expected Verified reveal, got {other:?}"),
                }
                cp1251_revealed_count += 1;
            }
            [
                LocatorSegment::SpreadsheetCell {
                    sheet,
                    row: 3,
                    col: 1,
                },
                LocatorSegment::FileByteRange { start, end },
            ] if sheet == "csv" => {
                let expected_cell =
                    encode_cp1251("\"Запись \"\"тест\"\" и 4532015112830366 внутри\"");
                assert_eq!(
                    &cp1251_raw[*start as usize..*end as usize],
                    expected_cell.as_slice()
                );
                escaped_cells_checked += 1;
            }
            [
                LocatorSegment::SpreadsheetCell {
                    sheet,
                    row: 4,
                    col: 1,
                },
                LocatorSegment::FileByteRange { start, end },
            ] if sheet == "csv" => {
                let expected_cell = encode_cp1251("\"ООО\"\"4532015112830366\"");
                assert_eq!(expected_cell.len(), "ООО\"4532015112830366".len());
                assert_eq!(
                    &cp1251_raw[*start as usize..*end as usize],
                    expected_cell.as_slice()
                );
                escaped_cells_checked += 1;
            }
            other => panic!("unexpected CSV locator segments: {other:?}"),
        }
    }
    assert_eq!(cp1251_revealed_count, 2);
    assert_eq!(
        escaped_cells_checked, 2,
        "escaped \"\" cells must preserve full [SpreadsheetCell(\"csv\"), FileByteRange]"
    );
}

#[test]
fn utf16le_and_utf16be_with_bom_produce_exact_file_byte_range() {
    let dir = TempDir::new().unwrap();
    let corpus = dir.path().join("corpus");
    let store_root = dir.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    let le_text =
        "Клиент: Иванов Пётр, почта utf16le.user@example.com, карта 4532015112830366 конец.\n";
    let le_raw = encode_utf16(le_text, false, true);
    let le_path = corpus.join("le_bom.txt");
    fs::write(&le_path, &le_raw).unwrap();

    let be_text = "Запись: Сидорова Анна, почта utf16be.user@example.org конец.\n";
    let be_raw = encode_utf16(be_text, true, true);
    let be_path = corpus.join("be_bom.txt");
    fs::write(&be_path, &be_raw).unwrap();

    let master_key = [0x44u8; 32];
    let plan = build_plan(Vec::new());
    let (catalog, keys) = build_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);
    let (ro, findings) = run_scan_and_collect(&corpus, &store_root, plan, master_key);
    assert_eq!(
        findings.len(),
        3,
        "expected 2 UTF-16LE + 1 UTF-16BE findings, got {findings:?}"
    );

    for finding in &findings {
        let obj_summary = ro.object_summary(finding.object_id).unwrap();
        let [LocatorSegment::FileByteRange { start, end }] = finding.locator.segments.as_slice()
        else {
            panic!(
                "expected single FileByteRange, got {:?}",
                finding.locator.segments
            );
        };
        if finding.locator.source_uri.ends_with("le_bom.txt") {
            assert_eq!(obj_summary.encoding.as_deref(), Some("UTF-16LE"));
            let slice = &le_raw[*start as usize..*end as usize];
            let expected = match finding.detector_key.as_str() {
                "pii.email" => "utf16le.user@example.com",
                "card.pan" => "4532015112830366",
                other => panic!("unexpected detector {other}"),
            };
            assert_eq!(slice.len(), expected.len() * 2);
            assert_eq!(decode_utf16(slice, false), expected);
            let char_offset = le_text[..le_text.find(expected).unwrap()].chars().count();
            assert_eq!(*start as usize, 2 + char_offset * 2);

            let reveal_explicit = OnDemandReveal::reveal(
                &RevealRequest {
                    file_path: &le_path,
                    source_uri: None,
                    locator: &finding.locator,
                    detector_key: &finding.detector_key,
                    key_id,
                    expected_value_hmac: finding.value_hmac,
                    encoding: obj_summary.encoding.clone(),
                },
                &catalog,
                &keys,
                None,
            );
            match reveal_explicit {
                RevealOutcome::Revealed { value, status } => {
                    assert_eq!(value.as_str(), expected);
                    assert_eq!(status, SpanVerifyStatus::Verified);
                }
                other => panic!("expected Verified UTF-16LE reveal, got {other:?}"),
            }
            let reveal_bom = OnDemandReveal::reveal(
                &RevealRequest {
                    file_path: &le_path,
                    source_uri: None,
                    locator: &finding.locator,
                    detector_key: &finding.detector_key,
                    key_id,
                    expected_value_hmac: finding.value_hmac,
                    encoding: None,
                },
                &catalog,
                &keys,
                None,
            );
            match reveal_bom {
                RevealOutcome::Revealed { value, status } => {
                    assert_eq!(value.as_str(), expected);
                    assert_eq!(status, SpanVerifyStatus::Verified);
                }
                other => {
                    panic!("expected Verified BOM-autodetected UTF-16LE reveal, got {other:?}")
                }
            }
        } else {
            assert_eq!(obj_summary.encoding.as_deref(), Some("UTF-16BE"));
            let slice = &be_raw[*start as usize..*end as usize];
            let expected = "utf16be.user@example.org";
            assert_eq!(slice.len(), expected.len() * 2);
            assert_eq!(decode_utf16(slice, true), expected);
            let char_offset = be_text[..be_text.find(expected).unwrap()].chars().count();
            assert_eq!(*start as usize, 2 + char_offset * 2);

            let reveal_be = OnDemandReveal::reveal(
                &RevealRequest {
                    file_path: &be_path,
                    source_uri: None,
                    locator: &finding.locator,
                    detector_key: &finding.detector_key,
                    key_id,
                    expected_value_hmac: finding.value_hmac,
                    encoding: obj_summary.encoding.clone(),
                },
                &catalog,
                &keys,
                None,
            );
            match reveal_be {
                RevealOutcome::Revealed { value, status } => {
                    assert_eq!(value.as_str(), expected);
                    assert_eq!(status, SpanVerifyStatus::Verified);
                }
                other => panic!("expected Verified UTF-16BE reveal, got {other:?}"),
            }
        }
    }
}

#[test]
fn case_insensitive_user_signature_deduplicates_and_reveals_verified() {
    let dir = TempDir::new().unwrap();
    let corpus = dir.path().join("corpus");
    let store_root = dir.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    let text_path = corpus.join("signatures.txt");
    fs::write(
        &text_path,
        "Первый вариант: СекретКлюч, второй: секретключ, третий: СЕКРЕТКЛЮЧ.\n",
    )
    .unwrap();

    let sig = UserSignature {
        key: String::from("user.secret_key"),
        literal: String::from("СекретКлюч"),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::redact('*'),
    };
    let master_key = [0x45u8; 32];
    let plan = build_plan(vec![sig]);
    let (catalog, keys) = build_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);
    let (ro, findings) = run_scan_and_collect(&corpus, &store_root, plan, master_key);

    assert_eq!(findings.len(), 3);
    assert_eq!(findings[0].normalizer, Normalizer::UnicodeLowerCollapseWs);
    assert_eq!(findings[0].value_hmac, findings[1].value_hmac);
    assert_eq!(findings[1].value_hmac, findings[2].value_hmac);

    let obj_id = findings[0].object_id;
    let obj_summary = ro.object_summary(obj_id).unwrap();
    assert_eq!(obj_summary.occurrence_count, 3);
    assert_eq!(obj_summary.distinct_value_count, 1);

    for finding in &findings {
        let reveal = OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &text_path,
                source_uri: None,
                locator: &finding.locator,
                detector_key: &finding.detector_key,
                key_id,
                expected_value_hmac: finding.value_hmac,
                encoding: None,
            },
            &catalog,
            &keys,
            None,
        );
        assert!(
            matches!(
                reveal,
                RevealOutcome::Revealed {
                    status: SpanVerifyStatus::Verified,
                    ..
                }
            ),
            "expected Verified reveal for case-insensitive UserSignature, got {reveal:?}"
        );
    }
}

#[test]
fn zip_with_cp1251_text_propagates_offset_map_through_recursive_sink() {
    let dir = TempDir::new().unwrap();
    let corpus = dir.path().join("corpus");
    let store_root = dir.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    let inner_text = "Клиент: Кузнецов Дмитрий, карта 4532015112830366 и почта zip.cp1251@example.ru в архиве.\n";
    let inner_raw = encode_cp1251(inner_text);
    let zip_bytes = build_zip(&[("nested/cp1251.txt", &inner_raw, true)]);
    fs::write(corpus.join("cp1251_bundle.zip"), zip_bytes).unwrap();

    let master_key = [0x46u8; 32];
    let plan = build_plan(Vec::new());
    let (_ro, findings) = run_scan_and_collect(&corpus, &store_root, plan, master_key);
    assert_eq!(
        findings.len(),
        2,
        "expected 2 findings inside ZIP CP1251 entry, got {findings:?}"
    );

    for finding in &findings {
        let [
            LocatorSegment::ArchiveEntry { path },
            LocatorSegment::FileByteRange { start, end },
        ] = finding.locator.segments.as_slice()
        else {
            panic!(
                "expected [ArchiveEntry, FileByteRange], got {:?}",
                finding.locator.segments
            );
        };
        assert_eq!(path, "nested/cp1251.txt");
        let slice = &inner_raw[*start as usize..*end as usize];
        let expected = match finding.detector_key.as_str() {
            "card.pan" => b"4532015112830366".as_slice(),
            "pii.email" => b"zip.cp1251@example.ru".as_slice(),
            other => panic!("unexpected detector {other}"),
        };
        assert_eq!(
            slice, expected,
            "ArchiveEntry FileByteRange must map precisely via OffsetMap"
        );
    }
}

#[test]
fn tsv_tab_with_commas_and_utf16le_csv_propagate_extract_context_and_reveal() {
    let dir = TempDir::new().unwrap();
    let corpus = dir.path().join("corpus");
    let store_root = dir.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    // 1. `.tab` with commas inside cells (requires ExtractContext.extension -> prefer_tsv = true)
    let tab_text = "a, b\tc, card\n\"1, 2\"\t4532015112830366\n\"3, 4\"\tclean\n";
    let tab_path = corpus.join("records.tab");
    fs::write(&tab_path, tab_text.as_bytes()).unwrap();

    // 2. UTF-16LE BOM `.csv` with Cyrillic before card (requires CsvExtractor OffsetMap)
    let u16_csv_text = "ФИО,Карта\r\nИванов,4532015112830366\r\n";
    let u16_csv_raw = encode_utf16(u16_csv_text, false, true);
    let u16_csv_path = corpus.join("clients_u16.csv");
    fs::write(&u16_csv_path, &u16_csv_raw).unwrap();

    let master_key = [0x47u8; 32];
    let plan = build_plan(Vec::new());
    let (catalog, keys) = build_catalog_and_keys(&plan, master_key);
    let key_id = compute_key_id(&master_key);
    let (ro, findings) = run_scan_and_collect(&corpus, &store_root, plan, master_key);
    assert_eq!(findings.len(), 2, "got {findings:?}");

    for finding in &findings {
        let obj = ro.object_summary(finding.object_id).unwrap();
        let file_path = if finding.locator.source_uri.ends_with("records.tab") {
            assert_eq!(obj.format.as_deref(), Some("csv"));
            &tab_path
        } else {
            assert_eq!(obj.format.as_deref(), Some("csv"));
            assert_eq!(obj.encoding.as_deref(), Some("UTF-16LE"));
            &u16_csv_path
        };

        let reveal = OnDemandReveal::reveal(
            &RevealRequest {
                file_path,
                source_uri: None,
                locator: &finding.locator,
                detector_key: &finding.detector_key,
                key_id,
                expected_value_hmac: finding.value_hmac,
                encoding: obj.encoding.clone(),
            },
            &catalog,
            &keys,
            None,
        );
        match reveal {
            RevealOutcome::Revealed { value, status } => {
                assert_eq!(value.as_str(), "4532015112830366");
                assert_eq!(status, SpanVerifyStatus::Verified);
            }
            other => panic!("expected Verified reveal for {file_path:?}, got {other:?}"),
        }
    }
}

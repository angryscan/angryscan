#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use ads_detect::{
    DetectionPlan, DetectionScratch, ScanProfile, ScratchBudget, scan_text_with_profile,
};
use ads_extract::{ExtractorRegistry, RandomAccessSource};
use ads_flow::{
    CoarseClock, DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, FsDataSource,
    FsDiscoveryConfig, FsFileReader, OpenedObject, PipelineConfig, ScanPipeline, StdinDataSource,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id, parse_pubkeys_text,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, GiantFileCheckpoint, ObjectStatus, ResultSink,
    ScanLifecycleState, ScanProgressSnapshot, ScanSummary, SinkError, TelemetryTracker,
    WorkerResultWriter,
};
use ads_store::{
    DetectorManifestEntry, ObjectFilter, ObjectPageRequest, ObjectSort, ScanStore, ScanStoreConfig,
    ValueDiffStatus, WalRecord, diff_scans, distinct_partition,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment,
    NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, PluginFaultSummary, ReadPlan, compute_key_id,
    compute_value_hmac,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

const STRIPE_SIZE: usize = 512 * 1024;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[83u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.e2e",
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

fn load_pack(pack_bytes: &[u8]) -> Arc<Pack> {
    let sk = SigningKey::from_bytes(&[83u8; 32]);
    let vk = sk.verifying_key();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(pack_bytes, &trust, &PackLoadLimits::default()).unwrap())
}

fn e2e_detection_plan() -> Arc<DetectionPlan> {
    static PLAN: OnceLock<Arc<DetectionPlan>> = OnceLock::new();
    Arc::clone(PLAN.get_or_init(|| {
        let email_scoring = ScoringConfig {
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
            "scoring" => ciborium::Value::serialized(&email_scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&MaskConfig {
                strategy: MaskStrategy::KeepFirst,
                keep_first: 3,
                keep_last: 0,
                mask_char: '*',
            }).unwrap()
        })
        .unwrap();

        let card_scoring = ScoringConfig {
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
            "scoring" => ciborium::Value::serialized(&card_scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&MaskConfig {
                strategy: MaskStrategy::KeepLast,
                keep_first: 0,
                keep_last: 4,
                mask_char: '*',
            }).unwrap()
        })
        .unwrap();

        let mut ctx_weights = BTreeMap::new();
        ctx_weights.insert(String::from("токен"), 2.0);
        let token_scoring = ScoringConfig {
            prior: -1.0,
            report_threshold: 0.65,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: ctx_weights,
            left_ctx: 32,
            right_ctx: 16,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        };
        let token_det = cbor!({
            "key" => "secret.token",
            "version" => "1.0.0",
            "severity" => "high",
            "category" => "secret",
            "jurisdiction" => "global",
            "pattern" => r"TOK-[0-9A-Z]{8,16}",
            "capabilities_required" => [],
            "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode)).unwrap(),
            "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
            "normalizer_version" => 1u64,
            "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
            "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            "scoring" => ciborium::Value::serialized(&token_scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
        })
        .unwrap();

        let make_chain_det = |key: &str, pat: &str, llr: f64| {
            let scoring = ScoringConfig {
                prior: -1.0,
                report_threshold: 0.5,
                pattern_llr: llr,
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
                "severity" => "medium",
                "category" => "pii",
                "jurisdiction" => "global",
                "pattern" => pat,
                "capabilities_required" => [],
                "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::None)).unwrap(),
                "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
                "normalizer_version" => 1u64,
                "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
                "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
                "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
                "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
            })
            .unwrap()
        };

        let weak_det = make_chain_det("test.chain_weak", r"CHAIN-[0-9]{4}-[0-9]{4}", 2.0);
        let mid_det = make_chain_det("test.chain_mid", r"[0-9]{4}-[0-9]{4}-[A-Z]{4}", 3.0);
        let strong_det = make_chain_det("test.chain_strong", r"[A-Z]{4}-END-[0-9]{4}", 5.0);

        let bytes =
            build_signed_pack_bytes(&[email_det, card_det, token_det, weak_det, mid_det, strong_det]);
        let pack = load_pack(&bytes);
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }))
}

fn manifest_from_plan(plan: &DetectionPlan) -> Vec<DetectorManifestEntry> {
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

fn make_store_config(
    plan: &DetectionPlan,
    master_key: &[u8; 32],
    plan_fingerprint: [u8; 32],
    started_at_ns: u64,
    read_plan: ReadPlan,
    distinct_spill_threshold_bytes: usize,
) -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns,
        key_id: compute_key_id(master_key),
        plan_fingerprint,
        read_plan,
        scan_profile: String::from("balanced"),
        include_raw_values: false,
        distinct_spill_threshold_bytes,
        detector_manifest: manifest_from_plan(plan),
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
        cpu_threads: 4,
        io_threads: 2,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn canonical_file_uri(path: &Path) -> String {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let slash = canonical.to_string_lossy().replace('\\', "/");
    if slash.starts_with('/') {
        format!("file://{slash}")
    } else {
        format!("file:///{slash}")
    }
}

type NormalizedFinding = (DetectorId, Locator, Hmac256, u16, FindingFlags);

fn oracle_findings(
    plan: &DetectionPlan,
    text: &str,
    bom_len: u64,
    source_uri: &str,
    master_key: &[u8; 32],
) -> Vec<NormalizedFinding> {
    let mut scratch = DetectionScratch::new(plan, ScratchBudget::default()).unwrap();
    let out =
        scan_text_with_profile(plan, &mut scratch, text, ScanProfile::Balanced, None).unwrap();
    let key_id = compute_key_id(master_key);
    let mut normalized: Vec<NormalizedFinding> = out
        .findings
        .into_iter()
        .map(|f| {
            let matched = &text[f.start..f.end];
            let (norm, norm_ver) = if let Some(det) = plan.detector(f.detector_id) {
                (det.detector.normalizer, det.detector.normalizer_version)
            } else {
                (Normalizer::Raw, NORMALIZER_VERSION_V1)
            };
            let norm_val = norm.normalize(matched);
            let hmac = compute_value_hmac(
                master_key,
                &key_id,
                &f.detector_key,
                norm_ver,
                norm_val.as_bytes(),
            );
            let locator = Locator::file_byte_range(
                source_uri,
                bom_len + f.start as u64,
                bom_len + f.end as u64,
            );
            (f.detector_id, locator, hmac, f.confidence_bp, f.flags)
        })
        .collect();
    normalized.sort_by_key(|a| (a.1.clone(), a.0));
    normalized
}

fn normalize_records(records: Vec<FindingRecord>) -> Vec<NormalizedFinding> {
    let mut normalized: Vec<NormalizedFinding> = records
        .into_iter()
        .map(|r| {
            (
                r.detector_id,
                r.locator,
                r.value_hmac,
                r.confidence_bp,
                r.flags,
            )
        })
        .collect();
    normalized.sort_by_key(|a| (a.1.clone(), a.0));
    normalized
}

fn pad_to_exact_bytes(buf: &mut Vec<u8>, target_len: usize) {
    // 4 KiB chunks of benign Cyrillic/ASCII filler keep generation & scanning fast.
    let unit = "без секретов данные кириллица текст проверка буфера чисто ";
    let mut block = String::with_capacity(4096);
    while block.len() + unit.len() <= 4096 {
        block.push_str(unit);
    }
    let block_bytes = block.as_bytes();
    while buf.len() + block_bytes.len() <= target_len {
        buf.extend_from_slice(block_bytes);
    }
    while buf.len() + unit.len() <= target_len {
        buf.extend_from_slice(unit.as_bytes());
    }
    let remaining = target_len.saturating_sub(buf.len());
    if remaining > 0 {
        buf.resize(buf.len() + remaining, b' ');
    }
    assert_eq!(buf.len(), target_len);
}

fn build_giant_utf8_file(total_stripes: usize, unique_per_stripe: usize) -> Vec<u8> {
    let target_total_len = total_stripes * STRIPE_SIZE;
    let mut raw = Vec::with_capacity(target_total_len);
    let mut unique_idx = 0usize;

    for stripe in 0..total_stripes {
        let next_boundary = (stripe + 1) * STRIPE_SIZE;
        let interior_limit = next_boundary.saturating_sub(256);

        for k in 0..unique_per_stripe {
            let entry = format!(" user{unique_idx:06}@corp{stripe:03}.example.org Кириллица ");
            unique_idx += 1;
            if raw.len() + entry.len() < interior_limit {
                raw.extend_from_slice(entry.as_bytes());
            }
            if k % 15 == 0 && raw.len() + 48 < interior_limit {
                let tok = format!(" токен TOK-{unique_idx:08X} ");
                raw.extend_from_slice(tok.as_bytes());
            }
        }

        if stripe + 1 < total_stripes {
            match stripe % 4 {
                0 => {
                    // Email straddling the exact 512 KiB boundary.
                    pad_to_exact_bytes(&mut raw, next_boundary.saturating_sub(6));
                    raw.extend_from_slice(b" bnd");
                    let cross = format!("s{stripe:03}@cross-stripe.org ");
                    raw.extend_from_slice(cross.as_bytes());
                }
                1 => {
                    // Multi-byte Cyrillic char (`Я` = 2 bytes) split across `next_boundary`, followed by email.
                    pad_to_exact_bytes(&mut raw, next_boundary.saturating_sub(1));
                    raw.extend_from_slice("Я".as_bytes());
                    let post = format!(" cyr{stripe:03}@boundary.ru ");
                    raw.extend_from_slice(post.as_bytes());
                }
                2 => {
                    // Context keyword `"токен "` before `next_boundary`, `"TOK-..."` right after.
                    let ctx_word = " токен ";
                    pad_to_exact_bytes(&mut raw, next_boundary.saturating_sub(ctx_word.len()));
                    raw.extend_from_slice(ctx_word.as_bytes());
                    let tok = format!("TOK-ABCD{stripe:04} ");
                    raw.extend_from_slice(tok.as_bytes());
                }
                3 => {
                    // Chain of 3 overlapping spans across `next_boundary`.
                    pad_to_exact_bytes(&mut raw, next_boundary.saturating_sub(13));
                    raw.extend_from_slice(b"CHAIN-1234-5678-WXYZ-END-9999 ");
                }
                _ => unreachable!(),
            }
        } else {
            pad_to_exact_bytes(&mut raw, target_total_len.saturating_sub(40));
            raw.extend_from_slice(b" tail_end@example.com eof_marker_ok     ");
        }
    }

    assert_eq!(raw.len(), target_total_len);
    raw
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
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
fn e2e_64mib_giant_file_4_threads_quiet_into_ads_store() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("corpus");
    let store_dir = dir.path().join("store");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&store_dir).unwrap();

    // 64 MiB (128 * 512 KiB) UTF-8 file with Cyrillic, thousands of unique values, and boundary findings.
    let giant_path = data_dir.join("giant_64mib_utf8.txt");
    let raw = build_giant_utf8_file(128, 50);
    assert_eq!(raw.len(), 64 * 1024 * 1024);
    let full_text = std::str::from_utf8(&raw).expect("valid UTF-8");
    fs::write(&giant_path, &raw).unwrap();

    let plan = e2e_detection_plan();
    let master_key = [0x41u8; 32];
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        256 * 1024 * 1024,
        None,
        4,
    ));
    assert!(governor.plan().effective_ceiling_bytes <= 256 * 1024 * 1024);
    assert!(governor.plan().total_budget_bytes <= 256 * 1024 * 1024);

    let telemetry = Arc::new(TelemetryTracker::new());
    let store_cfg = make_store_config(
        &plan,
        &master_key,
        [0x11; 32],
        1_750_000_000_000_000_000,
        ReadPlan::Full,
        64 * 1024,
    );
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            &store_dir,
            store_cfg,
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![giant_path.clone()])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        scan_profile: ScanProfile::Balanced,
        read_plan: ReadPlan::Full,
        include_raw_values: IncludeRawValues::Disabled,
        master_key,
        plan_fingerprint: [0x11; 32],
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        Arc::clone(&store) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(report.cpu_threads_spawned, 4);
    assert_eq!(report.objects_processed, 1);
    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);

    let scan_summary = store.finalize().unwrap();
    assert_eq!(scan_summary.affected_objects, 1);
    assert_eq!(scan_summary.errored_objects, 0);
    assert!((scan_summary.byte_progress_ratio - 1.0).abs() < 1e-9);

    let scan_path = store.scan_dir().to_path_buf();
    store.close();

    let ro = ScanStore::open_readonly(&scan_path).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: true,
    });
    assert_eq!(page.total_matches, 1);
    assert_eq!(page.rows.len(), 1);
    let row = &page.rows[0];
    assert_eq!(row.status, ObjectStatus::Affected);
    assert_eq!(row.size, 64 * 1024 * 1024);

    let expected = oracle_findings(&plan, full_text, 0, &row.uri, &master_key);
    assert!(
        expected.len() > 6_000,
        "expected > 6000 findings in 64 MiB corpus, got {}",
        expected.len()
    );
    assert_eq!(row.finding_count, expected.len() as u64);
    assert_eq!(scan_summary.total_occurrences, expected.len() as u64);

    // Check WAL ObjectCheckpoint has occ_refs from multiple CPU workers.
    let wal_records = ro.wal_records().unwrap();
    let cp_refs = wal_records
        .iter()
        .find_map(|rec| match rec {
            WalRecord::ObjectCheckpoint { summary, occ_refs }
                if summary.object_id == row.object_id =>
            {
                Some(occ_refs.clone())
            }
            _ => None,
        })
        .expect("ObjectCheckpoint for giant file");
    let distinct_workers: BTreeSet<u16> = cp_refs.iter().map(|r| r.worker_id).collect();
    assert!(
        distinct_workers.len() >= 2,
        "expected occ_refs from multiple workers, got {distinct_workers:?}"
    );

    // Verify 100% pread finding fidelity (no boundary losses or duplicates).
    let actual_records = ro.read_object_findings(row.object_id).unwrap();
    let actual = normalize_records(actual_records);
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual, expected);

    // Verify distinct/p{00..63}.seg and lookup_objects_by_value_hmac.
    let distinct_stats = ro.distinct_stats().unwrap();
    let expected_unique_pairs: BTreeSet<(Hmac256, DetectorId)> = expected
        .iter()
        .map(|(det, _, hmac, _, _)| (*hmac, *det))
        .collect();
    assert_eq!(
        distinct_stats.total_distinct_values,
        expected_unique_pairs.len() as u64
    );
    assert_eq!(distinct_stats.total_occurrences, expected.len() as u64);
    assert!(distinct_stats.total_distinct_values > 5_000);

    // Probe both an interior finding and a 512 KiB boundary-straddling finding via distinct partition + index lookup.
    let mut interior_hmac = None;
    let mut boundary_hmac = None;
    for (det, loc, hmac, _, _) in &expected {
        let Some(LocatorSegment::FileByteRange { start, end }) = loc.segments.first() else {
            continue;
        };
        let boundary_rem = start % (STRIPE_SIZE as u64);
        let crosses_stripe = (start / (STRIPE_SIZE as u64)) != (end / (STRIPE_SIZE as u64));
        if boundary_hmac.is_none()
            && (crosses_stripe || boundary_rem < 32 || boundary_rem > (STRIPE_SIZE as u64) - 32)
        {
            boundary_hmac = Some((*det, *hmac));
        } else if interior_hmac.is_none()
            && boundary_rem > 1024
            && boundary_rem < (STRIPE_SIZE as u64) - 1024
        {
            interior_hmac = Some((*det, *hmac));
        }
        if interior_hmac.is_some() && boundary_hmac.is_some() {
            break;
        }
    }
    let (_, int_hmac) = interior_hmac.expect("interior finding in 64 MiB corpus");
    let (_, bnd_hmac) = boundary_hmac.expect("boundary finding in 64 MiB corpus");
    for sample_hmac in [int_hmac, bnd_hmac] {
        let part = distinct_partition(&sample_hmac);
        let part_path = scan_path.join("distinct").join(format!("p{part:02}.seg"));
        assert!(
            part_path.is_file(),
            "missing partition segment {part_path:?}"
        );
        let matched_rows = ro.lookup_objects_by_value_hmac(&sample_hmac).unwrap();
        assert_eq!(matched_rows.len(), 1);
        assert_eq!(matched_rows[0].object_id, row.object_id);
    }
}

#[derive(Clone)]
struct HookedFileSource {
    uri: String,
    path: PathBuf,
    total_bytes: u64,
    on_read: Arc<dyn Fn(u64, usize) + Send + Sync>,
}

struct HookedFileRaReader {
    inner: FsFileReader,
    on_read: Arc<dyn Fn(u64, usize) + Send + Sync>,
}

impl RandomAccessSource for HookedFileRaReader {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (self.on_read)(offset, buf.len());
        self.inner.read_at(offset, buf)
    }
}

impl DataSource for HookedFileSource {
    fn source_id(&self) -> &'static str {
        "fs"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: self.uri.clone(),
            source_id: String::from("fs"),
            file_name: self
                .path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned()),
            extension: self
                .path
                .extension()
                .map(|s| s.to_string_lossy().into_owned()),
            mime_hint: Some(String::from("text/plain")),
            total_bytes: self.total_bytes,
            source_fingerprint: None,
            opaque_key: self.path.to_string_lossy().into_owned(),
        }));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let reader = FsFileReader::open(&self.path)?;
        Ok(OpenedObject::RandomAccess(Arc::new(HookedFileRaReader {
            inner: reader,
            on_read: Arc::clone(&self.on_read),
        })))
    }
}

struct StoreHookSink {
    store: Arc<ScanStore>,
    findings_seen: Arc<AtomicUsize>,
    pause_after_giant_findings: Option<(String, usize, Arc<AtomicBool>)>,
    giant_findings_seen: Arc<AtomicUsize>,
}

impl StoreHookSink {
    fn new(store: Arc<ScanStore>) -> Self {
        Self {
            store,
            findings_seen: Arc::new(AtomicUsize::new(0)),
            pause_after_giant_findings: None,
            giant_findings_seen: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn with_pause_on_giant_finding(
        mut self,
        giant_uri_suffix: impl Into<String>,
        target: usize,
        pause: Arc<AtomicBool>,
    ) -> Self {
        self.pause_after_giant_findings = Some((giant_uri_suffix.into(), target, pause));
        self
    }
}

struct StoreHookWriter {
    inner: Box<dyn WorkerResultWriter>,
    findings_seen: Arc<AtomicUsize>,
    pause_after_giant_findings: Option<(String, usize, Arc<AtomicBool>)>,
    giant_findings_seen: Arc<AtomicUsize>,
}

impl WorkerResultWriter for StoreHookWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.observe(&batch);
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.observe(&batch);
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.inner.flush()
    }
}

impl StoreHookWriter {
    fn observe(&self, batch: &FindingBatch) {
        if batch.findings.is_empty() {
            return;
        }
        self.findings_seen
            .fetch_add(batch.findings.len(), Ordering::AcqRel);
        if let Some((suffix, target, pause)) = &self.pause_after_giant_findings {
            let matching = batch
                .findings
                .iter()
                .filter(|f| f.locator.source_uri.ends_with(suffix))
                .count();
            if matching > 0 {
                let prev = self
                    .giant_findings_seen
                    .fetch_add(matching, Ordering::AcqRel);
                if prev + matching >= *target {
                    pause.store(true, Ordering::Release);
                }
            }
        }
    }
}

impl ResultSink for StoreHookSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let inner = self.store.open_worker_writer(worker_id)?;
        Ok(Box::new(StoreHookWriter {
            inner,
            findings_seen: Arc::clone(&self.findings_seen),
            pause_after_giant_findings: self.pause_after_giant_findings.clone(),
            giant_findings_seen: Arc::clone(&self.giant_findings_seen),
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        self.store.report_plugin_fault(fault)
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.store.progress_snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        self.store.finalize()
    }

    fn close(&self) {
        self.store.close();
    }

    fn record_giant_file_checkpoint(
        &self,
        checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        self.store.record_giant_file_checkpoint(checkpoint)
    }

    fn record_source_checkpoint(
        &self,
        checkpoint: &ads_sink::SourceCheckpoint,
    ) -> Result<(), SinkError> {
        self.store.record_source_checkpoint(checkpoint)
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.store.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.store.record_state_transition(state)
    }
}

fn make_card_giant_file_bytes(total_stripes: usize) -> Vec<u8> {
    let mut raw = vec![b' '; total_stripes * STRIPE_SIZE];
    for s in 0..total_stripes {
        let off = s * STRIPE_SIZE + 128;
        // Valid Luhn PAN (4532015112830366) + email tag per stripe.
        let card = format!(" card 4532015112830366 user{s:03}@example.com ");
        raw[off..off + card.len()].copy_from_slice(card.as_bytes());
    }
    raw
}

#[test]
fn e2e_stall_watchdog_hung_vs_steady_giant_file_in_ads_store() {
    let tmp = TempDir::new().unwrap();
    let plan = e2e_detection_plan();
    let master_key = [0x42u8; 32];
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());

    // 1. Steady giant file: 25 stripes * 20ms = 500ms > 100ms timeout, completes cleanly.
    let steady_path = tmp.path().join("steady_giant.txt");
    let steady_bytes = make_card_giant_file_bytes(25);
    fs::write(&steady_path, &steady_bytes).unwrap();

    let steady_clock = Arc::new(CoarseClock::manual(0));
    let steady_clock_cb = Arc::clone(&steady_clock);
    let steady_source = HookedFileSource {
        uri: canonical_file_uri(&steady_path),
        path: steady_path,
        total_bytes: steady_bytes.len() as u64,
        on_read: Arc::new(move |_offset, len| {
            if len > 16 * 1024 {
                steady_clock_cb.advance_ms(20);
            }
        }),
    };

    let gov1 = make_balanced_governor();
    let tel1 = Arc::new(TelemetryTracker::new());
    let store1 = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("store_steady"),
            make_store_config(
                &plan,
                &master_key,
                [0x21; 32],
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&gov1),
            Arc::clone(&tel1),
        )
        .unwrap(),
    );

    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: STRIPE_SIZE as u64,
        object_stall_timeout: Some(Duration::from_millis(100)),
        clock: Some(Arc::clone(&steady_clock)),
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &steady_source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov1,
        Arc::clone(&store1) as Arc<dyn ResultSink>,
        tel1,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(rep1.lifecycle_state, ScanLifecycleState::Completed);
    assert!(steady_clock.now_ms() >= 500);
    let sum1 = store1.finalize().unwrap();
    assert_eq!(sum1.affected_objects, 1);
    assert_eq!(sum1.errored_objects, 0);
    assert_eq!(sum1.total_occurrences, 50); // 25 cards + 25 emails
    assert!((sum1.byte_progress_ratio - 1.0).abs() < 1e-9);
    let steady_dir = store1.scan_dir().to_path_buf();
    store1.close();
    let steady_ro = ScanStore::open_readonly(steady_dir).unwrap();
    assert_eq!(steady_ro.indexed_object_count(), 1);

    // 2. Hung giant file: emits stripe-0 card finding, then stalls > 100ms on subsequent stripes.
    let hung_path = tmp.path().join("hung_giant.txt");
    let hung_bytes = make_card_giant_file_bytes(6); // 3 MiB
    fs::write(&hung_path, &hung_bytes).unwrap();

    let hung_clock = Arc::new(CoarseClock::manual(0));
    let hung_clock_cb = Arc::clone(&hung_clock);
    let gov2 = make_balanced_governor();
    let tel2 = Arc::new(TelemetryTracker::new());
    let store2 = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("store_hung"),
            make_store_config(
                &plan,
                &master_key,
                [0x22; 32],
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&gov2),
            Arc::clone(&tel2),
        )
        .unwrap(),
    );
    let hook_sink2 = Arc::new(StoreHookSink::new(Arc::clone(&store2)));
    let findings_seen = Arc::clone(&hook_sink2.findings_seen);

    let hung_source = HookedFileSource {
        uri: canonical_file_uri(&hung_path),
        path: hung_path,
        total_bytes: hung_bytes.len() as u64,
        on_read: Arc::new(move |offset, len| {
            if len <= 16 * 1024 {
                return;
            }
            if offset == 0 {
                hung_clock_cb.advance_ms(20);
                return;
            }
            while findings_seen.load(Ordering::Acquire) == 0 {
                std::thread::yield_now();
            }
            hung_clock_cb.advance_ms(150);
        }),
    };

    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: STRIPE_SIZE as u64,
        object_stall_timeout: Some(Duration::from_millis(100)),
        clock: Some(hung_clock),
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &hung_source,
        Arc::clone(&plan),
        registry,
        gov2,
        hook_sink2,
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    let sum2 = store2.finalize().unwrap();
    assert_eq!(sum2.errored_objects, 1);
    assert!((sum2.byte_progress_ratio - 1.0).abs() < 1e-9);
    let hung_dir = store2.scan_dir().to_path_buf();
    store2.close();

    let hung_ro = ScanStore::open_readonly(hung_dir).unwrap();
    let page = hung_ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::ObjectIdAsc,
        offset: 0,
        limit: 10,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(page.total_matches, 1);
    let row = &page.rows[0];
    assert_eq!(row.status, ObjectStatus::Errored);
    assert_eq!(row.error_kind, Some(ErrorKind::StallTimeout));
    assert!(row.finding_count >= 1);

    let obj_sum = hung_ro.object_summary(row.object_id).unwrap();
    assert_eq!(obj_sum.status, ObjectStatus::Errored);
    assert_eq!(obj_sum.error_kind, Some(ErrorKind::StallTimeout));

    let persisted_findings = hung_ro.read_object_findings(row.object_id).unwrap();
    let card_finding = persisted_findings
        .iter()
        .find(|f| f.detector_key == "card.pan")
        .expect("stripe-0 card finding must be preserved in occ");
    assert!(matches!(
        card_finding.locator.segments.as_slice(),
        [LocatorSegment::FileByteRange { start, .. }] if *start < STRIPE_SIZE as u64
    ));

    let distinct_matches = hung_ro
        .lookup_objects_by_value_hmac(&card_finding.value_hmac)
        .unwrap();
    assert_eq!(distinct_matches.len(), 1);
    assert_eq!(distinct_matches[0].object_id, row.object_id);
}

#[test]
fn e2e_archive_bomb_and_backpressure_without_deadlock() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    // 1. Nested ZIP-in-ZIP bomb exceeding max_expansion_ratio = 10.
    let zeros = vec![b'0'; 256 * 1024];
    let inner_bomb = build_zip(&[("payload.txt", &zeros, true)]);
    let outer_bomb = build_zip(&[("inner_bomb.zip", &inner_bomb, false)]);
    fs::write(corpus.join("bomb.zip"), &outer_bomb).unwrap();

    // 2. Normal multi-file ZIP with PII across txt/csv/json entries.
    let zip_txt = b"owner=zip.alpha@example.com";
    let zip_csv = b"user,email\nBob,zip.beta@example.com\n";
    let zip_json = br#"{"contact":"zip.gamma@example.com"}"#;
    let normal_zip = build_zip(&[
        ("nested/alpha.txt", zip_txt, true),
        ("nested/beta.csv", zip_csv, true),
        ("nested/gamma.json", zip_json, true),
    ]);
    fs::write(corpus.join("normal.zip"), &normal_zip).unwrap();

    // 3. OOXML DOCX file.
    let docx_bytes = build_zip(&[(
        "word/document.xml",
        b"<w:document><w:body><w:p><w:r><w:t>docx.owner@example.com</w:t></w:r></w:p></w:body></w:document>",
        true,
    )]);
    fs::write(corpus.join("report.docx"), &docx_bytes).unwrap();

    // 4. Plain text (large enough to spill distinct > 64 KiB and stress Pool B + Pool D), JSON, CSV.
    let mut big_text = String::new();
    for i in 0..800 {
        let _ = writeln!(
            big_text,
            "line {i} contact=bulk{i:04}@example.com кириллица"
        );
    }
    big_text.push_str(&"x".repeat(96 * 1024));
    fs::write(corpus.join("notes.txt"), big_text.as_bytes()).unwrap();
    fs::write(
        corpus.join("users.json"),
        br#"[{"id":1,"email":"json.user@example.com"}]"#,
    )
    .unwrap();
    fs::write(
        corpus.join("contacts.csv"),
        b"name,email\nAlice,csv.user@example.com\n",
    )
    .unwrap();

    // Tight MemoryGovernor (Pool B = 64 KiB, Pool D = 32 KiB) + ScanStore distinct spill = 64 KiB.
    let tight_caps = PoolCapacities {
        compute_scratch: 2 * 1024 * 1024,
        chunk_slab_arena: 64 * 1024,
        container_state: 512 * 1024,
        findings_stream: 32 * 1024,
    };
    let tight_total = tight_caps.compute_scratch
        + tight_caps.chunk_slab_arena
        + tight_caps.container_state
        + tight_caps.findings_stream;
    let governor = Arc::new(MemoryGovernor::from_plan(MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: tight_total,
        pools: tight_caps,
        container_admission_slots: 2,
        cpu_threads: 4,
        io_threads: 2,
    }));

    let plan = e2e_detection_plan();
    let master_key = [0x43u8; 32];
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            &store_root,
            make_store_config(
                &plan,
                &master_key,
                [0x31; 32],
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let started = Instant::now();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Balanced,
        scan_profile: ScanProfile::Balanced,
        read_plan: ReadPlan::Full,
        master_key,
        anti_bomb_limits: AntiBombLimits {
            max_depth: 8,
            max_expanded_bytes: 512 * 1024 * 1024,
            min_ratio_check_bytes: 32 * 1024,
            max_expansion_ratio: 10,
        },
        queue_capacity: 4,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        Arc::clone(&store) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(20),
        "tight backpressure scan took too long: {:?}",
        started.elapsed()
    );
    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);

    let summary = store.finalize().unwrap();
    assert_eq!(summary.errored_objects, 1);
    assert_eq!(summary.affected_objects, 5);
    assert!((summary.byte_progress_ratio - 1.0).abs() < 1e-9);

    let scan_path = store.scan_dir().to_path_buf();
    store.close();

    let ro = ScanStore::open_readonly(scan_path).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriAsc,
        offset: 0,
        limit: 20,
        anchor_object_id: None,
        include_facets: true,
    });
    assert_eq!(page.total_matches, 6);

    let bomb_row = page
        .rows
        .iter()
        .find(|r| r.uri.ends_with("bomb.zip"))
        .expect("bomb.zip indexed");
    assert_eq!(bomb_row.status, ObjectStatus::Errored);
    assert_eq!(bomb_row.error_kind, Some(ErrorKind::QuotaExceeded));

    let zip_row = page
        .rows
        .iter()
        .find(|r| r.uri.ends_with("normal.zip"))
        .expect("normal.zip indexed");
    assert_eq!(zip_row.status, ObjectStatus::Affected);
    assert_eq!(zip_row.finding_count, 3);

    let zip_findings = ro.read_object_findings(zip_row.object_id).unwrap();
    assert_eq!(zip_findings.len(), 3);
    let archive_paths: BTreeSet<String> = zip_findings
        .iter()
        .filter_map(|f| {
            f.locator.segments.iter().find_map(|seg| match seg {
                LocatorSegment::ArchiveEntry { path } => Some(path.clone()),
                _ => None,
            })
        })
        .collect();
    assert_eq!(
        archive_paths,
        BTreeSet::from([
            String::from("nested/alpha.txt"),
            String::from("nested/beta.csv"),
            String::from("nested/gamma.json"),
        ])
    );

    for (suffix, expected_count) in [
        ("report.docx", 1u64),
        ("notes.txt", 800u64),
        ("users.json", 1u64),
        ("contacts.csv", 1u64),
    ] {
        let row = page
            .rows
            .iter()
            .find(|r| r.uri.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing indexed row for {suffix}"));
        assert_eq!(row.status, ObjectStatus::Affected);
        assert_eq!(
            row.finding_count, expected_count,
            "unexpected finding_count for {suffix}"
        );
    }

    let distinct_stats = ro.distinct_stats().unwrap();
    assert_eq!(distinct_stats.total_distinct_values, 806);
    assert_eq!(distinct_stats.total_occurrences, 806);
}

#[test]
fn e2e_pause_and_resume_with_cpu_threads_change_in_ads_store() {
    let tmp = TempDir::new().unwrap();
    let small_dir = tmp.path().join("small");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&small_dir).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    let small_a_text = "small_a_1@example.com small_a_2@example.com";
    let small_b_text = "completely clean text without secrets";
    let small_c_text = "токен TOK-SMALL001 small_c@example.com";
    fs::write(small_dir.join("a.txt"), small_a_text).unwrap();
    fs::write(small_dir.join("b.txt"), small_b_text).unwrap();
    fs::write(small_dir.join("c.txt"), small_c_text).unwrap();

    // 10 MiB (20 * 512 KiB) giant file so epoch 0 pauses mid-file cleanly with 4 threads.
    let giant_path = tmp.path().join("giant_pause.txt");
    let giant_raw = build_giant_utf8_file(20, 40);
    let giant_text = std::str::from_utf8(&giant_raw).expect("valid UTF-8");
    fs::write(&giant_path, &giant_raw).unwrap();

    let plan = e2e_detection_plan();
    let master_key = [0x44u8; 32];
    let plan_fp = [0x44u8; 32];
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());

    // Epoch 0: cpu_threads = 4, pause once giant_pause.txt emits its first finding batch.
    let gov0 = make_balanced_governor();
    let tel0 = Arc::new(TelemetryTracker::new());
    let store0 = Arc::new(
        ScanStore::create_with_telemetry(
            &store_root,
            make_store_config(
                &plan,
                &master_key,
                plan_fp,
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&gov0),
            Arc::clone(&tel0),
        )
        .unwrap(),
    );
    let pause_signal = Arc::new(AtomicBool::new(false));
    let hook0 = Arc::new(
        StoreHookSink::new(Arc::clone(&store0)).with_pause_on_giant_finding(
            "giant_pause.txt",
            1,
            Arc::clone(&pause_signal),
        ),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![
        small_dir.clone(),
        giant_path.clone(),
    ]))
    .unwrap();

    let rep0 = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: STRIPE_SIZE as u64,
        pause_signal: Some(Arc::clone(&pause_signal)),
        epoch: 0,
        master_key,
        plan_fingerprint: plan_fp,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov0,
        hook0,
        tel0,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(
        rep0.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(
        store0.meta().status,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    let scan_dir = store0.scan_dir().to_path_buf();

    let wal0 = store0.wal_records().unwrap();
    assert!(
        wal0.iter()
            .any(|r| matches!(r, WalRecord::GiantFileCheckpoint { .. })),
        "epoch 0 WAL must contain GiantFileCheckpoint"
    );
    assert!(
        wal0.iter().any(|r| matches!(
            r,
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 0 },
                ..
            }
        )),
        "epoch 0 WAL must contain Paused state transition"
    );
    let rs0 = store0.export_resume_state();
    let giant_uri = canonical_file_uri(&giant_path);
    let cp0 = rs0
        .giant_checkpoints
        .get(&giant_uri)
        .expect("giant checkpoint in epoch 0 resume state");
    assert!(cp0.watermark_byte > 0 && cp0.watermark_byte < giant_raw.len() as u64);
    store0.close();

    // Epoch 1: open_for_resume -> cpu_threads = 2 -> finalize -> open_readonly.
    let gov1 = make_balanced_governor();
    let tel1 = Arc::new(TelemetryTracker::new());
    let store1 = Arc::new(
        ScanStore::open_for_resume_with_telemetry(&scan_dir, Arc::clone(&gov1), Arc::clone(&tel1))
            .unwrap(),
    );
    assert_eq!(store1.epoch(), 1);
    let resume_state = store1.export_resume_state();
    assert!(resume_state.giant_checkpoints.contains_key(&giant_uri));

    let rep1 = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: STRIPE_SIZE as u64,
        resume_state: Some(resume_state),
        master_key,
        plan_fingerprint: plan_fp,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        registry,
        gov1,
        Arc::clone(&store1) as Arc<dyn ResultSink>,
        tel1,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(rep1.cpu_threads_spawned, 2);
    assert_eq!(rep1.lifecycle_state, ScanLifecycleState::Completed);

    let sum1 = store1.finalize().unwrap();
    assert_eq!(sum1.errored_objects, 0);
    assert!((sum1.byte_progress_ratio - 1.0).abs() < 1e-9);
    store1.close();

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriAsc,
        offset: 0,
        limit: 20,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(page.total_matches, 3); // a.txt, c.txt, giant_pause.txt (b.txt is Clean)

    let giant_row = page
        .rows
        .iter()
        .find(|r| r.uri == giant_uri)
        .expect("giant file row");
    assert_eq!(giant_row.status, ObjectStatus::Affected);

    // Verify ObjectCheckpoint for giant_pause.txt combines occ_refs from BOTH epoch 0 and epoch 1.
    let giant_refs = ro.object_occ_refs(giant_row.object_id);
    let epochs_in_refs: BTreeSet<u32> = giant_refs.iter().map(|r| r.epoch).collect();
    assert_eq!(
        epochs_in_refs,
        BTreeSet::from([0u32, 1u32]),
        "giant file occ_refs must span both epoch 0 and epoch 1, got {giant_refs:?}"
    );

    let expected_giant = oracle_findings(&plan, giant_text, 0, &giant_uri, &master_key);
    let actual_giant = normalize_records(ro.read_object_findings(giant_row.object_id).unwrap());
    assert_eq!(actual_giant.len(), expected_giant.len());
    assert_eq!(actual_giant, expected_giant);

    // Verify DistinctValue across all affected objects (small a, small c, giant) merged accurately across epochs.
    let small_a_oracle = oracle_findings(
        &plan,
        small_a_text,
        0,
        &canonical_file_uri(&small_dir.join("a.txt")),
        &master_key,
    );
    let small_c_oracle = oracle_findings(
        &plan,
        small_c_text,
        0,
        &canonical_file_uri(&small_dir.join("c.txt")),
        &master_key,
    );
    let mut expected_distinct: BTreeMap<(Hmac256, DetectorId), (u64, BTreeSet<String>)> =
        BTreeMap::new();
    for (det, loc, hmac, _, _) in small_a_oracle
        .into_iter()
        .chain(small_c_oracle)
        .chain(expected_giant)
    {
        let entry = expected_distinct
            .entry((hmac, det))
            .or_insert_with(|| (0, BTreeSet::new()));
        entry.0 += 1;
        entry.1.insert(loc.source_uri);
    }

    let actual_distinct = ro.iter_distinct_values().unwrap();
    assert_eq!(actual_distinct.len(), expected_distinct.len());
    for stored in actual_distinct {
        let (exp_count, exp_uris) = expected_distinct
            .get(&(stored.value_hmac, stored.detector_id))
            .expect("unexpected distinct value in store");
        assert_eq!(stored.total_count, *exp_count);
        assert_eq!(stored.affected_object_count, exp_uris.len() as u64);
    }
}

fn set_mtime(path: &Path, mtime: SystemTime) {
    let f = File::options().write(true).open(path).unwrap();
    f.set_modified(mtime).unwrap();
}

#[test]
fn e2e_incremental_scan_racy_clean_fast_scanned_and_fingerprint_change() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    fs::create_dir_all(&corpus).unwrap();

    let base_started_secs = 1_750_000_000u64;
    let base_started_time = SystemTime::UNIX_EPOCH + Duration::from_secs(base_started_secs);
    let base_started_at_ns = base_started_secs * 1_000_000_000;
    let old_mtime = base_started_time - Duration::from_secs(10);
    let racy_mtime = base_started_time - Duration::from_secs(1);

    let mut unchanged_paths = Vec::new();
    for i in 0..5 {
        let p = corpus.join(format!("unchanged_clean_{i:02}.txt"));
        fs::write(&p, format!("clean unchanged payload {i}")).unwrap();
        set_mtime(&p, old_mtime);
        unchanged_paths.push(p);
    }
    let unchanged_affected_path = corpus.join("unchanged_affected.txt");
    fs::write(&unchanged_affected_path, "unchanged.leak@example.com").unwrap();
    set_mtime(&unchanged_affected_path, old_mtime);
    unchanged_paths.push(unchanged_affected_path);

    let remediated_path = corpus.join("remediated.txt");
    fs::write(&remediated_path, "old.leak@example.com").unwrap();
    set_mtime(&remediated_path, old_mtime);

    let racy_path = corpus.join("racy.txt");
    fs::write(&racy_path, "racy.leak@example.com").unwrap();
    set_mtime(&racy_path, racy_mtime);

    let fast_large_path = corpus.join("fast_large.txt");
    let mut fast_bytes = vec![b' '; 64 * 1024];
    let fast_secret = b" fast.tail@example.com ";
    let tail_pos = 40_000;
    fast_bytes[tail_pos..tail_pos + fast_secret.len()].copy_from_slice(fast_secret);
    fs::write(&fast_large_path, &fast_bytes).unwrap();
    set_mtime(&fast_large_path, old_mtime);

    let plan = e2e_detection_plan();
    let master_key = [0x45u8; 32];
    let key_id = compute_key_id(&master_key);
    let plan_fp_v1 = [0x51u8; 32];
    let plan_fp_v2 = [0x52u8; 32];
    let fast_plan = ReadPlan::FastScan {
        seed: 7,
        num_windows: 2,
        window_size: 256,
    };
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());

    // 1. Baseline scan with FastScan.
    let gov_base = make_balanced_governor();
    let tel_base = Arc::new(TelemetryTracker::new());
    let base_store = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("base_store"),
            make_store_config(
                &plan,
                &master_key,
                plan_fp_v1,
                base_started_at_ns,
                fast_plan,
                64 * 1024,
            ),
            Arc::clone(&gov_base),
            Arc::clone(&tel_base),
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus.clone()])).unwrap();
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        read_plan: fast_plan,
        plan_fingerprint: plan_fp_v1,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov_base,
        Arc::clone(&base_store) as Arc<dyn ResultSink>,
        tel_base,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    base_store.finalize().unwrap();
    let baseline = base_store.export_incremental_baseline();
    let fast_uri = canonical_file_uri(&fast_large_path);
    assert!(
        baseline
            .entries
            .get(&fast_uri)
            .expect("fast_large baseline entry")
            .object_flags
            .contains(ObjectFlags::FAST_SCANNED)
    );
    let base_scan_dir = base_store.scan_dir().to_path_buf();
    base_store.close();

    // 2. Mutate corpus before incremental Full scan: remediate one file, add a brand new leak.
    fs::write(&remediated_path, "now completely clean content").unwrap();
    set_mtime(&remediated_path, base_started_time + Duration::from_secs(5));
    let new_leak_path = corpus.join("new_leak.txt");
    fs::write(&new_leak_path, "new.leak@example.com").unwrap();
    set_mtime(&new_leak_path, base_started_time + Duration::from_secs(5));

    let gov_inc = make_balanced_governor();
    let tel_inc = Arc::new(TelemetryTracker::new());
    let target_store = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("target_store"),
            make_store_config(
                &plan,
                &master_key,
                plan_fp_v1,
                base_started_at_ns + 20_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&gov_inc),
            Arc::clone(&tel_inc),
        )
        .unwrap(),
    );

    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        read_plan: ReadPlan::Full,
        plan_fingerprint: plan_fp_v1,
        incremental_baseline: Some(baseline.clone()),
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov_inc,
        Arc::clone(&target_store) as Arc<dyn ResultSink>,
        tel_inc,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let inc_sum = target_store.finalize().unwrap();
    // 5 unchanged clean + 1 unchanged affected = 6 skipped pre-scan!
    assert_eq!(inc_sum.stats.skipped_pre_scan.count, 6);
    assert!((inc_sum.byte_progress_ratio - 1.0).abs() < 1e-9);
    let target_scan_dir = target_store.scan_dir().to_path_buf();
    target_store.close();

    let base_ro = ScanStore::open_readonly(base_scan_dir).unwrap();
    let target_ro = ScanStore::open_readonly(target_scan_dir).unwrap();

    let target_page = target_ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::UriAsc,
        offset: 0,
        limit: 50,
        anchor_object_id: None,
        include_facets: false,
    });
    let target_uris: BTreeSet<String> = target_page.rows.iter().map(|r| r.uri.clone()).collect();

    // Unchanged files skipped pre-scan MUST NOT appear in LiveObjectIndex of target_store.
    for p in &unchanged_paths {
        let u = canonical_file_uri(p);
        assert!(
            !target_uris.contains(&u),
            "pre-scan skipped file {u} must not enter target LiveObjectIndex"
        );
    }
    // Racy-clean (< 2s), FAST_SCANNED under Full, and new_leak MUST be scanned and indexed.
    let racy_uri = canonical_file_uri(&racy_path);
    let new_leak_uri = canonical_file_uri(&new_leak_path);
    let remediated_uri = canonical_file_uri(&remediated_path);
    assert!(target_uris.contains(&racy_uri));
    assert!(target_uris.contains(&fast_uri));
    assert!(target_uris.contains(&new_leak_uri));
    assert!(!target_uris.contains(&remediated_uri));

    // diff_scans(&base_ro, &target_ro) reflects added/removed/persisting paths & values.
    let diff = diff_scans(&base_ro, &target_ro).unwrap();
    assert!(
        diff.path_diff
            .added_paths
            .iter()
            .any(|p| p.uri == new_leak_uri)
    );
    assert!(
        diff.path_diff
            .removed_paths
            .iter()
            .any(|p| p.uri == remediated_uri)
    );
    assert!(
        diff.path_diff
            .persisting_paths
            .iter()
            .any(|p| p.uri == racy_uri)
    );
    let ValueDiffStatus::Available(vdiff) = diff.value_diff else {
        panic!("expected ValueDiffStatus::Available for matching key_id");
    };
    let new_hmac = compute_value_hmac(
        &master_key,
        &key_id,
        "pii.email",
        NORMALIZER_VERSION_V1,
        b"new.leak@example.com",
    );
    let old_hmac = compute_value_hmac(
        &master_key,
        &key_id,
        "pii.email",
        NORMALIZER_VERSION_V1,
        b"old.leak@example.com",
    );
    let racy_hmac = compute_value_hmac(
        &master_key,
        &key_id,
        "pii.email",
        NORMALIZER_VERSION_V1,
        b"racy.leak@example.com",
    );
    assert!(vdiff.new_leaks.iter().any(|l| l.value_hmac == new_hmac));
    assert!(
        vdiff
            .remediated_leaks
            .iter()
            .any(|l| l.value_hmac == old_hmac)
    );
    assert!(
        vdiff
            .persisting_leaks
            .iter()
            .any(|l| l.value_hmac == racy_hmac)
    );

    // 3. Changing plan_fingerprint forces re-scan of ALL 10 files (0 skipped pre-scan).
    let gov_fp = make_balanced_governor();
    let tel_fp = Arc::new(TelemetryTracker::new());
    let fp_store = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("fp_store"),
            make_store_config(
                &plan,
                &master_key,
                plan_fp_v2,
                base_started_at_ns + 30_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&gov_fp),
            Arc::clone(&tel_fp),
        )
        .unwrap(),
    );
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        read_plan: ReadPlan::Full,
        plan_fingerprint: plan_fp_v2,
        incremental_baseline: Some(baseline),
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        plan,
        registry,
        gov_fp,
        Arc::clone(&fp_store) as Arc<dyn ResultSink>,
        tel_fp,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let fp_sum = fp_store.finalize().unwrap();
    assert_eq!(fp_sum.stats.skipped_pre_scan.count, 0);
    assert_eq!(fp_sum.stats.selected_for_scan.count, 10);
    assert_eq!(fp_sum.affected_objects, 4);
    assert_eq!(fp_sum.clean_objects, 6);
}

fn build_json_stream_payload(records: usize) -> Vec<u8> {
    let mut s = String::from("[");
    for i in 0..records {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            r#"{{"id":{i},"email":"stream{i:04}@example.com","note":"payload {i:04}"}}"#
        );
    }
    s.push(']');
    s.into_bytes()
}

#[test]
fn e2e_stdin_data_source_and_unix_fifo_symlink_loop() {
    let tmp = TempDir::new().unwrap();
    let plan = e2e_detection_plan();
    let master_key = [0x46u8; 32];
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());

    // 1. StdinDataSource JSON stream in Full mode -> ScanStore.
    let json_payload = build_json_stream_payload(450); // > 24 KiB
    let stdin_full_source = StdinDataSource::from_reader(Cursor::new(json_payload.clone()));
    let gov_full = make_balanced_governor();
    let tel_full = Arc::new(TelemetryTracker::new());
    let store_full = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("stdin_full"),
            make_store_config(
                &plan,
                &master_key,
                [0x61; 32],
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&gov_full),
            Arc::clone(&tel_full),
        )
        .unwrap(),
    );

    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        read_plan: ReadPlan::Full,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &stdin_full_source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov_full,
        Arc::clone(&store_full) as Arc<dyn ResultSink>,
        tel_full,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let full_sum = store_full.finalize().unwrap();
    assert_eq!(full_sum.affected_objects, 1);
    assert_eq!(full_sum.total_occurrences, 450);
    let full_dir = store_full.scan_dir().to_path_buf();
    store_full.close();

    let full_ro = ScanStore::open_readonly(full_dir).unwrap();
    let full_page = full_ro.query_objects(&ObjectPageRequest {
        limit: 10,
        ..ObjectPageRequest::default()
    });
    assert_eq!(full_page.total_matches, 1);
    let full_row = &full_page.rows[0];
    assert_eq!(full_row.uri, "stdin://-");
    assert_eq!(full_row.source_id.as_deref(), Some("stdin"));
    assert_eq!(full_row.format.as_deref(), Some("json"));
    assert!(!full_row.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert!(
        !full_ro
            .object_summary(full_row.object_id)
            .unwrap()
            .estimated
    );

    // 2. StdinDataSource JSON stream in FastScan mode -> estimated == true + FAST_SCANNED.
    let fast_plan = ReadPlan::FastScan {
        seed: 42,
        num_windows: 2,
        window_size: 4096,
    };
    let stdin_fast_source = StdinDataSource::from_reader(Cursor::new(json_payload));
    let gov_fast = make_balanced_governor();
    let tel_fast = Arc::new(TelemetryTracker::new());
    let store_fast = Arc::new(
        ScanStore::create_with_telemetry(
            tmp.path().join("stdin_fast"),
            make_store_config(
                &plan,
                &master_key,
                [0x62; 32],
                1_750_000_000_000_000_000,
                fast_plan,
                64 * 1024,
            ),
            Arc::clone(&gov_fast),
            Arc::clone(&tel_fast),
        )
        .unwrap(),
    );

    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        read_plan: fast_plan,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &stdin_fast_source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov_fast,
        Arc::clone(&store_fast) as Arc<dyn ResultSink>,
        tel_fast,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let fast_sum = store_fast.finalize().unwrap();
    assert_eq!(fast_sum.affected_objects, 1);
    assert!(fast_sum.total_occurrences > 0 && fast_sum.total_occurrences < 450);
    let fast_dir = store_fast.scan_dir().to_path_buf();
    store_fast.close();

    let fast_ro = ScanStore::open_readonly(fast_dir).unwrap();
    let fast_page = fast_ro.query_objects(&ObjectPageRequest {
        limit: 10,
        ..ObjectPageRequest::default()
    });
    let fast_row = &fast_page.rows[0];
    assert_eq!(fast_row.uri, "stdin://-");
    assert!(fast_row.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert!(
        fast_ro
            .object_summary(fast_row.object_id)
            .unwrap()
            .estimated
    );

    // 3. FsDataSource with Unix FIFO + symlink loop (follow_symlinks = false and true).
    let fs_tree = tmp.path().join("fs_tree");
    let sub_dir = fs_tree.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(fs_tree.join("good_a.txt"), "alpha@example.com").unwrap();
    fs::write(
        sub_dir.join("good_b.json"),
        r#"{"email":"beta@example.com"}"#,
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let fifo_path = fs_tree.join("named_pipe.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed");
        symlink(&fifo_path, fs_tree.join("link_to_fifo")).unwrap();
        symlink(&fs_tree, sub_dir.join("loop_to_root")).unwrap();
    }

    for follow in [false, true] {
        let gov_fs = make_balanced_governor();
        let tel_fs = Arc::new(TelemetryTracker::new());
        let store_fs = Arc::new(
            ScanStore::create_with_telemetry(
                tmp.path().join(format!("fs_store_{follow}")),
                make_store_config(
                    &plan,
                    &master_key,
                    [0x63; 32],
                    1_750_000_000_000_000_000,
                    ReadPlan::Full,
                    64 * 1024,
                ),
                Arc::clone(&gov_fs),
                Arc::clone(&tel_fs),
            )
            .unwrap(),
        );
        let fs_source = FsDataSource::new(
            FsDiscoveryConfig::new(vec![fs_tree.clone()]).with_follow_symlinks(follow),
        )
        .unwrap();

        let rep = ScanPipeline::new(PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            master_key,
            ..PipelineConfig::default()
        })
        .run(
            &fs_source,
            Arc::clone(&plan),
            Arc::clone(&registry),
            gov_fs,
            Arc::clone(&store_fs) as Arc<dyn ResultSink>,
            tel_fs,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(rep.lifecycle_state, ScanLifecycleState::Completed);

        let sum = store_fs.finalize().unwrap();
        assert_eq!(sum.affected_objects, 2);
        assert_eq!(sum.errored_objects, 0);
        assert_eq!(sum.total_occurrences, 2);
        #[cfg(unix)]
        assert!(sum.stats.skipped_pre_scan.count >= 2);
        let dir = store_fs.scan_dir().to_path_buf();
        store_fs.close();

        let ro = ScanStore::open_readonly(dir).unwrap();
        let page = ro.query_objects(&ObjectPageRequest {
            limit: 10,
            ..ObjectPageRequest::default()
        });
        assert_eq!(page.total_matches, 2);
    }
}

#[test]
#[ignore = "optional real-pack test: set ADS_DETECTORS_DIST_DIR=/path/to/angryscan-detectors/dist"]
fn e2e_optional_real_angryscan_detectors_pack_corpus() {
    let dist_dir = PathBuf::from(
        std::env::var("ADS_DETECTORS_DIST_DIR")
            .expect("ADS_DETECTORS_DIST_DIR must be set for this ignored test"),
    );
    assert!(
        dist_dir.is_dir(),
        "ADS_DETECTORS_DIST_DIR is not a directory: {dist_dir:?}"
    );

    let mut trust = TrustStore::builtin();
    if let Ok(extra_hex) = std::env::var("ADS_PACK_PUBKEY_HEX") {
        for pk in parse_pubkeys_text(&extra_hex).expect("parse ADS_PACK_PUBKEY_HEX") {
            trust.add_pubkey(&pk).unwrap();
        }
    }

    let mut pack_paths = Vec::new();
    for entry in fs::read_dir(&dist_dir).expect("read ADS_DETECTORS_DIST_DIR") {
        let path = entry.unwrap().path();
        match path.extension().and_then(|e| e.to_str()) {
            Some("pub") => {
                let text = fs::read_to_string(&path).unwrap();
                for pk in parse_pubkeys_text(&text).expect("parse .pub file") {
                    trust.add_pubkey(&pk).unwrap();
                }
            }
            Some("adspack") => pack_paths.push(path),
            _ => {}
        }
    }
    pack_paths.sort();
    assert!(
        !pack_paths.is_empty(),
        "no .adspack files found in {dist_dir:?}"
    );

    let limits = PackLoadLimits::default();
    let mut sources = Vec::with_capacity(pack_paths.len());
    for path in pack_paths {
        let pack = Pack::load_file(&path, &trust, &limits)
            .unwrap_or_else(|e| panic!("failed to load pack {path:?}: {e}"));
        sources.push((PackSourceKind::External, Arc::new(pack)));
    }
    let plan = Arc::new(
        DetectionPlan::from_sources(sources, &BTreeSet::new()).expect("compile DetectionPlan"),
    );

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    fs::write(
        corpus.join("ru_notes.txt"),
        "Клиент: Иванов Иван, телефон +7 916 123-45-67, email client@example.ru, ИНН 7707083893\n",
    )
    .unwrap();
    fs::write(
        corpus.join("en_users.csv"),
        "name,email,card\nAlice,alice.smith@example.com,4532015112830366\n",
    )
    .unwrap();
    fs::write(
        corpus.join("secrets.json"),
        r#"{"email":"ops@example.org","phone":"+1-415-555-0199","card":"4532015112830366"}"#,
    )
    .unwrap();
    let zip_bytes = build_zip(&[(
        "archive_ru.txt",
        "Контакт: archive.ru@example.ru карта 4532015112830366".as_bytes(),
        true,
    )]);
    fs::write(corpus.join("bundle.zip"), zip_bytes).unwrap();

    let master_key = [0x47u8; 32];
    let governor = make_balanced_governor();
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            &store_root,
            make_store_config(
                &plan,
                &master_key,
                [0x71; 32],
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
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
    assert!(summary.affected_objects >= 1);
    assert_eq!(summary.errored_objects, 0);
    let scan_dir = store.scan_dir().to_path_buf();
    store.close();

    let ro = ScanStore::open_readonly(scan_dir).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 20,
        anchor_object_id: None,
        include_facets: true,
    });
    assert!(page.total_matches >= 1);
    assert!(page.facets.is_some());
}

#[test]
fn e2e_object_flags_digitally_signed_unverified_and_post_commit_discard() {
    use ads_extract::{
        AttemptEmitter, EscalateReason, ExtractContext, ExtractError, ExtractEvent, ExtractInput,
        ExtractOutcome, ExtractorCapabilities, ExtractorTier, FormatExtractor, ProbeInfo,
        ProbeMatch,
    };
    use ads_validate::{CustomValidator, Verdict};
    use std::borrow::Cow;

    struct CustomTestValidator;
    impl CustomValidator for CustomTestValidator {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            for (cand, out) in candidates.iter().zip(out_verdicts.iter_mut()) {
                if cand.starts_with(b"CORP-1") {
                    *out = Verdict::Pass;
                } else {
                    *out = Verdict::Unknown;
                }
            }
        }
    }

    // Custom extractors to test post-commit discard/escalation clearing both flags.
    struct PostCommitEscalatingExtractor;
    impl FormatExtractor for PostCommitEscalatingExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("test.escalate.fast", "esc", ExtractorTier::BuiltinFast)
                .with_priority(10)
                .with_extensions(["esc"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("esc") {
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
            emitter.emit_object_flags(ObjectFlags::DIGITALLY_SIGNED)?;
            emitter.mark_committed()?;
            // Emit as an Isolated chunk (DocumentPage + base_offset: None) so detection runs
            // immediately and records `UNVERIFIED_PLUGIN_ERROR` into `ObjectScanAccum` *before*
            // `Escalate` triggers `on_discard_committed()`.
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed("CORP-299999"),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                base_offset: None,
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
            Ok(ExtractOutcome::Escalate(EscalateReason::CorruptStructure(
                String::from("post-commit rollback test"),
            )))
        }
    }

    struct CleanFallbackExtractor;
    impl FormatExtractor for CleanFallbackExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "test.escalate.fallback",
                "esc",
                ExtractorTier::BuiltinStandard,
            )
            .with_priority(20)
            .with_extensions(["esc"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("esc") {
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
                text: Cow::Borrowed("CORP-100002"),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 11 }],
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

    // Build a plan with a CustomValidator detector (`CORP-[0-9]{6}`).
    let scoring = ScoringConfig {
        prior: 0.0,
        report_threshold: 0.70,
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
    let boundary = BoundaryRule::symmetric(BoundarySpec::Alnum);
    let normalizer = Normalizer::Raw;
    let validators = vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::CustomValidator {
            plugin_id: String::from("val.corp"),
        },
    ];
    let recognizer = RecognizerSpec::Regex;
    let det = cbor!({
        "key" => "corp.token",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "secret",
        "jurisdiction" => "global",
        "pattern" => r"CORP-[0-9]{6}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&validators).unwrap(),
        "recognizer" => ciborium::Value::serialized(&recognizer).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 5,
            keep_last: 2,
            mask_char: '*',
        }).unwrap(),
        "tags" => ["secret"],
    })
    .unwrap();
    let pack = load_pack(&build_signed_pack_bytes(&[det]));
    let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());

    let docx_xml_unverified = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Token CORP-200001 inside signed docx</w:t></w:r></w:p></w:body>
</w:document>"#;
    let docx_xml_verified = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Token CORP-100001 inside unsigned docx</w:t></w:r></w:p></w:body>
</w:document>"#;

    let signed_docx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        ("word/document.xml", docx_xml_unverified, true),
        ("_xmlsignatures/sig1.xml", b"<Signature/>", true),
    ]);
    let unsigned_docx = build_zip(&[
        ("[Content_Types].xml", b"<Types/>", true),
        ("word/document.xml", docx_xml_verified, true),
    ]);
    let outer_zip_with_signed_docx = build_zip(&[("nested/signed.docx", &signed_docx, true)]);

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&store_root).unwrap();

    fs::write(corpus.join("signed_unverified.docx"), &signed_docx).unwrap();
    fs::write(corpus.join("unsigned_verified.docx"), &unsigned_docx).unwrap();
    fs::write(
        corpus.join("bundle_with_signed_docx.zip"),
        &outer_zip_with_signed_docx,
    )
    .unwrap();
    fs::write(corpus.join("escalated.esc"), b"trigger").unwrap();

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(PostCommitEscalatingExtractor));
    registry.register(Arc::new(CleanFallbackExtractor));

    let master_key = [0x49u8; 32];
    let governor = make_balanced_governor();
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            &store_root,
            make_store_config(
                &plan,
                &master_key,
                [0x72; 32],
                1_750_000_000_000_000_000,
                ReadPlan::Full,
                64 * 1024,
            ),
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        master_key,
        custom_validator: Some(Arc::new(CustomTestValidator)),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        plan,
        Arc::new(registry),
        governor,
        Arc::clone(&store) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);

    let _summary = store.finalize().unwrap();
    let scan_dir = store.scan_dir().to_path_buf();
    store.close();

    let ro = ScanStore::open_readonly(scan_dir).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 20,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(page.total_matches, 4);

    let row_for = |suffix: &str| {
        page.rows
            .iter()
            .find(|r| r.uri.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing object {suffix}"))
    };

    // 1. Root signed DOCX with Verdict::Unknown finding -> DIGITALLY_SIGNED | HAS_UNVERIFIED_FINDINGS.
    let r_signed = row_for("signed_unverified.docx");
    assert_eq!(r_signed.status, ObjectStatus::Affected);
    assert_eq!(r_signed.finding_count, 1);
    assert!(
        r_signed
            .object_flags
            .contains(ObjectFlags::DIGITALLY_SIGNED)
    );
    assert!(
        r_signed
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS)
    );

    // 2. Root unsigned DOCX with Verdict::Pass finding -> neither flag set.
    let r_unsigned = row_for("unsigned_verified.docx");
    assert_eq!(r_unsigned.status, ObjectStatus::Affected);
    assert_eq!(r_unsigned.finding_count, 1);
    assert!(
        !r_unsigned
            .object_flags
            .contains(ObjectFlags::DIGITALLY_SIGNED)
    );
    assert!(
        !r_unsigned
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS)
    );

    // 3. Outer ZIP containing signed DOCX with Verdict::Unknown -> HAS_UNVERIFIED_FINDINGS set, DIGITALLY_SIGNED NOT set.
    let r_zip = row_for("bundle_with_signed_docx.zip");
    assert_eq!(r_zip.status, ObjectStatus::Affected);
    assert_eq!(r_zip.finding_count, 1);
    assert!(
        !r_zip.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED),
        "DIGITALLY_SIGNED must not bubble from nested DOCX to outer ZIP"
    );
    assert!(
        r_zip
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS),
        "committed child finding with UNVERIFIED_PLUGIN_ERROR must set HAS_UNVERIFIED_FINDINGS on outer ZIP"
    );

    // 4. Escalated post-commit object -> on_discard_committed cleared both DIGITALLY_SIGNED and HAS_UNVERIFIED_FINDINGS.
    let r_esc = row_for("escalated.esc");
    assert_eq!(r_esc.status, ObjectStatus::Affected);
    assert_eq!(r_esc.finding_count, 1);
    assert!(
        !r_esc.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED),
        "post-commit discard must clear DIGITALLY_SIGNED"
    );
    assert!(
        !r_esc
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS),
        "post-commit discard must clear HAS_UNVERIFIED_FINDINGS"
    );
}

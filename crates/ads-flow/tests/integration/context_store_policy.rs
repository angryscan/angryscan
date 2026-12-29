#![allow(clippy::cast_possible_truncation, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
use ads_extract::ExtractorRegistry;
use ads_flow::{
    ContextStorePolicy, DataSource, DiscoveredObject, DiscoveryEvent, FsDataSource,
    FsDiscoveryConfig, MAX_STORED_CONTEXT_BYTES, OpenedObject, PipelineConfig, RandomAccessSource,
    ScanPipeline,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{FindingRecord, ResultSink, ScanLifecycleState, TelemetryTracker};
use ads_store::{
    DetectorManifestEntry, ObjectFilter, ObjectPageRequest, ObjectSort, ScanStore, ScanStoreConfig,
};
use ads_types::{NORMALIZER_VERSION_V1, Normalizer, ReadPlan, Severity, compute_key_id};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[91u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.context_store_policy",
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
        "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
        "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&mask_cfg).unwrap()
    })
    .unwrap()
}

fn build_plan(card_mask: MaskConfig, user_signatures: Vec<UserSignature>) -> Arc<DetectionPlan> {
    let fio_det = make_detector(
        "ru.fio",
        "medium",
        r"Иванов Иван Иванович",
        &BoundaryRule::symmetric(BoundarySpec::None),
        Normalizer::UnicodeLowerCollapseWs,
        MaskConfig::redact('*'),
    );
    let card_det = make_detector(
        "card.pan",
        "critical",
        r"4276-3800-1234-5679",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        card_mask,
    );
    let snils_det = make_detector(
        "ru.snils",
        "high",
        r"112-233-445 95",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        MaskConfig::redact('*'),
    );
    let email_det = make_detector(
        "pii.email",
        "high",
        r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
        &BoundaryRule::symmetric(BoundarySpec::WordAscii),
        Normalizer::AsciiLower,
        MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 3,
            keep_last: 0,
            mask_char: '*',
        },
    );

    let bytes = build_signed_pack_bytes(&[fio_det, card_det, snils_det, email_det]);
    let sk = SigningKey::from_bytes(&[91u8; 32]);
    let vk = sk.verifying_key();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    let pack = Arc::new(Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap());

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

fn build_manifest(plan: &DetectionPlan) -> Vec<DetectorManifestEntry> {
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
    manifest
}

fn run_scan_with_source(
    source: &dyn DataSource,
    store_root: &Path,
    plan: Arc<DetectionPlan>,
    pipeline_cfg: PipelineConfig,
) -> (std::path::PathBuf, Vec<FindingRecord>) {
    let master_key = pipeline_cfg.master_key;
    let config = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&master_key),
        plan_fingerprint: [0x44; 32],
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

    let report = ScanPipeline::new(pipeline_cfg)
        .run(
            source,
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
    for item in &page.rows {
        let mut object_findings = ro.read_object_findings(item.object_id).unwrap();
        all_findings.append(&mut object_findings);
    }
    (scan_dir, all_findings)
}

fn collect_all_store_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(cur).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                out.extend_from_slice(&fs::read(path).unwrap());
            }
        }
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

struct InMemoryRaSource {
    uri: String,
    data: Arc<Vec<u8>>,
}

struct VecRaReader(Arc<Vec<u8>>);

impl RandomAccessSource for VecRaReader {
    fn len(&self) -> u64 {
        u64::try_from(Vec::len(&self.0)).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        let total = Vec::len(&self.0);
        if start >= total || buf.is_empty() {
            return Ok(0);
        }
        let n = (total - start).min(buf.len());
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
}

impl DataSource for InMemoryRaSource {
    fn source_id(&self) -> &'static str {
        "mem"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), ads_flow::DataSourceError> {
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: self.uri.clone(),
            source_id: String::from("mem"),
            file_name: Some(String::from("giant.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: u64::try_from(Vec::len(&self.data)).unwrap_or(u64::MAX),
            source_fingerprint: None,
            opaque_key: String::from("giant"),
        }));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, ads_flow::DataSourceError> {
        Ok(OpenedObject::RandomAccess(Arc::new(VecRaReader(
            Arc::clone(&self.data),
        ))))
    }
}

#[test]
fn default_context_store_policy_is_off_and_stores_zero_context_bytes() {
    let default_cfg = PipelineConfig::default();
    assert_eq!(default_cfg.context_store_policy, ContextStorePolicy::Off);
    assert_eq!(MAX_STORED_CONTEXT_BYTES, 256);

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    fs::write(
        corpus.join("data.csv"),
        "fio,card,snils\nИванов Иван Иванович,4276-3800-1234-5679,112-233-445 95\n",
    )
    .unwrap();
    fs::write(
        corpus.join("note.txt"),
        "Контекст вокруг Иванов Иван Иванович и карты 4276-3800-1234-5679 тут.\n",
    )
    .unwrap();

    let plan = build_plan(MaskConfig::redact('*'), Vec::new());
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            master_key: [0x11; 32],
            ..PipelineConfig::default()
        },
    );

    assert_eq!(findings.len(), 5, "3 CSV + 2 text findings expected");
    for rec in &findings {
        assert_eq!(
            rec.sanitized_context, None,
            "Off policy must persist None for sanitized_context"
        );
    }

    let raw_store_bytes = collect_all_store_bytes(&scan_dir);
    for forbidden in [
        "Иванов Иван Иванович",
        "4276-3800-1234-5679",
        "112-233-445 95",
        "Контекст вокруг",
    ] {
        assert!(
            !contains_subslice(&raw_store_bytes, forbidden.as_bytes()),
            "raw store files leaked `{forbidden}` under ContextStorePolicy::Off"
        );
    }
}

#[test]
fn text_chunk_sanitized_all_findings_masks_full_and_edge_clipped_neighbors() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    // Neighbor 1 ("4276-3800-1234-5679") is placed so the left edge of the ±64 char window
    // around "alice.user@corp.ru" cuts directly across Neighbor 1!
    // Prefix: 56 chars of Cyrillic padding before target, with "4276-3800-1234-5679" ending
    // 55 chars before target (so 9 chars of the card are inside ±64, 10 chars are outside).
    let left_pad = "б".repeat(55);
    let right_pad = "в".repeat(10);
    let content = format!(
        "начало 4276-3800-1234-5679{left_pad}alice.user@corp.ru{right_pad}112-233-445 95 конец"
    );
    fs::write(corpus.join("text.txt"), content).unwrap();

    let plan = build_plan(MaskConfig::keep_first(4, '*'), Vec::new());
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (_scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key: [0x22; 32],
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        },
    );

    let email_rec = findings
        .iter()
        .find(|f| f.detector_key == "pii.email")
        .expect("email finding");
    let ctx = email_rec
        .sanitized_context
        .as_deref()
        .expect("sanitized_context must be present");

    assert!(ctx.len() <= MAX_STORED_CONTEXT_BYTES);
    assert!(ctx.contains("ali***************"));
    // Even though card had KeepFirst(4), its left-clipped tail inside ±64 is "1234-5679"
    // which in full mask "4276-**************" is "*********". No raw digits may leak!
    assert!(!ctx.contains("1234"));
    assert!(!ctx.contains("5679"));
    assert!(!ctx.contains("4276"));
    assert!(!ctx.contains("3800"));
    assert!(!ctx.contains("112-233-445 95"));
    assert!(!ctx.contains("alice.user@corp.ru"));
    assert!(ctx.contains("ббб"));
    assert!(ctx.contains("ввв"));
}

#[test]
fn csv_record_batch_sanitized_all_findings_masks_adjacent_columns() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    fs::write(
        corpus.join("clients.csv"),
        "fio,card,snils\nИванов Иван Иванович,4276-3800-1234-5679,112-233-445 95\n",
    )
    .unwrap();

    let plan = build_plan(MaskConfig::redact('*'), Vec::new());
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (_scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key: [0x33; 32],
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        },
    );

    assert_eq!(findings.len(), 3);
    let card_rec = findings
        .iter()
        .find(|f| f.detector_key == "card.pan")
        .expect("card finding");
    let ctx = card_rec
        .sanitized_context
        .as_deref()
        .expect("card sanitized_context");

    assert!(ctx.len() <= MAX_STORED_CONTEXT_BYTES);
    // Must include sanitized adjacent columns
    assert!(
        ctx.contains(','),
        "expected CSV column separators in `{ctx}`"
    );
    assert!(ctx.contains('*'));
    // 0 unmasked bytes of FIO, card, or SNILS
    for raw in [
        "Иванов",
        "Иванович",
        "4276",
        "3800",
        "1234",
        "5679",
        "112",
        "233",
        "445",
        "95",
    ] {
        assert!(
            !ctx.contains(raw),
            "CSV sanitized_context `{ctx}` leaked `{raw}`"
        );
    }
}

#[test]
fn large_radius_chars_on_cyrillic_clamps_to_256_bytes_valid_utf8() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    let left = "я".repeat(500);
    let right = "ю".repeat(500);
    fs::write(
        corpus.join("cyr.txt"),
        format!("{left} 4276-3800-1234-5679 {right}"),
    )
    .unwrap();

    let plan = build_plan(MaskConfig::redact('*'), Vec::new());
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (_scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key: [0x44; 32],
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 500 },
            ..PipelineConfig::default()
        },
    );

    assert_eq!(findings.len(), 1);
    let ctx = findings[0]
        .sanitized_context
        .as_deref()
        .expect("sanitized_context");
    assert!(
        ctx.len() <= MAX_STORED_CONTEXT_BYTES,
        "len {} > 256",
        ctx.len()
    );
    assert!(
        ctx.contains("*******************"),
        "target must remain in `{ctx}`"
    );
    assert!(!ctx.contains("4276-3800-1234-5679"));
}

#[test]
fn striped_giant_file_masks_cross_boundary_and_interior_neighbors() {
    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("store");

    // Stripe size 4096, threshold 8192 -> multiple stripes.
    // Fill with multi-byte Cyrillic 'я' (2 bytes each) so source reads exercise UTF-8 alignment.
    let stripe_size = 4096usize;
    let total_size = stripe_size * 3;
    let mut bytes = "я".repeat(total_size / 2).into_bytes();
    assert_eq!(bytes.len(), total_size);

    let place_ascii = |buf: &mut [u8], offset: usize, val: &[u8]| {
        // Align to 2-byte Cyrillic char boundary
        let aligned = offset & !1;
        let end = aligned + val.len();
        buf[aligned..end].copy_from_slice(val);
        // If end lands on an odd byte, overwrite the trailing half-char with space so UTF-8 stays valid
        if !end.is_multiple_of(2) {
            buf[end] = b' ';
        }
        (aligned, end)
    };

    // 1. Boundary card across stripe 0 / stripe 1 seam (offset ~4090..4109).
    let boundary_card = b"4276-3800-1234-5679";
    let (b_start, b_end) = place_ascii(&mut bytes, stripe_size - 6, boundary_card);

    // 2. Interior SNILS in stripe 1 at offset ~4154 (well past core_start + max_match_bytes),
    //    within ±64 chars of the boundary card so both see each other!
    let interior_snils = b"112-233-445 95";
    let (_, _) = place_ascii(&mut bytes, b_end + 44, interior_snils);

    // 3. Left interior FIO in stripe 0 near boundary card.
    let user_sig_literal = "Иванов Иван Иванович";
    let sig_bytes = user_sig_literal.as_bytes();
    let left_start = (b_start - 12 - sig_bytes.len()) & !1;
    bytes[left_start..left_start + sig_bytes.len()].copy_from_slice(sig_bytes);

    // 4. Second seam at stripe 1 / stripe 2 (offset 8192):
    //    Interior SNILS in stripe 1 (at ~8150, within 28 chars of boundary card at ~8186)
    //    so its ±64 window stays inside stripe 1's window_text or re-reads across seam.
    let (_b2_start, _) = place_ascii(&mut bytes, stripe_size * 2 - 6, boundary_card);
    let (_, _) = place_ascii(&mut bytes, stripe_size * 2 - 48, interior_snils);

    let plan = build_plan(
        MaskConfig::redact('*'),
        vec![UserSignature {
            key: String::from("user.fio"),
            literal: String::from(user_sig_literal),
            severity: Severity::Medium,
            boundary_mode: UserSigBoundary::Substring,
            case_insensitive: false,
            mask_default: MaskConfig::redact('*'),
        }],
    );

    let source = InMemoryRaSource {
        uri: String::from("mem://giant.txt"),
        data: Arc::new(bytes),
    };

    let (_scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            stripe_split_threshold_bytes: 8192,
            stripe_size_bytes: 4096,
            master_key: [0x55; 32],
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        },
    );

    assert_eq!(
        findings.len(),
        5,
        "expected left interior FIO + seam1 card + stripe1 interior SNILS + stripe1 interior SNILS + seam2 card"
    );

    for rec in &findings {
        let ctx = rec
            .sanitized_context
            .as_deref()
            .expect("striped finding must have sanitized_context");
        assert!(ctx.len() <= MAX_STORED_CONTEXT_BYTES);
        for forbidden in [
            "Иванов Иван Иванович",
            "Иванов",
            "4276-3800-1234-5679",
            "4276",
            "5679",
            "112-233-445 95",
            "112-233",
        ] {
            assert!(
                !ctx.contains(forbidden),
                "finding `{}` leaked `{forbidden}` in sanitized_context `{ctx}`",
                rec.detector_key
            );
        }
    }

    // Verify boundary card actually sees masked neighbors in its context
    let card_rec = findings
        .iter()
        .find(|f| f.detector_key == "card.pan")
        .unwrap();
    let card_ctx = card_rec.sanitized_context.as_deref().unwrap();
    assert!(
        card_ctx.matches('*').count() >= boundary_card.len() + interior_snils.len(),
        "boundary card context `{card_ctx}` should include masked neighbors"
    );

    // Verify interior SNILS also masked the neighboring boundary card in its context
    let snils_recs: Vec<&FindingRecord> = findings
        .iter()
        .filter(|f| f.detector_key == "ru.snils")
        .collect();
    assert_eq!(snils_recs.len(), 2);
    for snils_rec in snils_recs {
        let snils_ctx = snils_rec.sanitized_context.as_deref().unwrap();
        assert!(
            snils_ctx.matches('*').count() >= boundary_card.len() + interior_snils.len(),
            "interior SNILS context `{snils_ctx}` should include masked boundary card"
        );
    }
}

#[test]
fn striped_giant_file_fast_path_interior_masks_boundary_candidate() {
    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("store");

    // Stripe 0 has core [0..4096). Place interior SNILS at [4060..4074) and boundary card
    // at [4088..4107) crossing core_end = 4096. With radius_chars = 16, right edge is 4090 <= 4096,
    // exercising the left_safe && right_safe fast path (is_first_stripe && is_bof, win_abs_e <= core_end)
    // while overlapping the clipped prefix "42" of the boundary card!
    let stripe_size = 4096usize;
    let total_size = stripe_size * 2;
    let mut bytes = vec![b'x'; total_size];

    let snils = b"112-233-445 95";
    bytes[4060..4074].copy_from_slice(snils);

    let boundary_card = b"4276-3800-1234-5679";
    bytes[4088..4107].copy_from_slice(boundary_card);

    let plan = build_plan(MaskConfig::redact('*'), Vec::new());
    let source = InMemoryRaSource {
        uri: String::from("mem://fast_path_giant.txt"),
        data: Arc::new(bytes),
    };

    let (_scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            stripe_split_threshold_bytes: 8192,
            stripe_size_bytes: 4096,
            master_key: [0x66; 32],
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 16 },
            ..PipelineConfig::default()
        },
    );

    assert_eq!(findings.len(), 2);
    let snils_rec = findings
        .iter()
        .find(|f| f.detector_key == "ru.snils")
        .expect("interior snils");
    let snils_ctx = snils_rec.sanitized_context.as_deref().unwrap();
    // Left 16 'x' + 14 '*' (SNILS) + 14 'x' + 2 '*' (clipped boundary card "42")
    assert_eq!(snils_ctx, "xxxxxxxxxxxxxxxx**************xxxxxxxxxxxxxx**");
    assert!(!snils_ctx.contains("42"));
    assert!(!snils_ctx.contains("112"));
}

#[test]
fn redact_label_renders_detector_key_in_masked_preview_and_sanitized_context() {
    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&corpus).unwrap();

    fs::write(
        corpus.join("cards.txt"),
        "before 4276-3800-1234-5679 and 112-233-445 95 after",
    )
    .unwrap();

    let plan = build_plan(MaskConfig::redact_label(), Vec::new());
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus])).unwrap();
    let (_scan_dir, findings) = run_scan_with_source(
        &source,
        &store_root,
        plan,
        PipelineConfig {
            io_threads: 1,
            cpu_threads: 1,
            master_key: [0x77; 32],
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        },
    );

    assert_eq!(findings.len(), 2);
    let card_rec = findings
        .iter()
        .find(|f| f.detector_key == "card.pan")
        .expect("card finding");
    assert_eq!(card_rec.masked_preview.as_str(), "[CARD_PAN]");
    let card_ctx = card_rec
        .sanitized_context
        .as_deref()
        .expect("card sanitized_context");
    assert!(
        card_ctx.contains("[CARD_PAN]"),
        "expected [CARD_PAN] in `{card_ctx}`"
    );
    assert!(!card_ctx.contains("4276"));
    assert!(!card_ctx.contains("112-233"));

    let snils_rec = findings
        .iter()
        .find(|f| f.detector_key == "ru.snils")
        .expect("snils finding");
    assert_eq!(snils_rec.masked_preview.as_str(), "**************");
    let snils_ctx = snils_rec
        .sanitized_context
        .as_deref()
        .expect("snils sanitized_context");
    assert!(
        snils_ctx.contains("[CARD_PAN]"),
        "expected neighbor [CARD_PAN] in `{snils_ctx}`"
    );
    assert!(!snils_ctx.contains("4276"));
    assert!(!snils_ctx.contains("112-233"));
}

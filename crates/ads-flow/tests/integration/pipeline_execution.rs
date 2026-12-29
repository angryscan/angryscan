#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use ads_detect::{AnalyzerBackend, AnalyzerOutput, DetectionPlan, ExternalSpanSignal, ScanProfile};
use ads_extract::{
    AttemptEmitter, AttemptObserver, EscalateReason, ExtractContext, ExtractError, ExtractEvent,
    ExtractInput, ExtractOutcome, ExtractorCapabilities, ExtractorRegistry, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeInfo, ProbeMatch, ZipWriter,
};
use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, FsDataSource, FsDiscoveryConfig,
    OpenedObject, PipelineConfig, PipelineError, RecordBatchReader, ScanPipeline, StdinDataSource,
};
use ads_mask::{MaskConfig, MaskStrategy, mask_preview};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    ErrorKind, FindingBatch, MemoryBackedResultSink, ObjectScanSummary, ObjectStatus, ResultSink,
    ScanProgressSnapshot, ScanSummary, SinkError, SkipReason, WorkerResultWriter,
};
use ads_types::{
    IncludeRawValues, LocatorSegment, Normalizer, ObjectFlags, PluginFaultSummary, ReadPlan,
    compute_key_id, compute_value_hmac,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.flow",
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
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let vk = sk.verifying_key();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(pack_bytes, &trust, &PackLoadLimits::default()).unwrap())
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

        let bytes = build_signed_pack_bytes(&[det]);
        let pack = load_pack(&bytes);
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }))
}

fn field_weighted_email_plan() -> Arc<DetectionPlan> {
    let mut field_weights = BTreeMap::new();
    field_weights.insert(String::from("email"), 2.0);
    let scoring = ScoringConfig {
        prior: -3.0,
        report_threshold: 0.5,
        pattern_llr: 2.5, // sigmoid(-0.5) = 0.377 < 0.5 without field weight; sigmoid(+1.5) = 0.817 >= 0.5 with "email"
        field_weights,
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
    let mask_val = ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap();

    let external = ads_pack::ExternalPolicy {
        allow_standalone: true,
        ..ads_pack::ExternalPolicy::default()
    };
    let det = cbor!({
        "key" => "pii.weighted_email",
        "version" => "1.0.0",
        "severity" => "medium",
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
        "mask_default" => mask_val,
        "external" => ciborium::Value::serialized(&external).unwrap()
    })
    .unwrap();

    let bytes = build_signed_pack_bytes(&[det]);
    let pack = load_pack(&bytes);
    Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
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

        // Local file header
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

        // Central directory header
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

    // EOCD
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

fn tight_backpressure_governor() -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 4 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 1024 * 1024,
            chunk_slab_arena: 64 * 1024, // Very tight Pool B!
            container_state: 512 * 1024,
            findings_stream: 4 * 1024, // Very tight Pool D!
        },
        container_admission_slots: 2,
        cpu_threads: 4,
        io_threads: 2,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

struct SlowDrainingSink {
    inner: Arc<MemoryBackedResultSink>,
    drain_delay: Duration,
}

impl ResultSink for SlowDrainingSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let writer = self.inner.open_worker_writer(worker_id)?;
        Ok(Box::new(SlowWorkerWriter {
            inner: writer,
            sink: Arc::clone(&self.inner),
            delay: self.drain_delay,
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        self.inner.report_plugin_fault(fault)
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.inner.progress_snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        self.inner.finalize()
    }

    fn close(&self) {
        self.inner.close();
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.inner.discard_staged_object(object_id)
    }
}

struct SlowWorkerWriter {
    inner: Box<dyn WorkerResultWriter>,
    sink: Arc<MemoryBackedResultSink>,
    delay: Duration,
}

impl WorkerResultWriter for SlowWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        // Simulates slow sink persistence before releasing FindingsStream quota.
        thread::sleep(self.delay);
        self.inner.flush()?;
        let _ = self.sink.drain_all();
        Ok(())
    }
}

#[test]
fn no_deadlock_under_tight_findings_stream_backpressure_and_nested_archives() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Multiple small + medium text/JSON/CSV files + nested ZIP archives
    let mut expected_emails = BTreeSet::new();

    for i in 0..8 {
        let email = format!("plain{i}@example.com");
        expected_emails.insert(email.clone());
        let mut content = format!("header line {i}\ncontact={email}\n");
        content.push_str(&"x".repeat(20 * 1024)); // 20 KiB each -> forces Pool B contention on 64 KiB arena
        fs::write(root.join(format!("notes_{i}.txt")), content).unwrap();
    }

    let json_email = "json.user@corp.org";
    expected_emails.insert(json_email.to_owned());
    fs::write(
        root.join("users.json"),
        format!(r#"[{{"id":1,"email":"{json_email}"}},{{"id":2,"note":"clean"}}]"#),
    )
    .unwrap();

    let csv_email = "csv.owner@corp.org";
    expected_emails.insert(csv_email.to_owned());
    fs::write(
        root.join("contacts.csv"),
        format!("name,email\nAlice,{csv_email}\nBob,none\n"),
    )
    .unwrap();

    // Large text file exceeding ChunkSlabArena (64 KiB) -> forces RandomAccess path
    let large_email = "large.file@corp.org";
    expected_emails.insert(large_email.to_owned());
    let mut large_txt = format!("top={large_email}\n");
    large_txt.push_str(&"z".repeat(120 * 1024));
    fs::write(root.join("large.txt"), large_txt).unwrap();

    // Nested ZIP: outer.zip -> inner.zip -> nested_secret.txt + outer.csv
    let inner_email = "nested.zip@secret.io";
    let outer_csv_email = "outer.zip.csv@secret.io";
    expected_emails.insert(inner_email.to_owned());
    expected_emails.insert(outer_csv_email.to_owned());

    let inner_zip = build_zip(&[(
        "nested_secret.txt",
        format!("secret={inner_email}").as_bytes(),
        true,
    )]);
    let outer_zip = build_zip(&[
        ("inner.zip", &inner_zip, false),
        (
            "outer.csv",
            format!("user,mail\nadmin,{outer_csv_email}\n").as_bytes(),
            true,
        ),
    ]);
    fs::write(root.join("bundle.zip"), outer_zip).unwrap();

    let governor = tight_backpressure_governor();
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    // Background drainer simulating slow consumer draining FindingsStream
    let drainer_stop = Arc::new(AtomicBool::new(false));
    let drainer_sink = Arc::clone(&mem_sink);
    let drainer_flag = Arc::clone(&drainer_stop);
    let drainer = thread::spawn(move || {
        while !drainer_flag.load(Ordering::Relaxed) {
            let _ = drainer_sink.drain_one();
            thread::sleep(Duration::from_millis(2));
        }
        let _ = drainer_sink.drain_all();
    });

    let slow_sink: Arc<dyn ResultSink> = Arc::new(SlowDrainingSink {
        inner: Arc::clone(&mem_sink),
        drain_delay: Duration::from_millis(3),
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![root.to_path_buf()])).unwrap();
    let plan = email_plan();
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let cancel = Arc::new(AtomicBool::new(false));
    let master_key = [0x5Au8; 32];

    let config = PipelineConfig {
        io_threads: 2,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Balanced,
        scan_profile: ScanProfile::Balanced,
        read_plan: ReadPlan::Full,
        include_raw_values: IncludeRawValues::Enabled,
        master_key,
        anti_bomb_limits: AntiBombLimits::default(),
        queue_capacity: 4,
        active_telemetry_threshold_bytes: 1024 * 1024,
        ..PipelineConfig::default()
    };
    let pipeline = ScanPipeline::new(config);

    let started = Instant::now();
    let report = pipeline
        .run(
            &source,
            Arc::clone(&plan),
            registry,
            Arc::clone(&governor),
            slow_sink,
            Arc::clone(&telemetry),
            cancel,
        )
        .expect("pipeline must complete without deadlock");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "pipeline took suspiciously long: {:?}",
        started.elapsed()
    );

    drainer_stop.store(true, Ordering::Relaxed);
    drainer.join().unwrap();

    assert_eq!(report.io_threads_spawned, 2);
    assert_eq!(report.cpu_threads_spawned, 4);
    assert_eq!(report.worker_threads_spawned, 6);

    let summary = mem_sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 12);
    assert_eq!(summary.errored_objects, 0);
    assert!((summary.byte_progress_ratio - 1.0).abs() < 1e-9);

    let findings = mem_sink.indexed_findings();
    let actual_raw: BTreeSet<String> = findings
        .iter()
        .filter_map(|f| f.raw_value.clone())
        .collect();
    assert_eq!(actual_raw, expected_emails);

    // Verify nested archive locator chain (`bundle.zip` -> `inner.zip` -> `nested_secret.txt`)
    let nested_finding = findings
        .iter()
        .find(|f| f.raw_value.as_deref() == Some(inner_email))
        .expect("nested zip finding");
    assert!(matches!(
        nested_finding.locator.segments.as_slice(),
        [
            LocatorSegment::ArchiveEntry { path: p1 },
            LocatorSegment::ArchiveEntry { path: p2 },
            LocatorSegment::FileByteRange { .. }
        ] if p1 == "inner.zip" && p2 == "nested_secret.txt"
    ));

    // Verify Pool B & Pool D completely returned to 0 used bytes
    let stats = governor.all_pool_stats();
    assert_eq!(stats.chunk_slab_arena.used_bytes, 0);
    assert_eq!(stats.findings_stream.used_bytes, 0);
}

#[test]
fn embedded_udf_runs_synchronously_with_zero_background_threads() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("sample.txt"),
        "Contact Alice@Example.COM for details.",
    )
    .unwrap();

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(8 * 1024 * 1024),
        },
        64 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let plan = email_plan();
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let cancel = Arc::new(AtomicBool::new(false));
    let master_key = [0x11u8; 32];

    let config = PipelineConfig {
        io_threads: 4,  // Must be ignored in EmbeddedUdf!
        cpu_threads: 8, // Must be ignored in EmbeddedUdf!
        memory_profile: MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(8 * 1024 * 1024),
        },
        include_raw_values: IncludeRawValues::Disabled,
        master_key,
        ..PipelineConfig::default()
    };

    let report = ScanPipeline::new(config)
        .run(
            &source,
            plan,
            registry,
            governor,
            sink.clone(),
            telemetry,
            cancel,
        )
        .unwrap();

    assert_eq!(report.worker_threads_spawned, 0);
    assert_eq!(report.io_threads_spawned, 0);
    assert_eq!(report.cpu_threads_spawned, 0);

    let summary = sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.total_occurrences, 1);

    sink.drain_all();
    let findings = sink.indexed_findings();
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.detector_key, "pii.email");
    assert_eq!(f.raw_value, None);
    assert_eq!(
        f.masked_preview,
        mask_preview("Alice@Example.COM", &MaskConfig::keep_first(3, '*'))
    );
    let expected_hmac = compute_value_hmac(
        &master_key,
        &compute_key_id(&master_key),
        "pii.email",
        1,
        b"alice@example.com",
    );
    assert_eq!(f.value_hmac, expected_hmac);
}

fn build_large_json_payload(records: usize) -> Vec<u8> {
    let mut s = String::from("[");
    for i in 0..records {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            r#"{{"id":{i},"email":"user{i}@example.com","note":"record payload {i:04}"}}"#
        );
    }
    s.push(']');
    s.into_bytes()
}

#[test]
fn stdin_data_source_full_and_fast_scan_through_pipeline() {
    let payload = build_large_json_payload(400);
    assert!(payload.len() > 24 * 1024);

    // 1. Full scan
    let governor_full = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        128 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry_full = Arc::new(ads_sink::TelemetryTracker::new());
    let sink_full = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor_full),
        Arc::clone(&telemetry_full),
    ));
    let source_full = StdinDataSource::from_reader(Cursor::new(payload.clone()));
    let pipeline_full = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        read_plan: ReadPlan::Full,
        ..PipelineConfig::default()
    });

    pipeline_full
        .run(
            &source_full,
            email_plan(),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            governor_full,
            sink_full.clone(),
            telemetry_full,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

    let summary_full = sink_full.finalize().unwrap();
    assert_eq!(summary_full.affected_objects, 1);
    assert_eq!(summary_full.total_occurrences, 400);
    let obj_full = &sink_full.indexed_objects()[0];
    assert_eq!(obj_full.uri, "stdin://-");
    assert_eq!(obj_full.total_bytes, 0);
    assert!(!obj_full.estimated);
    assert!(!obj_full.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert_eq!(obj_full.format.as_deref(), Some("json"));

    // 2. FastScan
    let governor_fast = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        128 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry_fast = Arc::new(ads_sink::TelemetryTracker::new());
    let sink_fast = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor_fast),
        Arc::clone(&telemetry_fast),
    ));
    let source_fast = StdinDataSource::from_reader(Cursor::new(payload));
    let pipeline_fast = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        read_plan: ReadPlan::FastScan {
            seed: 7,
            num_windows: 2,
            window_size: 8192,
        },
        ..PipelineConfig::default()
    });

    pipeline_fast
        .run(
            &source_fast,
            email_plan(),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            governor_fast,
            sink_fast.clone(),
            telemetry_fast,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

    let summary_fast = sink_fast.finalize().unwrap();
    assert_eq!(summary_fast.affected_objects, 1);
    assert!(summary_fast.total_occurrences > 0);
    assert!(summary_fast.total_occurrences < 400);
    let obj_fast = &sink_fast.indexed_objects()[0];
    assert_eq!(obj_fast.uri, "stdin://-");
    assert_eq!(obj_fast.total_bytes, 0);
    assert!(obj_fast.estimated);
    assert!(obj_fast.object_flags.contains(ObjectFlags::FAST_SCANNED));
}

#[cfg(target_os = "linux")]
fn read_current_thread_stat_nice_and_policy() -> Option<String> {
    // `/proc/thread-self/stat` contains `(comm) state ppid ... priority nice ...` without requiring `unsafe`.
    let content = fs::read_to_string("/proc/thread-self/stat").ok()?;
    let rparen = content.rfind(')')?;
    let fields: Vec<&str> = content[rparen + 2..].split_whitespace().collect();
    // field[16] is nice (0-indexed after state at index 0), field[38] is policy
    let nice = fields.get(16).copied().unwrap_or("");
    let policy = fields.get(38).copied().unwrap_or("");
    Some(format!("{nice}:{policy}"))
}

#[test]
fn quiet_profile_preserves_caller_priority_and_delivers_all_findings() {
    let dir = TempDir::new().unwrap();
    for i in 0..6 {
        fs::write(
            dir.path().join(format!("q{i}.txt")),
            format!("quiet{i}@example.com"),
        )
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    let caller_before = read_current_thread_stat_nice_and_policy();

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        128 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let pipeline = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        memory_profile: MemoryProfile::Quiet,
        include_raw_values: IncludeRawValues::Enabled,
        ..PipelineConfig::default()
    });

    let report = pipeline
        .run(
            &source,
            email_plan(),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            governor,
            sink.clone(),
            telemetry,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

    #[cfg(target_os = "linux")]
    assert_eq!(
        caller_before,
        read_current_thread_stat_nice_and_policy(),
        "caller thread scheduling/nice must never change under Quiet"
    );

    assert_eq!(report.worker_threads_spawned, 4);
    let summary = sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 6);
    assert_eq!(summary.total_occurrences, 6);
}

struct MockRecordStreamSource {
    batches: Vec<Vec<OwnedRecordField>>,
}

struct MockBatchReader {
    batches: std::vec::IntoIter<Vec<OwnedRecordField>>,
}

impl RecordBatchReader for MockBatchReader {
    fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
        Ok(self.batches.next())
    }
}

impl DataSource for MockRecordStreamSource {
    fn source_id(&self) -> &'static str {
        "mock-db"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }
        let obj = DiscoveredObject {
            uri: String::from("db://users/public.accounts"),
            source_id: String::from("mock-db"),
            file_name: None,
            extension: None,
            mime_hint: None,
            total_bytes: 0,
            source_fingerprint: None,
            opaque_key: String::from("accounts"),
        };
        let _ = emit(DiscoveryEvent::Object(obj));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RecordStream(Box::new(MockBatchReader {
            batches: self.batches.clone().into_iter(),
        })))
    }
}

#[test]
fn record_stream_source_scans_batches_and_activates_field_weights() {
    let source = MockRecordStreamSource {
        batches: vec![
            vec![
                OwnedRecordField::new(
                    "comment",
                    "ignore@example.com",
                    vec![LocatorSegment::DbCell {
                        table: String::from("accounts"),
                        pk_hash: [1u8; 16],
                        column: String::from("comment"),
                    }],
                ),
                OwnedRecordField::new(
                    "email",
                    "hit1@example.com",
                    vec![LocatorSegment::DbCell {
                        table: String::from("accounts"),
                        pk_hash: [1u8; 16],
                        column: String::from("email"),
                    }],
                ),
            ],
            vec![OwnedRecordField::new(
                "email",
                "hit2@example.com",
                vec![LocatorSegment::DbCell {
                    table: String::from("accounts"),
                    pk_hash: [2u8; 16],
                    column: String::from("email"),
                }],
            )],
        ],
    };

    let plan = field_weighted_email_plan();
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let pipeline = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        include_raw_values: IncludeRawValues::Enabled,
        ..PipelineConfig::default()
    });

    pipeline
        .run(
            &source,
            plan,
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            governor,
            sink.clone(),
            telemetry,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

    let summary = sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.total_occurrences, 2);

    sink.drain_all();
    let findings = sink.indexed_findings();
    let found_raw: BTreeSet<String> = findings
        .iter()
        .filter_map(|f| f.raw_value.clone())
        .collect();
    assert_eq!(
        found_raw,
        BTreeSet::from([
            String::from("hit1@example.com"),
            String::from("hit2@example.com")
        ])
    );
}

struct PostCommitEscalatingExtractor;

impl FormatExtractor for PostCommitEscalatingExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new(
            "test.tier1.postcommit",
            "customfmt",
            ExtractorTier::BuiltinFast,
        )
        .with_extensions(["cfmt"])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.effective_extension() == Some("cfmt") {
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
        // Emit enough findings to trigger mid-stream `emit_batch` under a 4 KiB FindingsStream.
        for i in 0..24 {
            emitter.emit(ExtractEvent::TextChunk {
                text: format!("stale{i}@example.com").into(),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 18 }],
                base_offset: Some(0),
                encoding: Some(String::from("UTF-8")),
                offset_map: None,
            })?;
        }
        Ok(ExtractOutcome::Escalate(EscalateReason::CorruptStructure(
            String::from("mid_stream_corrupt"),
        )))
    }
}

struct Tier2Extractor;

impl FormatExtractor for Tier2Extractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("test.tier2.ok", "customfmt", ExtractorTier::BuiltinStandard)
            .with_extensions(["cfmt"])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.effective_extension() == Some("cfmt") {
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
            text: "clean_tier2@example.com".into(),
            locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 23 }],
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

#[test]
fn post_commit_escalation_discards_staged_findings_and_completes_on_tier2() {
    let dir = TempDir::new().unwrap();
    // Large enough (> 256 KiB) to ensure RandomAccess path flushes mid-stream under tight FindingsStream
    let mut payload = b"header\n".to_vec();
    payload.resize(300 * 1024, b' ');
    fs::write(dir.path().join("doc.cfmt"), payload).unwrap();

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(PostCommitEscalatingExtractor));
    registry.register(Arc::new(Tier2Extractor));

    let governor = tight_backpressure_governor();
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    // Drain in the background so mid-stream Tier-1 batches actually hit the sink before discard.
    let stop_drain = Arc::new(AtomicBool::new(false));
    let drain_sink = Arc::clone(&mem_sink);
    let drain_flag = Arc::clone(&stop_drain);
    let drainer = thread::spawn(move || {
        while !drain_flag.load(Ordering::Relaxed) {
            let _ = drain_sink.drain_one();
            thread::sleep(Duration::from_millis(1));
        }
        let _ = drain_sink.drain_all();
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();

    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        include_raw_values: IncludeRawValues::Enabled,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(registry),
        governor,
        mem_sink.clone(),
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    stop_drain.store(true, Ordering::Relaxed);
    drainer.join().unwrap();

    assert_eq!(
        report.findings_emitted, 1,
        "discarded Tier-1 findings must not remain in PipelineRunReport::findings_emitted"
    );

    let summary = mem_sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.total_occurrences, 1);
    let findings = mem_sink.indexed_findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].raw_value.as_deref(),
        Some("clean_tier2@example.com")
    );
}

struct DiscoveryErrorAndValidSource {
    good_bytes: Vec<u8>,
}

impl DataSource for DiscoveryErrorAndValidSource {
    fn source_id(&self) -> &'static str {
        "mixed"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let _ = emit(DiscoveryEvent::Error {
            uri: String::from("mixed://forbidden"),
            source_id: String::from("mixed"),
            bytes: 128,
            error_kind: ErrorKind::PermissionDenied,
            message: String::from("access denied"),
        });
        let _ = emit(DiscoveryEvent::SkippedPreScan {
            bytes: 64,
            reason: SkipReason::PreScanFiltered,
        });
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: String::from("mixed://good.txt"),
            source_id: String::from("mixed"),
            file_name: Some(String::from("good.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: self.good_bytes.len() as u64,
            source_fingerprint: None,
            opaque_key: String::from("good.txt"),
        }));
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        if object.opaque_key == "good.txt" {
            Ok(OpenedObject::RandomAccess(Arc::new(
                self.good_bytes.clone(),
            )))
        } else {
            Err(DataSourceError::Io(String::from("missing")))
        }
    }
}

#[test]
fn discovery_error_emits_errored_summary_without_aborting_scan() {
    let source = DiscoveryErrorAndValidSource {
        good_bytes: b"ok@example.com".to_vec(),
    };
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink.clone(),
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let summary = sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.errored_objects, 1);
    assert_eq!(summary.stats.skipped_pre_scan.count, 1);
    assert_eq!(summary.stats.skipped_pre_scan.bytes, 64);
    assert!((summary.byte_progress_ratio - 1.0).abs() < 1e-9);

    let indexed = sink.indexed_objects();
    let errored: &ObjectScanSummary = indexed
        .iter()
        .find(|o| o.uri == "mixed://forbidden")
        .expect("errored summary must be emitted");
    assert_eq!(errored.status, ObjectStatus::Errored);
    assert_eq!(errored.error_kind, Some(ErrorKind::PermissionDenied));
}

#[test]
fn closed_sink_and_cancellation_terminate_cleanly_without_hang() {
    let dir = TempDir::new().unwrap();
    for i in 0..10 {
        fs::write(
            dir.path().join(format!("c{i}.txt")),
            format!("cancel{i}@example.com"),
        )
        .unwrap();
    }
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();

    // 1. Pre-cancelled
    let governor1 = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry1 = Arc::new(ads_sink::TelemetryTracker::new());
    let sink1 = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor1),
        Arc::clone(&telemetry1),
    ));
    let cancel1 = Arc::new(AtomicBool::new(true));
    let err1 = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor1,
        sink1,
        telemetry1,
        cancel1,
    )
    .unwrap_err();
    assert!(matches!(err1, PipelineError::Cancelled));

    // 2. Sink closed
    let governor2 = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry2 = Arc::new(ads_sink::TelemetryTracker::new());
    let sink2 = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor2),
        Arc::clone(&telemetry2),
    ));
    sink2.close();
    let err2 = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor2,
        sink2,
        telemetry2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();
    assert!(matches!(err2, PipelineError::Sink(SinkError::Closed)));
}

#[test]
fn cancellation_during_slow_sink_backpressure_terminates_cleanly() {
    let dir = TempDir::new().unwrap();
    for i in 0..8 {
        fs::write(
            dir.path().join(format!("b{i}.txt")),
            format!("backpressure{i}@example.com"),
        )
        .unwrap();
    }
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();

    let governor = tight_backpressure_governor();
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let sink_closer = Arc::clone(&mem_sink);

    let trigger = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        cancel_trigger.store(true, Ordering::Relaxed);
        sink_closer.close();
    });

    let res = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        queue_capacity: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        mem_sink,
        telemetry,
        cancel,
    );
    trigger.join().unwrap();
    assert!(matches!(
        res,
        Err(PipelineError::Cancelled | PipelineError::Sink(SinkError::Closed))
    ));
}

struct ObservingSink {
    inner: Arc<MemoryBackedResultSink>,
    telemetry: Arc<ads_sink::TelemetryTracker>,
    active_seen: Arc<AtomicUsize>,
}

impl ResultSink for ObservingSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let w = self.inner.open_worker_writer(worker_id)?;
        Ok(Box::new(ObservingWriter {
            inner: w,
            telemetry: Arc::clone(&self.telemetry),
            active_seen: Arc::clone(&self.active_seen),
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        self.inner.report_plugin_fault(fault)
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.inner.progress_snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        self.inner.finalize()
    }

    fn close(&self) {
        self.inner.close();
    }
}

struct ObservingWriter {
    inner: Box<dyn WorkerResultWriter>,
    telemetry: Arc<ads_sink::TelemetryTracker>,
    active_seen: Arc<AtomicUsize>,
}

impl WorkerResultWriter for ObservingWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        if !self.telemetry.active_objects().is_empty() {
            self.active_seen.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        if !self.telemetry.active_objects().is_empty() {
            self.active_seen.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.inner.flush()
    }
}

#[test]
fn active_object_threshold_registers_large_files_and_cleans_up_on_finish() {
    let dir = TempDir::new().unwrap();
    let active_checked = Arc::new(AtomicUsize::new(0));
    let mut big = String::from("big@example.com\n");
    big.push_str(&"a".repeat(256 * 1024));
    fs::write(dir.path().join("big.txt"), big).unwrap();

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let obs_sink: Arc<dyn ResultSink> = Arc::new(ObservingSink {
        inner: Arc::clone(&mem_sink),
        telemetry: Arc::clone(&telemetry),
        active_seen: Arc::clone(&active_checked),
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        active_telemetry_threshold_bytes: 64 * 1024,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        obs_sink,
        Arc::clone(&telemetry),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert!(active_checked.load(Ordering::Relaxed) > 0);
    assert_eq!(telemetry.active_objects(), []);
    let summary = mem_sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
}

struct PanickingOpenSource;

impl DataSource for PanickingOpenSource {
    fn source_id(&self) -> &'static str {
        "panic-open"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: String::from("panic://item"),
            source_id: String::from("panic-open"),
            file_name: Some(String::from("item.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: 10,
            source_fingerprint: None,
            opaque_key: String::from("item"),
        }));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        panic!("simulated I/O worker panic");
    }
}

#[test]
fn io_worker_panic_is_reported_as_worker_panicked() {
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        ..PipelineConfig::default()
    })
    .run(
        &PanickingOpenSource,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(
        matches!(err, PipelineError::WorkerPanicked(_)),
        "expected WorkerPanicked, got {err:?}"
    );
}

struct SlowDiscoverySource {
    discovered_count: Arc<AtomicUsize>,
}

impl DataSource for SlowDiscoverySource {
    fn source_id(&self) -> &'static str {
        "slow-disc"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        for i in 0..100 {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            self.discovered_count.fetch_add(1, Ordering::Relaxed);
            let ok = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: format!("slow://{i}.txt"),
                source_id: String::from("slow-disc"),
                file_name: Some(format!("{i}.txt")),
                extension: Some(String::from("txt")),
                mime_hint: None,
                total_bytes: 16,
                source_fingerprint: None,
                opaque_key: format!("{i}.txt"),
            }));
            if !ok {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RandomAccess(Arc::new(
            b"a@example.com   ".to_vec(),
        )))
    }
}

#[test]
fn fatal_worker_error_aborts_slow_discovery_immediately() {
    struct FailOnSecondBatchSink {
        inner: Arc<MemoryBackedResultSink>,
        emits: Arc<AtomicUsize>,
    }

    impl ResultSink for FailOnSecondBatchSink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            let w = self.inner.open_worker_writer(worker_id)?;
            Ok(Box::new(FailWriter {
                inner: w,
                emits: Arc::clone(&self.emits),
            }))
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct FailWriter {
        inner: Box<dyn WorkerResultWriter>,
        emits: Arc<AtomicUsize>,
    }

    impl WorkerResultWriter for FailWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            if self.emits.fetch_add(1, Ordering::Relaxed) >= 1 {
                return Err(SinkError::Closed);
            }
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    let discovered_count = Arc::new(AtomicUsize::new(0));
    let source = SlowDiscoverySource {
        discovered_count: Arc::clone(&discovered_count),
    };
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let sink: Arc<dyn ResultSink> = Arc::new(FailOnSecondBatchSink {
        inner: mem_sink,
        emits: Arc::new(AtomicUsize::new(0)),
    });

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(matches!(err, PipelineError::Sink(SinkError::Closed)));
    assert!(
        discovered_count.load(Ordering::Relaxed) < 100,
        "discovery should abort promptly on worker fatal error, got {}",
        discovered_count.load(Ordering::Relaxed)
    );
}

#[test]
fn discovery_finished_is_marked_before_cpu_workers_complete() {
    struct CheckDiscoveryFinishedSink {
        inner: Arc<MemoryBackedResultSink>,
        telemetry: Arc<ads_sink::TelemetryTracker>,
        saw_discovery_finished_in_worker: Arc<AtomicBool>,
    }

    impl ResultSink for CheckDiscoveryFinishedSink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            let w = self.inner.open_worker_writer(worker_id)?;
            Ok(Box::new(CheckWriter {
                inner: w,
                telemetry: Arc::clone(&self.telemetry),
                saw_flag: Arc::clone(&self.saw_discovery_finished_in_worker),
            }))
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct CheckWriter {
        inner: Box<dyn WorkerResultWriter>,
        telemetry: Arc<ads_sink::TelemetryTracker>,
        saw_flag: Arc<AtomicBool>,
    }

    impl WorkerResultWriter for CheckWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            // Delay CPU worker long enough for fast discovery to finish first.
            thread::sleep(Duration::from_millis(30));
            if self.telemetry.snapshot().stats.discovery_finished {
                self.saw_flag.store(true, Ordering::Relaxed);
            }
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("only.txt"), "one@example.com").unwrap();

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let saw_flag = Arc::new(AtomicBool::new(false));
    let sink: Arc<dyn ResultSink> = Arc::new(CheckDiscoveryFinishedSink {
        inner: Arc::clone(&mem_sink),
        telemetry: Arc::clone(&telemetry),
        saw_discovery_finished_in_worker: Arc::clone(&saw_flag),
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert!(
        saw_flag.load(Ordering::Relaxed),
        "discovery_finished must become true before CPU workers finish"
    );
}

#[test]
fn emit_summary_failure_cleans_up_active_object_handle() {
    struct FailSummarySink {
        inner: Arc<MemoryBackedResultSink>,
    }

    impl ResultSink for FailSummarySink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            let w = self.inner.open_worker_writer(worker_id)?;
            Ok(Box::new(FailSummaryWriter { inner: w }))
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct FailSummaryWriter {
        inner: Box<dyn WorkerResultWriter>,
    }

    impl WorkerResultWriter for FailSummaryWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            if !batch.object_summaries.is_empty() {
                return Err(SinkError::Io(String::from("disk full on summary")));
            }
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    let dir = TempDir::new().unwrap();
    let mut payload = b"active@example.com\n".to_vec();
    payload.resize(128 * 1024, b' ');
    fs::write(dir.path().join("big.txt"), payload).unwrap();

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let sink: Arc<dyn ResultSink> = Arc::new(FailSummarySink { inner: mem_sink });
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        active_telemetry_threshold_bytes: 64 * 1024,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        Arc::clone(&telemetry),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(matches!(err, PipelineError::Sink(SinkError::Io(_))));
    assert_eq!(
        telemetry.active_objects(),
        [],
        "ActiveObjectHandle must be cleaned up even when emit_summary fails"
    );
}

#[test]
fn tiny_compute_scratch_below_min_per_worker_is_rejected() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("a.txt"), "a@example.com").unwrap();
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();

    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 4096, // 4096 / 2 workers = 2048 < ADS_SCRATCH_MIN_BYTES (4096)
            chunk_slab_arena: 256 * 1024,
            container_state: 256 * 1024,
            findings_stream: 64 * 1024,
        },
        container_admission_slots: 2,
        cpu_threads: 2,
        io_threads: 1,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(plan));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(matches!(err, PipelineError::Detect(_)));
}

#[test]
fn writer_flush_is_called_once_per_worker_not_per_object() {
    struct CountingFlushSink {
        inner: Arc<MemoryBackedResultSink>,
        flush_count: Arc<AtomicUsize>,
    }

    impl ResultSink for CountingFlushSink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            let w = self.inner.open_worker_writer(worker_id)?;
            Ok(Box::new(CountingFlushWriter {
                inner: w,
                flush_count: Arc::clone(&self.flush_count),
            }))
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct CountingFlushWriter {
        inner: Box<dyn WorkerResultWriter>,
        flush_count: Arc<AtomicUsize>,
    }

    impl WorkerResultWriter for CountingFlushWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.flush_count.fetch_add(1, Ordering::Relaxed);
            self.inner.flush()
        }
    }

    let dir = TempDir::new().unwrap();
    let num_files = 10usize;
    for i in 0..num_files {
        let body = if i % 2 == 0 {
            format!("contact=u{i}@example.com\n")
        } else {
            String::from("clean file content\n")
        };
        fs::write(dir.path().join(format!("f{i}.txt")), body).unwrap();
    }
    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();

    for (cpu_threads, expected_flushes) in [(0usize, 1usize), (1, 1), (2, 2)] {
        let flush_count = Arc::new(AtomicUsize::new(0));
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            cpu_threads.max(1),
        ));
        let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
        let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        ));
        let sink: Arc<dyn ResultSink> = Arc::new(CountingFlushSink {
            inner: Arc::clone(&mem_sink),
            flush_count: Arc::clone(&flush_count),
        });

        ScanPipeline::new(PipelineConfig {
            io_threads: 1,
            cpu_threads,
            ..PipelineConfig::default()
        })
        .run(
            &source,
            email_plan(),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            governor,
            sink,
            telemetry,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        assert_eq!(
            flush_count.load(Ordering::Relaxed),
            expected_flushes,
            "cpu_threads={cpu_threads}: flush() must be called once per worker, not {num_files} times"
        );
        let summary = mem_sink.finalize().unwrap();
        assert_eq!(summary.affected_objects + summary.clean_objects, 10);
    }
}

#[test]
fn io_worker_panic_aborts_slow_discovery_and_sibling_workers_immediately() {
    struct PanicFirstSlowDiscoverySource {
        discovered: Arc<AtomicUsize>,
    }

    impl DataSource for PanicFirstSlowDiscoverySource {
        fn source_id(&self) -> &'static str {
            "panic-slow-disc"
        }

        fn discover(
            &self,
            cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            for i in 0..100 {
                if cancel() {
                    return Err(DataSourceError::Cancelled);
                }
                self.discovered.fetch_add(1, Ordering::Relaxed);
                let ok = emit(DiscoveryEvent::Object(DiscoveredObject {
                    uri: format!("pslow://{i}.txt"),
                    source_id: String::from("panic-slow-disc"),
                    file_name: Some(format!("{i}.txt")),
                    extension: Some(String::from("txt")),
                    mime_hint: None,
                    total_bytes: 16,
                    source_fingerprint: None,
                    opaque_key: format!("{i}.txt"),
                }));
                if !ok {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            assert!(
                object.opaque_key != "0.txt",
                "simulated I/O worker panic with siblings"
            );
            Ok(OpenedObject::RandomAccess(Arc::new(
                b"ok@example.com  ".to_vec(),
            )))
        }
    }

    let discovered = Arc::new(AtomicUsize::new(0));
    let source = PanicFirstSlowDiscoverySource {
        discovered: Arc::clone(&discovered),
    };
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(
        matches!(err, PipelineError::WorkerPanicked(_)),
        "expected WorkerPanicked, got {err:?}"
    );
    assert!(
        discovered.load(Ordering::Relaxed) < 100,
        "discovery should abort promptly when an I/O worker panics, got {}",
        discovered.load(Ordering::Relaxed)
    );
}

#[test]
fn cpu_worker_panic_aborts_slow_discovery_immediately() {
    struct PanickingSummarySink {
        inner: Arc<MemoryBackedResultSink>,
    }

    impl ResultSink for PanickingSummarySink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            let w = self.inner.open_worker_writer(worker_id)?;
            Ok(Box::new(PanickingWriter {
                inner: w,
                should_panic: worker_id == 0,
            }))
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct PanickingWriter {
        inner: Box<dyn WorkerResultWriter>,
        should_panic: bool,
    }

    impl WorkerResultWriter for PanickingWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            assert!(!self.should_panic, "simulated CPU worker panic");
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    let discovered_count = Arc::new(AtomicUsize::new(0));
    let source = SlowDiscoverySource {
        discovered_count: Arc::clone(&discovered_count),
    };
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let sink: Arc<dyn ResultSink> = Arc::new(PanickingSummarySink { inner: mem_sink });

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(
        matches!(err, PipelineError::WorkerPanicked(_)),
        "expected WorkerPanicked, got {err:?}"
    );
    assert!(
        discovered_count.load(Ordering::Relaxed) < 100,
        "discovery should abort promptly when a CPU worker panics, got {}",
        discovered_count.load(Ordering::Relaxed)
    );
}

#[test]
fn fatal_discovery_error_aborts_queued_workers_immediately() {
    struct FailDiscoveryWithSlowOpenSource {
        opened_count: Arc<AtomicUsize>,
    }

    impl DataSource for FailDiscoveryWithSlowOpenSource {
        fn source_id(&self) -> &'static str {
            "fail-disc-slow-open"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            for i in 0..20 {
                let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                    uri: format!("fdisc://{i}.txt"),
                    source_id: String::from("fail-disc-slow-open"),
                    file_name: Some(format!("{i}.txt")),
                    extension: Some(String::from("txt")),
                    mime_hint: None,
                    total_bytes: 16,
                    source_fingerprint: None,
                    opaque_key: format!("{i}.txt"),
                }));
            }
            Err(DataSourceError::Io(String::from("fatal discovery failure")))
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            self.opened_count.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(10));
            Ok(OpenedObject::RandomAccess(Arc::new(
                b"ok@example.com  ".to_vec(),
            )))
        }
    }

    let opened_count = Arc::new(AtomicUsize::new(0));
    let source = FailDiscoveryWithSlowOpenSource {
        opened_count: Arc::clone(&opened_count),
    };
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let err = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        queue_capacity: 32,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();

    assert!(
        matches!(err, PipelineError::Source(DataSourceError::Io(_))),
        "expected Source(Io), got {err:?}"
    );
    assert!(
        opened_count.load(Ordering::Relaxed) < 20,
        "workers should abort promptly instead of draining all 20 queued objects, opened {}",
        opened_count.load(Ordering::Relaxed)
    );
}

#[test]
fn pipeline_propagates_analyzer_backends_and_faults_across_extract_and_striping() {
    struct PipelineNerAnalyzer;

    impl AnalyzerBackend for PipelineNerAnalyzer {
        fn backend_id(&self) -> &'static str {
            "pipeline-ner"
        }

        fn analyze_text(&self, text: &str) -> AnalyzerOutput {
            let mut signals = Vec::new();
            let mut search_from = 0usize;
            while let Some(rel) = text[search_from..].find("ALICE_NER") {
                let start = search_from + rel;
                let end = start + "ALICE_NER".len();
                signals.push(ExternalSpanSignal {
                    detector_key: String::from("pii.weighted_email"),
                    start,
                    end,
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 5.0,
                    boost_only: false,
                });
                search_from = end;
            }
            AnalyzerOutput {
                signals,
                fault: Some(PluginFaultSummary {
                    plugin_id: String::from("ner.pipeline"),
                    fault_count: 1,
                    disabled_faulted: false,
                    last_error: Some(String::from("pipeline ner warning")),
                }),
            }
        }
    }

    let tmp = TempDir::new().unwrap();
    // 1. Small file (extract_sink path) + 2. Striped file (striping path)
    let small_path = tmp.path().join("small.txt");
    fs::write(&small_path, "holder: ALICE_NER").unwrap();

    let large_path = tmp.path().join("striped.txt");
    let mut large_text = "x".repeat(4096);
    large_text.push_str(" ALICE_NER ");
    large_text.push_str(&"y".repeat(4096));
    fs::write(&large_path, &large_text).unwrap();

    let plan = field_weighted_email_plan();
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![tmp.path().to_path_buf()])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        stripe_split_threshold_bytes: 2048,
        stripe_size_bytes: 1024,
        analyzer_backends: vec![Arc::new(PipelineNerAnalyzer)],
        ..PipelineConfig::default()
    })
    .run(
        &source,
        plan,
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        Arc::clone(&sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(report.objects_processed, 2);
    assert_eq!(report.findings_emitted, 2);
    let summary = sink.finalize().unwrap();
    assert_eq!(summary.plugin_faults.len(), 1);
    assert_eq!(summary.plugin_faults[0].plugin_id, "ner.pipeline");
    assert!(summary.plugin_faults[0].fault_count >= 2);
    assert_eq!(
        summary.plugin_faults[0].last_error.as_deref(),
        Some("pipeline ner warning")
    );
}

#[test]
fn pipeline_batches_custom_validator_and_persists_fault_summary_to_scan_store() {
    use ads_store::{DetectorManifestEntry, ScanStore};
    use ads_validate::{CustomValidator, Verdict};
    use std::sync::Mutex;

    type RecordedBatchCall = (String, String, Vec<Vec<u8>>);

    #[derive(Default)]
    struct MockBatchValidator {
        calls: Mutex<Vec<RecordedBatchCall>>,
        fault_summary: Option<PluginFaultSummary>,
    }

    impl MockBatchValidator {
        fn calls(&self) -> Vec<RecordedBatchCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CustomValidator for MockBatchValidator {
        fn validate_batch(
            &self,
            plugin_id: &str,
            detector_key: &str,
            candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            self.calls.lock().unwrap().push((
                plugin_id.to_owned(),
                detector_key.to_owned(),
                candidates.iter().map(|c| (*c).to_vec()).collect(),
            ));
            for (cand, out) in candidates.iter().zip(out_verdicts.iter_mut()) {
                if cand.starts_with(b"CORP-1") {
                    *out = Verdict::Pass;
                } else if cand.starts_with(b"CORP-9") {
                    *out = Verdict::Fail;
                } else {
                    *out = Verdict::Unknown;
                }
            }
        }

        fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
            self.fault_summary
                .as_ref()
                .filter(|s| s.plugin_id == plugin_id)
                .cloned()
        }
    }

    fn corp_custom_validator_plan() -> Arc<DetectionPlan> {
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
            "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
        })
        .unwrap();
        let bytes = build_signed_pack_bytes(&[det]);
        let pack = load_pack(&bytes);
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }

    fn make_store(
        dir: &std::path::Path,
        plan: &DetectionPlan,
        governor: &Arc<MemoryGovernor>,
        telemetry: &Arc<ads_sink::TelemetryTracker>,
    ) -> Arc<ScanStore> {
        let master_key = [7u8; 32];
        let manifest: Vec<DetectorManifestEntry> = plan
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
        let cfg = ads_store::ScanStoreConfig {
            scan_ulid: None,
            started_at_ns: 1_750_000_000_000_000_000,
            key_id: compute_key_id(&master_key),
            plan_fingerprint: [0x22; 32],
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
        Arc::new(
            ScanStore::create_with_telemetry(dir, cfg, Arc::clone(governor), Arc::clone(telemetry))
                .unwrap(),
        )
    }

    let plan = corp_custom_validator_plan();

    // 1. Text file with 5 candidates in one window -> validate_batch called ONCE with 5 items.
    {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let store_dir = tmp.path().join("store");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(
            data_dir.join("tokens.txt"),
            "CORP-100001 CORP-100002 CORP-900003 CORP-100004 CORP-500005",
        )
        .unwrap();

        let validator = Arc::new(MockBatchValidator {
            fault_summary: Some(PluginFaultSummary {
                plugin_id: String::from("val.corp"),
                fault_count: 1,
                disabled_faulted: true,
                last_error: Some(String::from("shm timeout")),
            }),
            ..Default::default()
        });
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
        let store = make_store(&store_dir, &plan, &governor, &telemetry);

        let source = FsDataSource::new(FsDiscoveryConfig::new(vec![data_dir])).unwrap();
        let report =
            ScanPipeline::new(PipelineConfig {
                io_threads: 1,
                cpu_threads: 1,
                master_key: [7u8; 32],
                plan_fingerprint: [0x22; 32],
                custom_validator: Some(
                    Arc::clone(&validator) as Arc<dyn CustomValidator + Send + Sync>
                ),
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

        assert_eq!(report.objects_processed, 1);
        assert_eq!(report.findings_emitted, 4);
        let calls = validator.calls();
        assert_eq!(
            calls.len(),
            1,
            "validate_batch must be called once per window, got {calls:?}"
        );
        assert_eq!(calls[0].0, "val.corp");
        assert_eq!(calls[0].1, "corp.token");
        assert_eq!(calls[0].2.len(), 5);

        store.finalize().unwrap();
        let faults = store.plugin_faults();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].plugin_id, "val.corp");
        assert!(faults[0].disabled_faulted);
        assert_eq!(faults[0].last_error.as_deref(), Some("shm timeout"));
    }

    // 2. OpenedObject::RecordStream with 3 candidates across 3 fields of 1 record -> validate_batch called ONCE.
    {
        struct OneRecordSource;
        struct OneRecordReader(bool);

        impl RecordBatchReader for OneRecordReader {
            fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
                if self.0 {
                    return Ok(None);
                }
                self.0 = true;
                Ok(Some(vec![
                    OwnedRecordField {
                        name: String::from("col_a"),
                        value: String::from("CORP-100001"),
                        locator_segments: vec![LocatorSegment::DbCell {
                            table: String::from("tokens"),
                            pk_hash: [1u8; 16],
                            column: String::from("col_a"),
                        }],
                        offset_map: None,
                    },
                    OwnedRecordField {
                        name: String::from("col_b"),
                        value: String::from("CORP-900002"),
                        locator_segments: vec![LocatorSegment::DbCell {
                            table: String::from("tokens"),
                            pk_hash: [1u8; 16],
                            column: String::from("col_b"),
                        }],
                        offset_map: None,
                    },
                    OwnedRecordField {
                        name: String::from("col_c"),
                        value: String::from("CORP-500003"),
                        locator_segments: vec![LocatorSegment::DbCell {
                            table: String::from("tokens"),
                            pk_hash: [1u8; 16],
                            column: String::from("col_c"),
                        }],
                        offset_map: None,
                    },
                ]))
            }
        }

        impl DataSource for OneRecordSource {
            fn source_id(&self) -> &'static str {
                "record-stream-test"
            }

            fn discover(
                &self,
                _cancel: &dyn Fn() -> bool,
                emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
            ) -> Result<(), DataSourceError> {
                let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                    uri: String::from("db://test/tokens/row1"),
                    source_id: String::from("record-stream-test"),
                    file_name: None,
                    extension: None,
                    mime_hint: None,
                    total_bytes: 33,
                    source_fingerprint: None,
                    opaque_key: String::from("row1"),
                }));
                Ok(())
            }

            fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
                Ok(OpenedObject::RecordStream(Box::new(OneRecordReader(false))))
            }
        }

        let tmp = TempDir::new().unwrap();
        let store_dir = tmp.path().join("store_rec");
        let validator = Arc::new(MockBatchValidator {
            fault_summary: Some(PluginFaultSummary {
                plugin_id: String::from("val.corp"),
                fault_count: 1,
                disabled_faulted: true,
                last_error: Some(String::from("shm timeout")),
            }),
            ..Default::default()
        });
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
        let store = make_store(&store_dir, &plan, &governor, &telemetry);

        let report =
            ScanPipeline::new(PipelineConfig {
                io_threads: 1,
                cpu_threads: 1,
                master_key: [7u8; 32],
                plan_fingerprint: [0x22; 32],
                custom_validator: Some(
                    Arc::clone(&validator) as Arc<dyn CustomValidator + Send + Sync>
                ),
                ..PipelineConfig::default()
            })
            .run(
                &OneRecordSource,
                Arc::clone(&plan),
                Arc::new(ExtractorRegistry::with_builtin_extractors()),
                governor,
                Arc::clone(&store) as Arc<dyn ResultSink>,
                telemetry,
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();

        assert_eq!(report.objects_processed, 1);
        assert_eq!(report.findings_emitted, 2);
        let calls = validator.calls();
        assert_eq!(
            calls.len(),
            1,
            "validate_batch must be called once per record across all fields, got {calls:?}"
        );
        assert_eq!(calls[0].0, "val.corp");
        assert_eq!(calls[0].1, "corp.token");
        assert_eq!(calls[0].2.len(), 3);

        store.finalize().unwrap();
        let faults = store.plugin_faults();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].plugin_id, "val.corp");
        assert!(faults[0].disabled_faulted);
        assert_eq!(faults[0].last_error.as_deref(), Some("shm timeout"));
    }

    // 3. Striped large text file -> custom_validator and fault_summary flow through striping path.
    {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data_striped");
        let store_dir = tmp.path().join("store_striped");
        fs::create_dir_all(&data_dir).unwrap();
        let mut large_text = "x".repeat(3072);
        large_text.push_str(" CORP-100001 CORP-900002 CORP-500003 ");
        large_text.push_str(&"y".repeat(3072));
        fs::write(data_dir.join("striped.txt"), large_text).unwrap();

        let validator = Arc::new(MockBatchValidator {
            fault_summary: Some(PluginFaultSummary {
                plugin_id: String::from("val.corp"),
                fault_count: 1,
                disabled_faulted: true,
                last_error: Some(String::from("shm timeout")),
            }),
            ..Default::default()
        });
        let governor = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
        let store = make_store(&store_dir, &plan, &governor, &telemetry);

        let source = FsDataSource::new(FsDiscoveryConfig::new(vec![data_dir])).unwrap();
        let report =
            ScanPipeline::new(PipelineConfig {
                io_threads: 1,
                cpu_threads: 2,
                stripe_split_threshold_bytes: 2048,
                stripe_size_bytes: 1024,
                master_key: [7u8; 32],
                plan_fingerprint: [0x22; 32],
                custom_validator: Some(
                    Arc::clone(&validator) as Arc<dyn CustomValidator + Send + Sync>
                ),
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

        assert_eq!(report.objects_processed, 1);
        assert_eq!(report.findings_emitted, 2);
        let calls = validator.calls();
        assert_ne!(
            calls.len(),
            0,
            "expected validate_batch calls on striped file"
        );

        store.finalize().unwrap();
        let faults = store.plugin_faults();
        assert_eq!(faults.len(), 1);
        assert_eq!(faults[0].plugin_id, "val.corp");
        assert!(faults[0].disabled_faulted);
        assert_eq!(faults[0].last_error.as_deref(), Some("shm timeout"));
    }
}

#[test]
fn multithreaded_pipeline_attempt_observer_and_depth1_rollback_respect_findings_stream() {
    use std::sync::Mutex;

    use ads_mem::PoolKind;
    use ads_store::{ScanStore, ScanStoreConfig};

    struct FlowPdfTier1PostCommitEscalate {
        stale_count: usize,
    }

    impl FormatExtractor for FlowPdfTier1PostCommitEscalate {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.flow.pdf.tier1", "pdf", ExtractorTier::BuiltinFast)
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
            for i in 0..self.stale_count {
                emitter.emit(ExtractEvent::TextChunk {
                    text: format!("stale_tier1_{i:02}@example.com\n").into(),
                    locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                    base_offset: Some(0),
                    encoding: Some(String::from("UTF-8")),
                    offset_map: None,
                })?;
            }
            Ok(ExtractOutcome::Escalate(EscalateReason::UnmappableFont(
                String::from("CIDFont"),
            )))
        }
    }

    struct FlowPdfiumExtractor {
        calls: AtomicUsize,
    }

    impl FormatExtractor for FlowPdfiumExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("plugin.pdfium", "pdf", ExtractorTier::PluginNative)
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
                text: "pdfium_real@example.com\n".into(),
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

    struct RecordingObserver {
        events: Mutex<Vec<String>>,
    }

    impl AttemptObserver for RecordingObserver {
        fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
            self.events
                .lock()
                .unwrap()
                .push(format!("before:{}", caps.id));
            true
        }

        fn on_completed(&self, caps: &ExtractorCapabilities) {
            self.events
                .lock()
                .unwrap()
                .push(format!("completed:{}", caps.id));
        }

        fn on_escalate(&self, caps: &ExtractorCapabilities, _reason: &EscalateReason) {
            self.events
                .lock()
                .unwrap()
                .push(format!("escalate:{}", caps.id));
        }
    }

    struct BatchLimitCheckingSink {
        inner: Arc<ScanStore>,
        max_batch_bytes: u64,
        discard_calls: AtomicUsize,
    }

    struct BatchLimitWriter {
        inner: Box<dyn WorkerResultWriter>,
        max_batch_bytes: u64,
    }

    impl WorkerResultWriter for BatchLimitWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            assert!(
                batch.byte_size() <= self.max_batch_bytes,
                "batch byte_size {} exceeded max_batch_bytes {}",
                batch.byte_size(),
                self.max_batch_bytes
            );
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            assert!(
                batch.byte_size() <= self.max_batch_bytes,
                "batch byte_size {} exceeded max_batch_bytes {}",
                batch.byte_size(),
                self.max_batch_bytes
            );
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    impl ResultSink for BatchLimitCheckingSink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            Ok(Box::new(BatchLimitWriter {
                inner: self.inner.open_worker_writer(worker_id)?,
                max_batch_bytes: self.max_batch_bytes,
            }))
        }

        fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
            self.discard_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.discard_staged_object(object_id)
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&data_dir).unwrap();

    // Sibling 1 has 20 distinct emails (~6 KiB of FindingRecords > 2 KiB max_batch_bytes).
    let mut sibling1_body = String::new();
    for i in 0..20usize {
        let _ = writeln!(sibling1_body, "sibling1_user_{i:02}@example.com");
    }
    // Pad ZIP > 64 KiB so RandomAccess path runs with `allow_midstream_flush = true`.
    let pad = "filler ".repeat(12_000);
    let mut zip_writer = ZipWriter::new(Cursor::new(Vec::new()));
    zip_writer
        .write_deflated_bytes(
            "01_first.txt",
            None,
            format!("{sibling1_body}\n{pad}").as_bytes(),
        )
        .unwrap();
    zip_writer
        .write_deflated_bytes("02_second.pdf", None, b"%PDF-1.7\n%nested-escalate")
        .unwrap();
    let zip_bytes = zip_writer.finish().unwrap().into_inner();
    fs::write(data_dir.join("bundle.zip"), &zip_bytes).unwrap();

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    assert!(registry.disable("builtin.pdf.fast"));
    registry.register(Arc::new(FlowPdfTier1PostCommitEscalate { stale_count: 20 }));
    let pdfium = Arc::new(FlowPdfiumExtractor {
        calls: AtomicUsize::new(0),
    });
    registry.register(Arc::clone(&pdfium) as Arc<dyn FormatExtractor>);

    let observer = Arc::new(RecordingObserver {
        events: Mutex::new(Vec::new()),
    });

    let caps = PoolCapacities {
        compute_scratch: 8 * 1024 * 1024,
        chunk_slab_arena: 8 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        findings_stream: 4 * 1024, // 4 KiB FindingsStream -> max_batch_bytes = 2 KiB
    };
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: caps.compute_scratch
            + caps.chunk_slab_arena
            + caps.container_state
            + caps.findings_stream,
        pools: caps,
        io_threads: 2,
        cpu_threads: 2,
        container_admission_slots: 4,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let plan = email_plan();

    let cfg = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&[9u8; 32]),
        plan_fingerprint: [0x33; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("balanced"),
        include_raw_values: true,
        distinct_spill_threshold_bytes: 64 * 1024,
        detector_manifest: Vec::new(),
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
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            &store_dir,
            cfg,
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );
    let checked_sink = Arc::new(BatchLimitCheckingSink {
        inner: Arc::clone(&store),
        max_batch_bytes: 2 * 1024,
        discard_calls: AtomicUsize::new(0),
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![data_dir])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        include_raw_values: IncludeRawValues::Enabled,
        master_key: [9u8; 32],
        plan_fingerprint: [0x33; 32],
        attempt_observer: Some(Arc::clone(&observer) as Arc<dyn AttemptObserver + Send + Sync>),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(registry),
        Arc::clone(&governor),
        Arc::clone(&checked_sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("multithreaded pipeline run succeeds");

    assert_eq!(report.objects_processed, 1);
    assert_eq!(report.findings_emitted, 21);
    assert_eq!(checked_sink.discard_calls.load(Ordering::SeqCst), 0);
    assert_eq!(pdfium.calls.load(Ordering::SeqCst), 1);

    store.finalize().unwrap();
    assert_eq!(governor.pool_stats(PoolKind::FindingsStream).used_bytes, 0);

    let findings = store.read_object_findings(1).unwrap();
    let raw_values: BTreeSet<String> = findings
        .iter()
        .filter_map(|f| f.raw_value.clone())
        .collect();
    assert_eq!(raw_values.len(), 21);
    assert!(raw_values.contains("pdfium_real@example.com"));
    assert!(raw_values.contains("sibling1_user_00@example.com"));
    assert!(raw_values.contains("sibling1_user_19@example.com"));
    assert!(
        !raw_values.iter().any(|v| v.starts_with("stale_tier1_")),
        "rolled-back depth=1 attempt must not leave stale findings: {raw_values:?}"
    );

    let obs_events = observer.events.lock().unwrap().clone();
    assert_eq!(
        obs_events,
        vec![
            "before:builtin.zip",
            "before:builtin.text",
            "completed:builtin.text",
            "before:mock.flow.pdf.tier1",
            "escalate:mock.flow.pdf.tier1",
            "before:plugin.pdfium",
            "completed:plugin.pdfium",
            "completed:builtin.zip",
        ]
    );
}

#[test]
fn nested_tar_gz_depth2_spills_bounded_memory_and_isolates_rollback() {
    use std::sync::Mutex;

    use ads_mem::PoolKind;
    use ads_store::{ScanStore, ScanStoreConfig};
    use flate2::write::GzEncoder;

    struct TarPdfTier1Escalate {
        stale_count: usize,
    }

    impl FormatExtractor for TarPdfTier1Escalate {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.tar.pdf.tier1", "pdf", ExtractorTier::BuiltinFast)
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
            for i in 0..self.stale_count {
                emitter.emit(ExtractEvent::TextChunk {
                    text: format!("tar_stale_{i:02}@example.com\n").into(),
                    locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                    base_offset: Some(0),
                    encoding: Some(String::from("UTF-8")),
                    offset_map: None,
                })?;
            }
            Ok(ExtractOutcome::Escalate(EscalateReason::UnmappableFont(
                String::from("CIDFont"),
            )))
        }
    }

    struct TarPdfiumExtractor;

    impl FormatExtractor for TarPdfiumExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("plugin.tar.pdfium", "pdf", ExtractorTier::PluginNative)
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
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: "tar_pdfium_real@example.com\n".into(),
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

    struct BatchLimitWriter {
        inner: Box<dyn WorkerResultWriter>,
        max_batch_bytes: u64,
    }

    impl WorkerResultWriter for BatchLimitWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            assert!(
                batch.byte_size() <= self.max_batch_bytes,
                "batch byte_size {} exceeded max_batch_bytes {}",
                batch.byte_size(),
                self.max_batch_bytes
            );
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            assert!(
                batch.byte_size() <= self.max_batch_bytes,
                "batch byte_size {} exceeded max_batch_bytes {}",
                batch.byte_size(),
                self.max_batch_bytes
            );
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    struct BatchLimitSink {
        inner: Arc<ScanStore>,
        max_batch_bytes: u64,
    }

    impl ResultSink for BatchLimitSink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            Ok(Box::new(BatchLimitWriter {
                inner: self.inner.open_worker_writer(worker_id)?,
                max_batch_bytes: self.max_batch_bytes,
            }))
        }

        fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
            self.inner.discard_staged_object(object_id)
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

    struct TarObserver {
        events: Mutex<Vec<String>>,
    }

    impl AttemptObserver for TarObserver {
        fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
            self.events
                .lock()
                .unwrap()
                .push(format!("before:{}", caps.id));
            true
        }

        fn on_completed(&self, caps: &ExtractorCapabilities) {
            self.events
                .lock()
                .unwrap()
                .push(format!("completed:{}", caps.id));
        }

        fn on_escalate(&self, caps: &ExtractorCapabilities, _reason: &EscalateReason) {
            self.events
                .lock()
                .unwrap()
                .push(format!("escalate:{}", caps.id));
        }
    }

    fn append_ustar_entry(tar_buf: &mut Vec<u8>, name: &str, data: &[u8]) {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_str = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_str.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(cksum_str.as_bytes());
        tar_buf.extend_from_slice(&header);
        tar_buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar_buf.resize(tar_buf.len() + (512 - rem), 0);
        }
    }

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&data_dir).unwrap();

    // 25 emails (~7.5 KiB FindingRecords) > 4 KiB FindingsStream capacity (max_batch_bytes = 2 KiB).
    let mut sibling_body = String::new();
    for i in 0..25usize {
        let _ = writeln!(sibling_body, "tar_sib_{i:02}@example.com");
    }
    let mut tar_bytes = Vec::new();
    append_ustar_entry(&mut tar_bytes, "01_first.txt", sibling_body.as_bytes());
    append_ustar_entry(&mut tar_bytes, "02_second.pdf", b"%PDF-1.7\n%nested-tar");
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&tar_bytes).unwrap();
    let tgz_bytes = gz.finish().unwrap();
    fs::write(data_dir.join("bundle.tgz"), &tgz_bytes).unwrap();

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    assert!(registry.disable("builtin.pdf.fast"));
    registry.register(Arc::new(TarPdfTier1Escalate { stale_count: 25 }));
    registry.register(Arc::new(TarPdfiumExtractor));

    let observer = Arc::new(TarObserver {
        events: Mutex::new(Vec::new()),
    });

    let caps = PoolCapacities {
        compute_scratch: 8 * 1024 * 1024,
        chunk_slab_arena: 8 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        findings_stream: 4 * 1024, // max_batch_bytes = 2 KiB
    };
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: caps.compute_scratch
            + caps.chunk_slab_arena
            + caps.container_state
            + caps.findings_stream,
        pools: caps,
        io_threads: 2,
        cpu_threads: 2,
        container_admission_slots: 4,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let plan = email_plan();

    let cfg = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&[9u8; 32]),
        plan_fingerprint: [0x44; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("balanced"),
        include_raw_values: true,
        distinct_spill_threshold_bytes: 64 * 1024,
        detector_manifest: Vec::new(),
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
    let store = Arc::new(
        ScanStore::create_with_telemetry(
            &store_dir,
            cfg,
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        )
        .unwrap(),
    );
    let checked_sink = Arc::new(BatchLimitSink {
        inner: Arc::clone(&store),
        max_batch_bytes: 2 * 1024,
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![data_dir])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 2,
        include_raw_values: IncludeRawValues::Enabled,
        master_key: [9u8; 32],
        plan_fingerprint: [0x44; 32],
        attempt_observer: Some(Arc::clone(&observer) as Arc<dyn AttemptObserver + Send + Sync>),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(registry),
        Arc::clone(&governor),
        Arc::clone(&checked_sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("nested tgz pipeline run succeeds");

    assert_eq!(report.objects_processed, 1);
    assert_eq!(report.findings_emitted, 26);

    store.finalize().unwrap();
    assert_eq!(governor.pool_stats(PoolKind::FindingsStream).used_bytes, 0);

    let findings = store.read_object_findings(1).unwrap();
    let raw_values: BTreeSet<String> = findings
        .iter()
        .filter_map(|f| f.raw_value.clone())
        .collect();
    assert_eq!(raw_values.len(), 26);
    assert!(raw_values.contains("tar_pdfium_real@example.com"));
    assert!(raw_values.contains("tar_sib_00@example.com"));
    assert!(raw_values.contains("tar_sib_24@example.com"));
    assert!(!raw_values.iter().any(|v| v.starts_with("tar_stale_")));

    let obs_events = observer.events.lock().unwrap().clone();
    assert_eq!(
        obs_events,
        vec![
            "before:builtin.gzip",
            "before:builtin.tar",
            "before:builtin.text",
            "completed:builtin.text",
            "before:mock.tar.pdf.tier1",
            "escalate:mock.tar.pdf.tier1",
            "before:plugin.tar.pdfium",
            "completed:plugin.tar.pdfium",
            "completed:builtin.tar",
            "completed:builtin.gzip",
        ]
    );
}

#[test]
fn record_stream_next_row_batch_isolates_rows_sets_format_and_fills_db_record_byte_range() {
    use std::sync::Mutex;

    use ads_sink::{StructuralUnit, TelemetryTracker};

    struct MultiRowReader {
        batches: std::vec::IntoIter<Vec<Vec<OwnedRecordField>>>,
    }

    impl RecordBatchReader for MultiRowReader {
        fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
            unreachable!("next_row_batch must be used instead of next_batch")
        }

        fn next_row_batch(
            &mut self,
        ) -> Result<Option<Vec<Vec<OwnedRecordField>>>, DataSourceError> {
            Ok(self.batches.next())
        }
    }

    struct MultiRowSource {
        rows: Vec<Vec<OwnedRecordField>>,
    }

    impl DataSource for MultiRowSource {
        fn source_id(&self) -> &'static str {
            "postgres"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("postgres://db/app#public.accounts"),
                source_id: String::from("postgres"),
                file_name: None,
                extension: None,
                mime_hint: Some(String::from("postgres")),
                total_bytes: 0,
                source_fingerprint: None,
                opaque_key: String::from("accounts"),
            }));
            Ok(())
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RecordStream(Box::new(MultiRowReader {
                batches: vec![self.rows.clone()].into_iter(),
            })))
        }
    }

    struct RowProgressWriter {
        inner: Box<dyn WorkerResultWriter>,
        telemetry: Arc<TelemetryTracker>,
        observed_rows_on_summary: Arc<Mutex<Option<u64>>>,
    }

    impl WorkerResultWriter for RowProgressWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            if !batch.object_summaries.is_empty() {
                let snap = self.telemetry.snapshot();
                if let Some(active) = snap.active_objects.first()
                    && let Some(sp) = &active.structural_progress
                    && sp.unit_label == StructuralUnit::Rows.as_label().unwrap_or("")
                {
                    *self.observed_rows_on_summary.lock().unwrap() = Some(sp.current);
                }
            }
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    struct SpySink {
        inner: Arc<MemoryBackedResultSink>,
        telemetry: Arc<TelemetryTracker>,
        observed_rows_on_summary: Arc<Mutex<Option<u64>>>,
    }

    impl ResultSink for SpySink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            Ok(Box::new(RowProgressWriter {
                inner: self.inner.open_worker_writer(worker_id)?,
                telemetry: Arc::clone(&self.telemetry),
                observed_rows_on_summary: Arc::clone(&self.observed_rows_on_summary),
            }))
        }

        fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
            self.inner.discard_staged_object(object_id)
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }
    }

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
    let mut token_peers = BTreeMap::new();
    token_peers.insert(String::from("pii.email"), 3.0);
    let token_scoring = ScoringConfig {
        prior: -3.0,
        report_threshold: 0.5,
        pattern_llr: 2.0, // sigmoid(-1.0) < 0.5 alone; sigmoid(+2.0) >= 0.5 with pii.email peer
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 0,
        right_ctx: 0,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: token_peers,
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    };
    let boundary = BoundaryRule::symmetric(BoundarySpec::WordAscii);
    let normalizer = Normalizer::Raw;
    let validators: Vec<ValidatorSpec> = Vec::new();
    let recognizer = RecognizerSpec::Regex;
    let mask_val = ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap();

    let det_email = cbor!({
        "key" => "pii.email",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "jurisdiction" => "global",
        "pattern" => r"[a-zA-Z0-9._%+-]{1,20}@[a-zA-Z0-9.-]{1,20}\.[a-zA-Z]{1,6}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&validators).unwrap(),
        "recognizer" => ciborium::Value::serialized(&recognizer).unwrap(),
        "scoring" => ciborium::Value::serialized(&email_scoring).unwrap(),
        "mask_default" => mask_val
    })
    .unwrap();
    let det_token = cbor!({
        "key" => "secret.token",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "secret",
        "jurisdiction" => "global",
        "pattern" => r"TOK-[0-9]{4}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&validators).unwrap(),
        "recognizer" => ciborium::Value::serialized(&recognizer).unwrap(),
        "scoring" => ciborium::Value::serialized(&token_scoring).unwrap(),
        "mask_default" => mask_val
    })
    .unwrap();

    let pack_bytes = build_signed_pack_bytes(&[det_email, det_token]);
    let pack = load_pack(&pack_bytes);
    let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());

    let row0_text = "email: a@b.c";
    let expected_start = row0_text.find("a@b.c").unwrap() as u64;
    let expected_end = expected_start + "a@b.c".len() as u64;

    let source = MultiRowSource {
        rows: vec![
            vec![OwnedRecordField::new(
                "email",
                row0_text,
                vec![LocatorSegment::DbRecord {
                    schema: Some(String::from("public")),
                    table: String::from("accounts"),
                    row_locator: String::from("rowid=1"),
                    column: String::from("email"),
                    byte_range: None,
                }],
            )],
            vec![OwnedRecordField::new(
                "notes",
                "prefix TOK-1234 suffix",
                vec![LocatorSegment::DbRecord {
                    schema: Some(String::from("public")),
                    table: String::from("accounts"),
                    row_locator: String::from("rowid=2"),
                    column: String::from("notes"),
                    byte_range: None,
                }],
            )],
        ],
    };

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let observed_rows = Arc::new(Mutex::new(None));
    let spy_sink = Arc::new(SpySink {
        inner: Arc::clone(&mem_sink),
        telemetry: Arc::clone(&telemetry),
        observed_rows_on_summary: Arc::clone(&observed_rows),
    });

    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        include_raw_values: IncludeRawValues::Enabled,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        plan,
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        spy_sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let summary = mem_sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(
        *observed_rows.lock().unwrap(),
        Some(2),
        "row_count must increment once per row in next_row_batch"
    );

    let objects = mem_sink.indexed_objects();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].format.as_deref(), Some("postgres"));

    let findings = mem_sink.indexed_findings();
    assert_eq!(
        findings.len(),
        1,
        "email in row0 must NOT boost peer_detector_weights for TOK-1234 in row1; got {findings:?}"
    );
    assert_eq!(findings[0].raw_value.as_deref(), Some("a@b.c"));
    assert_eq!(
        findings[0].locator.segments,
        vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("accounts"),
            row_locator: String::from("rowid=1"),
            column: String::from("email"),
            byte_range: Some((expected_start, expected_end)),
        }]
    );
}

#[test]
fn should_skip_incremental_supports_etag_and_sha256_when_mtime_is_none_or_zero() {
    use ads_sink::{BaselineObjectEntry, IncrementalBaseline};
    use ads_types::SourceFingerprint;

    struct FingerprintSource {
        objects: Vec<(DiscoveredObject, Vec<u8>)>,
    }

    impl DataSource for FingerprintSource {
        fn source_id(&self) -> &'static str {
            "s3"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            for (obj, _) in &self.objects {
                if !emit(DiscoveryEvent::Object(obj.clone())) {
                    break;
                }
            }
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            let bytes = self
                .objects
                .iter()
                .find(|(o, _)| o.uri == object.uri)
                .map(|(_, b)| b.clone())
                .unwrap();
            Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
        }
    }

    let make_obj = |uri: &str, fp: SourceFingerprint| {
        let data = b"hit@example.com!".to_vec();
        (
            DiscoveredObject {
                uri: String::from(uri),
                source_id: String::from("s3"),
                file_name: None,
                extension: Some(String::from("txt")),
                mime_hint: None,
                total_bytes: data.len() as u64,
                source_fingerprint: Some(fp),
                opaque_key: String::from(uri),
            },
            data,
        )
    };

    let fp_none_etag = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: None,
        etag_or_inode: Some(String::from("etag-42")),
        content_sha256: None,
    };
    let fp_zero_sha = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(0),
        etag_or_inode: None,
        content_sha256: Some([0xAB; 32]),
    };
    let fp_empty_etag = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: None,
        etag_or_inode: Some(String::new()),
        content_sha256: None,
    };
    let fp_changed_etag_cur = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: None,
        etag_or_inode: Some(String::from("etag-new")),
        content_sha256: None,
    };
    let fp_changed_etag_base = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: None,
        etag_or_inode: Some(String::from("etag-old")),
        content_sha256: None,
    };

    let source = FingerprintSource {
        objects: vec![
            make_obj("s3://b/none_etag.txt", fp_none_etag.clone()),
            make_obj("s3://b/zero_sha.txt", fp_zero_sha.clone()),
            make_obj("s3://b/empty_etag.txt", fp_empty_etag.clone()),
            make_obj("s3://b/changed_etag.txt", fp_changed_etag_cur),
        ],
    };

    let mut entries = BTreeMap::new();
    for (uri, fp) in [
        ("s3://b/none_etag.txt", fp_none_etag),
        ("s3://b/zero_sha.txt", fp_zero_sha),
        ("s3://b/empty_etag.txt", fp_empty_etag),
        ("s3://b/changed_etag.txt", fp_changed_etag_base),
    ] {
        entries.insert(
            String::from(uri),
            BaselineObjectEntry {
                source_fingerprint: fp,
                object_flags: ObjectFlags::EMPTY,
                status: ObjectStatus::Clean,
            },
        );
    }

    let plan_fp = [0x55; 32];
    let baseline = IncrementalBaseline {
        plan_fingerprint: plan_fp,
        baseline_started_at_ns: 1_750_000_000_000_000_000,
        entries,
    };

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    ScanPipeline::new(PipelineConfig {
        plan_fingerprint: plan_fp,
        incremental_baseline: Some(baseline),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink.clone(),
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let summary = sink.finalize().unwrap();
    assert_eq!(
        summary.stats.skipped_pre_scan.count, 2,
        "none_etag and zero_sha must skip; empty_etag and changed_etag must rescan"
    );
    assert_eq!(summary.affected_objects, 2);
}

#[test]
fn should_skip_incremental_rejects_local_fs_inode_without_mtime_unless_sha256_matches() {
    use ads_sink::{BaselineObjectEntry, IncrementalBaseline};
    use ads_types::SourceFingerprint;

    struct FsFingerprintSource {
        objects: Vec<(DiscoveredObject, Vec<u8>)>,
    }

    impl DataSource for FsFingerprintSource {
        fn source_id(&self) -> &'static str {
            "fs"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            for (obj, _) in &self.objects {
                if !emit(DiscoveryEvent::Object(obj.clone())) {
                    break;
                }
            }
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            let bytes = self
                .objects
                .iter()
                .find(|(o, _)| o.uri == object.uri)
                .map(|(_, b)| b.clone())
                .unwrap();
            Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
        }
    }

    let make_fs_obj = |uri: &str, fp: SourceFingerprint| {
        let data = b"hit@example.com!".to_vec();
        (
            DiscoveredObject {
                uri: String::from(uri),
                source_id: String::from("fs"),
                file_name: None,
                extension: Some(String::from("txt")),
                mime_hint: None,
                total_bytes: data.len() as u64,
                source_fingerprint: Some(fp),
                opaque_key: String::from(uri),
            },
            data,
        )
    };

    let fp_zero_ino = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(0),
        etag_or_inode: Some(String::from("2050:12345")),
        content_sha256: None,
    };
    let fp_none_ino = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: None,
        etag_or_inode: Some(String::from("2050:12346")),
        content_sha256: None,
    };
    let fp_zero_ino_sha = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(0),
        etag_or_inode: Some(String::from("2050:12347")),
        content_sha256: Some([0xCD; 32]),
    };

    let source = FsFingerprintSource {
        objects: vec![
            make_fs_obj("file:///tmp/zero_ino.txt", fp_zero_ino.clone()),
            make_fs_obj("file:///tmp/none_ino.txt", fp_none_ino.clone()),
            make_fs_obj("file:///tmp/zero_ino_sha.txt", fp_zero_ino_sha.clone()),
        ],
    };

    let mut entries = BTreeMap::new();
    for (uri, fp) in [
        ("file:///tmp/zero_ino.txt", fp_zero_ino),
        ("file:///tmp/none_ino.txt", fp_none_ino),
        ("file:///tmp/zero_ino_sha.txt", fp_zero_ino_sha),
    ] {
        entries.insert(
            String::from(uri),
            BaselineObjectEntry {
                source_fingerprint: fp,
                object_flags: ObjectFlags::EMPTY,
                status: ObjectStatus::Clean,
            },
        );
    }

    let plan_fp = [0x66; 32];
    let baseline = IncrementalBaseline {
        plan_fingerprint: plan_fp,
        baseline_started_at_ns: 1_750_000_000_000_000_000,
        entries,
    };

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    ScanPipeline::new(PipelineConfig {
        plan_fingerprint: plan_fp,
        incremental_baseline: Some(baseline),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink.clone(),
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let summary = sink.finalize().unwrap();
    assert_eq!(
        summary.stats.skipped_pre_scan.count, 1,
        "only file:// with matching content_sha256 may skip when mtime_ns is None or 0"
    );
    assert_eq!(summary.affected_objects, 2);
}

#[test]
fn object_telemetry_jsonl_records_schema_without_error_message_or_pii() {
    struct MixedTelemetrySource {
        root_dir: std::path::PathBuf,
        ok_bytes: Vec<u8>,
        clean_bytes: Vec<u8>,
        skip_bytes: Vec<u8>,
    }

    impl DataSource for MixedTelemetrySource {
        fn source_id(&self) -> &'static str {
            "test-telemetry"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: format!("file://{}/ok.txt", self.root_dir.display()),
                source_id: String::from("test-telemetry"),
                file_name: Some(String::from("ok.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.ok_bytes.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("ok.txt"),
            }));
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: format!("file://{}/clean.txt", self.root_dir.display()),
                source_id: String::from("test-telemetry"),
                file_name: Some(String::from("clean.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.clean_bytes.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("clean.txt"),
            }));
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: format!("file://{}/font.mockpdf", self.root_dir.display()),
                source_id: String::from("test-telemetry"),
                file_name: Some(String::from("font.mockpdf")),
                extension: Some(String::from("mockpdf")),
                mime_hint: None,
                total_bytes: self.skip_bytes.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("font.mockpdf"),
            }));
            let _ = emit(DiscoveryEvent::Error {
                uri: format!("file://{}/secret_err.txt", self.root_dir.display()),
                source_id: String::from("test-telemetry"),
                bytes: 12,
                error_kind: ErrorKind::PermissionDenied,
                message: String::from("SECRET_ERROR_MSG_DO_NOT_LEAK"),
            });
            Ok(())
        }

        fn open(&self, obj: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            let bytes = if obj.uri.ends_with("ok.txt") {
                self.ok_bytes.clone()
            } else if obj.uri.ends_with("clean.txt") {
                self.clean_bytes.clone()
            } else {
                self.skip_bytes.clone()
            };
            Ok(OpenedObject::RandomAccess(Arc::new(bytes)))
        }
    }

    struct SecretFontEscalateExtractor;

    impl FormatExtractor for SecretFontEscalateExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("test.mockpdf", "pdf", ExtractorTier::BuiltinFast)
                .with_extensions(["mockpdf"])
                .with_priority(0)
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("mockpdf") {
                ProbeMatch::ExtensionOnly
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            _input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            _emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            Ok(ExtractOutcome::Escalate(EscalateReason::UnmappableFont(
                String::from("/SecretFontName"),
            )))
        }
    }

    let tmp = TempDir::new().unwrap();
    let telem_path = tmp.path().join("telemetry").join("objects.jsonl");
    let source = MixedTelemetrySource {
        root_dir: tmp.path().to_path_buf(),
        ok_bytes: b"contact alice@example.com for details".to_vec(),
        clean_bytes: b"nothing sensitive here".to_vec(),
        skip_bytes: b"%MOCKPDF".to_vec(),
    };

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(SecretFontEscalateExtractor));

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    ScanPipeline::new(PipelineConfig {
        object_telemetry_path: Some(telem_path.clone()),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(registry),
        governor,
        sink.clone(),
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let summary = sink.finalize().unwrap();
    assert_eq!(summary.skipped_objects, 1);
    assert_eq!(
        summary
            .skipped_by_reason
            .get("escalation_unavailable:pdf:unmappable_font"),
        Some(&1)
    );

    let body = fs::read_to_string(&telem_path).expect("telemetry file exists");
    assert!(
        !body.contains("SecretFontName"),
        "raw font detail leaked into telemetry: {body}"
    );
    assert!(
        !body.contains("SECRET_ERROR_MSG_DO_NOT_LEAK"),
        "error_message leaked into telemetry: {body}"
    );
    assert!(
        !body.contains("error_message"),
        "error_message key present in telemetry: {body}"
    );
    assert!(
        !body.contains("alice@example.com"),
        "raw PII leaked into telemetry: {body}"
    );

    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 4, "expected 4 object lines, got: {body}");
    for line in &lines {
        assert!(line.starts_with('{') && line.ends_with('}'));
        for key in [
            "\"object_id\":",
            "\"source_uri\":",
            "\"format\":",
            "\"status\":",
            "\"skip_reason\":",
            "\"error_kind\":",
            "\"total_bytes\":",
            "\"occurrence_count\":",
        ] {
            assert!(line.contains(key), "missing key {key} in line: {line}");
        }
    }
    assert!(
        lines.iter().any(|l| {
            l.contains("\"status\":\"Skipped\"")
                && l.contains("\"skip_reason\":\"escalation_unavailable:pdf:unmappable_font\"")
        }),
        "missing skipped line with allowlisted reason_code: {body}"
    );
    assert!(
        lines.iter().any(|l| {
            l.contains("\"status\":\"Errored\"")
                && l.contains("\"error_kind\":\"PermissionDenied\"")
        }),
        "missing errored line: {body}"
    );
    assert!(
        lines.iter().any(|l| {
            l.contains("\"status\":\"Affected\"") && l.contains("\"occurrence_count\":1")
        }),
        "missing affected line: {body}"
    );
    assert!(
        lines.iter().any(|l| l.contains("\"status\":\"Clean\"")),
        "missing clean line: {body}"
    );
}

#[test]
fn object_telemetry_sanitizes_embedded_uri_credentials_and_preserves_file_uri() {
    struct CredentialUriSource;

    impl DataSource for CredentialUriSource {
        fn source_id(&self) -> &'static str {
            "cred-src"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from(
                    "postgres://svc_user:TopSecretPass99@db.internal:5432/prod?sslmode=require",
                ),
                source_id: String::from("cred-src"),
                file_name: None,
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: 5,
                source_fingerprint: None,
                opaque_key: String::from("pg"),
            }));
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///tmp/safe_report.txt?keep=1"),
                source_id: String::from("cred-src"),
                file_name: Some(String::from("safe_report.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: 5,
                source_fingerprint: None,
                opaque_key: String::from("file"),
            }));
            Ok(())
        }

        fn open(&self, _obj: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(Arc::new(b"clean".to_vec())))
        }
    }

    let tmp = TempDir::new().unwrap();
    let telem_path = tmp.path().join("cred_telem.jsonl");
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    ScanPipeline::new(PipelineConfig {
        object_telemetry_path: Some(telem_path.clone()),
        ..PipelineConfig::default()
    })
    .run(
        &CredentialUriSource,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let body = fs::read_to_string(&telem_path).expect("telemetry file");
    assert!(
        !body.contains("TopSecretPass99"),
        "password leaked into object telemetry: {body}"
    );
    assert!(
        !body.contains("svc_user"),
        "username leaked into object telemetry: {body}"
    );
    assert!(
        body.contains("\"source_uri\":\"postgres://db.internal:5432/prod?sslmode=require\""),
        "expected sanitized postgres URI, got: {body}"
    );
    assert!(
        body.contains("\"source_uri\":\"file:///tmp/safe_report.txt?keep=1\""),
        "expected preserved file:// URI, got: {body}"
    );
}

#[test]
#[allow(clippy::items_after_statements, clippy::too_many_lines)]
fn record_batch_row_isolation_card_in_row0_does_not_boost_cvv_in_row1() {
    use ads_pack::{
        ADSPACK_MAGIC, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig,
        TrustStore, compute_pack_key_id,
    };
    use ads_pattern::{BoundaryRule, BoundarySpec};
    use ads_types::Normalizer;
    use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::collections::{BTreeMap, BTreeSet};

    // Build a 2-detector plan:
    // - `det.card`: matches 4-digit-4-digit card-like token (always reports)
    // - `det.cvv`: matches 3-digit number, prior=-3.0, pattern_llr=2.0, report_threshold=0.5,
    //   peer_detector_weights["det.card"] = +3.0 (ONLY reports when `det.card` is in the SAME RecordBatch!).
    let sk = SigningKey::from_bytes(&[73u8; 32]);
    let card_scoring = ScoringConfig {
        prior: -1.0,
        report_threshold: 0.5,
        pattern_llr: 4.0,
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
    let mut peer_weights = BTreeMap::new();
    peer_weights.insert(String::from("det.card"), 3.0);
    let cvv_scoring = ScoringConfig {
        prior: -3.0,
        report_threshold: 0.5,
        pattern_llr: 2.0,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 0,
        right_ctx: 0,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: peer_weights,
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    };
    let dets = [
        cbor!({
            "key" => "det.card",
            "version" => "1.0.0",
            "severity" => "high",
            "category" => "financial",
            "jurisdiction" => "global",
            "pattern" => "4276[0-9]{12}",
            "capabilities_required" => [],
            "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap(),
            "normalizer" => ciborium::Value::serialized(&Normalizer::DigitsOnly).unwrap(),
            "normalizer_version" => 1u64,
            "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
            "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            "scoring" => ciborium::Value::serialized(&card_scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&ads_mask::MaskConfig::redact('*')).unwrap()
        }).unwrap(),
        cbor!({
            "key" => "det.cvv",
            "version" => "1.0.0",
            "severity" => "high",
            "category" => "financial",
            "jurisdiction" => "global",
            "pattern" => "[0-9]{3}",
            "capabilities_required" => [],
            "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap(),
            "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
            "normalizer_version" => 1u64,
            "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
            "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            "scoring" => ciborium::Value::serialized(&cvv_scoring).unwrap(),
            "mask_default" => ciborium::Value::serialized(&ads_mask::MaskConfig::redact('*')).unwrap()
        }).unwrap(),
    ];
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.row_isolation",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => dets,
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
    let plan = Arc::new(
        DetectionPlan::from_sources(vec![(PackSourceKind::Builtin, pack)], &BTreeSet::new())
            .unwrap(),
    );

    struct TwoRowTableExtractor;
    impl FormatExtractor for TwoRowTableExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.table", "sqlite", ExtractorTier::PluginNative)
                .with_structured_records(true)
                .with_extensions(["sqlite"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"SQLite format 3\0") {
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
            // Row 0: card only (RecordBatch #0)
            emitter.emit(ExtractEvent::RecordBatch {
                fields: vec![OwnedRecordField::new(
                    "pan",
                    "4276380012345679",
                    vec![LocatorSegment::DbRecord {
                        schema: Some(String::from("main")),
                        table: String::from("payments"),
                        row_locator: String::from("rowid=1"),
                        column: String::from("pan"),
                        byte_range: None,
                    }],
                )],
            })?;
            // Row 1: standalone 3-digit number (RecordBatch #1) - MUST NOT be boosted by Row 0's card!
            emitter.emit(ExtractEvent::RecordBatch {
                fields: vec![OwnedRecordField::new(
                    "code",
                    "739",
                    vec![LocatorSegment::DbRecord {
                        schema: Some(String::from("main")),
                        table: String::from("payments"),
                        row_locator: String::from("rowid=2"),
                        column: String::from("code"),
                        byte_range: None,
                    }],
                )],
            })?;
            // Row 2: card + 3-digit cvv in the SAME row (RecordBatch #2) - cvv MUST be boosted here!
            emitter.emit(ExtractEvent::RecordBatch {
                fields: vec![
                    OwnedRecordField::new(
                        "pan",
                        "4276380012345679",
                        vec![LocatorSegment::DbRecord {
                            schema: Some(String::from("main")),
                            table: String::from("payments"),
                            row_locator: String::from("rowid=3"),
                            column: String::from("pan"),
                            byte_range: None,
                        }],
                    ),
                    OwnedRecordField::new(
                        "cvv",
                        "842",
                        vec![LocatorSegment::DbRecord {
                            schema: Some(String::from("main")),
                            table: String::from("payments"),
                            row_locator: String::from("rowid=3"),
                            column: String::from("cvv"),
                            byte_range: None,
                        }],
                    ),
                ],
            })?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: Some(String::from("sqlite")),
            })
        }
    }

    struct SingleDbSource;
    impl DataSource for SingleDbSource {
        fn source_id(&self) -> &'static str {
            "mem-db"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///payments.sqlite"),
                source_id: String::from("mem-db"),
                file_name: Some(String::from("payments.sqlite")),
                extension: Some(String::from("sqlite")),
                mime_hint: None,
                total_bytes: 32,
                source_fingerprint: None,
                opaque_key: String::from("db"),
            }));
            Ok(())
        }
        fn open(&self, _obj: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(Arc::new(
                b"SQLite format 3\0xxxxxxxxxxxxxxxx".to_vec(),
            )))
        }
    }

    let mut reg = ExtractorRegistry::new();
    reg.register(Arc::new(TwoRowTableExtractor));

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        1,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    ScanPipeline::new(PipelineConfig::default())
        .run(
            &SingleDbSource,
            plan,
            Arc::new(reg),
            governor,
            Arc::clone(&sink) as Arc<dyn ResultSink>,
            telemetry,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

    sink.drain_all();
    let findings = sink.indexed_findings();
    let row2_cvv = findings.iter().any(|f| {
        f.detector_key == "det.cvv"
            && f.locator.segments.iter().any(|s| {
                matches!(
                    s,
                    LocatorSegment::DbRecord { row_locator, .. } if row_locator == "rowid=2"
                )
            })
    });
    let row3_cvv = findings.iter().any(|f| {
        f.detector_key == "det.cvv"
            && f.locator.segments.iter().any(|s| {
                matches!(
                    s,
                    LocatorSegment::DbRecord { row_locator, .. } if row_locator == "rowid=3"
                )
            })
    });
    assert!(
        !row2_cvv,
        "Row 0 card MUST NOT boost 3-digit cvv in Row 1 (separate RecordBatch)"
    );
    assert!(
        row3_cvv,
        "Row 2 card MUST boost 3-digit cvv within the same Row 2 RecordBatch"
    );
}

#[test]
fn emit_progress_resets_coarse_clock_under_100ms_stall_timeout() {
    struct SlowProgressingPluginExtractor;
    impl FormatExtractor for SlowProgressingPluginExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.slow.progress", "slow", ExtractorTier::PluginNative)
                .with_extensions(["slow"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("slow") {
                ProbeMatch::ExtensionOnly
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
            // Run for ~240ms (> 100ms object_stall_timeout), emitting progress heartbeats every 30ms.
            for _ in 0..8 {
                ctx.check_cancelled()?;
                std::thread::sleep(std::time::Duration::from_millis(30));
                emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: 0,
                    structural: None,
                })?;
            }
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    struct SlowSource;
    impl DataSource for SlowSource {
        fn source_id(&self) -> &'static str {
            "mem-slow"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///slow.slow"),
                source_id: String::from("mem-slow"),
                file_name: Some(String::from("slow.slow")),
                extension: Some(String::from("slow")),
                mime_hint: None,
                total_bytes: 16,
                source_fingerprint: None,
                opaque_key: String::from("slow"),
            }));
            Ok(())
        }
        fn open(&self, _obj: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(Arc::new(
                b"0123456789abcdef".to_vec(),
            )))
        }
    }

    let mut reg = ExtractorRegistry::new();
    reg.register(Arc::new(SlowProgressingPluginExtractor));

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        1,
    ));
    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let report = ScanPipeline::new(PipelineConfig {
        object_stall_timeout: Some(std::time::Duration::from_millis(100)),
        ..PipelineConfig::default()
    })
    .run(
        &SlowSource,
        email_plan(),
        Arc::new(reg),
        governor,
        Arc::clone(&sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    sink.drain_all();
    assert_eq!(report.objects_processed, 1);
    let indexed = sink.indexed_objects();
    assert!(
        indexed.is_empty(),
        "slow progressing extractor with emit_progress must finish Clean (no StallTimeout error): {indexed:?}"
    );
}

#[test]
fn pause_mid_extraction_rolls_back_without_errored_or_supervisor_fault() {
    struct PausablePluginExtractor {
        entered: Arc<AtomicBool>,
        pause_flag: Arc<AtomicBool>,
    }
    impl FormatExtractor for PausablePluginExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.pausable", "pausable", ExtractorTier::PluginNative)
                .with_extensions(["pausable"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("pausable") {
                ProbeMatch::ExtensionOnly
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
            emitter.emit(ExtractEvent::TextChunk {
                text: std::borrow::Cow::Borrowed("alice@example.com"),
                locator_segments: vec![],
                base_offset: Some(0),
                encoding: Some(String::from("utf-8")),
                offset_map: None,
            })?;
            self.entered.store(true, Ordering::SeqCst);
            self.pause_flag.store(true, Ordering::SeqCst);
            ctx.check_cancelled()?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    struct PausableSource;
    impl DataSource for PausableSource {
        fn source_id(&self) -> &'static str {
            "mem-pausable"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("file:///doc.pausable"),
                source_id: String::from("mem-pausable"),
                file_name: Some(String::from("doc.pausable")),
                extension: Some(String::from("pausable")),
                mime_hint: None,
                total_bytes: 16,
                source_fingerprint: None,
                opaque_key: String::from("p"),
            }));
            Ok(())
        }
        fn open(&self, _obj: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(Arc::new(
                b"0123456789abcdef".to_vec(),
            )))
        }
    }

    struct ErrorCountingObserver {
        non_cancel_errors: AtomicUsize,
    }
    impl AttemptObserver for ErrorCountingObserver {
        fn on_error(&self, _caps: &ExtractorCapabilities, err: &ExtractError) {
            if !matches!(err, ExtractError::Cancelled) {
                self.non_cancel_errors.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let entered = Arc::new(AtomicBool::new(false));
    let pause_flag = Arc::new(AtomicBool::new(false));
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        1,
    ));
    let observer = Arc::new(ErrorCountingObserver {
        non_cancel_errors: AtomicUsize::new(0),
    });

    let mut reg = ExtractorRegistry::new();
    reg.register(Arc::new(PausablePluginExtractor {
        entered: Arc::clone(&entered),
        pause_flag: Arc::clone(&pause_flag),
    }));

    let telemetry = Arc::new(ads_sink::TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let res = ScanPipeline::new(PipelineConfig {
        attempt_observer: Some(Arc::clone(&observer) as Arc<dyn AttemptObserver + Send + Sync>),
        pause_signal: Some(Arc::clone(&pause_flag)),
        ..PipelineConfig::default()
    })
    .run(
        &PausableSource,
        email_plan(),
        Arc::new(reg),
        governor,
        Arc::clone(&sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    );

    assert!(entered.load(Ordering::SeqCst));
    assert!(
        matches!(
            res,
            Ok(ref out) if matches!(out.lifecycle_state, ads_sink::ScanLifecycleState::Paused { .. })
        ),
        "expected clean paused outcome, got {res:?}"
    );
    sink.drain_all();
    let summaries = sink.indexed_objects();
    assert!(
        summaries.iter().all(|s| s.status != ObjectStatus::Errored),
        "paused object must NOT be marked Errored: {summaries:?}"
    );
    assert!(
        sink.indexed_findings().is_empty(),
        "paused uncommitted object must roll back findings"
    );
    assert_eq!(
        observer.non_cancel_errors.load(Ordering::SeqCst),
        0,
        "Pause must NOT penalize PluginSupervisor"
    );
}

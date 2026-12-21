use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use ads_detect::DetectionPlan;
use ads_extract::ExtractorRegistry;
use ads_flow::{ContextStorePolicy, FsDataSource, FsDiscoveryConfig, PipelineConfig, ScanPipeline};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    FindingBatch, GiantFileCheckpoint, MemoryBackedResultSink, ResultSink, ScanLifecycleState,
    ScanProgressSnapshot, ScanSummary, SinkError, SourceCheckpoint, TelemetryTracker,
    WorkerResultWriter,
};
use ads_store::{ScanStore, ScanStoreConfig};
use ads_types::{Normalizer, PluginFaultSummary, ReadPlan, compute_key_id};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

#[allow(clippy::too_many_lines)]
fn build_stress_plan() -> Arc<DetectionPlan> {
    static PLAN: OnceLock<Arc<DetectionPlan>> = OnceLock::new();
    Arc::clone(PLAN.get_or_init(|| {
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
            let det = cbor!({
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
            .unwrap();
            detectors.push(det);
        }

        let payload = cbor!({
            "pack_id" => "ads.stress.flow",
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
        let pack =
            Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }))
}

fn build_binary_thrash_input(len: usize) -> String {
    let mut out = String::with_capacity(len + 64);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for idx in 0..len {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.push(if (rng >> 63) == 1 { 'a' } else { 'b' });
        if idx > 0 && idx % 30_000 == 0 {
            out.push('Z');
        }
    }
    out.push('Z');
    out
}

fn make_governor(profile: MemoryProfile) -> Arc<MemoryGovernor> {
    let caps = PoolCapacities {
        compute_scratch: 16 * 1024 * 1024,
        chunk_slab_arena: 16 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        findings_stream: 16 * 1024 * 1024,
    };
    let total =
        caps.compute_scratch + caps.chunk_slab_arena + caps.container_state + caps.findings_stream;
    let plan = MemoryPlan {
        profile,
        host_ram_bytes: total.max(64 * 1024 * 1024),
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: total.max(64 * 1024 * 1024),
        total_budget_bytes: total,
        pools: caps,
        container_admission_slots: 2,
        io_threads: 1,
        cpu_threads: 2,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn make_store(
    root: &std::path::Path,
    gov: &Arc<MemoryGovernor>,
    telemetry: &Arc<TelemetryTracker>,
) -> Arc<ScanStore> {
    let cfg = ScanStoreConfig {
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&[0x33; 32]),
        plan_fingerprint: [0x44; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("balanced"),
        ..ScanStoreConfig::default()
    };
    Arc::new(
        ScanStore::create_with_telemetry(root, cfg, Arc::clone(gov), Arc::clone(telemetry))
            .expect("create store"),
    )
}

#[test]
fn multithreaded_propagates_hybrid_gave_up_to_store_and_memory_sink() {
    let plan = build_stress_plan();
    let input_dir = TempDir::new().unwrap();
    let thrash = build_binary_thrash_input(120_000);
    fs::write(input_dir.path().join("thrash_a.txt"), &thrash).unwrap();
    fs::write(input_dir.path().join("thrash_b.txt"), &thrash).unwrap();

    // 1. ScanStore
    let store_dir = TempDir::new().unwrap();
    let gov = make_governor(MemoryProfile::Balanced);
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = make_store(store_dir.path(), &gov, &telemetry);
    let scan_dir = store.scan_dir().to_path_buf();

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![input_dir.path().to_path_buf()]))
        .expect("fs source");
    let extractors = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let cfg = PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        ..PipelineConfig::default()
    };
    let pipeline = ScanPipeline::new(cfg);
    let report = pipeline
        .run(
            &source,
            Arc::clone(&plan),
            Arc::clone(&extractors),
            Arc::clone(&gov),
            Arc::clone(&store) as Arc<dyn ResultSink>,
            Arc::clone(&telemetry),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("multithreaded run");

    assert!(
        report.hybrid_gave_up_count > 0,
        "expected stress plan + 120 KiB binary thrash to trigger HybridDfa GaveUp"
    );
    let summary = store.finalize().expect("finalize store");
    assert_eq!(summary.hybrid_gave_up_count, report.hybrid_gave_up_count);
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly");
    assert_eq!(
        ro.scan_summary().hybrid_gave_up_count,
        report.hybrid_gave_up_count
    );

    // 2. MemoryBackedResultSink
    let gov_mem = make_governor(MemoryProfile::Balanced);
    let telemetry_mem = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov_mem),
        Arc::clone(&telemetry_mem),
    ));
    let pipeline_mem = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        ..PipelineConfig::default()
    });
    let report_mem = pipeline_mem
        .run(
            &source,
            Arc::clone(&plan),
            extractors,
            Arc::clone(&gov_mem),
            Arc::clone(&mem_sink) as Arc<dyn ResultSink>,
            Arc::clone(&telemetry_mem),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("multithreaded mem sink run");
    assert!(report_mem.hybrid_gave_up_count > 0);
    let mem_summary = mem_sink.finalize().expect("finalize mem sink");
    assert_eq!(
        mem_summary.hybrid_gave_up_count,
        report_mem.hybrid_gave_up_count
    );
}

#[test]
fn synchronous_embedded_udf_propagates_hybrid_gave_up() {
    let plan = build_stress_plan();
    let input_dir = TempDir::new().unwrap();
    fs::write(
        input_dir.path().join("thrash_sync.txt"),
        build_binary_thrash_input(120_000),
    )
    .unwrap();

    let store_dir = TempDir::new().unwrap();
    let udf_profile = MemoryProfile::EmbeddedUdf {
        explicit_budget_bytes: Some(64 * 1024 * 1024),
    };
    let gov = make_governor(udf_profile);
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = make_store(store_dir.path(), &gov, &telemetry);

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![input_dir.path().to_path_buf()]))
        .expect("fs source");
    let cfg = PipelineConfig {
        memory_profile: udf_profile,
        io_threads: 0,
        cpu_threads: 0,
        ..PipelineConfig::default()
    };
    let pipeline = ScanPipeline::new(cfg);
    let report = pipeline
        .run(
            &source,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            Arc::clone(&gov),
            Arc::clone(&store) as Arc<dyn ResultSink>,
            Arc::clone(&telemetry),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("synchronous run");

    assert_eq!(report.worker_threads_spawned, 0);
    assert!(
        report.hybrid_gave_up_count > 0,
        "expected synchronous run to record HybridDfa GaveUp"
    );
    let summary = store.finalize().expect("finalize store");
    assert_eq!(summary.hybrid_gave_up_count, report.hybrid_gave_up_count);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SinkEvent {
    HybridGaveUp(u64),
    GiantCheckpoint,
    StateTransition(ScanLifecycleState),
}

struct RecordingPauseSink {
    inner: Arc<ScanStore>,
    pause_signal: Arc<AtomicBool>,
    events: Mutex<Vec<SinkEvent>>,
}

struct PauseTriggerWriter {
    inner: Box<dyn WorkerResultWriter>,
    pause_signal: Arc<AtomicBool>,
}

impl WorkerResultWriter for PauseTriggerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        let non_empty = !batch.findings.is_empty();
        let res = self.inner.try_emit_batch(batch);
        if res.is_ok() && non_empty {
            self.pause_signal.store(true, Ordering::Release);
        }
        res
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        let non_empty = !batch.findings.is_empty();
        let res = self.inner.emit_batch(batch);
        if res.is_ok() && non_empty {
            self.pause_signal.store(true, Ordering::Release);
        }
        res
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.inner.flush()
    }
}

impl ResultSink for RecordingPauseSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        Ok(Box::new(PauseTriggerWriter {
            inner: self.inner.open_worker_writer(worker_id)?,
            pause_signal: Arc::clone(&self.pause_signal),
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

    fn record_giant_file_checkpoint(
        &self,
        checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        self.events.lock().unwrap().push(SinkEvent::GiantCheckpoint);
        self.inner.record_giant_file_checkpoint(checkpoint)
    }

    fn record_source_checkpoint(&self, checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        self.inner.record_source_checkpoint(checkpoint)
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.inner.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.events
            .lock()
            .unwrap()
            .push(SinkEvent::StateTransition(state));
        self.inner.record_state_transition(state)
    }

    fn report_hybrid_gave_up(&self, delta: u64) -> Result<(), SinkError> {
        self.events
            .lock()
            .unwrap()
            .push(SinkEvent::HybridGaveUp(delta));
        self.inner.report_hybrid_gave_up(delta)
    }
}

#[test]
fn pause_with_sanitized_context_reports_hybrid_gave_up_strictly_before_paused_transition() {
    let plan = build_stress_plan();
    let input_dir = TempDir::new().unwrap();
    // Create a large (> 256 KiB stripe_size_bytes) file that exercises striped scanning + drain_scratch on Pause
    let chunk = build_binary_thrash_input(120_000);
    let mut giant = String::with_capacity(chunk.len() * 6);
    for _ in 0..6 {
        giant.push_str(&chunk);
    }
    fs::write(input_dir.path().join("giant_thrash.txt"), &giant).unwrap();

    let store_dir = TempDir::new().unwrap();
    let gov = make_governor(MemoryProfile::Balanced);
    let telemetry = Arc::new(TelemetryTracker::new());
    let store = make_store(store_dir.path(), &gov, &telemetry);
    let scan_dir = store.scan_dir().to_path_buf();

    let pause_signal = Arc::new(AtomicBool::new(false));
    let recording_sink = Arc::new(RecordingPauseSink {
        inner: Arc::clone(&store),
        pause_signal: Arc::clone(&pause_signal),
        events: Mutex::new(Vec::new()),
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![input_dir.path().to_path_buf()]))
        .expect("fs source");
    let cfg = PipelineConfig {
        io_threads: 1,
        cpu_threads: 2,
        stripe_size_bytes: 256 * 1024,
        stripe_split_threshold_bytes: 256 * 1024,
        pause_signal: Some(Arc::clone(&pause_signal)),
        context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
        ..PipelineConfig::default()
    };
    let pipeline = ScanPipeline::new(cfg);
    let report = pipeline
        .run(
            &source,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            Arc::clone(&gov),
            Arc::clone(&recording_sink) as Arc<dyn ResultSink>,
            Arc::clone(&telemetry),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("paused run");

    assert_eq!(
        report.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert!(
        report.hybrid_gave_up_count > 0,
        "expected paused striped run to record HybridDfa GaveUp"
    );

    let events = recording_sink.events.lock().unwrap().clone();
    assert!(
        events.contains(&SinkEvent::GiantCheckpoint),
        "expected striped giant file pause to record a GiantFileCheckpoint"
    );
    let paused_idx = events
        .iter()
        .position(|e| *e == SinkEvent::StateTransition(ScanLifecycleState::Paused { epoch: 0 }))
        .expect("must record Paused transition");
    let mut recorded_sum = 0u64;
    for (idx, event) in events.iter().enumerate() {
        if let SinkEvent::HybridGaveUp(delta) = *event {
            assert!(
                idx < paused_idx,
                "report_hybrid_gave_up({delta}) at idx {idx} must occur strictly before Paused at idx {paused_idx}"
            );
            recorded_sum = recorded_sum.saturating_add(delta);
        }
    }
    assert_eq!(recorded_sum, report.hybrid_gave_up_count);

    drop(recording_sink);
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("open_readonly paused");
    assert_eq!(
        ro.scan_summary().hybrid_gave_up_count,
        report.hybrid_gave_up_count
    );
}

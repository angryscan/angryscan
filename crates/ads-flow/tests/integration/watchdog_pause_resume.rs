#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use ads_detect::DetectionPlan;
use ads_extract::{ExtractorRegistry, OwnedRecordField, RandomAccessSource};
use ads_flow::{
    CoarseClock, DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, FsDataSource,
    FsDiscoveryConfig, ObjectStallWatchdog, OpenedObject, PipelineConfig, RecordBatchReader,
    ScanPipeline, StdinDataSource,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities, PoolKind};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    BaselineObjectEntry, ErrorKind, FindingBatch, GiantFileCheckpoint, IncrementalBaseline,
    MemoryBackedResultSink, ObjectScanSummary, ObjectStatus, ResultSink, ResumeState,
    ScanLifecycleState, ScanProgressSnapshot, ScanSummary, SinkError, TelemetryTracker,
    WorkerResultWriter,
};
use ads_types::{
    LocatorSegment, Normalizer, ObjectFlags, PluginFaultSummary, ReadPlan, SourceFingerprint,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[91u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.watchdog",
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
    let sk = SigningKey::from_bytes(&[91u8; 32]);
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

fn make_governor_with_caps(profile: MemoryProfile, pools: PoolCapacities) -> Arc<MemoryGovernor> {
    let total = pools
        .compute_scratch
        .saturating_add(pools.chunk_slab_arena)
        .saturating_add(pools.container_state)
        .saturating_add(pools.findings_stream);
    let plan = MemoryPlan {
        profile,
        host_ram_bytes: total.max(64 * 1024 * 1024),
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: total.max(64 * 1024 * 1024),
        total_budget_bytes: total,
        pools,
        container_admission_slots: 2,
        cpu_threads: if matches!(profile, MemoryProfile::EmbeddedUdf { .. }) {
            0
        } else {
            2
        },
        io_threads: if matches!(profile, MemoryProfile::EmbeddedUdf { .. }) {
            0
        } else {
            2
        },
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

fn make_governor(profile: MemoryProfile) -> Arc<MemoryGovernor> {
    if matches!(profile, MemoryProfile::EmbeddedUdf { .. }) {
        return Arc::new(MemoryGovernor::new(profile, 64 * 1024 * 1024, None, 1));
    }
    let caps = PoolCapacities {
        compute_scratch: 16 * 1024 * 1024,
        chunk_slab_arena: 16 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        findings_stream: 8 * 1024 * 1024,
    };
    make_governor_with_caps(profile, caps)
}

#[derive(Clone)]
struct RecordingSink {
    inner: MemoryBackedResultSink,
    checkpoints: Arc<Mutex<Vec<GiantFileCheckpoint>>>,
    transitions: Arc<Mutex<Vec<ScanLifecycleState>>>,
    summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
    discarded_objects: Arc<Mutex<Vec<u64>>>,
    pause_after_findings: Option<(usize, Arc<AtomicBool>)>,
    findings_seen: Arc<AtomicUsize>,
}

impl RecordingSink {
    fn new(governor: Arc<MemoryGovernor>, telemetry: Arc<TelemetryTracker>) -> Self {
        Self {
            inner: MemoryBackedResultSink::with_telemetry(governor, telemetry),
            checkpoints: Arc::new(Mutex::new(Vec::new())),
            transitions: Arc::new(Mutex::new(Vec::new())),
            summaries: Arc::new(Mutex::new(Vec::new())),
            discarded_objects: Arc::new(Mutex::new(Vec::new())),
            pause_after_findings: None,
            findings_seen: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn with_pause_after_findings(mut self, target: usize, pause: Arc<AtomicBool>) -> Self {
        self.pause_after_findings = Some((target, pause));
        self
    }

    fn checkpoints(&self) -> Vec<GiantFileCheckpoint> {
        self.checkpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn transitions(&self) -> Vec<ScanLifecycleState> {
        self.transitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn emitted_summaries(&self) -> Vec<ObjectScanSummary> {
        self.summaries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn discarded_objects(&self) -> Vec<u64> {
        self.discarded_objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct RecordingWriter {
    inner: Box<dyn WorkerResultWriter>,
    summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
    pause_after_findings: Option<(usize, Arc<AtomicBool>)>,
    findings_seen: Arc<AtomicUsize>,
}

impl WorkerResultWriter for RecordingWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.record_batch(&batch);
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.record_batch(&batch);
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.inner.flush()
    }
}

impl RecordingWriter {
    fn record_batch(&self, batch: &FindingBatch) {
        if !batch.object_summaries.is_empty() {
            let mut guard = self
                .summaries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.extend(batch.object_summaries.iter().cloned());
        }
        if !batch.findings.is_empty() {
            let prev = self
                .findings_seen
                .fetch_add(batch.findings.len(), Ordering::AcqRel);
            let total = prev + batch.findings.len();
            if let Some((target, pause)) = &self.pause_after_findings
                && total >= *target
            {
                pause.store(true, Ordering::Release);
            }
        }
    }
}

impl ResultSink for RecordingSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let inner = self.inner.open_worker_writer(worker_id)?;
        Ok(Box::new(RecordingWriter {
            inner,
            summaries: Arc::clone(&self.summaries),
            pause_after_findings: self.pause_after_findings.clone(),
            findings_seen: Arc::clone(&self.findings_seen),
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
        self.checkpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(checkpoint.clone());
        self.inner.record_giant_file_checkpoint(checkpoint)
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.discarded_objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(object_id);
        self.inner.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.transitions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(state);
        self.inner.record_state_transition(state)
    }
}

#[derive(Clone)]
struct MemoryObjectEntry {
    object: DiscoveredObject,
    data: Arc<Vec<u8>>,
    on_read: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
    read_offsets: Arc<Mutex<Vec<u64>>>,
}

#[derive(Default)]
struct MemoryDataSource {
    entries: Vec<MemoryObjectEntry>,
    opened_uris: Arc<Mutex<Vec<String>>>,
}

impl MemoryDataSource {
    fn add_text_file(
        &mut self,
        uri: &str,
        data: Vec<u8>,
        fingerprint: Option<SourceFingerprint>,
        on_read: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
    ) -> Arc<Mutex<Vec<u64>>> {
        let read_offsets = Arc::new(Mutex::new(Vec::new()));
        let file_name = uri.rsplit('/').next().map(String::from);
        let extension = file_name
            .as_deref()
            .and_then(|n| n.rsplit_once('.'))
            .map(|(_, ext)| ext.to_ascii_lowercase());
        self.entries.push(MemoryObjectEntry {
            object: DiscoveredObject {
                uri: String::from(uri),
                source_id: String::from("mem"),
                file_name,
                extension,
                mime_hint: Some(String::from("text/plain")),
                total_bytes: data.len() as u64,
                source_fingerprint: fingerprint,
                opaque_key: String::from(uri),
            },
            data: Arc::new(data),
            on_read,
            read_offsets: Arc::clone(&read_offsets),
        });
        read_offsets
    }
}

struct TrackingRaReader {
    data: Arc<Vec<u8>>,
    on_read: Option<Arc<dyn Fn(u64, usize) + Send + Sync>>,
    read_offsets: Arc<Mutex<Vec<u64>>>,
}

impl RandomAccessSource for TrackingRaReader {
    fn len(&self) -> u64 {
        self.data.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.read_offsets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(offset);
        if let Some(cb) = &self.on_read {
            cb(offset, buf.len());
        }
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= (*self.data).len() || buf.is_empty() {
            return Ok(0);
        }
        let available = &self.data[start..];
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        Ok(n)
    }
}

impl DataSource for MemoryDataSource {
    fn source_id(&self) -> &'static str {
        "mem"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        for entry in &self.entries {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            if !emit(DiscoveryEvent::Object(entry.object.clone())) {
                break;
            }
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        self.opened_uris
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(object.uri.clone());
        let entry = self
            .entries
            .iter()
            .find(|e| e.object.opaque_key == object.opaque_key)
            .ok_or_else(|| DataSourceError::Io(format!("missing object {}", object.uri)))?;
        Ok(OpenedObject::RandomAccess(Arc::new(TrackingRaReader {
            data: Arc::clone(&entry.data),
            on_read: entry.on_read.clone(),
            read_offsets: Arc::clone(&entry.read_offsets),
        })))
    }
}

fn make_giant_text_with_emails(total_bytes: usize, stripe_size: usize) -> Vec<u8> {
    let mut buf = vec![b' '; total_bytes];
    let num_stripes = total_bytes.div_ceil(stripe_size);
    for s in 0..num_stripes {
        let start = s * stripe_size;
        let offset = start + 128;
        let tag = format!("user{s:03}@example.com");
        if offset + tag.len() < (start + stripe_size).min(total_bytes) {
            buf[offset..offset + tag.len()].copy_from_slice(tag.as_bytes());
        }
    }
    buf
}

#[test]
fn coarse_clock_manual_and_watchdog_remaining_timeout_behave_deterministically() {
    let clock = Arc::new(CoarseClock::manual(1_000));
    assert_eq!(clock.now_ms(), 1_000);

    let watchdog = ObjectStallWatchdog::new(Arc::clone(&clock), Duration::from_millis(100));
    assert!(!watchdog.is_stalled());
    assert_eq!(watchdog.remaining_timeout(), Duration::from_millis(100));

    clock.advance_ms(60);
    assert!(!watchdog.is_stalled());
    assert_eq!(watchdog.remaining_timeout(), Duration::from_millis(40));

    watchdog.touch();
    assert_eq!(watchdog.remaining_timeout(), Duration::from_millis(100));

    clock.advance_ms(99);
    assert!(!watchdog.is_stalled());
    assert_eq!(watchdog.remaining_timeout(), Duration::from_millis(1));

    clock.advance_ms(1);
    assert!(watchdog.is_stalled());
    assert_eq!(watchdog.remaining_timeout(), Duration::ZERO);

    // Once stalled, touch() must not un-stall the object.
    watchdog.touch();
    assert!(watchdog.is_stalled());

    let ticker = CoarseClock::spawn_ticker(Duration::from_millis(5));
    let t0 = ticker.now_ms();
    assert!(t0 <= 1_000);
    drop(ticker);
}

#[test]
fn steady_progress_large_file_completes_without_false_stall_timeout() {
    let stripe_size = 512 * 1024usize;
    let total_bytes = 25 * stripe_size; // 25 stripes * 20ms = 500ms > 100ms timeout
    let data = make_giant_text_with_emails(total_bytes, stripe_size);

    // Run both striped (cpu_threads = 2) and single-threaded streaming (cpu_threads = 1).
    for cpu_threads in [2usize, 1usize] {
        let clock = Arc::new(CoarseClock::manual(0));
        let clock_cb = Arc::clone(&clock);

        let mut source = MemoryDataSource::default();
        source.add_text_file(
            "mem://steady_giant.txt",
            data.clone(),
            None,
            Some(Arc::new(move |_offset, len| {
                // Advance clock by 20ms on every body read (ignoring <= 8 KiB probe reads).
                if len > 16 * 1024 {
                    clock_cb.advance_ms(20);
                }
            })),
        );

        let governor = make_governor(MemoryProfile::Balanced);
        let telemetry = Arc::new(TelemetryTracker::new());
        let sink = Arc::new(RecordingSink::new(
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        ));

        let report = ScanPipeline::new(PipelineConfig {
            cpu_threads,
            io_threads: 1,
            stripe_split_threshold_bytes: 2 * 1024 * 1024,
            stripe_size_bytes: stripe_size as u64,
            object_stall_timeout: Some(Duration::from_millis(100)),
            clock: Some(Arc::clone(&clock)),
            ..PipelineConfig::default()
        })
        .run(
            &source,
            email_plan(),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            governor,
            sink.clone(),
            telemetry.clone(),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
        assert!(
            clock.now_ms() >= 500,
            "clock must have exceeded 500ms total"
        );
        let summary = sink.finalize().unwrap();
        assert_eq!(summary.affected_objects, 1);
        assert_eq!(summary.errored_objects, 0);
        assert_eq!(summary.total_occurrences, 25);
        assert!((summary.byte_progress_ratio - 1.0).abs() < 1e-9);
    }
}

#[test]
fn hung_giant_file_preserves_stripe0_findings_emits_single_stall_summary_and_reaches_progress_one()
{
    let stripe_size = 512 * 1024usize;
    let total_bytes = 4 * 1024 * 1024usize;
    let data = make_giant_text_with_emails(total_bytes, stripe_size);

    let clock = Arc::new(CoarseClock::manual(0));
    let clock_cb = Arc::clone(&clock);
    let telemetry = Arc::new(TelemetryTracker::new());
    let governor = make_governor(MemoryProfile::Balanced);
    let sink = Arc::new(RecordingSink::new(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let findings_seen = Arc::clone(&sink.findings_seen);

    let mut source = MemoryDataSource::default();
    source.add_text_file(
        "mem://hung_giant.txt",
        data,
        None,
        Some(Arc::new(move |offset, len| {
            // Ignore <= 8 KiB probe head/tail reads.
            if len <= 16 * 1024 {
                return;
            }
            // Stripe 0 reads at offset 0: keep fast (+20ms).
            if offset == 0 {
                clock_cb.advance_ms(20);
                return;
            }
            // Wait until stripe 0 finding is emitted before stalling later stripes.
            while findings_seen.load(Ordering::Acquire) == 0 {
                std::thread::yield_now();
            }
            clock_cb.advance_ms(150);
        })),
    );

    let report = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        object_stall_timeout: Some(Duration::from_millis(100)),
        clock: Some(Arc::clone(&clock)),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink.clone(),
        telemetry.clone(),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
    let summary = sink.finalize().unwrap();
    assert_eq!(summary.errored_objects, 1);

    let summaries = sink.emitted_summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].status, ObjectStatus::Errored);
    assert_eq!(summaries[0].error_kind, Some(ErrorKind::StallTimeout));

    let findings = sink.inner.indexed_findings();
    assert!(
        findings.iter().any(|f| {
            matches!(
                f.locator.segments.as_slice(),
                [LocatorSegment::FileByteRange { start, .. }] if *start < stripe_size as u64
            )
        }),
        "stripe 0 finding must be preserved on stall timeout, got {findings:?}"
    );
    assert!((summary.byte_progress_ratio - 1.0).abs() < 1e-9);
    assert_eq!(telemetry.snapshot().active_objects, Vec::new());
}

#[test]
fn embedded_udf_runs_zero_threads_even_with_stall_timeout() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("a.txt"), "alice@example.com").unwrap();

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![tmp.path().to_path_buf()])).unwrap();
    let governor = make_governor(MemoryProfile::EmbeddedUdf {
        explicit_budget_bytes: None,
    });
    let telemetry = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let report = ScanPipeline::new(PipelineConfig {
        memory_profile: MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: None,
        },
        cpu_threads: 4,
        io_threads: 2,
        object_stall_timeout: Some(Duration::from_millis(500)),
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

    assert_eq!(report.worker_threads_spawned, 0);
    assert_eq!(report.io_threads_spawned, 0);
    assert_eq!(report.cpu_threads_spawned, 0);
    let summary = sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
}

#[test]
fn graceful_pause_records_giant_checkpoint_without_terminal_summary_and_resume_continues() {
    let stripe_size = 512 * 1024usize;
    let total_bytes = 6 * stripe_size;
    let giant_data = make_giant_text_with_emails(total_bytes, stripe_size);
    let giant_fp = SourceFingerprint {
        size_bytes: total_bytes as u64,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("dev1:giant")),
        content_sha256: None,
    };

    let pause_signal = Arc::new(AtomicBool::new(false));
    let mut source = MemoryDataSource::default();
    source.add_text_file(
        "mem://giant.txt",
        giant_data.clone(),
        Some(giant_fp.clone()),
        None,
    );

    let governor = make_governor(MemoryProfile::Balanced);
    let telemetry = Arc::new(TelemetryTracker::new());
    // Pause as soon as at least 2 findings (stripes 0..2) have been emitted.
    let sink = Arc::new(
        RecordingSink::new(Arc::clone(&governor), Arc::clone(&telemetry))
            .with_pause_after_findings(2, Arc::clone(&pause_signal)),
    );

    let report = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        pause_signal: Some(Arc::clone(&pause_signal)),
        epoch: 0,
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

    assert_eq!(
        report.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(
        sink.transitions(),
        vec![ScanLifecycleState::Paused { epoch: 0 }]
    );
    assert!(
        sink.emitted_summaries().is_empty(),
        "paused giant file must not emit terminal ObjectScanSummary"
    );

    let checkpoints = sink.checkpoints();
    assert_eq!(checkpoints.len(), 1);
    let cp = &checkpoints[0];
    assert_eq!(cp.source_uri, "mem://giant.txt");
    assert!(cp.watermark_byte > 0 && cp.watermark_byte < total_bytes as u64);
    assert!(cp.findings_count >= 2);
    assert_eq!(cp.epoch, 0);

    // Resume epoch 1: 3 completed files, 1 Errored(StallTimeout), and the paused GiantFileCheckpoint.
    let mut completed_uris = BTreeMap::new();
    completed_uris.insert(String::from("mem://done_clean.txt"), ObjectStatus::Clean);
    completed_uris.insert(
        String::from("mem://done_affected.txt"),
        ObjectStatus::Affected,
    );
    completed_uris.insert(
        String::from("mem://done_skipped.txt"),
        ObjectStatus::Skipped,
    );
    completed_uris.insert(
        String::from("mem://prev_errored.txt"),
        ObjectStatus::Errored,
    );

    let mut giant_checkpoints = BTreeMap::new();
    let resumed_cp = GiantFileCheckpoint {
        object_id: 42,
        ..cp.clone()
    };
    giant_checkpoints.insert(String::from("mem://giant.txt"), resumed_cp.clone());

    let resume_state = ResumeState {
        epoch: 1,
        plan_fingerprint: [0xAA; 32],
        completed_uris,
        giant_checkpoints,
        next_object_id: 100,
        ..ResumeState::default()
    };

    let mut resume_source = MemoryDataSource::default();
    resume_source.add_text_file("mem://done_clean.txt", b"clean".to_vec(), None, None);
    resume_source.add_text_file(
        "mem://done_affected.txt",
        b"bob@example.com".to_vec(),
        None,
        None,
    );
    resume_source.add_text_file("mem://done_skipped.txt", vec![0u8; 32], None, None);
    resume_source.add_text_file(
        "mem://prev_errored.txt",
        b"err@example.com".to_vec(),
        None,
        None,
    );
    let giant_offsets = resume_source.add_text_file(
        "mem://giant.txt",
        giant_data.clone(),
        Some(giant_fp.clone()),
        None,
    );
    resume_source.add_text_file(
        "mem://brand_new.txt",
        b"new@example.com".to_vec(),
        None,
        None,
    );

    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));

    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        resume_state: Some(resume_state.clone()),
        retry_errors: false,
        ..PipelineConfig::default()
    })
    .run(
        &resume_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2.clone(),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    let opened = resume_source
        .opened_uris
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(!opened.contains(&String::from("mem://done_clean.txt")));
    assert!(!opened.contains(&String::from("mem://done_affected.txt")));
    assert!(!opened.contains(&String::from("mem://done_skipped.txt")));
    assert!(!opened.contains(&String::from("mem://prev_errored.txt")));
    assert!(opened.contains(&String::from("mem://giant.txt")));
    assert!(opened.contains(&String::from("mem://brand_new.txt")));

    let sum2 = sink2.finalize().unwrap();
    assert_eq!(sum2.stats.skipped_pre_scan.count, 4);

    let sums2 = sink2.emitted_summaries();
    let giant_sum = sums2
        .iter()
        .find(|s| s.uri == "mem://giant.txt")
        .expect("resumed giant summary");
    assert_eq!(giant_sum.object_id, 42);
    assert_eq!(giant_sum.status, ObjectStatus::Affected);
    assert_eq!(giant_sum.occurrence_count, 6);

    let brand_new_sum = sums2
        .iter()
        .find(|s| s.uri == "mem://brand_new.txt")
        .expect("brand new summary");
    assert!(brand_new_sum.object_id >= 100);

    // Verify giant file only read probe (0 / tail) and stripes >= watermark_byte.
    let offsets = giant_offsets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let body_offsets: Vec<u64> = offsets.into_iter().filter(|&o| o > 0).collect();
    // Tail probe reads at total_bytes - 8192; stripe reads >= watermark_byte - left_pad.
    assert!(
        body_offsets
            .iter()
            .all(|&o| o >= cp.watermark_byte.saturating_sub(64)),
        "resumed giant file must not re-read stripes below watermark {}, saw {body_offsets:?}",
        cp.watermark_byte
    );

    // Resume with retry_errors = true must re-scan ONLY prev_errored.txt (plus uncompleted giant/new).
    let gov3 = make_governor(MemoryProfile::Balanced);
    let tel3 = Arc::new(TelemetryTracker::new());
    let sink3 = Arc::new(RecordingSink::new(Arc::clone(&gov3), Arc::clone(&tel3)));
    resume_source
        .opened_uris
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();

    ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        resume_state: Some(resume_state),
        retry_errors: true,
        ..PipelineConfig::default()
    })
    .run(
        &resume_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov3,
        sink3.clone(),
        tel3,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let opened3 = resume_source
        .opened_uris
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(opened3.contains(&String::from("mem://prev_errored.txt")));
    assert!(!opened3.contains(&String::from("mem://done_clean.txt")));
    let sum3 = sink3.finalize().unwrap();
    assert_eq!(sum3.stats.skipped_pre_scan.count, 3);
}

#[test]
fn incremental_baseline_skips_unchanged_enforces_racy_clean_fast_scan_and_plan_fingerprint() {
    let plan_fp = [0x55; 32];
    let baseline_started_at_ns = 1_750_000_000_000_000_000u64;
    let old_mtime_ns = i64::try_from(baseline_started_at_ns - 10_000_000_000).unwrap(); // 10s before baseline
    let racy_mtime_ns = i64::try_from(baseline_started_at_ns - 1_000_000_000).unwrap(); // 1s before baseline (< 2s window)

    // 1. 100 unchanged files -> skipped_pre_scan = 100, 0 ObjectScanSummary emitted.
    let mut entries_100 = BTreeMap::new();
    let mut source_100 = MemoryDataSource::default();
    for i in 0..100 {
        let uri = format!("mem://unchanged_{i:03}.txt");
        let payload = format!("safe text {i}");
        let fp = SourceFingerprint {
            size_bytes: payload.len() as u64,
            mtime_ns: Some(old_mtime_ns),
            etag_or_inode: Some(format!("ino:{i}")),
            content_sha256: None,
        };
        source_100.add_text_file(&uri, payload.into_bytes(), Some(fp.clone()), None);
        entries_100.insert(
            uri,
            BaselineObjectEntry {
                source_fingerprint: fp,
                object_flags: ObjectFlags::EMPTY,
                status: ObjectStatus::Clean,
            },
        );
    }

    let baseline_100 = IncrementalBaseline {
        plan_fingerprint: plan_fp,
        baseline_started_at_ns,
        entries: entries_100.clone(),
    };

    let gov1 = make_governor(MemoryProfile::Balanced);
    let tel1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&gov1), Arc::clone(&tel1)));

    ScanPipeline::new(PipelineConfig {
        plan_fingerprint: plan_fp,
        incremental_baseline: Some(baseline_100.clone()),
        ..PipelineConfig::default()
    })
    .run(
        &source_100,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov1,
        sink1.clone(),
        tel1,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(sink1.emitted_summaries(), Vec::new());
    let sum1 = sink1.finalize().unwrap();
    assert_eq!(sum1.stats.discovered_total.count, 100);
    assert_eq!(sum1.stats.skipped_pre_scan.count, 100);
    assert_eq!(sum1.stats.selected_for_scan.count, 0);
    assert_eq!(sum1.clean_objects, 0);
    assert!((sum1.byte_progress_ratio - 1.0).abs() < 1e-9);

    // 2. Racy-clean (within 2s) and FAST_SCANNED under Full must re-scan.
    let mut source_edge = MemoryDataSource::default();
    let mut entries_edge = BTreeMap::new();

    let racy_fp = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(racy_mtime_ns),
        etag_or_inode: Some(String::from("ino:racy")),
        content_sha256: None,
    };
    source_edge.add_text_file(
        "mem://racy.txt",
        b"racy@example.com".to_vec(),
        Some(racy_fp.clone()),
        None,
    );
    entries_edge.insert(
        String::from("mem://racy.txt"),
        BaselineObjectEntry {
            source_fingerprint: racy_fp,
            object_flags: ObjectFlags::EMPTY,
            status: ObjectStatus::Clean,
        },
    );

    let fast_fp = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(old_mtime_ns),
        etag_or_inode: Some(String::from("ino:fast")),
        content_sha256: None,
    };
    source_edge.add_text_file(
        "mem://fast.txt",
        b"fast@example.com".to_vec(),
        Some(fast_fp.clone()),
        None,
    );
    entries_edge.insert(
        String::from("mem://fast.txt"),
        BaselineObjectEntry {
            source_fingerprint: fast_fp,
            object_flags: ObjectFlags::FAST_SCANNED,
            status: ObjectStatus::Clean,
        },
    );

    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));

    ScanPipeline::new(PipelineConfig {
        read_plan: ReadPlan::Full,
        plan_fingerprint: plan_fp,
        incremental_baseline: Some(IncrementalBaseline {
            plan_fingerprint: plan_fp,
            baseline_started_at_ns,
            entries: entries_edge,
        }),
        ..PipelineConfig::default()
    })
    .run(
        &source_edge,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sum2 = sink2.finalize().unwrap();
    assert_eq!(sum2.stats.skipped_pre_scan.count, 0);
    assert_eq!(sum2.affected_objects, 2);

    // 3. Changing plan_fingerprint forces full re-scan of all 100 files.
    let gov3 = make_governor(MemoryProfile::Balanced);
    let tel3 = Arc::new(TelemetryTracker::new());
    let sink3 = Arc::new(RecordingSink::new(Arc::clone(&gov3), Arc::clone(&tel3)));

    ScanPipeline::new(PipelineConfig {
        plan_fingerprint: [0x99; 32],
        incremental_baseline: Some(baseline_100),
        ..PipelineConfig::default()
    })
    .run(
        &source_100,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov3,
        sink3.clone(),
        tel3,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sum3 = sink3.finalize().unwrap();
    assert_eq!(sum3.stats.skipped_pre_scan.count, 0);
    assert_eq!(sum3.clean_objects, 100);
}

struct MockRecordStreamSource {
    batches: Vec<Vec<OwnedRecordField>>,
}

struct MockRecordReader {
    batches: std::vec::IntoIter<Vec<OwnedRecordField>>,
}

impl RecordBatchReader for MockRecordReader {
    fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
        Ok(self.batches.next())
    }
}

impl DataSource for MockRecordStreamSource {
    fn source_id(&self) -> &'static str {
        "mock_db"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: String::from("db://table/rows"),
            source_id: String::from("mock_db"),
            file_name: None,
            extension: None,
            mime_hint: None,
            total_bytes: 0,
            source_fingerprint: None,
            opaque_key: String::from("rows"),
        }));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RecordStream(Box::new(MockRecordReader {
            batches: self.batches.clone().into_iter(),
        })))
    }
}

#[test]
fn fast_scan_pushdown_sets_fast_scanned_only_when_estimated() {
    // 1. FsDataSource: small file fits budget -> estimated = false, no FAST_SCANNED; large file -> FAST_SCANNED.
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("small.txt"), "alice@example.com").unwrap();
    std::fs::write(tmp.path().join("large.txt"), "x".repeat(4096)).unwrap();

    let fs_source =
        FsDataSource::new(FsDiscoveryConfig::new(vec![tmp.path().to_path_buf()])).unwrap();
    let gov1 = make_governor(MemoryProfile::Balanced);
    let tel1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&gov1), Arc::clone(&tel1)));

    let fast_plan = ReadPlan::FastScan {
        seed: 7,
        num_windows: 2,
        window_size: 256,
    };

    ScanPipeline::new(PipelineConfig {
        read_plan: fast_plan,
        ..PipelineConfig::default()
    })
    .run(
        &fs_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov1,
        sink1.clone(),
        tel1,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sums = sink1.emitted_summaries();
    let small_sum = sums.iter().find(|s| s.uri.ends_with("small.txt")).unwrap();
    let large_sum = sums.iter().find(|s| s.uri.ends_with("large.txt")).unwrap();
    assert!(!small_sum.estimated);
    assert!(!small_sum.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert!(large_sum.estimated);
    assert!(large_sum.object_flags.contains(ObjectFlags::FAST_SCANNED));

    // 2. StdinDataSource NEVER skipped on resume even if stdin://- is in completed_uris.
    let stdin_source = StdinDataSource::from_reader(Cursor::new(b"bob@example.com".to_vec()));
    let mut completed = BTreeMap::new();
    completed.insert(String::from("stdin://-"), ObjectStatus::Clean);
    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));

    ScanPipeline::new(PipelineConfig {
        resume_state: Some(ResumeState {
            epoch: 1,
            completed_uris: completed,
            next_object_id: 10,
            ..ResumeState::default()
        }),
        ..PipelineConfig::default()
    })
    .run(
        &stdin_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let stdin_sum = sink2.finalize().unwrap();
    assert_eq!(stdin_sum.affected_objects, 1);

    // 3. RecordStream respects FastScan byte cap and sets FAST_SCANNED when truncated.
    let rec_source = MockRecordStreamSource {
        batches: vec![
            vec![OwnedRecordField::new("col", "a@example.com", vec![])],
            vec![OwnedRecordField::new("col", "b@example.com", vec![])],
            vec![OwnedRecordField::new("col", "c@example.com", vec![])],
        ],
    };
    let gov3 = make_governor(MemoryProfile::Balanced);
    let tel3 = Arc::new(TelemetryTracker::new());
    let sink3 = Arc::new(RecordingSink::new(Arc::clone(&gov3), Arc::clone(&tel3)));

    ScanPipeline::new(PipelineConfig {
        read_plan: ReadPlan::FastScan {
            seed: 1,
            num_windows: 1,
            window_size: 10,
        },
        ..PipelineConfig::default()
    })
    .run(
        &rec_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov3,
        sink3.clone(),
        tel3,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let rec_sums = sink3.emitted_summaries();
    assert_eq!(rec_sums.len(), 1);
    assert!(rec_sums[0].estimated);
    assert!(rec_sums[0].object_flags.contains(ObjectFlags::FAST_SCANNED));
}

struct StallingSeqReader {
    chunks: Vec<Vec<u8>>,
    idx: usize,
    clock: Arc<CoarseClock>,
}

impl io::Read for StallingSeqReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.idx >= self.chunks.len() {
            return Ok(0);
        }
        if self.idx == 1 {
            // Stall on second chunk after first chunk already emitted findings.
            self.clock.advance_ms(200);
        }
        let chunk = &self.chunks[self.idx];
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        if n == chunk.len() {
            self.idx += 1;
        } else {
            self.chunks[self.idx] = chunk[n..].to_vec();
        }
        Ok(n)
    }
}

#[test]
fn stall_watchdog_interrupts_pool_b_acquire_timeout_and_sequential_reads() {
    // 1. Tight Pool B occupied by another lease while manual clock advances past stall_timeout.
    let caps = PoolCapacities {
        compute_scratch: 8 * 1024 * 1024,
        chunk_slab_arena: 1024 * 1024,
        container_state: 1024 * 1024,
        findings_stream: 4 * 1024 * 1024,
    };
    let governor = make_governor_with_caps(MemoryProfile::Balanced, caps);
    // Hold 640 KiB of the 1 MiB ChunkSlabArena so a 576 KiB stripe slab cannot fit!
    let held_lease = governor
        .acquire_lease(PoolKind::ChunkSlabArena, 640 * 1024)
        .unwrap();

    let clock = Arc::new(CoarseClock::manual(0));
    let clock_for_thread = Arc::clone(&clock);
    let stripe_size = 512 * 1024usize;
    let total_bytes = 2 * 1024 * 1024usize;
    let data = make_giant_text_with_emails(total_bytes, stripe_size);

    let mut source = MemoryDataSource::default();
    source.add_text_file("mem://pool_b_stall.txt", data, None, None);

    let telemetry = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    // Advance the manual clock once the giant object is active so acquire_timeout trips StallTimeout.
    let done = Arc::new(AtomicBool::new(false));
    let done_adv = Arc::clone(&done);
    let tel_adv = Arc::clone(&telemetry);
    let advancer = std::thread::spawn(move || {
        while !done_adv.load(Ordering::Acquire) {
            if !tel_adv.snapshot().active_objects.is_empty() {
                clock_for_thread.advance_ms(200);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let report = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        object_stall_timeout: Some(Duration::from_millis(50)),
        clock: Some(Arc::clone(&clock)),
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

    done.store(true, Ordering::Release);
    advancer.join().unwrap();
    drop(held_lease);

    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
    let summaries = sink.emitted_summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].status, ObjectStatus::Errored);
    assert_eq!(summaries[0].error_kind, Some(ErrorKind::StallTimeout));

    // 2. Sequential stream (StdinDataSource) stalling mid-stream preserves earlier chunk findings.
    let seq_clock = Arc::new(CoarseClock::manual(0));
    let mut first_chunk = vec![b' '; 300 * 1024];
    first_chunk[..17].copy_from_slice(b"seq0@example.com ");
    let second_chunk = vec![b'a'; 64 * 1024];
    let stdin_source = StdinDataSource::from_reader(StallingSeqReader {
        chunks: vec![first_chunk, second_chunk],
        idx: 0,
        clock: Arc::clone(&seq_clock),
    });

    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));

    ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        object_stall_timeout: Some(Duration::from_millis(100)),
        clock: Some(seq_clock),
        ..PipelineConfig::default()
    })
    .run(
        &stdin_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let seq_final = sink2.finalize().unwrap();
    assert_eq!(seq_final.errored_objects, 1);
    let seq_sums = sink2.emitted_summaries();
    assert_eq!(seq_sums.len(), 1);
    assert_eq!(seq_sums[0].status, ObjectStatus::Errored);
    assert_eq!(seq_sums[0].error_kind, Some(ErrorKind::StallTimeout));
    assert_eq!(sink2.inner.indexed_findings().len(), 1);
}

#[test]
fn resume_resets_modified_giant_file_and_incremental_handles_zero_mtime_and_fast_to_fast() {
    let stripe_size = 512 * 1024usize;
    let total_bytes = 4 * stripe_size;
    let giant_data = make_giant_text_with_emails(total_bytes, stripe_size);

    let old_fp = SourceFingerprint {
        size_bytes: total_bytes as u64,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("dev1:old")),
        content_sha256: None,
    };
    let new_fp = SourceFingerprint {
        size_bytes: total_bytes as u64,
        mtime_ns: Some(1_700_000_010_000_000_000),
        etag_or_inode: Some(String::from("dev1:old")),
        content_sha256: None,
    };

    let mut giant_checkpoints = BTreeMap::new();
    giant_checkpoints.insert(
        String::from("mem://giant_changed.txt"),
        GiantFileCheckpoint {
            object_id: 42,
            source_uri: String::from("mem://giant_changed.txt"),
            source_fingerprint: Some(old_fp),
            watermark_byte: 2 * stripe_size as u64,
            total_bytes: total_bytes as u64,
            findings_count: 2,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        },
    );

    let mut source = MemoryDataSource::default();
    let offsets = source.add_text_file("mem://giant_changed.txt", giant_data, Some(new_fp), None);

    let gov = make_governor(MemoryProfile::Balanced);
    let tel = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(Arc::clone(&gov), Arc::clone(&tel)));

    ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        resume_state: Some(ResumeState {
            epoch: 1,
            giant_checkpoints,
            next_object_id: 100,
            ..ResumeState::default()
        }),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        sink.clone(),
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let final_sum = sink.finalize().unwrap();
    assert_eq!(final_sum.total_occurrences, 4);
    let sums = sink.emitted_summaries();
    assert_eq!(sums.len(), 1);
    assert!(
        sums[0].object_id >= 100,
        "changed giant file must get fresh object_id"
    );
    assert_eq!(sums[0].occurrence_count, 4);
    let offs = offsets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(offs.contains(&0));

    // Incremental edge cases: mtime_ns == 0 without ETag/SHA-256 must rescan; FAST_SCANNED under FastScan skips.
    let plan_fp = [0x33; 32];
    let baseline_started_at_ns = 1_750_000_000_000_000_000u64;
    let old_mtime_ns = i64::try_from(baseline_started_at_ns - 10_000_000_000).unwrap();

    let zero_fp = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(0),
        etag_or_inode: None,
        content_sha256: None,
    };
    let fast_fp = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(old_mtime_ns),
        etag_or_inode: Some(String::from("ino:fast2")),
        content_sha256: None,
    };

    let mut inc_source = MemoryDataSource::default();
    inc_source.add_text_file(
        "mem://zero_mtime.txt",
        b"zero@example.com".to_vec(),
        Some(zero_fp.clone()),
        None,
    );
    inc_source.add_text_file(
        "mem://fast_ok.txt",
        b"skip@example.com".to_vec(),
        Some(fast_fp.clone()),
        None,
    );

    let mut entries = BTreeMap::new();
    entries.insert(
        String::from("mem://zero_mtime.txt"),
        BaselineObjectEntry {
            source_fingerprint: zero_fp,
            object_flags: ObjectFlags::EMPTY,
            status: ObjectStatus::Clean,
        },
    );
    entries.insert(
        String::from("mem://fast_ok.txt"),
        BaselineObjectEntry {
            source_fingerprint: fast_fp,
            object_flags: ObjectFlags::FAST_SCANNED,
            status: ObjectStatus::Clean,
        },
    );

    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));

    ScanPipeline::new(PipelineConfig {
        read_plan: ReadPlan::FastScan {
            seed: 1,
            num_windows: 1,
            window_size: 1024,
        },
        plan_fingerprint: plan_fp,
        incremental_baseline: Some(IncrementalBaseline {
            plan_fingerprint: plan_fp,
            baseline_started_at_ns,
            entries,
        }),
        ..PipelineConfig::default()
    })
    .run(
        &inc_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let inc_sum = sink2.finalize().unwrap();
    assert_eq!(inc_sum.stats.skipped_pre_scan.count, 1);
    assert_eq!(inc_sum.affected_objects, 1);
}

#[derive(Clone)]
struct DelayingCheckpointSink {
    inner: RecordingSink,
    stripe0_flushed: Arc<AtomicBool>,
    stripe1_flushed: Arc<(Mutex<bool>, std::sync::Condvar)>,
    checkpoint_recorded: Arc<(Mutex<bool>, std::sync::Condvar)>,
    flushed_snapshot: Arc<Mutex<Vec<u64>>>,
}

struct DelayingCheckpointWriter {
    inner: Box<dyn WorkerResultWriter>,
    stripe0_flushed: Arc<AtomicBool>,
    stripe1_flushed: Arc<(Mutex<bool>, std::sync::Condvar)>,
    checkpoint_recorded: Arc<(Mutex<bool>, std::sync::Condvar)>,
    seen_stripe0_finding: bool,
    seen_stripe1_finding: bool,
}

impl WorkerResultWriter for DelayingCheckpointWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.observe_batch(&batch);
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.observe_batch(&batch);
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.inner.flush()?;
        if self.seen_stripe0_finding {
            self.stripe0_flushed.store(true, Ordering::Release);
            self.seen_stripe0_finding = false;
        }
        if self.seen_stripe1_finding {
            let (lock, cvar) = &*self.stripe1_flushed;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cvar.notify_all();
            self.seen_stripe1_finding = false;
        }
        Ok(())
    }
}

impl DelayingCheckpointWriter {
    fn wait_for_gate(gate: &(Mutex<bool>, std::sync::Condvar), label: &str) {
        let (lock, cvar) = gate;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = cvar
            .wait_timeout_while(guard, Duration::from_secs(5), |ready| !*ready)
            .unwrap_or_else(PoisonError::into_inner);
        assert!(*guard, "timed out waiting for {label}");
    }

    fn observe_batch(&mut self, batch: &FindingBatch) {
        const STRIPE_SIZE: u64 = 512 * 1024;
        for finding in &batch.findings {
            if let [LocatorSegment::FileByteRange { start, .. }] =
                finding.locator.segments.as_slice()
            {
                if *start < STRIPE_SIZE {
                    self.seen_stripe0_finding = true;
                    // Hold stripe 0 until stripe 1 has flushed so out-of-order completion is exercised deterministically.
                    Self::wait_for_gate(&self.stripe1_flushed, "stripe1_flushed");
                } else if *start < 2 * STRIPE_SIZE {
                    self.seen_stripe1_finding = true;
                } else if *start >= 5 * STRIPE_SIZE {
                    // Hold the final stripe until a periodic checkpoint is recorded below total_bytes.
                    Self::wait_for_gate(&self.checkpoint_recorded, "checkpoint_recorded");
                }
            }
        }
    }
}

impl ResultSink for DelayingCheckpointSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let inner = self.inner.open_worker_writer(worker_id)?;
        Ok(Box::new(DelayingCheckpointWriter {
            inner,
            stripe0_flushed: Arc::clone(&self.stripe0_flushed),
            stripe1_flushed: Arc::clone(&self.stripe1_flushed),
            checkpoint_recorded: Arc::clone(&self.checkpoint_recorded),
            seen_stripe0_finding: false,
            seen_stripe1_finding: false,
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
        assert!(
            self.stripe0_flushed.load(Ordering::Acquire),
            "periodic checkpoint recorded at watermark {} before stripe 0 flushed!",
            checkpoint.watermark_byte
        );
        self.flushed_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(checkpoint.watermark_byte);
        let res = self.inner.record_giant_file_checkpoint(checkpoint);
        let (lock, cvar) = &*self.checkpoint_recorded;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cvar.notify_all();
        res
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.inner.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.inner.record_state_transition(state)
    }
}

#[test]
fn periodic_giant_checkpoint_only_counts_flushed_stripes_below_watermark() {
    let stripe_size = 512 * 1024usize;
    let total_bytes = 6 * stripe_size;
    let data = make_giant_text_with_emails(total_bytes, stripe_size);

    let mut source = MemoryDataSource::default();
    source.add_text_file("mem://periodic.txt", data, None, None);

    let gov = make_governor(MemoryProfile::Balanced);
    let tel = Arc::new(TelemetryTracker::new());
    let base_sink = RecordingSink::new(Arc::clone(&gov), Arc::clone(&tel));
    let sink = Arc::new(DelayingCheckpointSink {
        inner: base_sink.clone(),
        stripe0_flushed: Arc::new(AtomicBool::new(false)),
        stripe1_flushed: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
        checkpoint_recorded: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
        flushed_snapshot: Arc::new(Mutex::new(Vec::new())),
    });

    let report = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        giant_checkpoint_interval_bytes: Some(stripe_size as u64),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        sink.clone(),
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
    let checkpoints = base_sink.checkpoints();
    assert_ne!(checkpoints, Vec::new());
    let mut prev_wm = 0u64;
    for cp in &checkpoints {
        assert!(cp.watermark_byte < total_bytes as u64);
        assert!(cp.watermark_byte > prev_wm);
        prev_wm = cp.watermark_byte;
        let expected_findings = cp.watermark_byte / stripe_size as u64;
        assert_eq!(
            cp.findings_count, expected_findings,
            "checkpoint at watermark {} must count only findings < watermark",
            cp.watermark_byte
        );
    }
}

#[test]
fn incompatible_checkpoint_stripe_size_resets_scan_without_duplicates() {
    let old_stripe = 512 * 1024usize;
    let new_stripe = 1024 * 1024usize;
    let total_bytes = 4 * old_stripe; // 2 MiB
    let data = make_giant_text_with_emails(total_bytes, old_stripe);
    let fp = SourceFingerprint {
        size_bytes: total_bytes as u64,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("dev1:incompat")),
        content_sha256: None,
    };

    let mut giant_checkpoints = BTreeMap::new();
    giant_checkpoints.insert(
        String::from("mem://incompat.txt"),
        GiantFileCheckpoint {
            object_id: 42,
            source_uri: String::from("mem://incompat.txt"),
            source_fingerprint: Some(fp.clone()),
            watermark_byte: old_stripe as u64, // incompatible with new_stripe = 1 MiB (start_stripe == 0)
            total_bytes: total_bytes as u64,
            findings_count: 1,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        },
    );

    let mut source = MemoryDataSource::default();
    let offsets = source.add_text_file("mem://incompat.txt", data, Some(fp), None);

    let gov = make_governor(MemoryProfile::Balanced);
    let tel = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(Arc::clone(&gov), Arc::clone(&tel)));

    ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: new_stripe as u64,
        resume_state: Some(ResumeState {
            epoch: 1,
            giant_checkpoints,
            next_object_id: 100,
            ..ResumeState::default()
        }),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        sink.clone(),
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let final_sum = sink.finalize().unwrap();
    assert_eq!(final_sum.total_occurrences, 4);
    let sums = sink.emitted_summaries();
    assert_eq!(sums.len(), 1);
    assert!(
        sums[0].object_id >= 100,
        "incompatible checkpoint must allocate fresh object_id, got {}",
        sums[0].object_id
    );
    assert_eq!(sums[0].occurrence_count, 4);
    assert_eq!(sums[0].scanned_bytes, total_bytes as u64);
    assert_eq!(sink.inner.indexed_findings().len(), 4);
    let offs = offsets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(offs.contains(&0));
}

struct DiscoveryErrorSource {
    uri: String,
}

impl DataSource for DiscoveryErrorSource {
    fn source_id(&self) -> &'static str {
        "disc_err"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let _ = emit(DiscoveryEvent::Error {
            uri: self.uri.clone(),
            source_id: String::from("disc_err"),
            bytes: 0,
            error_kind: ErrorKind::PermissionDenied,
            message: String::from("permission denied"),
        });
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Err(DataSourceError::Io(String::from("not reached")))
    }
}

#[test]
fn resume_skips_prior_discovery_errors_unless_retry_errors_enabled() {
    let source = DiscoveryErrorSource {
        uri: String::from("fs:///restricted_dir"),
    };
    let mut completed_uris = BTreeMap::new();
    completed_uris.insert(String::from("fs:///restricted_dir"), ObjectStatus::Errored);
    let resume_state = ResumeState {
        epoch: 1,
        completed_uris,
        next_object_id: 50,
        ..ResumeState::default()
    };

    // 1. retry_errors = false -> skipped pre-scan, no Errored summary emitted.
    let gov1 = make_governor(MemoryProfile::Balanced);
    let tel1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&gov1), Arc::clone(&tel1)));
    ScanPipeline::new(PipelineConfig {
        resume_state: Some(resume_state.clone()),
        retry_errors: false,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov1,
        sink1.clone(),
        tel1,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert_eq!(sink1.emitted_summaries(), Vec::new());
    let sum1 = sink1.finalize().unwrap();
    assert_eq!(sum1.stats.skipped_pre_scan.count, 1);
    assert_eq!(sum1.errored_objects, 0);

    // 2. retry_errors = true -> discovery error is re-emitted.
    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));
    ScanPipeline::new(PipelineConfig {
        resume_state: Some(resume_state),
        retry_errors: true,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let sums2 = sink2.emitted_summaries();
    assert_eq!(sums2.len(), 1);
    assert_eq!(sums2[0].status, ObjectStatus::Errored);
    assert_eq!(sums2[0].error_kind, Some(ErrorKind::PermissionDenied));
    let sum2 = sink2.finalize().unwrap();
    assert_eq!(sum2.stats.skipped_pre_scan.count, 0);
    assert_eq!(sum2.errored_objects, 1);
}

#[test]
fn graceful_pause_race_between_stripe_finish_and_abort_pause_never_finalizes_clean_or_affected() {
    let stripe_size = 512 * 1024usize;
    let total_bytes = 8 * stripe_size;
    let giant_data = make_giant_text_with_emails(total_bytes, stripe_size);

    for _ in 0..25 {
        let pause_signal = Arc::new(AtomicBool::new(false));
        let pause_cb = Arc::clone(&pause_signal);
        let mut source = MemoryDataSource::default();
        source.add_text_file(
            "mem://race_giant.txt",
            giant_data.clone(),
            None,
            Some(Arc::new(move |offset, len| {
                // Trigger pause right as stripe 1 begins body read while stripe 0 is finishing.
                if len > 16 * 1024 && offset >= stripe_size as u64 / 2 {
                    pause_cb.store(true, Ordering::Release);
                }
            })),
        );

        let governor = make_governor(MemoryProfile::Balanced);
        let telemetry = Arc::new(TelemetryTracker::new());
        let sink = Arc::new(RecordingSink::new(
            Arc::clone(&governor),
            Arc::clone(&telemetry),
        ));

        let report = ScanPipeline::new(PipelineConfig {
            cpu_threads: 2,
            io_threads: 1,
            stripe_split_threshold_bytes: 2 * 1024 * 1024,
            stripe_size_bytes: stripe_size as u64,
            pause_signal: Some(Arc::clone(&pause_signal)),
            epoch: 0,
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

        assert_eq!(
            report.lifecycle_state,
            ScanLifecycleState::Paused { epoch: 0 }
        );
        let summaries = sink.emitted_summaries();
        assert!(
            summaries.is_empty(),
            "paused giant file must not emit terminal summary, got {summaries:?}"
        );
        let checkpoints = sink.checkpoints();
        assert_eq!(
            checkpoints.len(),
            1,
            "expected GiantFileCheckpoint on pause, got {checkpoints:?}"
        );
        assert!(checkpoints[0].watermark_byte < total_bytes as u64);
    }
}

struct OpenSignalSource {
    inner: MemoryDataSource,
    signal_uri: String,
    signal_flag: Arc<AtomicBool>,
}

impl DataSource for OpenSignalSource {
    fn source_id(&self) -> &str {
        self.inner.source_id()
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        self.inner.discover(cancel, emit)
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let res = self.inner.open(object)?;
        if object.uri == self.signal_uri {
            self.signal_flag.store(true, Ordering::Release);
        }
        Ok(res)
    }
}

#[test]
fn single_thread_giant_resume_with_tight_pool_b_and_trailing_small_files_avoids_deadlock() {
    // 1 MiB ChunkSlabArena: a single 576 KiB stripe slab fits, and 3x 256 KiB small slabs = 768 KiB
    // would starve the stripe if Pool B reservation ignores `cpu_threads == 1` + `resume_giant`.
    let caps = PoolCapacities {
        compute_scratch: 8 * 1024 * 1024,
        chunk_slab_arena: 1024 * 1024,
        container_state: 1024 * 1024,
        findings_stream: 4 * 1024 * 1024,
    };
    let governor = make_governor_with_caps(MemoryProfile::Balanced, caps);

    let stripe_size = 512 * 1024usize;
    let total_bytes = 4 * stripe_size;
    let giant_data = make_giant_text_with_emails(total_bytes, stripe_size);
    let giant_fp = SourceFingerprint {
        size_bytes: total_bytes as u64,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("dev1:single_resume")),
        content_sha256: None,
    };

    let small_files_queued = Arc::new(AtomicBool::new(false));
    let blocker_wait = Arc::clone(&small_files_queued);
    let blocker_data = vec![b' '; 300 * 1024]; // > 256 KiB so RandomAccess, does not use Pool B

    let mut small_data = vec![b' '; 200 * 1024]; // 256 KiB slab class
    small_data[..17].copy_from_slice(b"sml@example.com  ");

    let mut inner_source = MemoryDataSource::default();
    inner_source.add_text_file(
        "mem://blocker.txt",
        blocker_data,
        None,
        Some(Arc::new(move |offset, len| {
            if offset > 0 && len > 8 * 1024 {
                let start = std::time::Instant::now();
                while !blocker_wait.load(Ordering::Acquire)
                    && start.elapsed() < Duration::from_millis(400)
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        })),
    );
    inner_source.add_text_file("mem://giant.txt", giant_data, Some(giant_fp.clone()), None);
    inner_source.add_text_file("mem://small_1.txt", small_data.clone(), None, None);
    inner_source.add_text_file("mem://small_2.txt", small_data.clone(), None, None);
    inner_source.add_text_file("mem://small_3.txt", small_data, None, None);
    inner_source.add_text_file("mem://after_small.txt", b"tail".to_vec(), None, None);

    let source = OpenSignalSource {
        inner: inner_source,
        signal_uri: String::from("mem://after_small.txt"),
        signal_flag: Arc::clone(&small_files_queued),
    };

    let mut giant_checkpoints = BTreeMap::new();
    giant_checkpoints.insert(
        String::from("mem://giant.txt"),
        GiantFileCheckpoint {
            object_id: 42,
            source_uri: String::from("mem://giant.txt"),
            source_fingerprint: Some(giant_fp),
            watermark_byte: stripe_size as u64,
            total_bytes: total_bytes as u64,
            findings_count: 1,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        },
    );

    let telemetry = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let report = ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        object_stall_timeout: Some(Duration::from_millis(500)),
        resume_state: Some(ResumeState {
            epoch: 1,
            giant_checkpoints,
            next_object_id: 100,
            ..ResumeState::default()
        }),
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

    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
    let final_sum = sink.finalize().unwrap();
    assert_eq!(final_sum.errored_objects, 0);
    assert_eq!(final_sum.affected_objects, 4);
    let giant_sum = sink
        .emitted_summaries()
        .into_iter()
        .find(|s| s.uri == "mem://giant.txt")
        .expect("resumed giant summary");
    assert_eq!(giant_sum.object_id, 42);
    assert_eq!(giant_sum.occurrence_count, 4);
}

#[derive(Clone)]
struct MonotonicCheckpointProbeSink {
    inner: RecordingSink,
    first_watermark: u64,
    second_entered: Arc<AtomicBool>,
    recorded_order: Arc<Mutex<Vec<u64>>>,
}

impl ResultSink for MonotonicCheckpointProbeSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        self.inner.open_worker_writer(worker_id)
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
        if checkpoint.watermark_byte == self.first_watermark {
            let start = std::time::Instant::now();
            while !self.second_entered.load(Ordering::Acquire)
                && start.elapsed() < Duration::from_millis(60)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
        } else {
            self.second_entered.store(true, Ordering::Release);
        }
        self.recorded_order
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(checkpoint.watermark_byte);
        self.inner.record_giant_file_checkpoint(checkpoint)
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.inner.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.inner.record_state_transition(state)
    }
}

#[test]
fn periodic_giant_checkpoint_writes_stay_strictly_monotonic_under_parallel_workers() {
    let stripe_size = 512 * 1024usize;
    let total_bytes = 6 * stripe_size;
    let data = make_giant_text_with_emails(total_bytes, stripe_size);

    let mut source = MemoryDataSource::default();
    source.add_text_file("mem://monotonic_ckpt.txt", data, None, None);

    let gov = make_governor(MemoryProfile::Balanced);
    let tel = Arc::new(TelemetryTracker::new());
    let base_sink = RecordingSink::new(Arc::clone(&gov), Arc::clone(&tel));
    let recorded_order = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::new(MonotonicCheckpointProbeSink {
        inner: base_sink,
        first_watermark: stripe_size as u64,
        second_entered: Arc::new(AtomicBool::new(false)),
        recorded_order: Arc::clone(&recorded_order),
    });

    let report = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        giant_checkpoint_interval_bytes: Some(stripe_size as u64),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        sink,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(report.lifecycle_state, ScanLifecycleState::Completed);
    let watermarks = recorded_order
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        watermarks.len() >= 2,
        "expected at least 2 periodic checkpoints, got {watermarks:?}"
    );
    for pair in watermarks.windows(2) {
        assert!(
            pair[1] > pair[0],
            "periodic checkpoints must be strictly monotonic, got {watermarks:?}"
        );
    }
}

#[derive(Clone)]
struct StallingOnEmitSink {
    inner: RecordingSink,
    clock: Arc<CoarseClock>,
    advance_ms: u64,
}

struct StallingOnEmitWriter {
    inner: Box<dyn WorkerResultWriter>,
    clock: Arc<CoarseClock>,
    advance_ms: u64,
}

impl WorkerResultWriter for StallingOnEmitWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        if !batch.findings.is_empty() {
            self.clock.advance_ms(self.advance_ms);
        }
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        if !batch.findings.is_empty() {
            self.clock.advance_ms(self.advance_ms);
        }
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.inner.flush()
    }
}

impl ResultSink for StallingOnEmitSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        Ok(Box::new(StallingOnEmitWriter {
            inner: self.inner.open_worker_writer(worker_id)?,
            clock: Arc::clone(&self.clock),
            advance_ms: self.advance_ms,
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
        self.inner.record_giant_file_checkpoint(checkpoint)
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.inner.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.inner.record_state_transition(state)
    }
}

#[test]
fn record_stream_stall_during_scan_batch_is_detected_without_touch_masking() {
    let fields: Vec<OwnedRecordField> = (0..160)
        .map(|i| OwnedRecordField::new("col", format!("user{i:03}@example.com"), vec![]))
        .collect();
    let rec_source = MockRecordStreamSource {
        batches: vec![fields],
    };
    let clock = Arc::new(CoarseClock::manual(0));
    let caps = PoolCapacities {
        compute_scratch: 8 * 1024 * 1024,
        chunk_slab_arena: 4 * 1024 * 1024,
        container_state: 1024 * 1024,
        findings_stream: 64 * 1024,
    };
    let gov = make_governor_with_caps(MemoryProfile::Balanced, caps);
    let tel = Arc::new(TelemetryTracker::new());
    let base_sink = RecordingSink::new(Arc::clone(&gov), Arc::clone(&tel));
    let sink = Arc::new(StallingOnEmitSink {
        inner: base_sink.clone(),
        clock: Arc::clone(&clock),
        advance_ms: 200,
    });

    ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        object_stall_timeout: Some(Duration::from_millis(100)),
        clock: Some(clock),
        ..PipelineConfig::default()
    })
    .run(
        &rec_source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        sink,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sums = base_sink.emitted_summaries();
    assert_eq!(sums.len(), 1);
    assert_eq!(sums[0].status, ObjectStatus::Errored);
    assert_eq!(sums[0].error_kind, Some(ErrorKind::StallTimeout));
}

struct ToctouSizeGrowSource {
    uri: String,
    discovered_bytes: u64,
    fingerprint: SourceFingerprint,
    actual_data: Arc<Vec<u8>>,
    read_offsets: Arc<Mutex<Vec<u64>>>,
}

impl DataSource for ToctouSizeGrowSource {
    fn source_id(&self) -> &'static str {
        "toctou"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: self.uri.clone(),
            source_id: String::from("toctou"),
            file_name: Some(String::from("toctou.txt")),
            extension: Some(String::from("txt")),
            mime_hint: Some(String::from("text/plain")),
            total_bytes: self.discovered_bytes,
            source_fingerprint: Some(self.fingerprint.clone()),
            opaque_key: self.uri.clone(),
        }));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Ok(OpenedObject::RandomAccess(Arc::new(TrackingRaReader {
            data: Arc::clone(&self.actual_data),
            on_read: None,
            read_offsets: Arc::clone(&self.read_offsets),
        })))
    }
}

#[test]
fn resume_rejects_giant_checkpoint_when_opened_len_differs_from_checkpoint_total_bytes() {
    let stripe_size = 512 * 1024usize;
    let discovered_bytes = (4 * stripe_size) as u64;
    let actual_bytes = 5 * stripe_size;
    let actual_data = make_giant_text_with_emails(actual_bytes, stripe_size);
    let fp = SourceFingerprint {
        size_bytes: discovered_bytes,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("dev1:toctou")),
        content_sha256: None,
    };

    let read_offsets = Arc::new(Mutex::new(Vec::new()));
    let source = ToctouSizeGrowSource {
        uri: String::from("mem://toctou.txt"),
        discovered_bytes,
        fingerprint: fp.clone(),
        actual_data: Arc::new(actual_data),
        read_offsets: Arc::clone(&read_offsets),
    };

    let mut giant_checkpoints = BTreeMap::new();
    giant_checkpoints.insert(
        String::from("mem://toctou.txt"),
        GiantFileCheckpoint {
            object_id: 42,
            source_uri: String::from("mem://toctou.txt"),
            source_fingerprint: Some(fp),
            watermark_byte: (2 * stripe_size) as u64,
            total_bytes: discovered_bytes,
            findings_count: 2,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        },
    );

    let gov = make_governor(MemoryProfile::Balanced);
    let tel = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(Arc::clone(&gov), Arc::clone(&tel)));

    ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        stripe_size_bytes: stripe_size as u64,
        resume_state: Some(ResumeState {
            epoch: 1,
            giant_checkpoints,
            next_object_id: 100,
            ..ResumeState::default()
        }),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        sink.clone(),
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let _ = sink.finalize().unwrap();
    let sums = sink.emitted_summaries();
    assert_eq!(sums.len(), 1);
    assert!(
        sums[0].object_id >= 100,
        "TOCTOU size mismatch must allocate fresh object_id, got {}",
        sums[0].object_id
    );
    assert_eq!(sums[0].occurrence_count, 5);
    assert_eq!(sink.inner.indexed_findings().len(), 5);
    let offs = read_offsets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(offs.contains(&0));
}

#[derive(Clone)]
struct PauseAfterMidstreamSink {
    inner: Arc<dyn ResultSink>,
    pause_signal: Arc<AtomicBool>,
    seen_findings: Arc<AtomicUsize>,
    discarded_objects: Arc<Mutex<Vec<u64>>>,
    checkpoints: Arc<Mutex<Vec<GiantFileCheckpoint>>>,
    summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
}

struct PauseAfterMidstreamWriter {
    inner: Box<dyn WorkerResultWriter>,
    pause_signal: Arc<AtomicBool>,
    seen_findings: Arc<AtomicUsize>,
    summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
}

impl WorkerResultWriter for PauseAfterMidstreamWriter {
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

impl PauseAfterMidstreamWriter {
    fn observe(&self, batch: &FindingBatch) {
        if !batch.object_summaries.is_empty() {
            self.summaries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(batch.object_summaries.iter().cloned());
        }
        if !batch.findings.is_empty() {
            let total = self
                .seen_findings
                .fetch_add(batch.findings.len(), Ordering::AcqRel)
                + batch.findings.len();
            if total >= 5 {
                self.pause_signal.store(true, Ordering::Release);
            }
        }
    }
}

impl ResultSink for PauseAfterMidstreamSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        Ok(Box::new(PauseAfterMidstreamWriter {
            inner: self.inner.open_worker_writer(worker_id)?,
            pause_signal: Arc::clone(&self.pause_signal),
            seen_findings: Arc::clone(&self.seen_findings),
            summaries: Arc::clone(&self.summaries),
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
        self.checkpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(checkpoint.clone());
        self.inner.record_giant_file_checkpoint(checkpoint)
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.discarded_objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(object_id);
        self.inner.discard_staged_object(object_id)
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.inner.record_state_transition(state)
    }
}

#[test]
fn pause_during_non_striped_zip_extraction_discards_staged_and_resumes_cleanly() {
    use ads_extract::ZipWriter;
    use ads_store::{ObjectFilter, ObjectPageRequest, ObjectSort, ScanStore, ScanStoreConfig};
    use ads_types::{ReadPlan, compute_key_id};

    let tmp = TempDir::new().unwrap();
    let corpus = tmp.path().join("corpus");
    let store_root = tmp.path().join("store");
    std::fs::create_dir_all(&corpus).unwrap();

    // Build a multi-entry ZIP container (~40 entries, each with a distinct email + padding)
    // so midstream flush fires while extract_recursive is still iterating entries.
    let mut zip_writer = ZipWriter::new(Cursor::new(Vec::new()));
    let mut expected_emails = BTreeSet::new();
    for i in 0..40usize {
        let email = format!("zip_user_{i:02}@example.com");
        expected_emails.insert(email.clone());
        let body = format!("{pad}\n{email}\n{pad}\n", pad = "filler ".repeat(128));
        zip_writer
            .write_deflated_bytes(&format!("dir/entry_{i:02}.txt"), None, body.as_bytes())
            .unwrap();
    }
    let zip_bytes = zip_writer.finish().unwrap().into_inner();
    std::fs::write(corpus.join("bundle.zip"), &zip_bytes).unwrap();

    let plan = email_plan();
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let caps = PoolCapacities {
        compute_scratch: 8 * 1024 * 1024,
        chunk_slab_arena: 8 * 1024 * 1024,
        container_state: 8 * 1024 * 1024,
        // Small FindingsStream (8 KiB -> max_batch_bytes = 4 KiB) forces midstream flush
        // after ~10-15 entries inside the ZIP extraction loop.
        findings_stream: 8 * 1024,
    };
    let gov1 = make_governor_with_caps(MemoryProfile::Balanced, caps);
    let tel1 = Arc::new(TelemetryTracker::new());

    let store_cfg = ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000_000_000,
        key_id: compute_key_id(&[0u8; 32]),
        plan_fingerprint: [0x11; 32],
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
    let store1 = Arc::new(
        ScanStore::create_with_telemetry(
            &store_root,
            store_cfg,
            Arc::clone(&gov1),
            Arc::clone(&tel1),
        )
        .unwrap(),
    );

    let pause_signal = Arc::new(AtomicBool::new(false));
    let wrapper_sink = Arc::new(PauseAfterMidstreamSink {
        inner: Arc::clone(&store1) as Arc<dyn ResultSink>,
        pause_signal: Arc::clone(&pause_signal),
        seen_findings: Arc::new(AtomicUsize::new(0)),
        discarded_objects: Arc::new(Mutex::new(Vec::new())),
        checkpoints: Arc::new(Mutex::new(Vec::new())),
        summaries: Arc::new(Mutex::new(Vec::new())),
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![corpus.clone()])).unwrap();
    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        include_raw_values: ads_types::IncludeRawValues::Enabled,
        pause_signal: Some(Arc::clone(&pause_signal)),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::clone(&registry),
        gov1,
        wrapper_sink.clone(),
        Arc::clone(&tel1),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("pause during ZIP extraction must succeed without Cancelled error");

    assert_eq!(
        rep1.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(
        rep1.objects_processed, 0,
        "paused and discarded ZIP must not count as finalized object"
    );
    assert!(
        !wrapper_sink
            .discarded_objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "discard_staged_object must be called when pausing mid-extraction"
    );
    assert!(
        wrapper_sink
            .checkpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "non-striped container pause must not write a GiantFileCheckpoint"
    );
    assert!(
        wrapper_sink
            .summaries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "paused ZIP must not emit Errored or Completed summary"
    );
    assert_eq!(tel1.snapshot().stats.errored_during_scan.count, 0);

    let scan_dir = store1.scan_dir().to_path_buf();
    store1.close();

    // Resume into the same ScanStore with pause_signal = false.
    let gov2 = make_governor_with_caps(MemoryProfile::Balanced, caps);
    let tel2 = Arc::new(TelemetryTracker::new());
    let store2 = Arc::new(
        ScanStore::open_for_resume_with_telemetry(&scan_dir, Arc::clone(&gov2), Arc::clone(&tel2))
            .unwrap(),
    );
    let resume_state = store2.export_resume_state();
    assert!(
        resume_state.completed_uris.is_empty(),
        "discarded ZIP must not be marked completed in resume_state: {:?}",
        resume_state.completed_uris
    );
    assert!(resume_state.giant_checkpoints.is_empty());

    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        include_raw_values: ads_types::IncludeRawValues::Enabled,
        resume_state: Some(resume_state),
        ..PipelineConfig::default()
    })
    .run(
        &source,
        plan,
        registry,
        gov2,
        Arc::clone(&store2) as Arc<dyn ResultSink>,
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(rep2.objects_processed, 1);

    let summary = store2.finalize().unwrap();
    assert_eq!(summary.errored_objects, 0);
    store2.close();

    let ro = ScanStore::open_readonly(&scan_dir).unwrap();
    let page = ro.query_objects(&ObjectPageRequest {
        filter: ObjectFilter::default(),
        sort: ObjectSort::FindingsDesc,
        offset: 0,
        limit: 100,
        anchor_object_id: None,
        include_facets: false,
    });
    assert_eq!(page.rows.len(), 1);
    let findings = ro.read_object_findings(page.rows[0].object_id).unwrap();
    assert_eq!(
        findings.len(),
        40,
        "expected exactly 40 findings with 0 duplicates and 0 omissions, got {}",
        findings.len()
    );
    let actual_emails: BTreeSet<String> =
        findings.into_iter().filter_map(|f| f.raw_value).collect();
    assert_eq!(actual_emails, expected_emails);
}

#[test]
fn pause_during_cp1251_extraction_in_cpu_worker_discards_and_resumes_cleanly() {
    // Build a ~760 KiB CP1251-encoded text file (contains 0xE0 Cyrillic bytes so UTF-8 striping
    // is NOT used and small-slab buffering is bypassed; it streams via 256 KiB chunks in CPU worker).
    // Include 80 distinct emails across ~760 KiB and trigger pause mid-extraction on chunk 2 (offset 256 KiB).
    let mut cp1251_bytes = Vec::new();
    let mut expected_emails = BTreeSet::new();
    for i in 0..80usize {
        cp1251_bytes.extend(std::iter::repeat_n(b'\xe0', 9500));
        let email = format!(" cp1251_{i:02}@example.com ");
        expected_emails.insert(email.trim().to_owned());
        cp1251_bytes.extend_from_slice(email.as_bytes());
    }
    assert!(cp1251_bytes.len() > 600 * 1024);

    let pause_signal = Arc::new(AtomicBool::new(false));
    let pause_on_read = Arc::clone(&pause_signal);
    let mut source1 = MemoryDataSource::default();
    source1.add_text_file(
        "mem://legacy_1251.txt",
        cp1251_bytes.clone(),
        None,
        Some(Arc::new(move |offset, _len| {
            // `read_probe_head_and_tail` in I/O worker reads offset 0 and tail (~696 KiB);
            // `TextExtractor` reads 256 KiB chunks at 0, 256 KiB, 512 KiB...
            if (256 * 1024..600 * 1024).contains(&offset) {
                pause_on_read.store(true, Ordering::Release);
            }
        })),
    );

    let gov1 = make_governor(MemoryProfile::Balanced);
    let tel1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&gov1), Arc::clone(&tel1)));

    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        include_raw_values: ads_types::IncludeRawValues::Enabled,
        pause_signal: Some(Arc::clone(&pause_signal)),
        ..PipelineConfig::default()
    })
    .run(
        &source1,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov1,
        sink1.clone(),
        Arc::clone(&tel1),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("pause during CP1251 extraction must succeed");

    assert_eq!(
        rep1.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(rep1.objects_processed, 0);
    assert_ne!(sink1.discarded_objects(), Vec::<u64>::new());
    assert_eq!(sink1.emitted_summaries(), Vec::new());
    assert_eq!(sink1.checkpoints(), Vec::new());
    assert_eq!(tel1.snapshot().stats.errored_during_scan.count, 0);
    assert_eq!(sink1.inner.indexed_findings(), Vec::new());

    // Resume with empty completed_uris (nothing completed before pause)
    let mut source2 = MemoryDataSource::default();
    source2.add_text_file("mem://legacy_1251.txt", cp1251_bytes, None, None);
    let gov2 = make_governor(MemoryProfile::Balanced);
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&gov2), Arc::clone(&tel2)));
    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        stripe_split_threshold_bytes: 2 * 1024 * 1024,
        include_raw_values: ads_types::IncludeRawValues::Enabled,
        resume_state: Some(ResumeState {
            epoch: 1,
            ..ResumeState::default()
        }),
        ..PipelineConfig::default()
    })
    .run(
        &source2,
        email_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        sink2.clone(),
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(rep2.objects_processed, 1);
    let summary = sink2.finalize().unwrap();
    assert_eq!(summary.total_occurrences, 80);
    let actual_emails: BTreeSet<String> = sink2
        .inner
        .indexed_findings()
        .into_iter()
        .filter_map(|f| f.raw_value)
        .collect();
    assert_eq!(actual_emails, expected_emails);
}

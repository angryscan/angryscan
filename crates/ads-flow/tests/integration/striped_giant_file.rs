#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use ads_detect::{
    DetectionPlan, DetectionScratch, ScanProfile, ScratchBudget, scan_text_with_profile,
};
use ads_extract::{ExtractorRegistry, sanitize_utf8_with_sub};
use ads_flow::{
    DEFAULT_STRIPE_SIZE_BYTES, DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES, DataSource, DataSourceError,
    DiscoveredObject, DiscoveryEvent, FsDataSource, FsDiscoveryConfig, OpenedObject,
    PipelineConfig, PipelineError, RandomAccessSource, ScanPipeline,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities, PoolKind};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    ErrorKind, FindingBatch, FindingRecord, MemoryBackedResultSink, ObjectScanSummary,
    ObjectStatus, ResultSink, ScanProgressSnapshot, ScanSummary, SinkError, TelemetryTracker,
    WorkerResultWriter,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, IncludeRawValues, Locator, LocatorSegment,
    NORMALIZER_VERSION_V1, Normalizer, PluginFaultSummary, ReadPlan, compute_key_id,
    compute_value_hmac,
};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

const STRIPE_SIZE: usize = 512 * 1024;

fn build_signed_pack_bytes(detectors: &[ciborium::Value]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.test.striping",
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
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let vk = sk.verifying_key();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    Arc::new(Pack::from_bytes(pack_bytes, &trust, &PackLoadLimits::default()).unwrap())
}

fn multi_detector_plan() -> Arc<DetectionPlan> {
    static PLAN: OnceLock<Arc<DetectionPlan>> = OnceLock::new();
    Arc::clone(PLAN.get_or_init(|| {
        // 1. Email detector (ASCII lowercase normalizer)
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

        // 2. Context-dependent token detector (`токен` within left_ctx = 32 boosts confidence above threshold)
        let mut ctx_weights = BTreeMap::new();
        ctx_weights.insert(String::from("токен"), 2.0);
        let token_scoring = ScoringConfig {
            prior: -1.0,
            report_threshold: 0.65,
            pattern_llr: 1.0, // sigmoid(0.0) = 0.50 < 0.65 without context; sigmoid(2.0) = 0.88 >= 0.65 with "токен"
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

        // 3. Overlapping weak vs strong spans for cross-boundary conflict-resolution chain tests:
        //    - weak_span: `CHAIN-[0-9]{4}-[0-9]{4}` (ll = 2.0)
        //    - mid_span: `[0-9]{4}-[0-9]{4}-[A-Z]{4}` (ll = 3.0)
        //    - strong_span: `[A-Z]{4}-END-[0-9]{4}` (ll = 5.0)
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

        let bytes = build_signed_pack_bytes(&[email_det, token_det, weak_det, mid_det, strong_det]);
        let pack = load_pack(&bytes);
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }))
}

#[derive(Debug, Clone)]
enum SinkEvent {
    EmitFindings {
        worker_id: usize,
        count: usize,
    },
    Flush {
        worker_id: usize,
    },
    Summary {
        worker_id: usize,
        summary: Box<ObjectScanSummary>,
    },
}

struct InstrumentedState {
    inner: Arc<MemoryBackedResultSink>,
    events: Mutex<Vec<SinkEvent>>,
    snapshots: Mutex<Vec<ScanProgressSnapshot>>,
}

struct InstrumentedSink {
    state: Arc<InstrumentedState>,
}

impl InstrumentedSink {
    fn new(inner: Arc<MemoryBackedResultSink>) -> Self {
        Self {
            state: Arc::new(InstrumentedState {
                inner,
                events: Mutex::new(Vec::new()),
                snapshots: Mutex::new(Vec::new()),
            }),
        }
    }

    fn events(&self) -> Vec<SinkEvent> {
        self.state
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn snapshots(&self) -> Vec<ScanProgressSnapshot> {
        self.state
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl InstrumentedState {
    fn record_snapshot(&self) {
        let snap = self.inner.progress_snapshot();
        self.snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(snap);
    }
}

impl ResultSink for InstrumentedSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        let inner_writer = self.state.inner.open_worker_writer(worker_id)?;
        Ok(Box::new(InstrumentedWriter {
            worker_id,
            inner: inner_writer,
            state: Arc::clone(&self.state),
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        self.state.inner.report_plugin_fault(fault)
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.state.inner.progress_snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        self.state.inner.finalize()
    }

    fn close(&self) {
        self.state.inner.close();
    }
}

struct InstrumentedWriter {
    worker_id: usize,
    inner: Box<dyn WorkerResultWriter>,
    state: Arc<InstrumentedState>,
}

impl WorkerResultWriter for InstrumentedWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.record_batch(&batch);
        self.inner.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.record_batch(&batch);
        self.inner.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.state
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(SinkEvent::Flush {
                worker_id: self.worker_id,
            });
        self.state.record_snapshot();
        self.inner.flush()
    }
}

impl InstrumentedWriter {
    fn record_batch(&self, batch: &FindingBatch) {
        let mut events = self
            .state
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !batch.findings.is_empty() {
            events.push(SinkEvent::EmitFindings {
                worker_id: self.worker_id,
                count: batch.findings.len(),
            });
        }
        for summary in &batch.object_summaries {
            events.push(SinkEvent::Summary {
                worker_id: self.worker_id,
                summary: Box::new(summary.clone()),
            });
        }
        drop(events);
        self.state.record_snapshot();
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
    let filler = "без секретов данные кириллица текст ";
    while buf.len() < target_len {
        let remaining = target_len - buf.len();
        if remaining >= filler.len() {
            buf.extend_from_slice(filler.as_bytes());
        } else {
            buf.extend_from_slice(&vec![b'a'; remaining]);
        }
    }
    assert_eq!(buf.len(), target_len);
}

#[test]
fn striped_giant_file_matches_single_threaded_oracle_and_enforces_flush_barrier() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("giant_utf8.txt");

    // Build an 8 MiB file (16 * 512 KiB) with:
    // - Cyrillic filler
    // - > 9,000 unique emails spread across all 16 stripes (exercises BoundedDistinctCounter HLL)
    // - Findings straddling exact 512 KiB stripe boundaries
    // - Cross-boundary context ("токен " before 512 KiB, "TOK-..." after 512 KiB)
    // - Cross-boundary multi-byte Cyrillic char and overlapping conflict chain
    let total_stripes = 16usize;
    let target_total_len = total_stripes * STRIPE_SIZE;
    let mut raw = Vec::with_capacity(target_total_len);

    let mut unique_idx = 0usize;
    for stripe in 0..total_stripes {
        let stripe_start = stripe * STRIPE_SIZE;
        let next_boundary = (stripe + 1) * STRIPE_SIZE;

        // Add ~600 unique emails inside the interior of each stripe (16 * 600 = 9600 unique values > 8192).
        for k in 0..600 {
            let entry = format!(" user{unique_idx:05}@domain{stripe:02}.example.com Кириллица ");
            unique_idx += 1;
            if raw.len() + entry.len() + 128 < next_boundary {
                raw.extend_from_slice(entry.as_bytes());
            }
            if k % 50 == 0 && raw.len() + 64 < next_boundary {
                let tok = format!(" токен TOK-{unique_idx:08X} ");
                raw.extend_from_slice(tok.as_bytes());
            }
        }

        if stripe + 1 < total_stripes {
            // Place specific boundary-straddling constructs right on `next_boundary`.
            match stripe % 4 {
                0 => {
                    // Email straddling `next_boundary`: e.g. 6 bytes before, rest after.
                    let pad_target = next_boundary.saturating_sub(6);
                    pad_to_exact_bytes(&mut raw, pad_target);
                    raw.extend_from_slice(b" bnd");
                    let cross = format!("u{stripe:02}@cross-stripe.org ");
                    raw.extend_from_slice(cross.as_bytes());
                }
                1 => {
                    // Multi-byte Cyrillic char (`Я` = 2 bytes) straddling `next_boundary - 1 .. next_boundary + 1`,
                    // followed immediately by an email.
                    let pad_target = next_boundary.saturating_sub(1);
                    pad_to_exact_bytes(&mut raw, pad_target);
                    raw.extend_from_slice("Я".as_bytes());
                    let post = format!(" cyr{stripe:02}@boundary.ru ");
                    raw.extend_from_slice(post.as_bytes());
                }
                2 => {
                    // Context keyword `"токен "` before `next_boundary`, `"TOK-..."` right after `next_boundary`.
                    let ctx_word = " токен ";
                    let pad_target = next_boundary.saturating_sub(ctx_word.len());
                    pad_to_exact_bytes(&mut raw, pad_target);
                    raw.extend_from_slice(ctx_word.as_bytes());
                    let tok = format!("TOK-ABCD{stripe:04} ");
                    raw.extend_from_slice(tok.as_bytes());
                }
                3 => {
                    // Chain of 3 overlapping spans across `next_boundary`:
                    // `CHAIN-1234-5678-WXYZ-END-9999`
                    // - `CHAIN-1234-5678` (weak)
                    // - `1234-5678-WXYZ` (mid, straddles boundary)
                    // - `WXYZ-END-9999` (strong, suppresses mid, freeing weak!)
                    let pad_target = next_boundary.saturating_sub(13);
                    pad_to_exact_bytes(&mut raw, pad_target);
                    raw.extend_from_slice(b"CHAIN-1234-5678-WXYZ-END-9999 ");
                }
                _ => unreachable!(),
            }
        } else {
            pad_to_exact_bytes(&mut raw, target_total_len - 32);
            raw.extend_from_slice(b" tail_end@example.com eof_marker");
        }
        assert!(raw.len() > stripe_start);
    }
    assert_eq!(raw.len(), target_total_len);
    let full_text = std::str::from_utf8(&raw).expect("valid UTF-8").to_owned();
    fs::write(&file_path, &raw).unwrap();

    let plan = multi_detector_plan();
    let master_key = [9u8; 32];
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        512 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let inst_sink = Arc::new(InstrumentedSink::new(Arc::clone(&mem_sink)));
    let sink: Arc<dyn ResultSink> = inst_sink.clone();

    // Background observer thread sampling TelemetryTracker during scan to catch live progress.
    let stop_obs = Arc::new(AtomicBool::new(false));
    let stop_obs_bg = Arc::clone(&stop_obs);
    let tel_bg = Arc::clone(&telemetry);
    let obs_samples = Arc::new(Mutex::new(Vec::<ScanProgressSnapshot>::new()));
    let obs_samples_bg = Arc::clone(&obs_samples);
    let obs_handle = thread::spawn(move || {
        while !stop_obs_bg.load(Ordering::Relaxed) {
            obs_samples_bg
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(tel_bg.snapshot());
            thread::sleep(Duration::from_millis(2));
        }
    });

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![file_path.clone()])).unwrap();
    let report = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        scan_profile: ScanProfile::Balanced,
        read_plan: ReadPlan::Full,
        include_raw_values: IncludeRawValues::Enabled,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        sink,
        Arc::clone(&telemetry),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    stop_obs.store(true, Ordering::Relaxed);
    obs_handle.join().unwrap();

    let summary = inst_sink.finalize().unwrap();
    let actual_records = mem_sink.indexed_findings();
    let indexed_objs = mem_sink.indexed_objects();
    assert_eq!(indexed_objs.len(), 1);
    let obj_summary = &indexed_objs[0];

    let expected = oracle_findings(&plan, &full_text, 0, &obj_summary.uri, &master_key);
    let actual = normalize_records(actual_records);

    assert_eq!(
        actual.len(),
        expected.len(),
        "finding count mismatch vs single-threaded oracle"
    );
    assert_eq!(
        actual, expected,
        "100% byte-for-byte finding equivalence mismatch"
    );

    // Check report & summary metadata
    assert_eq!(report.cpu_threads_spawned, 4);
    assert_eq!(report.objects_processed, 1);
    assert_eq!(report.findings_emitted, expected.len() as u64);
    assert_eq!(obj_summary.status, ObjectStatus::Affected);
    assert_eq!(obj_summary.total_bytes, raw.len() as u64);
    assert_eq!(obj_summary.scanned_bytes, raw.len() as u64);
    assert_eq!(obj_summary.occurrence_count, expected.len() as u64);
    assert_eq!(obj_summary.format.as_deref(), Some("text"));
    assert_eq!(obj_summary.encoding.as_deref(), Some("UTF-8"));
    assert!(!obj_summary.estimated);
    assert!(
        obj_summary.distinct_value_count >= 8_192,
        "expected BoundedDistinctCounter HLL estimate >= 8192, got {}",
        obj_summary.distinct_value_count
    );
    assert_eq!(summary.byte_progress_ratio, 1.0);

    // Verify multi-worker participation and flush barrier strictly before ObjectScanSummary.
    let events = inst_sink.events();
    let summary_events: Vec<(usize, usize, &ObjectScanSummary)> = events
        .iter()
        .enumerate()
        .filter_map(|(idx, ev)| match ev {
            SinkEvent::Summary { worker_id, summary } => Some((idx, *worker_id, summary.as_ref())),
            _ => None,
        })
        .collect();
    assert_eq!(
        summary_events.len(),
        1,
        "ObjectScanSummary must arrive exactly once"
    );
    let (summary_idx, summary_wid, emitted_summary) = summary_events[0];
    assert_eq!(emitted_summary.object_id, obj_summary.object_id);
    assert!(summary_wid < 4);

    let mut workers_emitting_findings = BTreeSet::new();
    let mut last_emit_idx_by_worker: BTreeMap<usize, usize> = BTreeMap::new();
    let mut flushes_before_summary_by_worker: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut total_emitted_in_batches = 0usize;

    for (idx, ev) in events.iter().enumerate() {
        match ev {
            SinkEvent::EmitFindings { worker_id, count } => {
                assert!(
                    idx < summary_idx,
                    "findings emitted after ObjectScanSummary"
                );
                assert!(*count > 0);
                total_emitted_in_batches += *count;
                workers_emitting_findings.insert(*worker_id);
                last_emit_idx_by_worker.insert(*worker_id, idx);
            }
            SinkEvent::Flush { worker_id } if idx < summary_idx => {
                flushes_before_summary_by_worker
                    .entry(*worker_id)
                    .or_default()
                    .push(idx);
            }
            SinkEvent::Flush { .. } | SinkEvent::Summary { .. } => {}
        }
    }
    assert_eq!(total_emitted_in_batches, expected.len());

    assert!(
        workers_emitting_findings.len() >= 2,
        "expected >= 2 CPU workers to participate in giant file findings emission, got {workers_emitting_findings:?}"
    );

    for (wid, last_emit_idx) in &last_emit_idx_by_worker {
        let flushes = flushes_before_summary_by_worker
            .get(wid)
            .expect("worker that emitted findings must call flush() before ObjectScanSummary");
        assert!(
            flushes.iter().any(|&f_idx| f_idx > *last_emit_idx),
            "worker {wid} emitted findings at event {last_emit_idx} without a subsequent flush() before summary at {summary_idx}"
        );
    }

    // Verify ActiveObjectProgress was updated incrementally and byte_progress_ratio is monotonic up to 1.0.
    let mut all_snaps = inst_sink.snapshots();
    all_snaps.extend(
        obs_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..),
    );
    let saw_incremental_active = all_snaps.iter().any(|snap| {
        snap.active_objects
            .iter()
            .any(|ao| ao.scanned_bytes > 0 && ao.scanned_bytes < ao.total_bytes)
    });
    assert!(
        saw_incremental_active,
        "expected ActiveObjectProgress to update incrementally (0 < scanned_bytes < total_bytes)"
    );

    // Check monotonic byte_progress_ratio on synchronous sink snapshots
    let sink_snaps = inst_sink.snapshots();
    for pair in sink_snaps.windows(2) {
        assert!(
            pair[1].byte_progress_ratio + f64::EPSILON >= pair[0].byte_progress_ratio,
            "byte_progress_ratio regressed: {} -> {}",
            pair[0].byte_progress_ratio,
            pair[1].byte_progress_ratio
        );
    }
}

#[test]
fn striped_giant_file_dirty_utf8_cyrillic_boundary_and_chain() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("dirty_boundary.txt");

    // 2.5 MiB file (`5 * 512 KiB`) with:
    // - Boundary 1 (512 KiB): dirty UTF-8 byte `0xFF` immediately before an email straddling 512 KiB
    // - Boundary 2 (1 MiB): 4-byte UTF-8 emoji `😀` straddling 1 MiB, plus email right after
    // - Boundary 3 (1.5 MiB): Cyrillic `Я` straddling 1.5 MiB, plus `токен ` before & `TOK-...` after
    // - Boundary 4 (2 MiB): overlapping chain `CHAIN-1111-2222-ABCD-END-3333` across 2 MiB
    let total_len = 5 * STRIPE_SIZE;
    let mut raw = Vec::with_capacity(total_len);

    // Boundary 1: 512 KiB
    let b1 = STRIPE_SIZE;
    pad_to_exact_bytes(&mut raw, b1 - 10);
    raw.push(0xFF); // invalid UTF-8 byte -> must sanitize to 1-byte 0x1A, preserving 1:1 FileByteRange!
    raw.push(b' ');
    raw.extend_from_slice(b"dirty123@example.com "); // crosses b1

    // Boundary 2: 1 MiB
    let b2 = 2 * STRIPE_SIZE;
    pad_to_exact_bytes(&mut raw, b2 - 2);
    raw.extend_from_slice("😀".as_bytes()); // 4-byte emoji split across b2 (2 bytes before, 2 bytes after)
    raw.extend_from_slice(b" emoji_after@example.com ");

    // Boundary 3: 1.5 MiB
    let b3 = 3 * STRIPE_SIZE;
    let ctx_part = " токен ";
    pad_to_exact_bytes(&mut raw, b3 - ctx_part.len() - 1);
    raw.extend_from_slice(ctx_part.as_bytes());
    raw.extend_from_slice("Я".as_bytes()); // 2-byte Cyrillic split across b3
    raw.extend_from_slice(b" TOK-DIRTY9999 ");

    // Boundary 4: 2 MiB
    let b4 = 4 * STRIPE_SIZE;
    pad_to_exact_bytes(&mut raw, b4 - 13);
    raw.extend_from_slice(b"CHAIN-1111-2222-ABCD-END-3333 ");

    pad_to_exact_bytes(&mut raw, total_len);
    assert_eq!(raw.len(), total_len);
    fs::write(&file_path, &raw).unwrap();

    let sanitized_full = sanitize_utf8_with_sub(&raw).into_owned();
    assert_eq!(
        sanitized_full.len(),
        raw.len(),
        "0x1A sanitization must preserve 1:1 byte length"
    );

    let plan = multi_detector_plan();
    let master_key = [13u8; 32];
    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        256 * 1024 * 1024,
        None,
        4,
    ));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let source = FsDataSource::new(FsDiscoveryConfig::new(vec![file_path])).unwrap();
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        scan_profile: ScanProfile::Balanced,
        read_plan: ReadPlan::Full,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &source,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        Arc::clone(&mem_sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let summary = mem_sink.finalize().unwrap();
    assert_eq!(summary.affected_objects, 1);
    let obj = &mem_sink.indexed_objects()[0];
    let expected = oracle_findings(&plan, &sanitized_full, 0, &obj.uri, &master_key);
    let actual = normalize_records(mem_sink.indexed_findings());
    assert_eq!(actual, expected);

    // Ensure the dirty UTF-8 boundary email has exact 1:1 raw byte locator!
    let dirty_email_start = raw
        .windows(b"dirty123@example.com".len())
        .position(|w| w == b"dirty123@example.com")
        .unwrap() as u64;
    assert!(
        actual.iter().any(|(_, loc, _, _, _)| {
            loc.segments
                == [LocatorSegment::FileByteRange {
                    start: dirty_email_start,
                    end: dirty_email_start + b"dirty123@example.com".len() as u64,
                }]
        }),
        "missing exact 1:1 FileByteRange for finding after 0xFF at boundary"
    );
}

#[test]
fn striped_giant_file_clean_bom_and_non_striping_modes() {
    let dir = TempDir::new().unwrap();
    let plan = multi_detector_plan();
    let master_key = [21u8; 32];

    // 1. Clean 2.5 MiB file -> ObjectStatus::Clean, zero indexed objects, 100% progress.
    let clean_path = dir.path().join("clean_giant.txt");
    let mut clean_bytes = Vec::with_capacity(5 * STRIPE_SIZE);
    pad_to_exact_bytes(&mut clean_bytes, 5 * STRIPE_SIZE);
    fs::write(&clean_path, &clean_bytes).unwrap();

    let gov1 = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        256 * 1024 * 1024,
        None,
        4,
    ));
    let tel1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov1),
        Arc::clone(&tel1),
    ));
    let src1 = FsDataSource::new(FsDiscoveryConfig::new(vec![clean_path])).unwrap();
    let rep1 = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov1,
        Arc::clone(&sink1) as Arc<dyn ResultSink>,
        tel1,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let sum1 = sink1.finalize().unwrap();
    assert_eq!(rep1.objects_processed, 1);
    assert_eq!(rep1.findings_emitted, 0);
    assert_eq!(sum1.clean_objects, 1);
    assert_eq!(sum1.affected_objects, 0);
    assert_eq!(sum1.byte_progress_ratio, 1.0);
    assert_eq!(sink1.indexed_objects(), Vec::new());

    // 2. UTF-8 BOM + 2.5 MiB file with finding straddling 512 KiB post-BOM boundary.
    let bom_path = dir.path().join("bom_giant.txt");
    let mut bom_raw = vec![0xEF, 0xBB, 0xBF];
    pad_to_exact_bytes(&mut bom_raw, 3 + STRIPE_SIZE - 5);
    bom_raw.extend_from_slice(b" bom_user@example.com ");
    pad_to_exact_bytes(&mut bom_raw, 3 + 5 * STRIPE_SIZE);
    fs::write(&bom_path, &bom_raw).unwrap();

    let gov2 = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        256 * 1024 * 1024,
        None,
        4,
    ));
    let tel2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov2),
        Arc::clone(&tel2),
    ));
    let src2 = FsDataSource::new(FsDiscoveryConfig::new(vec![bom_path])).unwrap();
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov2,
        Arc::clone(&sink2) as Arc<dyn ResultSink>,
        tel2,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let sum2 = sink2.finalize().unwrap();
    assert_eq!(sum2.affected_objects, 1);
    let obj2 = &sink2.indexed_objects()[0];
    assert_eq!(obj2.scanned_bytes, bom_raw.len() as u64);
    let expected2 = oracle_findings(
        &plan,
        std::str::from_utf8(&bom_raw[3..]).unwrap(),
        3,
        &obj2.uri,
        &master_key,
    );
    assert_eq!(normalize_records(sink2.indexed_findings()), expected2);

    // 3. FastScan on >= 2 MiB UTF-8 file must NOT activate full striping (`estimated == true`, `FAST_SCANNED`).
    let fast_path = dir.path().join("fast_giant.txt");
    fs::write(&fast_path, &bom_raw[3..]).unwrap();
    let gov3 = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        256 * 1024 * 1024,
        None,
        4,
    ));
    let tel3 = Arc::new(TelemetryTracker::new());
    let sink3 = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov3),
        Arc::clone(&tel3),
    ));
    let src3 = FsDataSource::new(FsDiscoveryConfig::new(vec![fast_path])).unwrap();
    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        read_plan: ReadPlan::FastScan {
            seed: 42,
            num_windows: 2,
            window_size: 4096,
        },
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &src3,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov3,
        Arc::clone(&sink3) as Arc<dyn ResultSink>,
        tel3,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let sum3 = sink3.finalize().unwrap();
    assert_eq!(sum3.clean_objects, 1);
}

#[test]
fn config_defaults_and_non_utf8_or_csv_fallback() {
    let cfg = PipelineConfig::default();
    assert_eq!(DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES, 2 * 1024 * 1024);
    assert_eq!(DEFAULT_STRIPE_SIZE_BYTES, 512 * 1024);
    assert_eq!(
        cfg.stripe_split_threshold_bytes,
        DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES
    );
    assert_eq!(cfg.stripe_size_bytes, DEFAULT_STRIPE_SIZE_BYTES);

    let dir = TempDir::new().unwrap();
    let plan = multi_detector_plan();

    // 1. Invalid `stripe_size_bytes = 0` must return `PipelineError::InvalidConfig`.
    let gov_err = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        64 * 1024 * 1024,
        None,
        2,
    ));
    let tel_err = Arc::new(TelemetryTracker::new());
    let sink_err = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov_err),
        Arc::clone(&tel_err),
    ));
    let src_err =
        FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let err = ScanPipeline::new(PipelineConfig {
        stripe_size_bytes: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src_err,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov_err,
        sink_err,
        tel_err,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap_err();
    assert!(matches!(err, PipelineError::InvalidConfig(_)));

    // 2. UTF-16LE >= 2 MiB must NOT take UTF-8 striping; must route via TextExtractor with UTF-16LE.
    let utf16_path = dir.path().join("giant_utf16.txt");
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    let msg = "user_utf16@example.com ";
    for &b in msg.as_bytes() {
        utf16_bytes.push(b);
        utf16_bytes.push(0);
    }
    while utf16_bytes.len() < 5 * STRIPE_SIZE {
        utf16_bytes.push(b' ');
        utf16_bytes.push(0);
    }
    fs::write(&utf16_path, &utf16_bytes).unwrap();

    // 3. CSV >= 2 MiB must NOT take `builtin.text` striping; must route via `builtin.csv`.
    let csv_path = dir.path().join("giant.csv");
    let mut csv_bytes = String::from("id,email\n1,csv_user@example.com\n");
    while csv_bytes.len() < 5 * STRIPE_SIZE {
        csv_bytes.push_str("2,clean_row_data\n");
    }
    fs::write(&csv_path, csv_bytes.as_bytes()).unwrap();

    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        256 * 1024 * 1024,
        None,
        4,
    ));
    let tel = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov),
        Arc::clone(&tel),
    ));
    let src = FsDataSource::new(FsDiscoveryConfig::new(vec![utf16_path, csv_path])).unwrap();
    let rep = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        plan,
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        Arc::clone(&sink) as Arc<dyn ResultSink>,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let sum = sink.finalize().unwrap();
    assert_eq!(rep.objects_processed, 2);
    assert_eq!(sum.affected_objects, 2);
    let objs = sink.indexed_objects();
    assert!(
        objs.iter()
            .any(|o| o.encoding.as_deref() == Some("UTF-16LE"))
    );
    assert!(objs.iter().any(|o| o.format.as_deref() == Some("csv")));
}

#[test]
fn striped_giant_file_mixed_with_small_files_and_tight_pool_d_backpressure() {
    let dir = TempDir::new().unwrap();
    let giant_path = dir.path().join("00_giant.txt");
    let mut raw = Vec::with_capacity(6 * STRIPE_SIZE);
    for s in 0..6usize {
        let target = (s + 1) * STRIPE_SIZE;
        for i in 0..50usize {
            let line = format!(" item_{s}_{i}@example.com ");
            raw.extend_from_slice(line.as_bytes());
        }
        pad_to_exact_bytes(&mut raw, target);
    }
    fs::write(&giant_path, &raw).unwrap();

    for i in 0..20usize {
        let p = dir.path().join(format!("small_{i:02}.txt"));
        fs::write(&p, format!("small_{i}@example.com\n")).unwrap();
    }

    // Tight Pool B (3 MiB) + tight Pool D (64 KiB) with background drainer to test deadlock freedom.
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Quiet,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 21 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 16 * 1024 * 1024,
            chunk_slab_arena: 3 * 1024 * 1024,
            container_state: 1024 * 1024,
            findings_stream: 64 * 1024,
        },
        container_admission_slots: 2,
        cpu_threads: 4,
        io_threads: 1,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let stop_drain = Arc::new(AtomicBool::new(false));
    let stop_drain_bg = Arc::clone(&stop_drain);
    let drain_sink = Arc::clone(&mem_sink);
    let drainer = thread::spawn(move || {
        while !stop_drain_bg.load(Ordering::Relaxed) {
            if drain_sink.drain_one().is_none() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        drain_sink.drain_all();
    });

    let src = FsDataSource::new(FsDiscoveryConfig::new(vec![dir.path().to_path_buf()])).unwrap();
    let rep = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        multi_detector_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        Arc::clone(&mem_sink) as Arc<dyn ResultSink>,
        telemetry,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    stop_drain.store(true, Ordering::Relaxed);
    drainer.join().unwrap();

    let summary = mem_sink.finalize().unwrap();
    assert_eq!(rep.objects_processed, 21);
    assert_eq!(summary.affected_objects, 21);
    assert_eq!(summary.byte_progress_ratio, 1.0);
    assert_eq!(mem_sink.indexed_findings().len(), 320);
}

#[test]
fn striped_giant_file_midstream_io_error_emits_single_errored_summary() {
    struct FailingMiddleSource {
        data: Vec<u8>,
        fail_start: u64,
        fail_end: u64,
        stripe0_read: AtomicBool,
    }

    impl RandomAccessSource for FailingMiddleSource {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let end = offset.saturating_add(buf.len() as u64);
            // Fail only in the middle range so 8 KiB head and tail probes succeed and striping activates,
            // and wait for stripe 0's full read so `scanned_bytes > 0` is 100% deterministic.
            if offset < self.fail_end && end > self.fail_start {
                for _ in 0..5000 {
                    if self.stripe0_read.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated mid-file permission denied",
                ));
            }
            let start = usize::try_from(offset).unwrap_or(Vec::len(&self.data));
            let avail = &self.data[start..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            if offset == 0 && buf.len() > 8192 {
                self.stripe0_read.store(true, Ordering::Release);
            }
            Ok(n)
        }
    }

    struct FailingDataSource {
        src: Arc<FailingMiddleSource>,
    }

    impl DataSource for FailingDataSource {
        fn source_id(&self) -> &'static str {
            "failing"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("failing://giant.txt"),
                source_id: String::from("failing"),
                file_name: Some(String::from("giant.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.src.len(),
                source_fingerprint: None,
                opaque_key: String::from("giant"),
            }));
            Ok(())
        }

        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(
                Arc::clone(&self.src) as Arc<dyn RandomAccessSource>
            ))
        }
    }

    // 6 stripes (`3 MiB`), with valid finding in stripe 0 and I/O failure only in middle `[2*512 KiB, 4*512 KiB)`.
    // Using `io_threads = 1, cpu_threads = 1`? No: `cpu_threads = 2` activates striping; let's use `cpu_threads = 4`
    // and ensure stripe 0 succeeds, while any read hitting `[2*512 KiB, 4*512 KiB)` fails.
    let mut data = Vec::with_capacity(6 * STRIPE_SIZE);
    data.extend_from_slice(b"first_stripe@example.com ");
    pad_to_exact_bytes(&mut data, 6 * STRIPE_SIZE);

    let ds = FailingDataSource {
        src: Arc::new(FailingMiddleSource {
            data,
            fail_start: (2 * STRIPE_SIZE) as u64,
            fail_end: (4 * STRIPE_SIZE) as u64,
            stripe0_read: AtomicBool::new(false),
        }),
    };

    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        128 * 1024 * 1024,
        None,
        4,
    ));
    let tel = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov),
        Arc::clone(&tel),
    ));
    let inst_sink = Arc::new(InstrumentedSink::new(Arc::clone(&mem_sink)));

    let rep = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        ..PipelineConfig::default()
    })
    .run(
        &ds,
        multi_detector_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        Arc::clone(&inst_sink) as Arc<dyn ResultSink>,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sum = inst_sink.finalize().unwrap();
    assert_eq!(rep.objects_processed, 1);
    assert_eq!(sum.errored_objects, 1);
    assert_eq!(sum.byte_progress_ratio, 1.0);
    let objs = mem_sink.indexed_objects();
    assert_eq!(objs.len(), 1);
    assert_eq!(objs[0].status, ObjectStatus::Errored);
    assert_eq!(objs[0].error_kind, Some(ErrorKind::PermissionDenied));
    assert!(
        objs[0].scanned_bytes > 0,
        "expected striped execution before mid-file error (scanned_bytes > 0)"
    );

    let events = inst_sink.events();
    let summary_idx = events
        .iter()
        .position(|ev| matches!(ev, SinkEvent::Summary { .. }))
        .expect("single ObjectScanSummary expected");
    assert_eq!(
        events
            .iter()
            .filter(|ev| matches!(ev, SinkEvent::Summary { .. }))
            .count(),
        1
    );
    // If stripe 0 emitted its partial finding before abort, its flush must precede Summary.
    let mut last_emit_by_worker: BTreeMap<usize, usize> = BTreeMap::new();
    let mut flushes_by_worker: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, ev) in events.iter().enumerate() {
        match ev {
            SinkEvent::EmitFindings { worker_id, .. } => {
                assert!(idx < summary_idx);
                last_emit_by_worker.insert(*worker_id, idx);
            }
            SinkEvent::Flush { worker_id } if idx < summary_idx => {
                flushes_by_worker.entry(*worker_id).or_default().push(idx);
            }
            _ => {}
        }
    }
    for (wid, emit_idx) in last_emit_by_worker {
        assert!(
            flushes_by_worker
                .get(&wid)
                .is_some_and(|fs| fs.iter().any(|&f| f > emit_idx)),
            "worker {wid} did not flush before ObjectScanSummary(Errored)"
        );
    }
}

#[test]
fn pool_b_no_deadlock_between_small_200k_slabs_and_giant_stripes() {
    // Emit a giant 16 MiB file first (32 stripes), wait for striping to be in-flight on CPU workers,
    // and then emit 20 x 200 KiB files (`256 KiB` slab class = 5 MiB > 3 MiB `chunk_slab_arena`)
    // so `io_threads` would exhaust Pool B while CPU workers are calling `acquire_stripe_buffer`.
    struct GiantThenSmallSource {
        giant: Arc<Vec<u8>>,
        smalls: Vec<Vec<u8>>,
        first_stripe_read: Arc<AtomicBool>,
    }

    struct NotifyingSource {
        data: Arc<Vec<u8>>,
        first_read: Arc<AtomicBool>,
    }

    impl RandomAccessSource for NotifyingSource {
        fn len(&self) -> u64 {
            Vec::len(&self.data) as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset > 8192 && offset < Vec::len(&self.data) as u64 - 8192 {
                self.first_read.store(true, Ordering::Release);
                thread::sleep(Duration::from_millis(20));
            }
            let start = usize::try_from(offset).unwrap_or(Vec::len(&self.data));
            let avail = &self.data[start..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
    }

    impl DataSource for GiantThenSmallSource {
        fn source_id(&self) -> &'static str {
            "poolb"
        }

        fn discover(
            &self,
            cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let ok = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("poolb://00_giant.txt"),
                source_id: String::from("poolb"),
                file_name: Some(String::from("00_giant.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: Vec::len(&self.giant) as u64,
                source_fingerprint: None,
                opaque_key: String::from("giant"),
            }));
            if !ok {
                return Ok(());
            }
            while !self.first_stripe_read.load(Ordering::Acquire) && !cancel() {
                thread::sleep(Duration::from_millis(2));
            }
            for (i, buf) in self.smalls.iter().enumerate() {
                if cancel() {
                    break;
                }
                if !emit(DiscoveryEvent::Object(DiscoveredObject {
                    uri: format!("poolb://small_{i:02}.txt"),
                    source_id: String::from("poolb"),
                    file_name: Some(format!("small_{i:02}.txt")),
                    extension: Some(String::from("txt")),
                    mime_hint: Some(String::from("text/plain")),
                    total_bytes: buf.len() as u64,
                    source_fingerprint: None,
                    opaque_key: format!("small_{i}"),
                })) {
                    break;
                }
            }
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            if object.opaque_key == "giant" {
                Ok(OpenedObject::RandomAccess(Arc::new(NotifyingSource {
                    data: Arc::clone(&self.giant),
                    first_read: Arc::clone(&self.first_stripe_read),
                })))
            } else {
                let idx: usize = object
                    .opaque_key
                    .strip_prefix("small_")
                    .unwrap()
                    .parse()
                    .unwrap();
                Ok(OpenedObject::RandomAccess(Arc::new(NotifyingSource {
                    data: Arc::new(self.smalls[idx].clone()),
                    first_read: Arc::new(AtomicBool::new(false)),
                })))
            }
        }
    }

    let mut giant = Vec::with_capacity(32 * STRIPE_SIZE);
    for s in 0..32usize {
        let target = (s + 1) * STRIPE_SIZE;
        let line = format!(" giant_stripe_{s}@example.com ");
        giant.extend_from_slice(line.as_bytes());
        pad_to_exact_bytes(&mut giant, target);
    }

    let mut smalls = Vec::with_capacity(20);
    for i in 0..20usize {
        let mut body = format!("small200k_{i:02}@example.com\n").into_bytes();
        pad_to_exact_bytes(&mut body, 200 * 1024);
        smalls.push(body);
    }

    let src = GiantThenSmallSource {
        giant: Arc::new(giant),
        smalls,
        first_stripe_read: Arc::new(AtomicBool::new(false)),
    };

    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Quiet,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 21 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 16 * 1024 * 1024,
            chunk_slab_arena: 3 * 1024 * 1024,
            container_state: 1024 * 1024,
            findings_stream: 1024 * 1024,
        },
        container_admission_slots: 2,
        cpu_threads: 4,
        io_threads: 2,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));

    let cancel = Arc::new(AtomicBool::new(false));
    let watchdog_cancel = Arc::clone(&cancel);
    let done = Arc::new(AtomicBool::new(false));
    let watchdog_done = Arc::clone(&done);
    let watchdog = thread::spawn(move || {
        for _ in 0..80 {
            if watchdog_done.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        watchdog_cancel.store(true, Ordering::Relaxed);
    });

    let rep = ScanPipeline::new(PipelineConfig {
        io_threads: 2,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        queue_capacity: 64,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        multi_detector_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        governor,
        Arc::clone(&mem_sink) as Arc<dyn ResultSink>,
        telemetry,
        cancel,
    );
    done.store(true, Ordering::Relaxed);
    watchdog.join().unwrap();

    let rep = rep.expect("must complete without Pool B cyclic deadlock");
    let sum = mem_sink.finalize().unwrap();
    assert_eq!(rep.objects_processed, 21);
    assert_eq!(sum.affected_objects, 21);
    assert_eq!(mem_sink.indexed_findings().len(), 52);
}

#[test]
fn zero_total_bytes_random_access_preserves_monotonic_progress() {
    struct UnknownLenSource {
        data: Vec<u8>,
        delay_ms: u64,
    }

    impl RandomAccessSource for UnknownLenSource {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.delay_ms > 0 && offset == 0 {
                thread::sleep(Duration::from_millis(self.delay_ms));
            }
            let start = usize::try_from(offset).unwrap_or(Vec::len(&self.data));
            let avail = &self.data[start..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
    }

    struct MixedZeroTotalDataSource {
        giant: Arc<UnknownLenSource>,
        small_bytes: Vec<u8>,
    }

    impl DataSource for MixedZeroTotalDataSource {
        fn source_id(&self) -> &'static str {
            "mixed"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("mixed://giant_zero_len.txt"),
                source_id: String::from("mixed"),
                file_name: Some(String::from("giant_zero_len.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: 0, // Unknown discovery length (`selected_for_scan` gets 0)
                source_fingerprint: None,
                opaque_key: String::from("giant"),
            }));
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("mixed://small.txt"),
                source_id: String::from("mixed"),
                file_name: Some(String::from("small.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.small_bytes.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("small"),
            }));
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            if object.opaque_key == "giant" {
                Ok(OpenedObject::RandomAccess(
                    Arc::clone(&self.giant) as Arc<dyn RandomAccessSource>
                ))
            } else {
                Ok(OpenedObject::RandomAccess(Arc::new(UnknownLenSource {
                    data: self.small_bytes.clone(),
                    delay_ms: 80,
                })))
            }
        }
    }

    let mut giant_data = Vec::with_capacity(5 * STRIPE_SIZE);
    giant_data.extend_from_slice(b"zero_meta@example.com ");
    pad_to_exact_bytes(&mut giant_data, 5 * STRIPE_SIZE);

    let mut small_bytes = b"small_meta@example.com ".to_vec();
    pad_to_exact_bytes(&mut small_bytes, 100 * 1024);

    let ds = MixedZeroTotalDataSource {
        giant: Arc::new(UnknownLenSource {
            data: giant_data,
            delay_ms: 0,
        }),
        small_bytes,
    };

    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        128 * 1024 * 1024,
        None,
        4,
    ));
    let tel = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov),
        Arc::clone(&tel),
    ));
    let inst_sink = Arc::new(InstrumentedSink::new(Arc::clone(&mem_sink)));

    ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        ..PipelineConfig::default()
    })
    .run(
        &ds,
        multi_detector_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        Arc::clone(&inst_sink) as Arc<dyn ResultSink>,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let snaps = inst_sink.snapshots();
    for pair in snaps.windows(2) {
        assert!(
            pair[1].byte_progress_ratio + f64::EPSILON >= pair[0].byte_progress_ratio,
            "byte_progress_ratio regressed with total_bytes == 0: {} -> {}",
            pair[0].byte_progress_ratio,
            pair[1].byte_progress_ratio
        );
    }
    let sum = inst_sink.finalize().unwrap();
    assert_eq!(sum.byte_progress_ratio, 1.0);
}

#[test]
fn active_stripe_registry_bounds_simultaneously_open_giant_files() {
    struct TrackedRaSource {
        data: Arc<Vec<u8>>,
        open_count: Arc<AtomicUsize>,
    }

    impl TrackedRaSource {
        fn new(data: Arc<Vec<u8>>, open_count: Arc<AtomicUsize>, peak_open: &AtomicUsize) -> Self {
            let cur = open_count.fetch_add(1, Ordering::AcqRel) + 1;
            peak_open.fetch_max(cur, Ordering::AcqRel);
            Self { data, open_count }
        }
    }

    impl Drop for TrackedRaSource {
        fn drop(&mut self) {
            self.open_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    impl RandomAccessSource for TrackedRaSource {
        fn len(&self) -> u64 {
            Vec::len(&self.data) as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            // Delay full stripe reads slightly so I/O workers race ahead and hit the active-file cap.
            if buf.len() > 8192 {
                thread::sleep(Duration::from_millis(3));
            }
            let start = usize::try_from(offset).unwrap_or(Vec::len(&self.data));
            let avail = &self.data[start..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
    }

    struct ManyGiantDataSource {
        files: Vec<Arc<Vec<u8>>>,
        open_count: Arc<AtomicUsize>,
        peak_open: Arc<AtomicUsize>,
    }

    impl DataSource for ManyGiantDataSource {
        fn source_id(&self) -> &'static str {
            "many_giant"
        }

        fn discover(
            &self,
            cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            for (idx, file) in self.files.iter().enumerate() {
                if cancel() {
                    break;
                }
                if !emit(DiscoveryEvent::Object(DiscoveredObject {
                    uri: format!("many://giant_{idx:02}.txt"),
                    source_id: String::from("many_giant"),
                    file_name: Some(format!("giant_{idx:02}.txt")),
                    extension: Some(String::from("txt")),
                    mime_hint: Some(String::from("text/plain")),
                    total_bytes: Vec::len(file) as u64,
                    source_fingerprint: None,
                    opaque_key: idx.to_string(),
                })) {
                    break;
                }
            }
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            let idx: usize = object.opaque_key.parse().unwrap();
            let ra = TrackedRaSource::new(
                Arc::clone(&self.files[idx]),
                Arc::clone(&self.open_count),
                &self.peak_open,
            );
            Ok(OpenedObject::RandomAccess(Arc::new(ra)))
        }
    }

    let file_count = 16usize;
    let stripes_per_file = 4usize; // 2 MiB >= DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES
    let mut files = Vec::with_capacity(file_count);
    for idx in 0..file_count {
        let mut raw = Vec::with_capacity(stripes_per_file * STRIPE_SIZE);
        for s in 0..stripes_per_file {
            let entry = format!(" g{idx:02}_s{s}@example.com ");
            raw.extend_from_slice(entry.as_bytes());
            pad_to_exact_bytes(&mut raw, (s + 1) * STRIPE_SIZE);
        }
        files.push(Arc::new(raw));
    }

    let open_count = Arc::new(AtomicUsize::new(0));
    let peak_open = Arc::new(AtomicUsize::new(0));
    let src = ManyGiantDataSource {
        files,
        open_count: Arc::clone(&open_count),
        peak_open: Arc::clone(&peak_open),
    };

    let cpu_threads = 2usize;
    let io_threads = 2usize;
    let max_active_striped = cpu_threads.max(2);

    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::Quiet,
        128 * 1024 * 1024,
        None,
        cpu_threads,
    ));
    let tel = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov),
        Arc::clone(&tel),
    ));

    let rep = ScanPipeline::new(PipelineConfig {
        io_threads,
        cpu_threads,
        memory_profile: MemoryProfile::Quiet,
        queue_capacity: 64,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        multi_detector_plan(),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        gov,
        Arc::clone(&mem_sink) as Arc<dyn ResultSink>,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sum = mem_sink.finalize().unwrap();
    assert_eq!(rep.objects_processed, file_count as u64);
    assert_eq!(sum.affected_objects, file_count as u64);
    assert_eq!(
        mem_sink.indexed_findings().len(),
        file_count * stripes_per_file
    );
    assert_eq!(open_count.load(Ordering::Acquire), 0);

    let observed_peak = peak_open.load(Ordering::Acquire);
    assert!(
        observed_peak <= max_active_striped + io_threads,
        "peak simultaneously open giant RandomAccessSources {observed_peak} exceeded bound {}",
        max_active_striped + io_threads
    );
}

#[test]
fn giant_file_falls_back_to_streaming_when_chunk_slab_arena_smaller_than_stripe() {
    struct InspectingRaSource {
        data: Vec<u8>,
        max_read_len: Arc<AtomicUsize>,
        gov: Arc<MemoryGovernor>,
        saw_pool_b_used: Arc<AtomicBool>,
    }

    impl RandomAccessSource for InspectingRaSource {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.max_read_len.fetch_max(buf.len(), Ordering::AcqRel);
            if self.gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes > 0 {
                self.saw_pool_b_used.store(true, Ordering::Release);
            }
            let start = usize::try_from(offset).unwrap_or(self.data.len());
            let avail = &self.data[start..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
    }

    struct InspectingDataSource {
        giant_data: Vec<u8>,
        small_data: Vec<u8>,
        giant_max_read_len: Arc<AtomicUsize>,
        small_saw_pool_b_used: Arc<AtomicBool>,
        gov: Arc<MemoryGovernor>,
    }

    impl DataSource for InspectingDataSource {
        fn source_id(&self) -> &'static str {
            "inspect"
        }

        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("inspect://giant_fallback.txt"),
                source_id: String::from("inspect"),
                file_name: Some(String::from("giant_fallback.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.giant_data.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("giant"),
            }));
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("inspect://small_50k.txt"),
                source_id: String::from("inspect"),
                file_name: Some(String::from("small_50k.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.small_data.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("small"),
            }));
            Ok(())
        }

        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            if object.opaque_key == "giant" {
                Ok(OpenedObject::RandomAccess(Arc::new(InspectingRaSource {
                    data: self.giant_data.clone(),
                    max_read_len: Arc::clone(&self.giant_max_read_len),
                    gov: Arc::clone(&self.gov),
                    saw_pool_b_used: Arc::new(AtomicBool::new(false)),
                })))
            } else {
                Ok(OpenedObject::RandomAccess(Arc::new(InspectingRaSource {
                    data: self.small_data.clone(),
                    max_read_len: Arc::new(AtomicUsize::new(0)),
                    gov: Arc::clone(&self.gov),
                    saw_pool_b_used: Arc::clone(&self.small_saw_pool_b_used),
                })))
            }
        }
    }

    let total_len = 5 * STRIPE_SIZE; // 2.5 MiB >= 2 MiB threshold
    let mut raw = Vec::with_capacity(total_len);
    for s in 0..5usize {
        let entry = format!(" fallback_s{s}@example.com ");
        raw.extend_from_slice(entry.as_bytes());
        pad_to_exact_bytes(&mut raw, (s + 1) * STRIPE_SIZE);
    }
    let full_text = std::str::from_utf8(&raw).unwrap().to_owned();

    let mut small_raw = b"small_50k@example.com ".to_vec();
    pad_to_exact_bytes(&mut small_raw, 50 * 1024);

    // ChunkSlabArena = 256 KiB < stripe_slab_size (576 KiB for default 512 KiB stripe):
    // giant file must fall back to streaming RandomAccess without bypassing MemoryGovernor,
    // while small_50k still buffers into a 64 KiB Pool B slab.
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Quiet,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 20 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 16 * 1024 * 1024,
            chunk_slab_arena: 256 * 1024,
            container_state: 1024 * 1024,
            findings_stream: 1024 * 1024,
        },
        container_admission_slots: 2,
        cpu_threads: 4,
        io_threads: 1,
    };
    let gov = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let tel = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(MemoryBackedResultSink::with_telemetry(
        Arc::clone(&gov),
        Arc::clone(&tel),
    ));

    let giant_max_read_len = Arc::new(AtomicUsize::new(0));
    let small_saw_pool_b_used = Arc::new(AtomicBool::new(false));
    let src = InspectingDataSource {
        giant_data: raw,
        small_data: small_raw,
        giant_max_read_len: Arc::clone(&giant_max_read_len),
        small_saw_pool_b_used: Arc::clone(&small_saw_pool_b_used),
        gov: Arc::clone(&gov),
    };

    let plan = multi_detector_plan();
    let master_key = [31u8; 32];
    let rep = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 4,
        memory_profile: MemoryProfile::Quiet,
        master_key,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        Arc::clone(&gov),
        Arc::clone(&mem_sink) as Arc<dyn ResultSink>,
        tel,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let sum = mem_sink.finalize().unwrap();
    assert_eq!(rep.objects_processed, 2);
    assert_eq!(sum.affected_objects, 2);
    assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 0);

    let max_giant_read = giant_max_read_len.load(Ordering::Acquire);
    assert!(
        max_giant_read <= 256 * 1024,
        "expected streaming TextExtractor fallback (reads <= 256 KiB), but observed stripe read of {max_giant_read} bytes"
    );
    assert!(
        small_saw_pool_b_used.load(Ordering::Acquire),
        "expected small_50k to buffer into Pool B without being starved by stripe_reserve"
    );

    let objs = mem_sink.indexed_objects();
    let giant_obj = objs
        .iter()
        .find(|o| o.uri == "inspect://giant_fallback.txt")
        .unwrap();
    let all_findings = mem_sink.indexed_findings();
    let giant_findings: Vec<FindingRecord> = all_findings
        .iter()
        .filter(|f| f.object_id == giant_obj.object_id)
        .cloned()
        .collect();
    let expected = oracle_findings(&plan, &full_text, 0, &giant_obj.uri, &master_key);
    assert_eq!(normalize_records(giant_findings), expected);
    assert_eq!(all_findings.len(), expected.len() + 1);
}

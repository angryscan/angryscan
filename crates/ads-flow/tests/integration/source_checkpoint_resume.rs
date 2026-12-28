#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use ads_detect::DetectionPlan;
use ads_extract::{ExtractorRegistry, OwnedRecordField};
use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenObjectOptions, OpenedObject,
    PipelineConfig, RecordBatchReader, ScanPipeline,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{
    FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink, ResumeState,
    ScanLifecycleState, ScanProgressSnapshot, ScanSummary, SinkError, SourceCheckpoint,
    TelemetryTracker, WorkerResultWriter,
};
use ads_types::{LocatorSegment, Normalizer, PluginFaultSummary};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn build_email_plan() -> Arc<DetectionPlan> {
    static PLAN: OnceLock<Arc<DetectionPlan>> = OnceLock::new();
    Arc::clone(PLAN.get_or_init(|| {
        let sk = SigningKey::from_bytes(&[73u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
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

        let payload = cbor!({
            "pack_id" => "ads.test.source_cp",
            "pack_version" => "1.0.0",
            "min_engine_abi" => 1u64,
            "detectors" => vec![det],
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

fn make_governor() -> Arc<MemoryGovernor> {
    let budget = 32 * 1024 * 1024;
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(budget),
        },
        budget,
        None,
        2,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SinkEvent {
    EmitFindings(usize),
    EmitSummary(u64, ObjectStatus),
    Flush,
    SourceCheckpoint(SourceCheckpoint),
    DiscardStaged(u64),
    StateTransition(ScanLifecycleState),
}

struct RecordingSink {
    telemetry: Arc<TelemetryTracker>,
    events: Mutex<Vec<SinkEvent>>,
    findings: Mutex<Vec<FindingRecord>>,
    summaries: Mutex<Vec<ObjectScanSummary>>,
}

impl RecordingSink {
    fn new(telemetry: Arc<TelemetryTracker>) -> Self {
        Self {
            telemetry,
            events: Mutex::new(Vec::new()),
            findings: Mutex::new(Vec::new()),
            summaries: Mutex::new(Vec::new()),
        }
    }

    fn events(&self) -> Vec<SinkEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn findings(&self) -> Vec<FindingRecord> {
        self.findings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn summaries(&self) -> Vec<ObjectScanSummary> {
        self.summaries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct RecordingWriter {
    sink: Arc<RecordingSink>,
}

impl WorkerResultWriter for RecordingWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        if !batch.findings.is_empty() {
            self.sink
                .events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(SinkEvent::EmitFindings(batch.findings.len()));
            self.sink
                .findings
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(batch.findings);
        }
        for summary in batch.object_summaries {
            self.sink
                .events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(SinkEvent::EmitSummary(summary.object_id, summary.status));
            self.sink
                .summaries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(summary);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.sink
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(SinkEvent::Flush);
        Ok(())
    }
}

impl ResultSink for RecordingSink {
    fn open_worker_writer(
        &self,
        _worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        unreachable!("use RecordingSinkHandle")
    }

    fn report_plugin_fault(&self, _fault: PluginFaultSummary) -> Result<(), SinkError> {
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        Ok(ScanSummary::default())
    }

    fn close(&self) {}
}

struct RecordingSinkHandle(Arc<RecordingSink>);

impl ResultSink for RecordingSinkHandle {
    fn open_worker_writer(
        &self,
        _worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        Ok(Box::new(RecordingWriter {
            sink: Arc::clone(&self.0),
        }))
    }

    fn report_plugin_fault(&self, _fault: PluginFaultSummary) -> Result<(), SinkError> {
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.0.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        Ok(ScanSummary::default())
    }

    fn close(&self) {}

    fn record_source_checkpoint(&self, checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        self.0
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(SinkEvent::SourceCheckpoint(checkpoint.clone()));
        Ok(())
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        self.0
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(SinkEvent::DiscardStaged(object_id));
        Ok(())
    }

    fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
        self.0
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(SinkEvent::StateTransition(state));
        Ok(())
    }
}

fn make_row(row_idx: usize) -> Vec<OwnedRecordField> {
    // Put an email in every 500th row (50 findings total across 25,000 rows).
    let value = if row_idx % 500 == 0 {
        format!("user{row_idx}@example.com")
    } else {
        format!("clean-row-{row_idx}")
    };
    vec![OwnedRecordField {
        name: String::from("contact"),
        value,
        locator_segments: vec![LocatorSegment::DbRecord {
            schema: Some(String::from("public")),
            table: String::from("customers"),
            row_locator: format!("id={row_idx}"),
            column: String::from("contact"),
            byte_range: None,
        }],
        offset_map: None,
    }]
}

#[derive(Clone)]
enum TabularFailureMode {
    None,
    PauseAfterRow(usize, Arc<AtomicBool>),
    DropCursorAndPauseAfterRow(usize, Arc<AtomicBool>),
    CursorInvalidOnOpenOnce,
    CursorInvalidOnOpenAlways,
    CursorInvalidOnOpenThenLazyOnSecondOpen,
    LazyCursorInvalidOnFirstNextBatch,
    LazyCursorInvalidAfterFirstBatch,
    IoErrorOnOpen,
    CancelledOnOpenWhilePausing(Arc<AtomicBool>),
    CancelledOnNextBatchAfterRowWhilePausing(usize, Arc<AtomicBool>),
}

struct TabularDataSource {
    uri: String,
    total_rows: usize,
    batch_size: usize,
    emit_cursors: bool,
    mode: TabularFailureMode,
    open_cursors_seen: Mutex<Vec<Option<String>>>,
    open_calls: AtomicUsize,
}

impl TabularDataSource {
    fn new(
        uri: &str,
        total_rows: usize,
        batch_size: usize,
        emit_cursors: bool,
        mode: TabularFailureMode,
    ) -> Self {
        Self {
            uri: String::from(uri),
            total_rows,
            batch_size,
            emit_cursors,
            mode,
            open_cursors_seen: Mutex::new(Vec::new()),
            open_calls: AtomicUsize::new(0),
        }
    }

    fn open_cursors(&self) -> Vec<Option<String>> {
        self.open_cursors_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

struct TabularReader {
    next_row: usize,
    total_rows: usize,
    batch_size: usize,
    emit_cursors: bool,
    cursor: Option<String>,
    pause_after_row: Option<(usize, Arc<AtomicBool>)>,
    drop_cursor_and_pause_after_row: Option<(usize, Arc<AtomicBool>)>,
    lazy_cursor_invalid_once: bool,
    lazy_cursor_invalid_after_batches: Option<usize>,
    batches_emitted: usize,
    cancel_on_next_after_row: Option<(usize, Arc<AtomicBool>)>,
}

impl RecordBatchReader for TabularReader {
    fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
        unreachable!("pipeline uses next_row_batch")
    }

    fn next_row_batch(&mut self) -> Result<Option<Vec<Vec<OwnedRecordField>>>, DataSourceError> {
        if self.lazy_cursor_invalid_once {
            self.lazy_cursor_invalid_once = false;
            return Err(DataSourceError::CursorInvalid(String::from(
                "lazy cursor expired",
            )));
        }
        if let Some(after) = self.lazy_cursor_invalid_after_batches
            && self.batches_emitted >= after
        {
            self.lazy_cursor_invalid_after_batches = None;
            return Err(DataSourceError::CursorInvalid(String::from(
                "lazy cursor expired mid-stream",
            )));
        }
        if let Some((limit, ref pause_flag)) = self.cancel_on_next_after_row
            && self.next_row >= limit
        {
            pause_flag.store(true, Ordering::Release);
            return Err(DataSourceError::Cancelled);
        }
        if self.next_row >= self.total_rows {
            return Ok(None);
        }
        let end = (self.next_row + self.batch_size).min(self.total_rows);
        let mut rows = Vec::with_capacity(end - self.next_row);
        for idx in self.next_row..end {
            rows.push(make_row(idx));
        }
        self.next_row = end;
        self.batches_emitted += 1;
        if let Some((limit, ref pause_flag)) = self.drop_cursor_and_pause_after_row
            && self.next_row >= limit
        {
            self.cursor = None;
            pause_flag.store(true, Ordering::Release);
        } else if self.emit_cursors {
            self.cursor = Some(format!("row:{end}"));
        }
        if let Some((limit, ref pause_flag)) = self.pause_after_row
            && self.next_row >= limit
        {
            pause_flag.store(true, Ordering::Release);
        }
        Ok(Some(rows))
    }

    fn checkpoint_cursor(&self) -> Option<String> {
        self.cursor.clone()
    }
}

impl DataSource for TabularDataSource {
    #[allow(clippy::unnecessary_literal_bound)]
    fn source_id(&self) -> &str {
        "pg"
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }
        let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
            uri: self.uri.clone(),
            source_id: String::from("pg"),
            file_name: Some(String::from("customers")),
            extension: None,
            mime_hint: Some(String::from("postgres")),
            total_bytes: 0,
            source_fingerprint: None,
            opaque_key: self.uri.clone(),
        }));
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        unreachable!("pipeline must call open_with_options")
    }

    fn open_with_options(
        &self,
        _object: &DiscoveredObject,
        opts: &OpenObjectOptions,
    ) -> Result<OpenedObject, DataSourceError> {
        let call_idx = self.open_calls.fetch_add(1, Ordering::AcqRel);
        self.open_cursors_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(opts.resume_cursor.clone());

        match &self.mode {
            TabularFailureMode::CursorInvalidOnOpenOnce
            | TabularFailureMode::CursorInvalidOnOpenThenLazyOnSecondOpen
                if opts.resume_cursor.is_some() =>
            {
                return Err(DataSourceError::CursorInvalid(String::from(
                    "cursor invalid on open",
                )));
            }
            TabularFailureMode::CursorInvalidOnOpenAlways => {
                return Err(DataSourceError::CursorInvalid(String::from(
                    "permanent cursor invalid",
                )));
            }
            TabularFailureMode::IoErrorOnOpen => {
                return Err(DataSourceError::Io(String::from("transient db disconnect")));
            }
            TabularFailureMode::CancelledOnOpenWhilePausing(pause_flag) => {
                pause_flag.store(true, Ordering::Release);
                assert!(
                    opts.cancel.as_ref().is_some_and(|c| c()),
                    "open_with_options cancel predicate must reflect pause_signal"
                );
                return Err(DataSourceError::Cancelled);
            }
            _ => {}
        }

        let start_row = opts
            .resume_cursor
            .as_deref()
            .and_then(|c| c.strip_prefix("row:"))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);

        let pause_after_row = match &self.mode {
            TabularFailureMode::PauseAfterRow(limit, flag) => Some((*limit, Arc::clone(flag))),
            _ => None,
        };
        let drop_cursor_and_pause_after_row = match &self.mode {
            TabularFailureMode::DropCursorAndPauseAfterRow(limit, flag) => {
                Some((*limit, Arc::clone(flag)))
            }
            _ => None,
        };
        let lazy_cursor_invalid_once = match self.mode {
            TabularFailureMode::LazyCursorInvalidOnFirstNextBatch => call_idx == 0,
            TabularFailureMode::CursorInvalidOnOpenThenLazyOnSecondOpen => call_idx == 1,
            _ => false,
        };
        let lazy_cursor_invalid_after_batches = match self.mode {
            TabularFailureMode::LazyCursorInvalidAfterFirstBatch if call_idx == 0 => Some(1),
            _ => None,
        };
        let cancel_on_next_after_row = match &self.mode {
            TabularFailureMode::CancelledOnNextBatchAfterRowWhilePausing(limit, flag) => {
                Some((*limit, Arc::clone(flag)))
            }
            _ => None,
        };

        Ok(OpenedObject::RecordStream(Box::new(TabularReader {
            next_row: start_row,
            total_rows: self.total_rows,
            batch_size: self.batch_size,
            emit_cursors: self.emit_cursors,
            cursor: opts.resume_cursor.clone(),
            pause_after_row,
            drop_cursor_and_pause_after_row,
            lazy_cursor_invalid_once,
            lazy_cursor_invalid_after_batches,
            batches_emitted: 0,
            cancel_on_next_after_row,
        })))
    }
}

#[test]
fn tabular_source_pause_checkpoints_after_flush_and_resumes_without_duplicates() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());
    let total_rows = 25_000;
    let batch_size = 1_000;

    // Baseline single-pass full scan for ground-truth counters.
    let baseline_telem = Arc::new(TelemetryTracker::new());
    let baseline_sink = Arc::new(RecordingSink::new(Arc::clone(&baseline_telem)));
    let baseline_source = TabularDataSource::new(
        "pg://db/public.customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::None,
    );
    let baseline_cfg = PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        ..PipelineConfig::default()
    };
    let baseline_report = ScanPipeline::new(baseline_cfg)
        .run(
            &baseline_source,
            Arc::clone(&plan),
            Arc::clone(&registry),
            make_governor(),
            Arc::new(RecordingSinkHandle(Arc::clone(&baseline_sink))),
            baseline_telem,
            Arc::new(AtomicBool::new(false)),
        )
        .expect("baseline run");
    assert_eq!(
        baseline_report.lifecycle_state,
        ScanLifecycleState::Completed
    );
    let baseline_summary = baseline_sink.summaries().pop().expect("baseline summary");
    assert_eq!(baseline_summary.occurrence_count, 50);

    // Run 1: Pause after 12,000 rows (also crosses periodic 10,000-row checkpoint).
    let pause_flag = Arc::new(AtomicBool::new(false));
    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TabularDataSource::new(
        "pg://db/public.customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::PauseAfterRow(12_000, Arc::clone(&pause_flag)),
    );
    let cfg1 = PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        pause_signal: Some(Arc::clone(&pause_flag)),
        epoch: 0,
        ..PipelineConfig::default()
    };
    let rep1 = ScanPipeline::new(cfg1)
        .run(
            &src1,
            Arc::clone(&plan),
            Arc::clone(&registry),
            make_governor(),
            Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
            telem1,
            Arc::new(AtomicBool::new(false)),
        )
        .expect("paused run");
    assert_eq!(
        rep1.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );

    let events1 = sink1.events();
    assert!(
        !events1
            .iter()
            .any(|e| matches!(e, SinkEvent::DiscardStaged(_))),
        "cursor-based pause must NOT call discard_staged_object: {events1:?}"
    );
    // Every SourceCheckpoint must be immediately preceded by Flush.
    let mut checkpoints = Vec::new();
    for (idx, ev) in events1.iter().enumerate() {
        if let SinkEvent::SourceCheckpoint(cp) = ev {
            assert!(
                idx > 0 && events1[idx - 1] == SinkEvent::Flush,
                "SourceCheckpoint at {idx} must be immediately preceded by writer.flush(), got {:?}",
                events1.get(idx.saturating_sub(1))
            );
            checkpoints.push(cp.clone());
        }
    }
    assert!(
        checkpoints.len() >= 2,
        "expected periodic (10k) + pause (12k) checkpoints, got {checkpoints:?}"
    );
    let last_cp = checkpoints.last().expect("last cp").clone();
    assert_eq!(last_cp.cursor, "row:12000");
    assert_eq!(last_cp.row_count, 12_000);
    assert_eq!(last_cp.occurrence_count, 24);
    assert!(last_cp.scanned_bytes > 0);
    assert_eq!(last_cp.detector_ids.len(), 1);
    assert!(last_cp.max_severity.is_some());

    // Run 2: Resume from last_cp in epoch 1.
    let mut resume_state = ResumeState {
        epoch: 1,
        next_object_id: last_cp.object_id + 1,
        ..ResumeState::default()
    };
    resume_state
        .source_checkpoints
        .insert(last_cp.source_uri.clone(), last_cp.clone());

    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = TabularDataSource::new(
        "pg://db/public.customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::None,
    );
    let cfg2 = PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(resume_state),
        ..PipelineConfig::default()
    };
    let rep2 = ScanPipeline::new(cfg2)
        .run(
            &src2,
            Arc::clone(&plan),
            Arc::clone(&registry),
            make_governor(),
            Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
            telem2,
            Arc::new(AtomicBool::new(false)),
        )
        .expect("resumed run");
    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(src2.open_cursors(), vec![Some(String::from("row:12000"))]);

    let summary2 = sink2.summaries().pop().expect("resumed summary");
    assert_eq!(summary2.object_id, last_cp.object_id);
    assert_eq!(summary2.scanned_bytes, baseline_summary.scanned_bytes);
    assert_eq!(summary2.occurrence_count, baseline_summary.occurrence_count);
    assert_eq!(summary2.detector_ids, baseline_summary.detector_ids);
    assert_eq!(summary2.max_severity, baseline_summary.max_severity);

    // Total emitted findings across run 1 + run 2 must equal baseline with zero duplicates.
    let mut combined_findings = sink1.findings();
    combined_findings.extend(sink2.findings());
    assert_eq!(combined_findings.len(), 50);
    let unique_locators: std::collections::BTreeSet<_> = combined_findings
        .iter()
        .map(|f| format!("{:?}", f.locator.segments))
        .collect();
    assert_eq!(unique_locators.len(), 50);
}

#[test]
fn cursor_invalid_from_open_and_lazy_next_batch_discards_and_restarts_cleanly() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());
    let total_rows = 2_000;
    let batch_size = 500;

    let make_resume = || {
        let mut rs = ResumeState {
            epoch: 1,
            next_object_id: 43,
            ..ResumeState::default()
        };
        rs.source_checkpoints.insert(
            String::from("pg://db/public.customers"),
            SourceCheckpoint {
                object_id: 42,
                source_uri: String::from("pg://db/public.customers"),
                epoch: 0,
                cursor: String::from("row:1000"),
                scanned_bytes: 99_999,
                row_count: 1_000,
                occurrence_count: 77,
                detector_ids: Vec::new(),
                max_severity: None,
                ..SourceCheckpoint::default()
            },
        );
        rs
    };

    // Case 1: CursorInvalid from prepare_object (open_with_options)
    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TabularDataSource::new(
        "pg://db/public.customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::CursorInvalidOnOpenOnce,
    );
    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(make_resume()),
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("open cursor invalid retry");
    assert_eq!(rep1.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(
        src1.open_cursors(),
        vec![Some(String::from("row:1000")), None]
    );
    assert!(sink1.events().contains(&SinkEvent::DiscardStaged(42)));
    let s1 = sink1.summaries().pop().expect("summary 1");
    assert_eq!(s1.object_id, 42);
    assert_eq!(s1.status, ObjectStatus::Affected);
    assert_eq!(s1.occurrence_count, 4); // rows 0, 500, 1000, 1500 — stale 77 was reset!

    // Case 2: Permanent CursorInvalid on open must error after 1 retry (no infinite loop)
    let telem_perm = Arc::new(TelemetryTracker::new());
    let sink_perm = Arc::new(RecordingSink::new(Arc::clone(&telem_perm)));
    let src_perm = TabularDataSource::new(
        "pg://db/public.customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::CursorInvalidOnOpenAlways,
    );
    let rep_perm = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(make_resume()),
        ..PipelineConfig::default()
    })
    .run(
        &src_perm,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink_perm))),
        telem_perm,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("permanent cursor invalid completes as errored object");
    assert_eq!(rep_perm.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(src_perm.open_cursors().len(), 2);
    let s_perm = sink_perm.summaries().pop().expect("summary perm");
    assert_eq!(s_perm.status, ObjectStatus::Errored);

    // Case 3: Lazy CursorInvalid from next_row_batch()
    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = TabularDataSource::new(
        "pg://db/public.customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::LazyCursorInvalidOnFirstNextBatch,
    );
    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(make_resume()),
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
        telem2,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("lazy cursor invalid retry");
    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(
        src2.open_cursors(),
        vec![Some(String::from("row:1000")), None]
    );
    assert!(sink2.events().contains(&SinkEvent::DiscardStaged(42)));
    let s2 = sink2.summaries().pop().expect("summary 2");
    assert_eq!(s2.object_id, 42);
    assert_eq!(s2.status, ObjectStatus::Affected);
    assert_eq!(s2.occurrence_count, 4);
    assert_eq!(s2.scanned_bytes, s1.scanned_bytes);
}

#[test]
fn cancelled_during_pause_in_open_and_next_batch_is_clean_pause_not_fatal_error() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());

    // Case 1: open_with_options returns Cancelled while pausing
    let pause1 = Arc::new(AtomicBool::new(false));
    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TabularDataSource::new(
        "pg://db/public.customers",
        2_000,
        500,
        true,
        TabularFailureMode::CancelledOnOpenWhilePausing(Arc::clone(&pause1)),
    );
    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        pause_signal: Some(pause1),
        epoch: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("cancelled during pause on open must not fail with PipelineError::Cancelled");
    assert_eq!(
        rep1.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert_eq!(sink1.summaries(), Vec::new());

    // Case 2: next_row_batch returns Cancelled while pausing after 1st batch (with cursor)
    let pause2 = Arc::new(AtomicBool::new(false));
    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = TabularDataSource::new(
        "pg://db/public.customers",
        2_000,
        500,
        true,
        TabularFailureMode::CancelledOnNextBatchAfterRowWhilePausing(500, Arc::clone(&pause2)),
    );
    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        pause_signal: Some(pause2),
        epoch: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
        telem2,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("cancelled during pause on next_row_batch must be clean pause");
    assert_eq!(
        rep2.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    assert!(
        sink2
            .events()
            .iter()
            .any(|e| matches!(e, SinkEvent::SourceCheckpoint(cp) if cp.cursor == "row:500"))
    );
    assert!(
        !sink2
            .events()
            .iter()
            .any(|e| matches!(e, SinkEvent::DiscardStaged(_)))
    );
}

#[test]
fn pause_with_no_cursor_clears_pending_and_discards_staged_object() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());
    let pause_flag = Arc::new(AtomicBool::new(false));
    let telem = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(Arc::clone(&telem)));
    let src = TabularDataSource::new(
        "pg://db/public.no_cursor_table",
        2_000,
        500,
        false, // checkpoint_cursor() returns None
        TabularFailureMode::PauseAfterRow(500, Arc::clone(&pause_flag)),
    );
    let rep = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        pause_signal: Some(pause_flag),
        epoch: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        plan,
        registry,
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink))),
        telem,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("pause without cursor must succeed cleanly");
    assert_eq!(rep.lifecycle_state, ScanLifecycleState::Paused { epoch: 0 });
    let events = sink.events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, SinkEvent::SourceCheckpoint(_))),
        "must not emit SourceCheckpoint when last_cursor is None"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SinkEvent::DiscardStaged(_))),
        "must call discard_staged_object when pausing with last_cursor == None"
    );
    assert!(
        sink.findings().is_empty(),
        "pending findings must be cleared"
    );
}

#[test]
fn batch_returning_none_cursor_clears_stale_cursor_and_discards_on_pause() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());
    let pause_flag = Arc::new(AtomicBool::new(false));
    let telem = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(Arc::clone(&telem)));
    // Batch 1 (rows 0..500) emits cursor "row:500"; batch 2 (rows 500..1000) returns cursor None and triggers pause.
    let src = TabularDataSource::new(
        "pg://db/public.dropping_cursor",
        2_000,
        500,
        true,
        TabularFailureMode::DropCursorAndPauseAfterRow(1_000, Arc::clone(&pause_flag)),
    );
    let rep = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        pause_signal: Some(pause_flag),
        epoch: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src,
        plan,
        registry,
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink))),
        telem,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("pause after cursor dropped to None must succeed cleanly");
    assert_eq!(rep.lifecycle_state, ScanLifecycleState::Paused { epoch: 0 });
    let events = sink.events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, SinkEvent::SourceCheckpoint(_))),
        "must NOT write SourceCheckpoint with stale cursor after batch returned None: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SinkEvent::DiscardStaged(_))),
        "must call discard_staged_object when batch drops cursor to None before pause"
    );
    assert!(
        sink.findings().is_empty(),
        "pending findings must be cleared on cursor-less pause"
    );
}

#[test]
fn multithreaded_pipeline_pause_and_resume_threads_source_checkpoint() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());
    let total_rows = 2_000;
    let batch_size = 500;

    // Run 1: multithreaded (io_threads=1, cpu_threads=1), pause after 1,000 rows.
    let pause_flag = Arc::new(AtomicBool::new(false));
    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TabularDataSource::new(
        "pg://db/public.mt_customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::PauseAfterRow(1_000, Arc::clone(&pause_flag)),
    );
    let rep1 = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        pause_signal: Some(pause_flag),
        epoch: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("mt pause run");
    assert_eq!(
        rep1.lifecycle_state,
        ScanLifecycleState::Paused { epoch: 0 }
    );
    let cp = sink1
        .events()
        .into_iter()
        .rev()
        .find_map(|e| match e {
            SinkEvent::SourceCheckpoint(cp) => Some(cp),
            _ => None,
        })
        .expect("expected SourceCheckpoint from multithreaded pause");
    assert_eq!(cp.cursor, "row:1000");
    assert_eq!(cp.row_count, 1_000);
    assert_eq!(cp.occurrence_count, 2);

    // Run 2: multithreaded resume from cp in epoch 1.
    let mut resume_state = ResumeState {
        epoch: 1,
        next_object_id: cp.object_id + 1,
        ..ResumeState::default()
    };
    resume_state
        .source_checkpoints
        .insert(cp.source_uri.clone(), cp.clone());

    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = TabularDataSource::new(
        "pg://db/public.mt_customers",
        total_rows,
        batch_size,
        true,
        TabularFailureMode::None,
    );
    let rep2 = ScanPipeline::new(PipelineConfig {
        io_threads: 1,
        cpu_threads: 1,
        epoch: 1,
        resume_state: Some(resume_state),
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        plan,
        registry,
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
        telem2,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("mt resume run");
    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(src2.open_cursors(), vec![Some(String::from("row:1000"))]);
    let summary = sink2.summaries().pop().expect("mt resumed summary");
    assert_eq!(summary.object_id, cp.object_id);
    assert_eq!(summary.occurrence_count, 4);
}

#[test]
fn cursor_invalid_budget_is_shared_across_open_and_next_batch_and_fresh_scan_does_not_retry() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());

    let mut rs = ResumeState {
        epoch: 1,
        next_object_id: 43,
        ..ResumeState::default()
    };
    rs.source_checkpoints.insert(
        String::from("pg://db/public.shared_budget"),
        SourceCheckpoint {
            object_id: 42,
            source_uri: String::from("pg://db/public.shared_budget"),
            epoch: 0,
            cursor: String::from("row:500"),
            scanned_bytes: 1024,
            row_count: 500,
            occurrence_count: 1,
            detector_ids: Vec::new(),
            max_severity: None,
            ..SourceCheckpoint::default()
        },
    );

    // Case 1: open_with_options(Some) -> CursorInvalid, retry open_with_options(None) -> Ok,
    // then next_row_batch() -> CursorInvalid. Must NOT retry a 2nd time!
    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TabularDataSource::new(
        "pg://db/public.shared_budget",
        2_000,
        500,
        true,
        TabularFailureMode::CursorInvalidOnOpenThenLazyOnSecondOpen,
    );
    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(rs.clone()),
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("shared retry budget completes as errored");
    assert_eq!(rep1.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(
        src1.open_cursors(),
        vec![Some(String::from("row:500")), None],
        "must not perform a 3rd open_with_options call after prepare_object already retried"
    );
    let s1 = sink1.summaries().pop().expect("summary 1");
    assert_eq!(s1.status, ObjectStatus::Errored);

    // Case 2: Fresh scan with no resume_source and no cursor yet: CursorInvalid from next_row_batch
    // must immediately error without retrying.
    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = TabularDataSource::new(
        "pg://db/public.fresh_no_cursor",
        2_000,
        500,
        false,
        TabularFailureMode::LazyCursorInvalidOnFirstNextBatch,
    );
    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
        telem2,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("fresh scan cursor invalid errors cleanly");
    assert_eq!(rep2.lifecycle_state, ScanLifecycleState::Completed);
    assert_eq!(src2.open_cursors(), vec![None]);
    assert!(
        !sink2
            .events()
            .iter()
            .any(|e| matches!(e, SinkEvent::DiscardStaged(_)))
    );
    assert_eq!(
        sink2.summaries().pop().expect("summary 2").status,
        ObjectStatus::Errored
    );

    // Case 3: Non-CursorInvalid Io error on open with resume_source must discard staged prior-epoch refs.
    let telem3 = Arc::new(TelemetryTracker::new());
    let sink3 = Arc::new(RecordingSink::new(Arc::clone(&telem3)));
    let src3 = TabularDataSource::new(
        "pg://db/public.shared_budget",
        2_000,
        500,
        true,
        TabularFailureMode::IoErrorOnOpen,
    );
    let rep3 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(rs),
        ..PipelineConfig::default()
    })
    .run(
        &src3,
        plan,
        registry,
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink3))),
        telem3,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("io error on resumed open");
    assert_eq!(rep3.lifecycle_state, ScanLifecycleState::Completed);
    assert!(
        sink3.events().contains(&SinkEvent::DiscardStaged(42)),
        "non-CursorInvalid open error with resume_source must discard staged prior-epoch data"
    );
    assert_eq!(
        sink3.summaries().pop().expect("summary 3").status,
        ObjectStatus::Errored
    );
}

#[test]
fn lazy_cursor_invalid_after_midstream_flush_resets_findings_emitted_report_counter() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());

    // Use a tiny FindingsStream pool so flush_when_full triggers during batch 1 before CursorInvalid on batch 2.
    let small_budget = 8 * 1024 * 1024;
    let mut rs = ResumeState {
        epoch: 1,
        next_object_id: 43,
        ..ResumeState::default()
    };
    rs.source_checkpoints.insert(
        String::from("pg://db/public.midstream_flush"),
        SourceCheckpoint {
            object_id: 42,
            source_uri: String::from("pg://db/public.midstream_flush"),
            epoch: 0,
            cursor: String::from("row:0"),
            scanned_bytes: 0,
            row_count: 0,
            occurrence_count: 0,
            detector_ids: Vec::new(),
            max_severity: None,
            ..SourceCheckpoint::default()
        },
    );

    let telem = Arc::new(TelemetryTracker::new());
    let sink = Arc::new(RecordingSink::new(Arc::clone(&telem)));
    let tiny_plan = ads_mem::MemoryPlan {
        profile: MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(small_budget),
        },
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: small_budget,
        pools: ads_mem::PoolCapacities {
            compute_scratch: 4 * 1024 * 1024,
            chunk_slab_arena: 2 * 1024 * 1024,
            container_state: 1024 * 1024,
            findings_stream: 1024, // max_batch_target = 512 bytes -> flushes on 2nd finding
        },
        container_admission_slots: 1,
        cpu_threads: 1,
        io_threads: 1,
    };
    let tiny_gov = Arc::new(MemoryGovernor::from_plan(tiny_plan));

    let src = TabularDataSource::new(
        "pg://db/public.midstream_flush",
        2_000,
        1_000,
        true,
        TabularFailureMode::LazyCursorInvalidAfterFirstBatch,
    );
    let rep = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(rs),
        ..PipelineConfig::default()
    })
    .run(
        &src,
        plan,
        registry,
        tiny_gov,
        Arc::new(RecordingSinkHandle(Arc::clone(&sink))),
        telem,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("midstream cursor invalid retry");
    assert_eq!(rep.lifecycle_state, ScanLifecycleState::Completed);
    assert!(sink.events().contains(&SinkEvent::DiscardStaged(42)));
    let summary = sink.summaries().pop().expect("summary");
    assert_eq!(summary.occurrence_count, 4);
    assert_eq!(
        rep.findings_emitted, summary.occurrence_count,
        "findings_emitted must be reset on lazy CursorInvalid rollback"
    );
}

#[test]
fn resume_matches_sanitized_uris_for_completed_and_source_checkpoints() {
    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::new());

    // 1. Completed URI with userinfo: ScanStore stores sanitized key (`postgres://host/db/done`),
    // while DataSource rediscovers the raw URI with credentials.
    let raw_done_uri = "postgres://user:secret@host/db/done";
    let sanitized_done_uri = ads_types::sanitize_uri(raw_done_uri).into_owned();
    assert_ne!(raw_done_uri, sanitized_done_uri);

    let mut rs_done = ResumeState {
        epoch: 1,
        next_object_id: 10,
        ..ResumeState::default()
    };
    rs_done
        .completed_uris
        .insert(sanitized_done_uri, ObjectStatus::Affected);

    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TabularDataSource::new(raw_done_uri, 2_000, 1_000, true, TabularFailureMode::None);
    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(rs_done),
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("resume completed sanitized URI");
    assert_eq!(
        rep1.objects_processed, 0,
        "completed URI with credentials must be skipped pre-scan on resume"
    );
    assert_eq!(sink1.summaries().len(), 0);

    // 2. SourceCheckpoint URI with sensitive query param: ScanStore stores sanitized key,
    // while DataSource rediscovers the raw URI with `?sig=abc`.
    let raw_cp_uri = "https://host/export.csv?sig=abc";
    let sanitized_cp_uri = ads_types::sanitize_uri(raw_cp_uri).into_owned();
    assert_ne!(raw_cp_uri, sanitized_cp_uri);

    let mut rs_cp = ResumeState {
        epoch: 1,
        next_object_id: 100,
        ..ResumeState::default()
    };
    rs_cp.source_checkpoints.insert(
        sanitized_cp_uri.clone(),
        SourceCheckpoint {
            object_id: 77,
            source_uri: sanitized_cp_uri,
            epoch: 0,
            cursor: String::from("row:2"),
            scanned_bytes: 500,
            row_count: 2,
            occurrence_count: 2,
            detector_ids: Vec::new(),
            max_severity: None,
            ..SourceCheckpoint::default()
        },
    );

    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = TabularDataSource::new(raw_cp_uri, 2_000, 1_000, true, TabularFailureMode::None);
    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(rs_cp),
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        plan,
        registry,
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
        telem2,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("resume source checkpoint sanitized URI");
    assert_eq!(rep2.objects_processed, 1);
    let summary = sink2.summaries().pop().expect("resumed summary");
    assert_eq!(
        summary.object_id, 77,
        "resumed object must reuse object_id from sanitized SourceCheckpoint"
    );
}

#[test]
fn resume_and_incremental_match_sanitized_uris_for_giant_baseline_and_discovery_error() {
    use ads_extract::RandomAccessSource;
    use ads_sink::{BaselineObjectEntry, ErrorKind, GiantFileCheckpoint, IncrementalBaseline};
    use ads_types::{ObjectFlags, SourceFingerprint};

    struct VecRaSource(Vec<u8>);
    impl RandomAccessSource for VecRaSource {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let off = usize::try_from(offset).unwrap_or(self.0.len());
            if off >= self.0.len() {
                return Ok(0);
            }
            let n = (self.0.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.0[off..off + n]);
            Ok(n)
        }
    }

    struct SingleRaSource {
        uri: String,
        bytes: Vec<u8>,
        fp: Option<SourceFingerprint>,
    }
    impl DataSource for SingleRaSource {
        fn source_id(&self) -> &'static str {
            "mock-https"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                source_id: String::from("mock-https"),
                uri: self.uri.clone(),
                opaque_key: self.uri.clone(),
                total_bytes: self.bytes.len() as u64,
                source_fingerprint: self.fp.clone(),
                file_name: Some(String::from("giant.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
            }));
            Ok(())
        }
        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(Arc::new(VecRaSource(
                self.bytes.clone(),
            ))))
        }
    }

    struct DiscoveryErrorSource {
        uri: String,
    }
    impl DataSource for DiscoveryErrorSource {
        fn source_id(&self) -> &'static str {
            "mock-pg"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Error {
                uri: self.uri.clone(),
                source_id: String::from("mock-pg"),
                bytes: 0,
                error_kind: ErrorKind::PermissionDenied,
                message: String::from("denied"),
            });
            Ok(())
        }
        fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            unreachable!("discovery error should not open object")
        }
    }

    let plan = build_email_plan();
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());

    // 1. GiantFileCheckpoint stored under sanitized URI matches raw URI with query secret.
    let raw_giant_uri = "https://host/giant.txt?token=secret";
    let sanitized_giant_uri = ads_types::sanitize_uri(raw_giant_uri).into_owned();
    assert_ne!(raw_giant_uri, sanitized_giant_uri);
    let giant_bytes = b"0123456789abcdef hello alice@example.com trailing".to_vec();
    let mut rs_giant = ResumeState {
        epoch: 1,
        next_object_id: 200,
        ..ResumeState::default()
    };
    rs_giant.giant_checkpoints.insert(
        sanitized_giant_uri.clone(),
        GiantFileCheckpoint {
            object_id: 88,
            source_uri: sanitized_giant_uri,
            source_fingerprint: None,
            watermark_byte: 16,
            total_bytes: giant_bytes.len() as u64,
            findings_count: 0,
            epoch: 0,
            ..GiantFileCheckpoint::default()
        },
    );
    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = SingleRaSource {
        uri: String::from(raw_giant_uri),
        bytes: giant_bytes,
        fp: None,
    };
    let rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 1,
        io_threads: 1,
        stripe_split_threshold_bytes: 16,
        stripe_size_bytes: 16,
        epoch: 1,
        resume_state: Some(rs_giant),
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("resume giant checkpoint sanitized URI");
    assert_eq!(rep1.objects_processed, 1);
    assert_eq!(
        sink1.summaries().pop().expect("giant summary").object_id,
        88,
        "resumed giant file must reuse object_id from sanitized GiantFileCheckpoint"
    );

    // 2. IncrementalBaseline stored under sanitized URI skips unchanged raw URI with userinfo.
    let raw_inc_uri = "https://user:pass@host/unchanged.txt";
    let sanitized_inc_uri = ads_types::sanitize_uri(raw_inc_uri).into_owned();
    assert_ne!(raw_inc_uri, sanitized_inc_uri);
    let fp = SourceFingerprint {
        size_bytes: 16,
        mtime_ns: Some(1_000_000_000),
        etag_or_inode: Some(String::from("etag-1")),
        content_sha256: None,
    };
    let mut entries = BTreeMap::new();
    entries.insert(
        sanitized_inc_uri,
        BaselineObjectEntry {
            status: ObjectStatus::Clean,
            source_fingerprint: fp.clone(),
            object_flags: ObjectFlags::NONE,
        },
    );
    let baseline = IncrementalBaseline {
        plan_fingerprint: [0x33; 32],
        baseline_started_at_ns: 10_000_000_000,
        entries,
    };
    let telem2 = Arc::new(TelemetryTracker::new());
    let sink2 = Arc::new(RecordingSink::new(Arc::clone(&telem2)));
    let src2 = SingleRaSource {
        uri: String::from(raw_inc_uri),
        bytes: vec![b'a'; 16],
        fp: Some(fp),
    };
    let rep2 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        plan_fingerprint: [0x33; 32],
        incremental_baseline: Some(baseline),
        ..PipelineConfig::default()
    })
    .run(
        &src2,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink2))),
        telem2,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("incremental skip sanitized URI");
    assert_eq!(
        rep2.objects_processed, 0,
        "unchanged URI with credentials must be skipped via sanitized IncrementalBaseline"
    );

    // 3. DiscoveryEvent::Error with credentials is skipped when sanitized URI is in completed_uris.
    let raw_err_uri = "postgres://user:secret@host/db/errored";
    let sanitized_err_uri = ads_types::sanitize_uri(raw_err_uri).into_owned();
    let mut rs_err = ResumeState {
        epoch: 1,
        next_object_id: 10,
        ..ResumeState::default()
    };
    rs_err
        .completed_uris
        .insert(sanitized_err_uri, ObjectStatus::Errored);
    let telem3 = Arc::new(TelemetryTracker::new());
    let sink3 = Arc::new(RecordingSink::new(Arc::clone(&telem3)));
    let src3 = DiscoveryErrorSource {
        uri: String::from(raw_err_uri),
    };
    let rep3 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        retry_errors: false,
        resume_state: Some(rs_err),
        ..PipelineConfig::default()
    })
    .run(
        &src3,
        plan,
        registry,
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink3))),
        telem3,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("discovery error skip sanitized URI");
    assert_eq!(
        rep3.objects_processed, 0,
        "DiscoveryEvent::Error with credentials must be skipped on resume when retry_errors=false"
    );
}

#[test]
#[allow(clippy::items_after_statements, clippy::unnecessary_literal_bound)]
fn pause_resume_preserves_has_unverified_findings_for_source_and_giant_checkpoints() {
    use ads_extract::RandomAccessSource;
    use ads_types::ObjectFlags;
    use ads_validate::{CustomValidator, Verdict};

    struct AlwaysUnknownValidator;
    impl CustomValidator for AlwaysUnknownValidator {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            _candidates: &[&[u8]],
            out: &mut [Verdict],
        ) {
            out.fill(Verdict::Unknown);
        }
    }

    // Build a plan with a CustomValidator detector (`UNV-[0-9]{6}`).
    let sk = SigningKey::from_bytes(&[91u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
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
            plugin_id: String::from("val.unv"),
        },
    ];
    let recognizer = RecognizerSpec::Regex;
    let det = cbor!({
        "key" => "corp.unv_token",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "secret",
        "jurisdiction" => "global",
        "pattern" => r"UNV-[0-9]{6}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
        "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
        "normalizer_version" => 1u64,
        "validators" => ciborium::Value::serialized(&validators).unwrap(),
        "recognizer" => ciborium::Value::serialized(&recognizer).unwrap(),
        "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
        "mask_default" => ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 4,
            keep_last: 0,
            mask_char: '*',
        }).unwrap()
    })
    .unwrap();
    let payload = cbor!({
        "pack_id" => "ads.test.unv_resume",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => vec![det],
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
    let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());
    let validator: Arc<dyn CustomValidator + Send + Sync> = Arc::new(AlwaysUnknownValidator);
    let registry = Arc::new(ExtractorRegistry::new());

    // ---------------------------------------------------------------------
    // Part A: SourceCheckpoint pause/resume preserves HAS_UNVERIFIED_FINDINGS
    // ---------------------------------------------------------------------
    struct TwoBatchPauseSource {
        pause_signal: Arc<AtomicBool>,
        pause_after_first_batch: bool,
    }
    struct TwoBatchReader {
        cursor: Option<String>,
        step: usize,
        pause_signal: Arc<AtomicBool>,
        pause_after_first_batch: bool,
    }
    impl RecordBatchReader for TwoBatchReader {
        fn next_batch(&mut self) -> Result<Option<Vec<OwnedRecordField>>, DataSourceError> {
            match self.step {
                0 => {
                    self.step = 1;
                    self.cursor = Some(String::from("row:1"));
                    if self.pause_after_first_batch {
                        self.pause_signal.store(true, Ordering::Release);
                    }
                    Ok(Some(vec![OwnedRecordField {
                        name: String::from("token"),
                        value: String::from("UNV-123456"),
                        locator_segments: Vec::new(),
                        offset_map: None,
                    }]))
                }
                1 => {
                    self.step = 2;
                    self.cursor = Some(String::from("row:2"));
                    // Clean row after resume: no findings at all.
                    Ok(Some(vec![OwnedRecordField {
                        name: String::from("token"),
                        value: String::from("clean-row-no-secret"),
                        locator_segments: Vec::new(),
                        offset_map: None,
                    }]))
                }
                _ => Ok(None),
            }
        }
        fn checkpoint_cursor(&self) -> Option<String> {
            self.cursor.clone()
        }
    }
    impl DataSource for TwoBatchPauseSource {
        fn source_id(&self) -> &str {
            "unv-db"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("pg://db/public.unv_table"),
                source_id: String::from("unv-db"),
                file_name: Some(String::from("public.unv_table")),
                extension: None,
                mime_hint: None,
                total_bytes: 0,
                source_fingerprint: None,
                opaque_key: String::from("public.unv_table"),
            }));
            Ok(())
        }
        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            self.open_with_options(object, &OpenObjectOptions::default())
        }
        fn open_with_options(
            &self,
            _object: &DiscoveredObject,
            options: &OpenObjectOptions,
        ) -> Result<OpenedObject, DataSourceError> {
            let start_step = match options.resume_cursor.as_deref() {
                None => 0,
                Some("row:1") => 1,
                Some(other) => return Err(DataSourceError::CursorInvalid(other.to_owned())),
            };
            Ok(OpenedObject::RecordStream(Box::new(TwoBatchReader {
                cursor: options.resume_cursor.clone(),
                step: start_step,
                pause_signal: Arc::clone(&self.pause_signal),
                pause_after_first_batch: self.pause_after_first_batch,
            })))
        }
    }

    let pause_sig0 = Arc::new(AtomicBool::new(false));
    let telem0 = Arc::new(TelemetryTracker::new());
    let sink0 = Arc::new(RecordingSink::new(Arc::clone(&telem0)));
    let src0 = TwoBatchPauseSource {
        pause_signal: Arc::clone(&pause_sig0),
        pause_after_first_batch: true,
    };
    let _rep0 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        pause_signal: Some(Arc::clone(&pause_sig0)),
        custom_validator: Some(Arc::clone(&validator)),
        ..PipelineConfig::default()
    })
    .run(
        &src0,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink0))),
        telem0,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("epoch 0 pause");

    let recorded_cp = sink0
        .events
        .lock()
        .unwrap()
        .iter()
        .find_map(|ev| match ev {
            SinkEvent::SourceCheckpoint(cp) => Some(cp.clone()),
            _ => None,
        })
        .expect("epoch 0 must record SourceCheckpoint");
    assert!(
        recorded_cp.has_unverified_findings,
        "SourceCheckpoint must persist has_unverified_findings = true"
    );

    let mut resume_state = ResumeState {
        epoch: 1,
        next_object_id: recorded_cp.object_id + 1,
        ..ResumeState::default()
    };
    resume_state
        .source_checkpoints
        .insert(recorded_cp.source_uri.clone(), recorded_cp);

    let telem1 = Arc::new(TelemetryTracker::new());
    let sink1 = Arc::new(RecordingSink::new(Arc::clone(&telem1)));
    let src1 = TwoBatchPauseSource {
        pause_signal: Arc::new(AtomicBool::new(false)),
        pause_after_first_batch: false,
    };
    let _rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 0,
        io_threads: 0,
        epoch: 1,
        resume_state: Some(resume_state),
        custom_validator: Some(Arc::clone(&validator)),
        ..PipelineConfig::default()
    })
    .run(
        &src1,
        Arc::clone(&plan),
        Arc::clone(&registry),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&sink1))),
        telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("epoch 1 resume");

    let summaries1 = sink1.summaries.lock().unwrap();
    assert_eq!(summaries1.len(), 1);
    assert!(
        summaries1[0]
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS),
        "ObjectFlags::HAS_UNVERIFIED_FINDINGS must be preserved after SourceCheckpoint resume"
    );

    // ---------------------------------------------------------------------
    // Part B: GiantFileCheckpoint pause/resume preserves HAS_UNVERIFIED_FINDINGS
    // ---------------------------------------------------------------------
    struct PausingGiantRa {
        data: Vec<u8>,
        pause_signal: Arc<AtomicBool>,
        pause_on_first_read: bool,
        reads: AtomicUsize,
    }
    impl RandomAccessSource for PausingGiantRa {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let start = usize::try_from(offset).unwrap_or(self.data.len());
            if start >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - start);
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            if self.pause_on_first_read && self.reads.fetch_add(1, Ordering::AcqRel) == 1 {
                self.pause_signal.store(true, Ordering::Release);
            }
            Ok(n)
        }
    }
    struct GiantPauseSource {
        data: Vec<u8>,
        pause_signal: Arc<AtomicBool>,
        pause_on_first_read: bool,
    }
    impl DataSource for GiantPauseSource {
        fn source_id(&self) -> &str {
            "giant-unv"
        }
        fn discover(
            &self,
            _cancel: &dyn Fn() -> bool,
            emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
        ) -> Result<(), DataSourceError> {
            let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                uri: String::from("mem://giant_unv.txt"),
                source_id: String::from("giant-unv"),
                file_name: Some(String::from("giant_unv.txt")),
                extension: Some(String::from("txt")),
                mime_hint: Some(String::from("text/plain")),
                total_bytes: self.data.len() as u64,
                source_fingerprint: None,
                opaque_key: String::from("giant_unv.txt"),
            }));
            Ok(())
        }
        fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
            self.open_with_options(object, &OpenObjectOptions::default())
        }
        fn open_with_options(
            &self,
            _object: &DiscoveredObject,
            _options: &OpenObjectOptions,
        ) -> Result<OpenedObject, DataSourceError> {
            Ok(OpenedObject::RandomAccess(Arc::new(PausingGiantRa {
                data: self.data.clone(),
                pause_signal: Arc::clone(&self.pause_signal),
                pause_on_first_read: self.pause_on_first_read,
                reads: AtomicUsize::new(0),
            })))
        }
    }

    // 3 stripes of 1024 bytes; stripe 0 has UNV-654321, stripes 1..2 are clean spaces.
    let stripe_size = 1024u64;
    let mut giant_data = vec![b' '; (stripe_size * 3) as usize];
    let token = b"UNV-654321";
    giant_data[64..64 + token.len()].copy_from_slice(token);

    let g_pause0 = Arc::new(AtomicBool::new(false));
    let g_telem0 = Arc::new(TelemetryTracker::new());
    let g_sink0 = Arc::new(RecordingSink::new(Arc::clone(&g_telem0)));
    let giant_cps: Arc<Mutex<Vec<ads_sink::GiantFileCheckpoint>>> =
        Arc::new(Mutex::new(Vec::new()));

    struct GiantCaptureSink {
        inner: RecordingSinkHandle,
        giant_cps: Arc<Mutex<Vec<ads_sink::GiantFileCheckpoint>>>,
    }
    impl ResultSink for GiantCaptureSink {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            self.inner.open_worker_writer(worker_id)
        }
        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }
        fn record_giant_file_checkpoint(
            &self,
            checkpoint: &ads_sink::GiantFileCheckpoint,
        ) -> Result<(), SinkError> {
            self.giant_cps.lock().unwrap().push(checkpoint.clone());
            Ok(())
        }
        fn record_source_checkpoint(&self, cp: &SourceCheckpoint) -> Result<(), SinkError> {
            self.inner.record_source_checkpoint(cp)
        }
        fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
            self.inner.discard_staged_object(object_id)
        }
        fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
            self.inner.record_state_transition(state)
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

    let g_src0 = GiantPauseSource {
        data: giant_data.clone(),
        pause_signal: Arc::clone(&g_pause0),
        pause_on_first_read: true,
    };
    let _g_rep0 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        stripe_size_bytes: stripe_size,
        stripe_split_threshold_bytes: stripe_size,
        pause_signal: Some(Arc::clone(&g_pause0)),
        custom_validator: Some(Arc::clone(&validator)),
        ..PipelineConfig::default()
    })
    .run(
        &g_src0,
        Arc::clone(&plan),
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        make_governor(),
        Arc::new(GiantCaptureSink {
            inner: RecordingSinkHandle(Arc::clone(&g_sink0)),
            giant_cps: Arc::clone(&giant_cps),
        }),
        g_telem0,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("giant epoch 0 pause");

    let g_cp = giant_cps
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("giant epoch 0 must record GiantFileCheckpoint");
    assert!(
        g_cp.has_unverified_findings,
        "GiantFileCheckpoint must persist has_unverified_findings = true"
    );

    let mut g_resume = ResumeState {
        epoch: 1,
        next_object_id: g_cp.object_id + 1,
        ..ResumeState::default()
    };
    g_resume
        .giant_checkpoints
        .insert(g_cp.source_uri.clone(), g_cp);

    let g_telem1 = Arc::new(TelemetryTracker::new());
    let g_sink1 = Arc::new(RecordingSink::new(Arc::clone(&g_telem1)));
    let g_src1 = GiantPauseSource {
        data: giant_data,
        pause_signal: Arc::new(AtomicBool::new(false)),
        pause_on_first_read: false,
    };
    let _g_rep1 = ScanPipeline::new(PipelineConfig {
        cpu_threads: 2,
        io_threads: 1,
        epoch: 1,
        stripe_size_bytes: stripe_size,
        stripe_split_threshold_bytes: stripe_size,
        resume_state: Some(g_resume),
        custom_validator: Some(validator),
        ..PipelineConfig::default()
    })
    .run(
        &g_src1,
        plan,
        Arc::new(ExtractorRegistry::with_builtin_extractors()),
        make_governor(),
        Arc::new(RecordingSinkHandle(Arc::clone(&g_sink1))),
        g_telem1,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("giant epoch 1 resume");

    let g_summaries1 = g_sink1.summaries.lock().unwrap();
    assert_eq!(g_summaries1.len(), 1);
    assert!(
        g_summaries1[0]
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS),
        "ObjectFlags::HAS_UNVERIFIED_FINDINGS must be preserved after GiantFileCheckpoint resume"
    );
}

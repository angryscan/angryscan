use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ads_extract::{
    AttemptEmitter, AttemptObserver, ChildStreamData, EscalateReason, ExtractContext, ExtractError,
    ExtractEvent, ExtractInput, ExtractOutcome, ExtractRouteOutcome, ExtractSink,
    ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, OwnedRecordField,
    ProbeInfo, ProbeMatch, RandomAccessSource, ZipWriter, extract_recursive_with_observer,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{
    ActiveObjectHandle, ErrorKind, SinkError, SkipReason, StructuralUnit, TelemetryTracker,
};
use ads_types::LocatorSegment;

struct MockFaultTracker {
    plugin_id: String,
    max_faults: u32,
    consecutive_faults: u32,
    fault_count: u32,
    disabled_faulted: bool,
}

impl MockFaultTracker {
    fn new(plugin_id: &str, max_faults: u32) -> Self {
        Self {
            plugin_id: String::from(plugin_id),
            max_faults,
            consecutive_faults: 0,
            fault_count: 0,
            disabled_faulted: false,
        }
    }

    fn with_default_threshold(plugin_id: &str) -> Self {
        Self::new(plugin_id, 3)
    }

    fn consecutive_faults(&self) -> u32 {
        self.consecutive_faults
    }

    fn fault_count(&self) -> u32 {
        self.fault_count
    }

    fn is_disabled_faulted(&self) -> bool {
        self.disabled_faulted
    }

    fn record_fault(&mut self) {
        self.consecutive_faults += 1;
        self.fault_count += 1;
        if self.consecutive_faults >= self.max_faults {
            self.disabled_faulted = true;
        }
    }
}

#[derive(Default)]
struct MockFaultObserver {
    trackers: BTreeMap<String, Arc<Mutex<MockFaultTracker>>>,
}

impl MockFaultObserver {
    fn new() -> Self {
        Self::default()
    }

    fn from_tracker(tracker: Arc<Mutex<MockFaultTracker>>) -> Self {
        let mut obs = Self::new();
        obs.add_tracker(tracker);
        obs
    }

    fn add_tracker(&mut self, tracker: Arc<Mutex<MockFaultTracker>>) {
        let id = tracker.lock().unwrap().plugin_id.clone();
        self.trackers.insert(id, tracker);
    }
}

impl AttemptObserver for MockFaultObserver {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        self.trackers
            .get(&caps.id)
            .is_none_or(|t| !t.lock().unwrap().is_disabled_faulted())
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.is_candidate_enabled(caps)
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        if let Some(t) = self.trackers.get(&caps.id) {
            t.lock().unwrap().consecutive_faults = 0;
        }
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        if matches!(
            error,
            ExtractError::Cancelled
                | ExtractError::Aborted(ErrorKind::PermissionDenied)
                | ExtractError::Sink(_)
        ) {
            return;
        }
        if let Some(t) = self.trackers.get(&caps.id) {
            t.lock().unwrap().record_fault();
        }
    }
}

type StructuralSnapshot = (StructuralUnit, u64, Option<u64>);

#[derive(Default)]
struct RecordingSink {
    committed_chunks: Vec<String>,
    committed_records: Vec<Vec<String>>,
    committed_children: Vec<String>,
    progress_events: Vec<(u64, Option<StructuralSnapshot>)>,
    discard_committed_calls: usize,
}

impl ExtractSink for RecordingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk { text, .. } => {
                self.committed_chunks.push(text.into_owned());
            }
            ExtractEvent::RecordBatch { fields } => {
                let names = fields
                    .into_iter()
                    .map(|f| format!("{}={}", f.name, f.value))
                    .collect();
                self.committed_records.push(names);
            }
            ExtractEvent::ChildStream { entry_path, .. } => {
                self.committed_children.push(entry_path);
            }
            ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            } => {
                self.progress_events.push((scanned_bytes_delta, structural));
            }
        }
        Ok(())
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.discard_committed_calls += 1;
        self.committed_chunks.clear();
        self.committed_records.clear();
        self.committed_children.clear();
        self.progress_events.clear();
        Ok(())
    }
}

fn test_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ))
}

fn test_active_handle(total_bytes: u64) -> (TelemetryTracker, ActiveObjectHandle) {
    let tracker = TelemetryTracker::new();
    let handle = tracker.start_active_object_handle(1, "file:///doc.pdf", total_bytes, 0);
    (tracker, handle)
}

struct MockPdfTier1PreCommitEscalate {
    calls: AtomicUsize,
}

impl MockPdfTier1PreCommitEscalate {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

impl FormatExtractor for MockPdfTier1PreCommitEscalate {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.pdf.fast", "pdf", ExtractorTier::BuiltinFast)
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
        input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut prefix = [0u8; 5];
        input.read_exact(&mut prefix)?;

        // Buffer speculative chunk and progress WITHOUT calling mark_committed().
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 4096,
            structural: Some((StructuralUnit::Pages, 1, Some(10))),
        })?;
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed("tier1-speculative-never-leaked"),
            locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
            base_offset: Some(0),
            encoding: Some(String::from("utf-8")),
            offset_map: None,
        })?;
        assert!(!emitter.is_committed());
        assert_eq!(emitter.buffered_event_count(), 1);
        assert_eq!(emitter.buffered_scanned_bytes(), 4096);

        Ok(ExtractOutcome::Escalate(EscalateReason::Encrypted))
    }
}

struct MockPdfTier2Native {
    calls: AtomicUsize,
    expected_prefix: Vec<u8>,
}

impl MockPdfTier2Native {
    fn new(expected_prefix: &[u8]) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            expected_prefix: expected_prefix.to_vec(),
        }
    }
}

impl FormatExtractor for MockPdfTier2Native {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("ads-extractor-pdfium", "pdf", ExtractorTier::PluginNative)
            .with_priority(10)
            .with_extensions(["pdf"])
            .with_mime_types(["application/pdf"])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") {
            ProbeMatch::Magic
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut all = Vec::new();
        input.read_to_end(&mut all)?;
        assert!(
            all.starts_with(&self.expected_prefix),
            "Tier-2 must observe input rewound to offset 0"
        );

        emitter.mark_committed()?;
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: u64::try_from(all.len()).unwrap_or(0),
            structural: Some((StructuralUnit::Pages, 2, Some(2))),
        })?;
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed("tier2-pdfium-clean-text"),
            locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
            base_offset: Some(0),
            encoding: Some(String::from("utf-8")),
            offset_map: None,
        })?;

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(String::from("utf-8")),
            detected_format: None,
        })
    }
}

#[test]
fn precommit_escalation_with_tier2_has_zero_duplicates_and_zero_supervisor_faults() {
    let payload = b"%PDF-1.7\nencrypted-body";
    let probe = ProbeInfo::new(payload)
        .with_file_name("secret.pdf")
        .with_total_len(u64::try_from(payload.len()).unwrap());

    let tier1 = Arc::new(MockPdfTier1PreCommitEscalate::new());
    let tier2 = Arc::new(MockPdfTier2Native::new(b"%PDF-1.7"));

    let mut registry = ExtractorRegistry::new();
    // Register Tier-2 first to verify routing sorts by tier regardless of registration order.
    registry.register(Arc::clone(&tier2) as Arc<dyn FormatExtractor>);
    registry.register(Arc::clone(&tier1) as Arc<dyn FormatExtractor>);

    let governor = test_governor();
    let supervisor = Arc::new(Mutex::new(MockFaultTracker::with_default_threshold(
        "builtin.pdf.fast",
    )));
    let observer = MockFaultObserver::from_tracker(Arc::clone(&supervisor));

    let (_tracker, active_handle) = test_active_handle(u64::try_from(payload.len()).unwrap());
    let ctx = ExtractContext::new(governor).with_active_handle(active_handle.clone());
    let mut input = ExtractInput::from_slice(payload);
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_observer(&probe, &mut input, &ctx, &mut sink, &observer)
        .expect("tiered escalation succeeds");

    assert_eq!(
        outcome,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("ads-extractor-pdfium"),
            format: String::from("pdf"),
            tier: ExtractorTier::PluginNative,
            estimated: false,
            encoding: Some(String::from("utf-8")),
        }
    );
    assert_eq!(tier1.calls.load(Ordering::SeqCst), 1);
    assert_eq!(tier2.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink.committed_chunks, vec!["tier2-pdfium-clean-text"]);
    assert_eq!(sink.discard_committed_calls, 0);
    assert_eq!(
        active_handle.scanned_bytes(),
        u64::try_from(payload.len()).unwrap()
    );
    assert_eq!(
        supervisor.lock().expect("lock").consecutive_faults(),
        0,
        "Escalate must never penalize PluginSupervisor::consecutive_faults"
    );
}

#[test]
fn precommit_escalation_without_tier2_returns_skipped_escalation_unavailable_and_zero_leaks() {
    let payload = b"%PDF-1.7\nencrypted-body";
    let probe = ProbeInfo::new(payload)
        .with_file_name("secret.pdf")
        .with_total_len(u64::try_from(payload.len()).unwrap());

    let tier1 = Arc::new(MockPdfTier1PreCommitEscalate::new());
    let mut registry = ExtractorRegistry::new();
    registry.register(tier1);

    let governor = test_governor();
    let (_tracker, active_handle) = test_active_handle(u64::try_from(payload.len()).unwrap());
    let ctx = ExtractContext::new(governor).with_active_handle(active_handle.clone());
    let mut input = ExtractInput::from_slice(payload);
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("slim fallback returns Skipped");

    assert_eq!(
        outcome,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("encrypted"),
            suggested_plugin: Some(String::from("ads-extractor-pdfium")),
        })
    );
    assert!(!outcome.is_completed());
    assert_eq!(sink.committed_chunks, Vec::<String>::new());
    assert_eq!(sink.progress_events, Vec::new());
    assert_eq!(active_handle.scanned_bytes(), 0);
}

struct MockPdfTier1PostCommitEscalate;

impl FormatExtractor for MockPdfTier1PostCommitEscalate {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.pdf.fast", "pdf", ExtractorTier::BuiltinFast)
            .with_priority(10)
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") {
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
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 1234,
            structural: Some((StructuralUnit::Pages, 1, Some(5))),
        })?;
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed("partial-committed-before-corruption"),
            locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
            base_offset: Some(0),
            encoding: None,
            offset_map: None,
        })?;

        Ok(ExtractOutcome::Escalate(EscalateReason::CorruptStructure(
            String::from("bad_xref_midstream"),
        )))
    }
}

#[test]
fn post_commit_escalation_discards_staged_events_and_resets_progress_before_tier2() {
    let payload = b"%PDF-1.7\nbad-xref-stream";
    let probe = ProbeInfo::new(payload).with_file_name("corrupt.pdf");

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(MockPdfTier1PostCommitEscalate));
    registry.register(Arc::new(MockPdfTier2Native::new(b"%PDF-1.7")));

    let governor = test_governor();
    let (_tracker, active_handle) = test_active_handle(u64::try_from(payload.len()).unwrap());
    let ctx = ExtractContext::new(governor).with_active_handle(active_handle.clone());
    let mut input = ExtractInput::from_slice(payload);
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("post-commit escalation recovers via Tier-2");

    assert!(outcome.is_completed());
    assert_eq!(sink.discard_committed_calls, 1);
    assert_eq!(sink.committed_chunks, vec!["tier2-pdfium-clean-text"]);
    assert_eq!(
        active_handle.scanned_bytes(),
        u64::try_from(payload.len()).unwrap()
    );
}

struct StubExtractor {
    caps: ExtractorCapabilities,
    probe_result: ProbeMatch,
    outcome: StubOutcome,
}

#[derive(Clone)]
enum StubOutcome {
    Complete(&'static str),
    Skip(SkipReason),
    Escalate(EscalateReason),
    Fail(ExtractError),
}

impl FormatExtractor for StubExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        self.caps.clone()
    }

    fn probe(&self, _info: &ProbeInfo<'_>) -> ProbeMatch {
        self.probe_result
    }

    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        match &self.outcome {
            StubOutcome::Complete(msg) => {
                emitter.emit(ExtractEvent::TextChunk {
                    text: Cow::Borrowed(msg),
                    locator_segments: vec![],
                    base_offset: Some(0),
                    encoding: None,
                    offset_map: None,
                })?;
                Ok(ExtractOutcome::Completed {
                    estimated: false,
                    encoding: None,
                    detected_format: None,
                })
            }
            StubOutcome::Skip(reason) => Ok(ExtractOutcome::Skipped(reason.clone())),
            StubOutcome::Escalate(reason) => Ok(ExtractOutcome::Escalate(reason.clone())),
            StubOutcome::Fail(err) => Err(err.clone()),
        }
    }
}

#[test]
fn deterministic_routing_prefers_container_specialized_over_magic_over_extension_and_orders_tiers()
{
    let mut registry = ExtractorRegistry::new();

    // Register out of order across formats and tiers.
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("ext.fallback", "text", ExtractorTier::BuiltinStandard)
            .with_priority(1),
        probe_result: ProbeMatch::ExtensionOnly,
        outcome: StubOutcome::Complete("text"),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("zip.magic", "zip", ExtractorTier::BuiltinStandard)
            .with_priority(1)
            .with_container(true),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Complete("zip"),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("xlsx.native", "xlsx", ExtractorTier::PluginNative)
            .with_priority(5),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Complete("xlsx-native"),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("xlsx.wasm", "xlsx", ExtractorTier::PluginWasm)
            .with_priority(20),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Complete("xlsx-wasm"),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("xlsx.std.p20", "xlsx", ExtractorTier::BuiltinStandard)
            .with_priority(20),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Complete("xlsx-std-20"),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("xlsx.std.p10", "xlsx", ExtractorTier::BuiltinStandard)
            .with_priority(10),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Complete("xlsx-std-10"),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("xlsx.fast", "xlsx", ExtractorTier::BuiltinFast)
            .with_priority(99),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Complete("xlsx-fast"),
    }));

    let probe = ProbeInfo::new(b"PK\x03\x04").with_file_name("report.xlsx");

    let all_candidates: Vec<String> = registry
        .route_candidates(&probe)
        .into_iter()
        .map(|c| c.capabilities.id)
        .collect();
    assert_eq!(
        all_candidates,
        vec![
            "xlsx.fast",
            "xlsx.std.p10",
            "xlsx.std.p20",
            "xlsx.wasm",
            "xlsx.native",
            "zip.magic",
            "ext.fallback",
        ]
    );

    let chain: Vec<String> = registry
        .escalation_chain(&probe)
        .into_iter()
        .map(|c| c.capabilities.id)
        .collect();
    assert_eq!(
        chain,
        vec![
            "xlsx.fast",
            "xlsx.std.p10",
            "xlsx.std.p20",
            "xlsx.wasm",
            "xlsx.native",
        ]
    );
}

#[test]
fn skipped_outcome_stops_escalation_chain_immediately() {
    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("docx.fast", "docx", ExtractorTier::BuiltinFast),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Skip(SkipReason::Encrypted),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("docx.native", "docx", ExtractorTier::PluginNative),
        probe_result: ProbeMatch::ContainerSpecialized,
        outcome: StubOutcome::Complete("should-not-run"),
    }));

    let governor = test_governor();
    let ctx = ExtractContext::new(governor);
    let mut input = ExtractInput::from_slice(b"\xD0\xCF\x11\xE0");
    let probe = ProbeInfo::new(b"\xD0\xCF\x11\xE0").with_file_name("locked.docx");
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("skipped returns Ok(Skipped)");

    assert_eq!(outcome, ExtractRouteOutcome::Skipped(SkipReason::Encrypted));
    assert_eq!(sink.committed_chunks, Vec::<String>::new());
}

#[test]
fn multi_tier_escalation_runs_through_wasm_to_native_and_preserves_plugin_supervisor_health() {
    let governor = test_governor();
    let wasm_supervisor = Arc::new(Mutex::new(MockFaultTracker::with_default_threshold(
        "doc.wasm",
    )));
    let wasm_observer = MockFaultObserver::from_tracker(Arc::clone(&wasm_supervisor));

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("doc.fast", "doc", ExtractorTier::BuiltinFast),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Escalate(EscalateReason::XfaForm),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("doc.wasm", "doc", ExtractorTier::PluginWasm),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Escalate(EscalateReason::UnsupportedFilter(String::from("JBIG2"))),
    }));
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("doc.native", "doc", ExtractorTier::PluginNative),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Complete("native-ok"),
    }));

    let ctx = ExtractContext::new(governor);
    let probe = ProbeInfo::new(b"%PDF-1.7");
    let mut input = ExtractInput::from_slice(b"%PDF-1.7");
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_observer(&probe, &mut input, &ctx, &mut sink, &wasm_observer)
        .expect("escalation across tiers succeeds");

    assert_eq!(
        outcome,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("doc.native"),
            format: String::from("doc"),
            tier: ExtractorTier::PluginNative,
            estimated: false,
            encoding: None,
        }
    );
    assert_eq!(sink.committed_chunks, vec!["native-ok"]);
    assert_eq!(
        wasm_supervisor.lock().expect("lock").consecutive_faults(),
        0
    );
    assert_eq!(wasm_supervisor.lock().expect("lock").fault_count(), 0);
}

#[test]
fn real_extract_error_increments_plugin_supervisor_faults_and_disables_at_threshold() {
    let governor = test_governor();
    let supervisor = Arc::new(Mutex::new(MockFaultTracker::new("plugin.bad", 2)));
    let observer = MockFaultObserver::from_tracker(Arc::clone(&supervisor));

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("plugin.bad", "custom", ExtractorTier::PluginNative),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Fail(ExtractError::Corrupt(String::from("bad header"))),
    }));

    let probe = ProbeInfo::new(b"CUST");
    let ctx = ExtractContext::new(governor);

    // First failure -> consecutive_faults == 1 (Active)
    let mut input1 = ExtractInput::from_slice(b"CUST1");
    let mut sink1 = RecordingSink::default();
    let err1 = registry
        .extract_with_observer(&probe, &mut input1, &ctx, &mut sink1, &observer)
        .expect_err("first failure returns ExtractError");
    assert_eq!(err1, ExtractError::Corrupt(String::from("bad header")));
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 1);
    assert!(!supervisor.lock().expect("lock").is_disabled_faulted());

    // Second failure -> consecutive_faults == 2 (DisabledFaulted)
    let mut input2 = ExtractInput::from_slice(b"CUST2");
    let mut sink2 = RecordingSink::default();
    let _ = registry
        .extract_with_observer(&probe, &mut input2, &ctx, &mut sink2, &observer)
        .expect_err("second failure returns ExtractError");
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 2);
    assert!(supervisor.lock().expect("lock").is_disabled_faulted());

    // Third attempt -> bypassed by AttemptObserver without invoking extractor
    let mut input3 = ExtractInput::from_slice(b"CUST3");
    let mut sink3 = RecordingSink::default();
    let bypassed = registry
        .extract_with_escalation_observed(&probe, &mut input3, &ctx, &mut sink3, &observer)
        .expect("bypassed faulted plugin returns EscalationUnavailable");
    assert!(matches!(
        bypassed,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable { .. })
    ));
}

#[test]
fn sequential_input_replays_across_precommit_escalation_and_random_access_works() {
    let payload = b"%PDF-1.7\nsequential-content";
    let mut cursor = io::Cursor::new(payload.as_slice());

    let tier1 = Arc::new(MockPdfTier1PreCommitEscalate::new());
    let tier2 = Arc::new(MockPdfTier2Native::new(b"%PDF-1.7\nsequential-content"));

    let mut registry = ExtractorRegistry::new();
    registry.register(tier1);
    registry.register(tier2);

    let governor = test_governor();
    let ctx = ExtractContext::new(governor);
    let probe = ProbeInfo::new(payload).with_file_name("stdin.pdf");
    let mut input = ExtractInput::from_sequential(&mut cursor, Some(payload.len() as u64));
    assert!(!input.is_random_access());
    assert_eq!(
        input
            .read_at(0, &mut [0u8; 4])
            .expect_err("sequential does not support read_at")
            .kind(),
        io::ErrorKind::Unsupported
    );

    let mut sink = RecordingSink::default();
    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("sequential replay succeeds");
    assert!(outcome.is_completed());
    assert_eq!(sink.committed_chunks, vec!["tier2-pdfium-clean-text"]);

    // Verify Arc<dyn RandomAccessSource> read_at & read_exact_at
    let ra_source: Arc<dyn RandomAccessSource> = Arc::new(b"0123456789".to_vec());
    let ra_input = ExtractInput::from_random_access(ra_source);
    assert!(ra_input.is_random_access());
    assert_eq!(ra_input.known_len(), Some(10));
    let mut slice = [0u8; 4];
    ra_input
        .read_exact_at(6, &mut slice)
        .expect("read_exact_at");
    assert_eq!(&slice, b"6789");
}

#[test]
fn context_cancellation_and_event_helpers_work() {
    let governor = test_governor();
    let flag = AtomicBool::new(false);
    let ctx = ExtractContext::new(governor).with_cancel_flag(&flag);
    assert!(!ctx.is_cancelled());
    ctx.check_cancelled().expect("not cancelled");

    let child = ctx.child_context(1);
    assert_eq!(child.depth, 1);
    flag.store(true, Ordering::Relaxed);
    assert!(child.is_cancelled());
    assert_eq!(child.check_cancelled(), Err(ExtractError::Cancelled));

    let field = OwnedRecordField::new(
        "email",
        "alice@example.com",
        vec![LocatorSegment::JsonPath {
            path: String::from("$.email"),
        }],
    );
    let detect_field = field.as_detect_field();
    assert_eq!(detect_field.name, "email");
    assert_eq!(detect_field.value, "alice@example.com");

    let child_data = ChildStreamData::Bytes(vec![1, 2, 3]);
    assert!(format!("{child_data:?}").contains("Bytes(3)"));

    assert_eq!(
        EscalateReason::UnsupportedFilter(String::from("JBIG2Decode")).reason_label(),
        "unsupported_filter:JBIG2Decode"
    );
    assert_eq!(
        EscalateReason::Encrypted.suggested_plugin("PDF").as_deref(),
        Some("ads-extractor-pdfium")
    );
    assert_eq!(
        EscalateReason::Encrypted.suggested_plugin("rar").as_deref(),
        Some("ads-extractor-libarchive")
    );
    assert_eq!(EscalateReason::XfaForm.suggested_plugin("unknown"), None);
}

#[test]
fn child_context_extraction_and_post_commit_escalation_do_not_mutate_root_active_handle() {
    let governor = test_governor();
    let (_tracker, root_handle) = test_active_handle(10_000);
    root_handle.add_scanned_bytes(500);
    root_handle.add_preliminary_hits(3);
    root_handle.set_structural(StructuralUnit::Entries, 2, Some(10));

    let root_ctx = ExtractContext::new(governor).with_active_handle(root_handle.clone());
    let child_ctx = root_ctx.child_context(1);
    assert_eq!(child_ctx.depth, 1);
    assert!(child_ctx.active_handle.is_none());

    // Also verify that even if a caller constructs depth >= 1 with active_handle directly,
    // ExtractorRegistry still shields the parent ActiveObjectHandle.
    let manually_attached_child_ctx = child_ctx.clone().with_active_handle(root_handle.clone());

    let payload = b"%PDF-1.7\nchild-stream";
    let probe = ProbeInfo::new(payload).with_file_name("nested.pdf");
    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(MockPdfTier1PostCommitEscalate));
    registry.register(Arc::new(MockPdfTier2Native::new(b"%PDF-1.7")));

    let mut input = ExtractInput::from_slice(payload);
    let mut sink = RecordingSink::default();
    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &manually_attached_child_ctx, &mut sink)
        .expect("child escalation completes");
    assert!(outcome.is_completed());
    assert_eq!(sink.committed_chunks, vec!["tier2-pdfium-clean-text"]);

    // Root ActiveObjectHandle must be completely untouched.
    assert_eq!(root_handle.scanned_bytes(), 500);
    assert_eq!(root_handle.preliminary_hits(), 3);
    let progress = root_handle.atomics().to_progress();
    let structural = progress
        .structural_progress
        .expect("root structural intact");
    assert_eq!(structural.unit_label, "entries");
    assert_eq!(structural.current, 2);
    assert_eq!(structural.total, Some(10));
}

struct FailingSink;

impl ExtractSink for FailingSink {
    fn on_event(&mut self, _event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        Err(ExtractError::Io(String::from("sink closed")))
    }
}

#[test]
fn non_plugin_errors_and_sink_commit_failures_do_not_penalize_plugin_supervisor() {
    let governor = test_governor();
    let supervisor = Arc::new(Mutex::new(MockFaultTracker::new("plugin.healthy", 1)));
    let observer = MockFaultObserver::from_tracker(Arc::clone(&supervisor));
    let probe = ProbeInfo::new(b"CUST");
    let ctx = ExtractContext::new(governor);

    // 1. Cancelled -> does not increment consecutive_faults
    let mut cancel_reg = ExtractorRegistry::new();
    cancel_reg.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("plugin.healthy", "custom", ExtractorTier::PluginNative),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Fail(ExtractError::Cancelled),
    }));
    let mut sink = RecordingSink::default();
    let err = cancel_reg
        .extract_with_observer(
            &probe,
            &mut ExtractInput::from_slice(b"CUST"),
            &ctx,
            &mut sink,
            &observer,
        )
        .expect_err("cancelled");
    assert_eq!(err, ExtractError::Cancelled);
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert!(!supervisor.lock().expect("lock").is_disabled_faulted());

    // 2. PermissionDenied -> does not increment consecutive_faults
    let mut perm_reg = ExtractorRegistry::new();
    perm_reg.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("plugin.healthy", "custom", ExtractorTier::PluginNative),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Fail(ExtractError::Aborted(ErrorKind::PermissionDenied)),
    }));
    let err = perm_reg
        .extract_with_observer(
            &probe,
            &mut ExtractInput::from_slice(b"CUST"),
            &ctx,
            &mut sink,
            &observer,
        )
        .expect_err("permission denied");
    assert_eq!(err, ExtractError::Aborted(ErrorKind::PermissionDenied));
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert!(!supervisor.lock().expect("lock").is_disabled_faulted());

    // 3. Downstream ExtractSink failure on mark_committed() after Ok(Completed) -> does not fault plugin
    let mut ok_reg = ExtractorRegistry::new();
    ok_reg.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("plugin.healthy", "custom", ExtractorTier::PluginNative),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Complete("ok-chunk"),
    }));
    let mut failing_sink = FailingSink;
    let err = ok_reg
        .extract_with_observer(
            &probe,
            &mut ExtractInput::from_slice(b"CUST"),
            &ctx,
            &mut failing_sink,
            &observer,
        )
        .expect_err("sink failure");
    assert_eq!(err, ExtractError::Io(String::from("sink closed")));
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert!(!supervisor.lock().expect("lock").is_disabled_faulted());
}

struct OverflowingTier1;

impl FormatExtractor for OverflowingTier1 {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.pdf.fast", "pdf", ExtractorTier::BuiltinFast)
            .with_priority(10)
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") {
            ProbeMatch::Magic
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        _emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let mut buf = [0u8; 64];
        let _ = input.read(&mut buf)?;
        Ok(ExtractOutcome::Escalate(EscalateReason::Encrypted))
    }
}

#[test]
fn sequential_replay_overflow_upon_escalation_falls_back_to_escalation_unavailable() {
    let payload = b"%PDF-1.7\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut cursor = io::Cursor::new(payload.as_slice());

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(OverflowingTier1));
    registry.register(Arc::new(MockPdfTier2Native::new(b"%PDF-1.7")));

    let governor = test_governor();
    let ctx = ExtractContext::new(governor);
    let probe = ProbeInfo::new(payload).with_file_name("stdin.pdf");
    // Cap smaller than the read performed by Tier-1 so rewind() returns ErrorKind::Unsupported.
    let mut input = ExtractInput::from_sequential(&mut cursor, None).with_sequential_replay_cap(16);
    let mut sink = RecordingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("non-rewindable stream escalation returns Skipped(EscalationUnavailable)");

    assert_eq!(
        outcome,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("encrypted"),
            suggested_plugin: Some(String::from("ads-extractor-pdfium")),
        })
    );
    assert_eq!(sink.committed_chunks, Vec::<String>::new());
}

struct InterruptedRandomAccess {
    data: Vec<u8>,
    interrupt_calls: AtomicUsize,
}

impl RandomAccessSource for InterruptedRandomAccess {
    fn len(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_calls.fetch_add(1, Ordering::SeqCst) < 2 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
        }
        let start = usize::try_from(offset).unwrap_or(self.data.len());
        if start >= self.data.len() {
            return Ok(0);
        }
        let count = (self.data.len() - start).min(buf.len()).min(2);
        buf[..count].copy_from_slice(&self.data[start..start + count]);
        Ok(count)
    }
}

#[test]
fn read_exact_at_retries_on_eintr_and_effective_extension_ignores_dotfiles() {
    let source = Arc::new(InterruptedRandomAccess {
        data: b"abcdefgh".to_vec(),
        interrupt_calls: AtomicUsize::new(0),
    });
    let ra_trait: Arc<dyn RandomAccessSource> = source;
    let mut buf = [0u8; 6];
    ra_trait.read_exact_at(2, &mut buf).expect("retries EINTR");
    assert_eq!(&buf, b"cdefgh");

    let input = ExtractInput::from_random_access(Arc::new(InterruptedRandomAccess {
        data: b"0123456789".to_vec(),
        interrupt_calls: AtomicUsize::new(0),
    }));
    let mut buf2 = [0u8; 5];
    input.read_exact_at(3, &mut buf2).expect("retries EINTR");
    assert_eq!(&buf2, b"34567");

    assert_eq!(
        ProbeInfo::new(b"")
            .with_file_name(".env")
            .effective_extension(),
        None
    );
    assert_eq!(
        ProbeInfo::new(b"")
            .with_file_name("dir/.pdf")
            .effective_extension(),
        None
    );
    assert_eq!(
        ProbeInfo::new(b"")
            .with_file_name(".hidden.pdf")
            .effective_extension(),
        Some("pdf")
    );
    assert_eq!(
        ProbeInfo::new(b"")
            .with_file_name("report.pdf")
            .effective_extension(),
        Some("pdf")
    );
}

struct StreamingCommittedExtractor;

impl FormatExtractor for StreamingCommittedExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("plugin.streaming", "custom", ExtractorTier::PluginNative)
    }

    fn probe(&self, _info: &ProbeInfo<'_>) -> ProbeMatch {
        ProbeMatch::Magic
    }

    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        emitter.mark_committed()?;
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed("streamed-chunk"),
            locator_segments: vec![],
            base_offset: Some(0),
            encoding: None,
            offset_map: None,
        })?;
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

struct SinkErrorInjectingSink {
    err: SinkError,
}

impl ExtractSink for SinkErrorInjectingSink {
    fn on_event(&mut self, _event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        Err(self.err.clone().into())
    }
}

#[test]
fn streaming_post_commit_sink_errors_do_not_penalize_plugin_supervisor() {
    let governor = test_governor();
    let supervisor = Arc::new(Mutex::new(MockFaultTracker::new("plugin.streaming", 1)));
    let single_obs = MockFaultObserver::from_tracker(Arc::clone(&supervisor));

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(StreamingCommittedExtractor));

    let probe = ProbeInfo::new(b"CUST");
    let ctx = ExtractContext::new(governor);

    let mut closed_sink = SinkErrorInjectingSink {
        err: SinkError::Closed,
    };
    let closed_err = registry
        .extract_with_observer(
            &probe,
            &mut ExtractInput::from_slice(b"CUST"),
            &ctx,
            &mut closed_sink,
            &single_obs,
        )
        .expect_err("closed sink error propagates");
    assert_eq!(closed_err, ExtractError::Sink(SinkError::Closed));
    assert_eq!(closed_err.to_error_kind(), None);
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert!(!supervisor.lock().expect("lock").is_disabled_faulted());

    let mut io_sink = SinkErrorInjectingSink {
        err: SinkError::Io(String::from("disk full")),
    };
    let io_err = registry
        .extract_with_observer(
            &probe,
            &mut ExtractInput::from_slice(b"CUST"),
            &ctx,
            &mut io_sink,
            &single_obs,
        )
        .expect_err("io sink error propagates");
    assert_eq!(
        io_err,
        ExtractError::Sink(SinkError::Io(String::from("disk full")))
    );
    assert_eq!(io_err.to_error_kind(), Some(ErrorKind::Io));
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert!(!supervisor.lock().expect("lock").is_disabled_faulted());

    // Direct AttemptObserver::on_error must also ignore ExtractError::Sink(_),
    // and non-matching trackers are never touched.
    let unrelated_sup = Arc::new(Mutex::new(MockFaultTracker::new("plugin.unrelated", 1)));
    let mut observer = MockFaultObserver::new();
    observer.add_tracker(Arc::clone(&supervisor));
    observer.add_tracker(Arc::clone(&unrelated_sup));
    let caps =
        ExtractorCapabilities::new("plugin.streaming", "custom", ExtractorTier::PluginNative);
    observer.on_error(&caps, &ExtractError::Sink(SinkError::Closed));
    observer.on_error(
        &caps,
        &ExtractError::Sink(SinkError::Io(String::from("disk full"))),
    );
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert_eq!(unrelated_sup.lock().expect("lock").consecutive_faults(), 0);

    assert_eq!(
        ExtractError::Sink(SinkError::ScanAlreadyActive {
            scan_ulid: String::from("01JEXAMPLE"),
        })
        .to_error_kind(),
        None
    );
    assert_eq!(
        ExtractError::Sink(SinkError::InvalidStateTransition {
            from: ads_sink::ScanLifecycleState::Completed,
            to: ads_sink::ScanLifecycleState::Resumed { epoch: 1 },
        })
        .to_error_kind(),
        None
    );
}

#[test]
fn dispatch_committed_updates_progress_and_count_only_after_sink_accepts_event() {
    let (_tracker, active_handle) = test_active_handle(10_000);
    let mut failing_sink = FailingSink;
    let mut emitter = AttemptEmitter::new(&mut failing_sink, Some(active_handle.clone()));

    assert!(!emitter.had_sink_error());
    emitter.mark_committed().expect("empty mark_committed");
    let err = emitter
        .emit(ExtractEvent::Progress {
            scanned_bytes_delta: 500,
            structural: Some((StructuralUnit::Pages, 3, Some(10))),
        })
        .expect_err("sink error must propagate");
    assert_eq!(err, ExtractError::Io(String::from("sink closed")));
    assert!(emitter.had_sink_error());
    assert_eq!(active_handle.scanned_bytes(), 0);
    assert_eq!(
        active_handle.atomics().to_progress().structural_progress,
        None
    );
    assert_eq!(emitter.committed_event_count(), 0);
}

struct OversizedReadSource;

impl RandomAccessSource for OversizedReadSource {
    fn len(&self) -> u64 {
        4
    }

    fn read_at(&self, _offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        Ok(buf.len() + 1)
    }
}

struct BoundaryReadSource;

impl RandomAccessSource for BoundaryReadSource {
    fn len(&self) -> u64 {
        u64::MAX
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        assert_eq!(offset, u64::MAX - 3);
        let bytes = b"abcd";
        let count = buf.len().min(bytes.len());
        buf[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
    }
}

#[test]
fn read_exact_at_rejects_oversized_read_and_handles_u64_max_boundary() {
    let oversized: Arc<dyn RandomAccessSource> = Arc::new(OversizedReadSource);
    let mut buf = [0u8; 4];
    let err = oversized
        .read_exact_at(0, &mut buf)
        .expect_err("n > buf.len() must return InvalidData");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    let boundary: Arc<dyn RandomAccessSource> = Arc::new(BoundaryReadSource);
    let mut tail = [0u8; 4];
    boundary
        .read_exact_at(u64::MAX - 3, &mut tail)
        .expect("final read ending at u64::MAX + 1 boundary must succeed");
    assert_eq!(&tail, b"abcd");
}

struct MockPdfiumExtractor {
    id: &'static str,
    tier: ExtractorTier,
    priority: u16,
    calls: AtomicUsize,
    emitted_text: &'static str,
}

impl FormatExtractor for MockPdfiumExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new(self.id, "pdf", self.tier)
            .with_priority(self.priority)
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
            text: Cow::Borrowed(self.emitted_text),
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

struct RecordingRefObserver {
    events: Mutex<Vec<String>>,
}

impl RecordingRefObserver {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().expect("lock").clone()
    }
}

impl AttemptObserver for RecordingRefObserver {
    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.events
            .lock()
            .expect("lock")
            .push(format!("before:{}", caps.id));
        true
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        self.events
            .lock()
            .expect("lock")
            .push(format!("completed:{}", caps.id));
    }

    fn on_skipped(&self, caps: &ExtractorCapabilities, _reason: &SkipReason) {
        self.events
            .lock()
            .expect("lock")
            .push(format!("skipped:{}", caps.id));
    }

    fn on_escalate(&self, caps: &ExtractorCapabilities, _reason: &EscalateReason) {
        self.events
            .lock()
            .expect("lock")
            .push(format!("escalate:{}", caps.id));
    }

    fn on_error(&self, caps: &ExtractorCapabilities, _error: &ExtractError) {
        self.events
            .lock()
            .expect("lock")
            .push(format!("error:{}", caps.id));
    }
}

struct CompositeAttemptObserver<'a> {
    observers: Vec<&'a dyn AttemptObserver>,
}

impl AttemptObserver for CompositeAttemptObserver<'_> {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        self.observers
            .iter()
            .all(|obs| obs.is_candidate_enabled(caps))
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.observers.iter().all(|obs| obs.before_attempt(caps))
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        for obs in &self.observers {
            obs.on_completed(caps);
        }
    }

    fn on_skipped(&self, caps: &ExtractorCapabilities, reason: &SkipReason) {
        for obs in &self.observers {
            obs.on_skipped(caps, reason);
        }
    }

    fn on_escalate(&self, caps: &ExtractorCapabilities, reason: &EscalateReason) {
        for obs in &self.observers {
            obs.on_escalate(caps, reason);
        }
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        for obs in &self.observers {
            obs.on_error(caps, error);
        }
    }
}

#[derive(Default)]
struct ChildFrame {
    chunks: Vec<String>,
}

#[derive(Default)]
struct ChildScopedRecordingSink {
    committed_chunks: Vec<String>,
    child_stack: Vec<ChildFrame>,
    root_discard_calls: usize,
}

impl ExtractSink for ChildScopedRecordingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        if let ExtractEvent::TextChunk { text, .. } = event {
            if let Some(frame) = self.child_stack.last_mut() {
                frame.chunks.push(text.into_owned());
            } else {
                self.committed_chunks.push(text.into_owned());
            }
        }
        Ok(())
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.root_discard_calls += 1;
        self.committed_chunks.clear();
        self.child_stack.clear();
        Ok(())
    }

    fn begin_child_attempt(&mut self) {
        self.child_stack.push(ChildFrame::default());
    }

    fn rollback_child_attempt(&mut self) {
        self.child_stack.pop();
    }

    fn commit_child_attempt(&mut self) {
        let Some(frame) = self.child_stack.pop() else {
            return;
        };
        if let Some(parent) = self.child_stack.last_mut() {
            parent.chunks.extend(frame.chunks);
        } else {
            self.committed_chunks.extend(frame.chunks);
        }
    }
}

#[test]
fn registry_disable_enable_override_tier_and_unregister_route_pdf_to_plugin() {
    let mut registry = ExtractorRegistry::with_builtin_extractors();
    let pdfium = Arc::new(MockPdfiumExtractor {
        id: "plugin.pdfium",
        tier: ExtractorTier::PluginNative,
        priority: 200,
        calls: AtomicUsize::new(0),
        emitted_text: "pdfium-primary",
    });
    registry.register(Arc::clone(&pdfium) as Arc<dyn FormatExtractor>);

    let payload = b"%PDF-1.7\n%mock";
    let probe = ProbeInfo::new(payload).with_file_name("sample.pdf");
    let governor = test_governor();
    let ctx = ExtractContext::new(governor);

    let initial_chain = registry.escalation_chain(&probe);
    assert_eq!(initial_chain[0].capabilities.id, "builtin.pdf.fast");
    assert_eq!(initial_chain[1].capabilities.id, "plugin.pdfium");

    // Disable builtin.pdf.fast -> primary call goes straight to plugin.pdfium.
    assert!(registry.disable("builtin.pdf.fast"));
    assert!(!registry.disable("builtin.does_not_exist"));

    let mut input1 = ExtractInput::from_slice(payload);
    let mut sink1 = RecordingSink::default();
    let out1 = registry
        .extract_with_escalation(&probe, &mut input1, &ctx, &mut sink1)
        .expect("pdfium extraction succeeds");
    assert_eq!(
        out1,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("plugin.pdfium"),
            format: String::from("pdf"),
            tier: ExtractorTier::PluginNative,
            estimated: false,
            encoding: Some(String::from("UTF-8")),
        }
    );
    assert_eq!(pdfium.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink1.committed_chunks, vec!["pdfium-primary"]);

    // Re-enable builtin.pdf.fast -> restored at position 0.
    assert!(registry.enable("builtin.pdf.fast"));
    assert!(!registry.enable("builtin.does_not_exist"));
    assert_eq!(
        registry.escalation_chain(&probe)[0].capabilities.id,
        "builtin.pdf.fast"
    );

    // Override tiers so plugin.pdfium becomes BuiltinFast (10) and builtin.pdf.fast becomes PluginNative (150).
    assert!(registry.override_tier("plugin.pdfium", ExtractorTier::BuiltinFast));
    assert!(registry.override_tier("builtin.pdf.fast", ExtractorTier::PluginNative));
    assert!(!registry.override_tier("builtin.does_not_exist", ExtractorTier::BuiltinFast));

    let mut input2 = ExtractInput::from_slice(payload);
    let mut sink2 = RecordingSink::default();
    let out2 = registry
        .extract_with_escalation(&probe, &mut input2, &ctx, &mut sink2)
        .expect("overridden pdfium extraction succeeds");
    assert_eq!(
        out2,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("plugin.pdfium"),
            format: String::from("pdf"),
            tier: ExtractorTier::BuiltinFast,
            estimated: false,
            encoding: Some(String::from("UTF-8")),
        }
    );
    assert_eq!(pdfium.calls.load(Ordering::SeqCst), 2);

    // Unregister builtin.pdf.fast completely.
    assert!(registry.unregister("builtin.pdf.fast"));
    assert!(!registry.unregister("builtin.pdf.fast"));
    let chain_after = registry.escalation_chain(&probe);
    assert_eq!(chain_after.len(), 1);
    assert_eq!(chain_after[0].capabilities.id, "plugin.pdfium");
}

struct ConfigurablePdfTier1PostCommitEscalate {
    id: &'static str,
    emitted_text: &'static str,
    reason: EscalateReason,
}

impl FormatExtractor for ConfigurablePdfTier1PostCommitEscalate {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new(self.id, "pdf", ExtractorTier::BuiltinFast)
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
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed(self.emitted_text),
            locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
            base_offset: Some(0),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })?;
        Ok(ExtractOutcome::Escalate(self.reason.clone()))
    }
}

#[test]
fn shared_supervisor_observer_and_extract_recursive_isolate_depth1_rollback() {
    let mut zip_writer = ZipWriter::new(io::Cursor::new(Vec::new()));
    zip_writer
        .write_deflated_bytes("01_first.txt", None, b"first-sibling-ok")
        .unwrap();
    zip_writer
        .write_deflated_bytes("02_second.pdf", None, b"%PDF-1.7\n%mock-escalate")
        .unwrap();
    let zip_bytes = zip_writer.finish().unwrap().into_inner();

    let governor = test_governor();
    let supervisor = Arc::new(Mutex::new(MockFaultTracker::new("plugin.pdfium", 2)));
    let mut shared_obs = MockFaultObserver::new();
    shared_obs.add_tracker(Arc::clone(&supervisor));
    let shared_obs: Arc<dyn AttemptObserver + Send + Sync> = Arc::new(shared_obs);
    let rec_obs = RecordingRefObserver::new();
    let composite = CompositeAttemptObserver {
        observers: vec![shared_obs.as_ref(), &rec_obs],
    };

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    assert!(registry.disable("builtin.pdf.fast"));
    registry.register(Arc::new(ConfigurablePdfTier1PostCommitEscalate {
        id: "mock.pdf.tier1",
        emitted_text: "tier1-stale-chunk",
        reason: EscalateReason::UnmappableFont(String::from("CIDFont")),
    }));
    registry.register(Arc::new(MockPdfiumExtractor {
        id: "plugin.pdfium",
        tier: ExtractorTier::PluginNative,
        priority: 100,
        calls: AtomicUsize::new(0),
        emitted_text: "pdfium-second-ok",
    }));

    let probe = ProbeInfo::new(&zip_bytes).with_file_name("bundle.zip");
    let ctx = ExtractContext::new(Arc::clone(&governor));
    let mut input = ExtractInput::from_slice(&zip_bytes);
    let mut sink = ChildScopedRecordingSink::default();

    let route =
        extract_recursive_with_observer(&registry, &probe, &mut input, &ctx, &mut sink, &composite)
            .expect("recursive extraction with depth=1 escalation completes");

    assert!(route.is_completed(), "expected Completed, got {route:?}");
    assert_eq!(sink.root_discard_calls, 0);
    assert!(sink.child_stack.is_empty());
    assert_eq!(
        sink.committed_chunks,
        vec!["first-sibling-ok", "pdfium-second-ok"]
    );
    assert_eq!(supervisor.lock().expect("lock").consecutive_faults(), 0);
    assert_eq!(
        rec_obs.events(),
        vec![
            "before:builtin.zip",
            "before:builtin.text",
            "completed:builtin.text",
            "before:mock.pdf.tier1",
            "escalate:mock.pdf.tier1",
            "before:plugin.pdfium",
            "completed:plugin.pdfium",
            "completed:builtin.zip",
        ]
    );

    // Also verify depth=1 escalation with NO fallback rolls back only child #2 and keeps child #1.
    assert!(registry.disable("plugin.pdfium"));
    let mut input_no_fb = ExtractInput::from_slice(&zip_bytes);
    let mut sink_no_fb = ChildScopedRecordingSink::default();
    let rec_obs_no_fb = RecordingRefObserver::new();
    let route_no_fb = registry
        .extract_recursive_with_observer(
            &probe,
            &mut input_no_fb,
            &ctx,
            &mut sink_no_fb,
            &rec_obs_no_fb,
        )
        .expect("recursive extraction without fallback completes container");
    assert!(route_no_fb.is_completed());
    assert_eq!(sink_no_fb.root_discard_calls, 0);
    assert!(sink_no_fb.child_stack.is_empty());
    assert_eq!(sink_no_fb.committed_chunks, vec!["first-sibling-ok"]);
    assert_eq!(
        rec_obs_no_fb.events(),
        vec![
            "before:builtin.zip",
            "before:builtin.text",
            "completed:builtin.text",
            "before:mock.pdf.tier1",
            "escalate:mock.pdf.tier1",
            "completed:builtin.zip",
        ]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn multiformat_additional_formats_routing_and_detected_format() {
    struct MockLibarchiveExtractor;
    impl FormatExtractor for MockLibarchiveExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "ads-extractor-libarchive",
                "rar",
                ExtractorTier::PluginNative,
            )
            .with_container(true)
            .with_additional_formats(["cab", "iso", "cpio", "7z"])
            .with_extensions(["rar", "cab", "iso", "cpio", "7z"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"Rar!")
                || info.head.starts_with(b"MSCF")
                || info.head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
            {
                ProbeMatch::Magic
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            let mut head = [0u8; 6];
            let n = input.read(&mut head)?;
            emitter.mark_committed()?;
            let detected = if head[..n].starts_with(b"MSCF") {
                Some(String::from("cab"))
            } else {
                // Intentionally return None for .7z fallback to verify winning_format ("7z") is preserved!
                None
            };
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: detected,
            })
        }
    }

    struct MockSevenzEscalate;
    impl FormatExtractor for MockSevenzEscalate {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("builtin.sevenz", "7z", ExtractorTier::BuiltinStandard)
                .with_priority(20)
                .with_container(true)
                .with_requires_random_access(true)
                .with_extensions(["7z"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
                ProbeMatch::Magic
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
            Ok(ExtractOutcome::Escalate(EscalateReason::UnsupportedFilter(
                String::from("PPMd"),
            )))
        }
    }

    struct MockLegacyOffice;
    impl FormatExtractor for MockLegacyOffice {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "ads-extractor-legacy-office",
                "legacy_office",
                ExtractorTier::PluginNative,
            )
            .with_extensions(["doc", "xls", "ppt", "msg"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info
                .head
                .starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
            {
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
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: ctx.extension.clone(),
            })
        }
    }

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(MockSevenzEscalate));
    registry.register(Arc::new(MockLibarchiveExtractor));
    registry.register(Arc::new(MockLegacyOffice));

    let ctx = ExtractContext::new(test_governor());

    // 1. .7z -> builtin.sevenz escalates -> libarchive fallback, preserving format = "7z"
    let sevenz_bytes = b"\x37\x7A\xBC\xAF\x27\x1Cdummy7z";
    let probe_7z = ProbeInfo::new(sevenz_bytes).with_file_name("archive.7z");
    let chain_7z = registry.escalation_chain(&probe_7z);
    let ids_7z: Vec<&str> = chain_7z
        .iter()
        .map(|c| c.capabilities.id.as_str())
        .collect();
    assert_eq!(ids_7z, vec!["builtin.sevenz", "ads-extractor-libarchive"]);

    let mut sink = RecordingSink::default();
    let out_7z = registry
        .extract_with_escalation(
            &probe_7z,
            &mut ExtractInput::from_slice(sevenz_bytes),
            &ctx,
            &mut sink,
        )
        .expect("7z fallback succeeds");
    assert!(
        matches!(
            out_7z,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ref format,
                ..
            } if extractor_id == "ads-extractor-libarchive" && format == "7z"
        ),
        "expected libarchive with preserved format='7z', got {out_7z:?}"
    );

    // 2. .cab -> libarchive with detected_format = Some("cab")
    let cab_bytes = b"MSCF\x00\x00\x00\x00";
    let probe_cab = ProbeInfo::new(cab_bytes).with_file_name("setup.cab");
    let out_cab = registry
        .extract_with_escalation(
            &probe_cab,
            &mut ExtractInput::from_slice(cab_bytes),
            &ctx,
            &mut sink,
        )
        .expect("cab extraction succeeds");
    assert!(
        matches!(
            out_cab,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ref format,
                ..
            } if extractor_id == "ads-extractor-libarchive" && format == "cab"
        ),
        "expected libarchive with detected format='cab', got {out_cab:?}"
    );

    // 3. OLE2 .msg -> builtin.ole2 escalates -> legacy-office with detected_format = Some("msg")
    let mut ole2_bytes = vec![0u8; 512];
    ole2_bytes[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    ole2_bytes[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector_shift = 9 (512B)
    ole2_bytes[48..52].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // ENDOFCHAIN dir sector
    let probe_msg = ProbeInfo::new(&ole2_bytes).with_file_name("mail.msg");
    let out_msg = registry
        .extract_with_escalation(
            &probe_msg,
            &mut ExtractInput::from_slice(&ole2_bytes),
            &ctx,
            &mut sink,
        )
        .expect("ole2 msg escalation succeeds");
    assert!(
        matches!(
            out_msg,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ref format,
                ..
            } if extractor_id == "ads-extractor-legacy-office" && format == "msg"
        ),
        "expected legacy_office with detected format='msg', got {out_msg:?}"
    );

    // 4. EscalateReason::suggested_plugin maps "msg" -> "ads-extractor-legacy-office"
    assert_eq!(
        EscalateReason::Encrypted.suggested_plugin("msg").as_deref(),
        Some("ads-extractor-legacy-office")
    );
}

#[test]
fn sequential_over_4mib_promotes_to_random_access_before_escalation_rewind() {
    struct Tier1ReadsPast256KibThenEscalates;
    impl FormatExtractor for Tier1ReadsPast256KibThenEscalates {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.pdf.t1", "pdf", ExtractorTier::BuiltinFast)
                .with_priority(10)
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") {
                ProbeMatch::Magic
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            _emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            // Read 512 KiB (> DEFAULT_SEQUENTIAL_REPLAY_CAP = 256 KiB) before escalating!
            let mut buf = vec![0u8; 512 * 1024];
            input.read_exact(&mut buf)?;
            Ok(ExtractOutcome::Escalate(EscalateReason::ComplexLayout(
                String::from("late rotated text"),
            )))
        }
    }

    struct Tier2RequiresRandomAccess;
    impl FormatExtractor for Tier2RequiresRandomAccess {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("mock.pdf.t2", "pdf", ExtractorTier::PluginNative)
                .with_requires_random_access(true)
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") {
                ProbeMatch::Magic
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            assert!(
                input.is_random_access(),
                "input must be promoted to RandomAccess before attempts"
            );
            let total = input.known_len().expect("known_len after promotion");
            let mut head = [0u8; 5];
            input.read_exact_at(0, &mut head)?;
            assert_eq!(&head, b"%PDF-");
            let mut tail = [0u8; 5];
            input.read_exact_at(total - 5, &mut tail)?;
            assert_eq!(&tail, b"%%EOF");
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed("promoted-ok"),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
                base_offset: None,
                encoding: Some(String::from("utf-8")),
                offset_map: None,
            })?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(Tier1ReadsPast256KibThenEscalates));
    registry.register(Arc::new(Tier2RequiresRandomAccess));

    // > 4 MiB payload forces spill to SpilledTempFileSource
    let total_size = 4 * 1024 * 1024 + 64 * 1024;
    let mut payload = vec![b'A'; total_size];
    payload[..5].copy_from_slice(b"%PDF-");
    payload[total_size - 5..].copy_from_slice(b"%%EOF");

    let head = payload[..64].to_vec();
    let probe = ProbeInfo::new(&head).with_file_name("big.pdf");
    let mut cursor = io::Cursor::new(payload);
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let ctx = ExtractContext::new(test_governor());
    let mut sink = RecordingSink::default();

    let out = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("promoted sequential > 4 MiB escalates cleanly");
    assert!(
        matches!(
            out,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ref format,
                ..
            } if extractor_id == "mock.pdf.t2" && format == "pdf"
        ),
        "got {out:?}"
    );
    assert_eq!(sink.committed_chunks, vec!["promoted-ok"]);
}

#[test]
fn sequential_promotion_at_depth_gt_zero_does_not_double_charge_root_quota_session() {
    use ads_extract::archive::materialize_sequential_for_random_access;
    use ads_mem::{AntiBombLimits, ContainerQuotaGuard};
    use std::sync::{Arc, Mutex};

    let limits = AntiBombLimits {
        max_depth: 5,
        max_expanded_bytes: 64 * 1024 * 1024,
        min_ratio_check_bytes: 1024,
        max_expansion_ratio: 100,
    };
    // Root archive already expanded 100 KiB compressed -> 6 MiB expanded (60:1 < 100:1).
    let mut root_session = ContainerQuotaGuard::new(limits).session();
    root_session
        .record_expansion(1, 100 * 1024, 6 * 1024 * 1024)
        .expect("60:1 ratio within 100:1 limit");
    let shared_session = Arc::new(Mutex::new(root_session));

    // Promoting a 6 MiB child sequential stream at depth = 1 must NOT charge another
    // 6 MiB with compressed_delta = 0 into `shared_session` (which would become 120:1 -> bomb).
    let child_payload = vec![b'X'; 6 * 1024 * 1024];
    let mut cursor = io::Cursor::new(child_payload);
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let ctx = ExtractContext::new(test_governor())
        .with_depth(1)
        .with_container_limits(limits)
        .with_quota_session(Arc::clone(&shared_session));

    let ra = materialize_sequential_for_random_access(&mut input, &ctx)
        .expect("child sequential promotion must not double-charge root quota");
    assert_eq!(ra.len(), 6 * 1024 * 1024);

    let after = *shared_session.lock().unwrap();
    assert_eq!(
        after.total_expanded_bytes(),
        6 * 1024 * 1024,
        "root quota expanded_bytes must remain unchanged after 1:1 child spill"
    );
}

#[test]
fn cross_format_escalation_chain_excludes_weaker_probe_match_than_magic_winner() {
    struct MockLibarchiveMultiFormat;

    impl FormatExtractor for MockLibarchiveMultiFormat {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("plugin.libarchive", "rar", ExtractorTier::PluginNative)
                .with_priority(100)
                .with_container(true)
                .with_additional_formats(["7z", "cab", "tar", "zip"])
                .with_extensions(["rar", "7z", "cab"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            // RAR5 / CAB magic bytes
            if info.head.starts_with(b"Rar!\x1A\x07") || info.head.starts_with(b"MSCF") {
                ProbeMatch::Magic
            } else if matches!(info.effective_extension(), Some("rar" | "7z" | "cab")) {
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
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: Some(String::from("rar")),
            })
        }
    }

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(MockLibarchiveMultiFormat));

    // RAR magic bytes inside a file named `archive.7z`:
    // `plugin.libarchive` matches via Magic, while `builtin.sevenz` matches only via ExtensionOnly.
    let rar_bytes = b"Rar!\x1A\x07\x01\x00dummy-rar-payload";
    let probe = ProbeInfo::new(rar_bytes)
        .with_file_name("archive.7z")
        .with_total_len(u64::try_from(rar_bytes.len()).unwrap());

    let chain = registry.escalation_chain(&probe);
    assert!(
        !chain.is_empty(),
        "expected non-empty escalation chain for RAR magic with .7z extension"
    );
    assert_eq!(
        chain[0].capabilities.id,
        "plugin.libarchive",
        "Magic-matched libarchive must run first, not ExtensionOnly builtin.sevenz; got: {:?}",
        chain
            .iter()
            .map(|c| (&c.capabilities.id, c.probe_match))
            .collect::<Vec<_>>()
    );
    assert!(
        !chain.iter().any(|c| c.capabilities.id == "builtin.sevenz"),
        "ExtensionOnly builtin.sevenz must not be pulled into cross-format chain of Magic winner"
    );

    // CAB magic bytes inside a file named `archive.7z`:
    let cab_bytes = b"MSCF\x00\x00\x00\x00dummy-cab-payload";
    let cab_probe = ProbeInfo::new(cab_bytes)
        .with_file_name("archive.7z")
        .with_total_len(u64::try_from(cab_bytes.len()).unwrap());
    let cab_chain = registry.escalation_chain(&cab_probe);
    assert_eq!(cab_chain[0].capabilities.id, "plugin.libarchive");
    assert!(
        !cab_chain
            .iter()
            .any(|c| c.capabilities.id == "builtin.sevenz"),
        "ExtensionOnly builtin.sevenz must not precede Magic libarchive for CAB-as-.7z"
    );
}

#[test]
fn scanned_image_only_suggests_ocr_plugin_and_propagates_to_escalation_unavailable() {
    assert_eq!(
        EscalateReason::ScannedImageOnly
            .suggested_plugin("pdf")
            .as_deref(),
        Some("ads-extractor-ocr")
    );
    assert_eq!(
        EscalateReason::ScannedImageOnly
            .suggested_plugin("PDF")
            .as_deref(),
        Some("ads-extractor-ocr")
    );
    assert_eq!(
        EscalateReason::Encrypted.suggested_plugin("pdf").as_deref(),
        Some("ads-extractor-pdfium")
    );

    let mut registry = ExtractorRegistry::new();
    registry.register(Arc::new(StubExtractor {
        caps: ExtractorCapabilities::new("builtin.pdf.fast", "pdf", ExtractorTier::BuiltinFast),
        probe_result: ProbeMatch::Magic,
        outcome: StubOutcome::Escalate(EscalateReason::ScannedImageOnly),
    }));

    let payload = b"%PDF-1.7\n%scanned";
    let probe = ProbeInfo::new(payload).with_file_name("scan.pdf");
    let ctx = ExtractContext::new(test_governor());
    let mut input = ExtractInput::from_slice(payload);
    let mut sink = RecordingSink::default();

    let route = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .expect("returns EscalationUnavailable");
    assert_eq!(
        route,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("scanned_image_only"),
            suggested_plugin: Some(String::from("ads-extractor-ocr")),
        })
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn ocr_gating_availability_observers_depth1_propagation_and_zero_phantom_before_attempt() {
    struct MockOcrPlugin {
        id: &'static str,
        available: Arc<AtomicBool>,
    }

    impl FormatExtractor for MockOcrPlugin {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(self.id, "pdf", ExtractorTier::PluginNative)
                .with_supports_ocr(true)
                .with_extensions(["pdf", "png"])
        }

        fn is_available(&self) -> bool {
            self.available.load(Ordering::SeqCst)
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") || info.head.starts_with(b"\x89PNG\r\n\x1a\n") {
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
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    struct OcrFlagRecorderExtractor {
        observed: Arc<Mutex<Vec<(u32, bool)>>>,
    }

    impl FormatExtractor for OcrFlagRecorderExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("test.txt.recorder", "text", ExtractorTier::BuiltinFast)
                .with_priority(1)
                .with_extensions(["txt"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.effective_extension() == Some("txt") {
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
            self.observed
                .lock()
                .expect("lock")
                .push((ctx.depth, ctx.ocr_available));
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed("ok"),
                locator_segments: vec![],
                base_offset: Some(0),
                encoding: Some(String::from("utf-8")),
                offset_map: None,
            })?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    let governor = test_governor();
    let ocr_available_flag = Arc::new(AtomicBool::new(true));
    let observed = Arc::new(Mutex::new(Vec::new()));

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    assert!(!registry.has_ocr_extractor());

    registry.register(Arc::new(MockOcrPlugin {
        id: "ads-extractor-ocr",
        available: Arc::clone(&ocr_available_flag),
    }));
    registry.register(Arc::new(OcrFlagRecorderExtractor {
        observed: Arc::clone(&observed),
    }));
    assert!(registry.has_ocr_extractor());

    let supervisor = Arc::new(Mutex::new(MockFaultTracker::new("ads-extractor-ocr", 1)));
    let sup_obs = MockFaultObserver::from_tracker(Arc::clone(&supervisor));
    let shared_obs = MockFaultObserver::from_tracker(Arc::clone(&supervisor));
    let rec_obs = RecordingRefObserver::new();
    let composite = CompositeAttemptObserver {
        observers: vec![&shared_obs, &rec_obs],
    };

    assert!(registry.has_active_ocr_extractor(&sup_obs));
    assert!(registry.has_active_ocr_extractor(&shared_obs));
    assert!(registry.has_active_ocr_extractor(&composite));

    // Depth = 0 on .txt: ctx.ocr_available == true AND 0 phantom before_attempt calls for OCR!
    let ctx = ExtractContext::new(Arc::clone(&governor));
    let txt_payload = b"hello world";
    let txt_probe = ProbeInfo::new(txt_payload).with_file_name("note.txt");
    let mut sink = RecordingSink::default();
    let out = registry
        .extract_with_escalation_observed(
            &txt_probe,
            &mut ExtractInput::from_slice(txt_payload),
            &ctx,
            &mut sink,
            &composite,
        )
        .expect("txt succeeds");
    assert!(out.is_completed());
    assert_eq!(*observed.lock().expect("lock"), vec![(0, true)]);
    assert!(
        !rec_obs
            .events()
            .iter()
            .any(|e| e.contains("ads-extractor-ocr")),
        "OCR plugin must not receive phantom before_attempt on .txt: {:?}",
        rec_obs.events()
    );

    // Depth = 1 inside .zip: ctx.ocr_available == true propagates into nested child!
    let mut zip_writer = ZipWriter::new(io::Cursor::new(Vec::new()));
    zip_writer
        .write_deflated_bytes("inner.txt", None, b"nested")
        .unwrap();
    let zip_bytes = zip_writer.finish().unwrap().into_inner();
    let zip_probe = ProbeInfo::new(&zip_bytes).with_file_name("bundle.zip");
    let mut zip_sink = ChildScopedRecordingSink::default();
    let zip_out = extract_recursive_with_observer(
        &registry,
        &zip_probe,
        &mut ExtractInput::from_slice(&zip_bytes),
        &ctx,
        &mut zip_sink,
        &composite,
    )
    .expect("zip succeeds");
    assert!(zip_out.is_completed());
    assert_eq!(*observed.lock().expect("lock"), vec![(0, true), (1, true)]);

    // Trip tracker to disabled_faulted -> observer.is_candidate_enabled == false -> ocr_available == false
    supervisor.lock().expect("lock").record_fault();
    assert!(supervisor.lock().expect("lock").is_disabled_faulted());
    assert!(registry.has_ocr_extractor());
    assert!(!registry.has_active_ocr_extractor(&sup_obs));
    assert!(!registry.has_active_ocr_extractor(&shared_obs));
    assert!(!registry.has_active_ocr_extractor(&composite));

    // Even if caller passed ctx with ocr_available = true, registry recomputes false when DisabledFaulted.
    let stale_ctx = ExtractContext::new(Arc::clone(&governor)).with_ocr_available(true);
    let mut sink2 = RecordingSink::default();
    let out2 = registry
        .extract_with_escalation_observed(
            &txt_probe,
            &mut ExtractInput::from_slice(txt_payload),
            &stale_ctx,
            &mut sink2,
            &composite,
        )
        .expect("txt succeeds");
    assert!(out2.is_completed());
    assert_eq!(
        *observed.lock().expect("lock"),
        vec![(0, true), (1, true), (0, false)]
    );

    // FormatExtractor::is_available() == false -> both has_ocr_extractor and has_active_ocr_extractor return false
    ocr_available_flag.store(false, Ordering::SeqCst);
    let fresh_sup = MockFaultObserver::new();
    assert!(!registry.has_ocr_extractor());
    assert!(!registry.has_active_ocr_extractor(&fresh_sup));

    // Re-enable availability, then disable via registry.disable()
    ocr_available_flag.store(true, Ordering::SeqCst);
    assert!(registry.has_ocr_extractor());
    assert!(registry.disable("ads-extractor-ocr"));
    assert!(!registry.has_ocr_extractor());
    assert!(!registry.has_active_ocr_extractor(&fresh_sup));
}

#[test]
#[allow(clippy::items_after_statements, clippy::too_many_lines)]
fn png_only_ocr_extractor_does_not_mark_ocr_available_for_hybrid_pdf() {
    struct PngOnlyOcrExtractor;
    impl FormatExtractor for PngOnlyOcrExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("ads-extractor-png-ocr", "png", ExtractorTier::PluginNative)
                .with_supports_ocr(true)
                .with_extensions(["png"])
                .with_mime_types(["image/png"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"\x89PNG\r\n\x1a\n") {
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
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    struct SpyPdfOcrFlagExtractor {
        observed_ocr: Arc<Mutex<Vec<bool>>>,
    }
    impl FormatExtractor for SpyPdfOcrFlagExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("spy.pdf", "pdf", ExtractorTier::BuiltinFast)
                .with_priority(1)
                .with_extensions(["pdf"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") {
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
            self.observed_ocr
                .lock()
                .expect("lock")
                .push(ctx.ocr_available);
            emitter.mark_committed()?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("utf-8")),
                detected_format: None,
            })
        }
    }

    // Build a real hybrid PDF: page 1 digital text with /Font, page 2 scanned image /Im1 Do.
    let p1_stream = b"BT /F1 12 Tf 72 720 Td (HybridPageOneDigitalText) Tj ET\n";
    let p2_stream = b"q 100 0 0 100 0 0 cm /Im1 Do Q\n";
    let objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"
            .to_vec(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
        [
            format!("<< /Length {} >>\nstream\n", p1_stream.len()).as_bytes(),
            p1_stream.as_slice(),
            b"endstream",
        ]
        .concat(),
        b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 7 0 R >> >> /Contents 8 0 R >>"
            .to_vec(),
        b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
            .to_vec(),
        [
            format!("<< /Length {} >>\nstream\n", p2_stream.len()).as_bytes(),
            p2_stream.as_slice(),
            b"endstream",
        ]
        .concat(),
    ];
    let mut hybrid_pdf = Vec::from(b"%PDF-1.4\n".as_slice());
    let mut offsets = Vec::with_capacity(objs.len());
    for (idx, body) in objs.iter().enumerate() {
        offsets.push(hybrid_pdf.len());
        hybrid_pdf.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
        hybrid_pdf.extend_from_slice(body);
        hybrid_pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref_off = hybrid_pdf.len();
    hybrid_pdf
        .extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in offsets {
        hybrid_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    hybrid_pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );

    let governor = test_governor();
    let ctx = ExtractContext::new(Arc::clone(&governor));
    let probe = ProbeInfo::new(&hybrid_pdf).with_file_name("hybrid.pdf");

    // 1. Directly observe ctx.ocr_available == false for PDF when only PNG OCR is registered.
    let observed_ocr = Arc::new(Mutex::new(Vec::new()));
    let mut spy_registry = ExtractorRegistry::new();
    spy_registry.register(Arc::new(PngOnlyOcrExtractor));
    spy_registry.register(Arc::new(SpyPdfOcrFlagExtractor {
        observed_ocr: Arc::clone(&observed_ocr),
    }));
    let mut spy_sink = RecordingSink::default();
    let spy_out = spy_registry
        .extract_with_escalation(
            &probe,
            &mut ExtractInput::from_slice(&hybrid_pdf),
            &ctx,
            &mut spy_sink,
        )
        .expect("spy pdf succeeds");
    assert!(spy_out.is_completed());
    assert_eq!(
        *observed_ocr.lock().expect("lock"),
        vec![false],
        "PDF chain without a PDF OCR candidate must receive ctx.ocr_available == false"
    );

    // 2. Builtin PdfFastExtractor preserves page 1 digital text instead of EscalationUnavailable.
    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(PngOnlyOcrExtractor));
    let mut sink = RecordingSink::default();
    let out = registry
        .extract_with_escalation(
            &probe,
            &mut ExtractInput::from_slice(&hybrid_pdf),
            &ctx,
            &mut sink,
        )
        .expect("hybrid pdf extraction succeeds");
    assert!(
        matches!(
            out,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ..
            } if extractor_id == "builtin.pdf.fast"
        ),
        "hybrid PDF must complete in builtin.pdf.fast when only PNG OCR is registered, got {out:?}"
    );
    assert!(
        sink.committed_chunks
            .iter()
            .any(|c| c.contains("HybridPageOneDigitalText")),
        "page 1 digital text must be preserved, got {:?}",
        sink.committed_chunks
    );
}

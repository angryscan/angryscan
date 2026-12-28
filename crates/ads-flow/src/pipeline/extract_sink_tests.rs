//! Unit tests for `PipelineExtractSink`, `ChildAttemptFrame`, `PendingTailState` integration, and finding locator builders.

use std::collections::BTreeSet;
use std::sync::Arc;

use ads_detect::{DetectError, Finding};
use ads_extract::{ExtractError, ExtractEvent, ExtractSink, OffsetMap, OwnedRecordField};
use ads_sink::{ErrorKind, FindingRecord, ObjectScanSummary, ObjectStatus, SinkError};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview,
    NORMALIZER_VERSION_V1, Normalizer, PluginFaultSummary, Severity,
};

use crate::source::DiscoveredObject;

use super::child_spill::SpilledChildItem;
use super::config::{ContextStorePolicy, PipelineConfig, PipelineShared};
use super::emitter::BatchEmitter;
use super::extract_sink::{
    ChildAttemptFrame, FindingsStageTarget, ObjectScanAccum, PipelineExtractSink,
    build_completed_summary, build_errored_summary, run_and_finalize_extract,
};
use super::finding_builder::{build_field_finding_segments, build_text_finding_segments};
use super::text_overlap::{
    PendingTailState, StreamLocatorMeta, classify_chunk_meta, compute_text_overlap_bytes,
};

fn synth_hmac(i: u64) -> Hmac256 {
    let mut out = [0u8; 32];
    let mut x = i.wrapping_add(0x9E37_79B9_7F4A_7C15);
    for chunk in out.chunks_exact_mut(8) {
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        chunk.copy_from_slice(&x.to_le_bytes());
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    }
    Hmac256(out)
}

#[test]
fn summaries_clamp_distinct_value_count_to_occurrence_count() {
    let mut accum = ObjectScanAccum {
        occurrence_count: 9_000,
        ..Default::default()
    };
    for i in 0..12_000u64 {
        accum.distinct_hmacs.insert(synth_hmac(i));
    }
    assert!(accum.distinct_hmacs.count() > accum.occurrence_count);

    let obj1 = DiscoveredObject {
        uri: String::from("mem://test.txt"),
        source_id: String::from("mem"),
        file_name: Some(String::from("test.txt")),
        extension: Some(String::from("txt")),
        mime_hint: None,
        total_bytes: 1024,
        source_fingerprint: None,
        opaque_key: String::from("k1"),
    };
    let obj2 = obj1.clone();

    let err_sum = build_errored_summary(1, obj1, &accum, ErrorKind::Io, String::from("simulated"));
    assert_eq!(err_sum.distinct_value_count, 9_000);
    assert!(err_sum.distinct_value_count <= err_sum.occurrence_count);

    let (_, ok_sum) = build_completed_summary(2, obj2, &accum, String::from("text"), false, None);
    assert_eq!(ok_sum.distinct_value_count, 9_000);
    assert!(ok_sum.distinct_value_count <= ok_sum.occurrence_count);
}

fn dummy_child_finding(i: u64, raw: &str) -> FindingRecord {
    FindingRecord {
        object_id: 1,
        detector_id: DetectorId(0),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: synth_hmac(i),
        masked_preview: MaskedPreview::new("***"),
        locator: Locator::new(
            "file:///bundle.tgz",
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("inner.txt"),
                },
                LocatorSegment::FileByteRange {
                    start: i * 10,
                    end: i * 10 + 5,
                },
            ],
        ),
        confidence_bp: 9500,
        detector_key: String::from("pii.email"),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: Some(String::from(raw)),
        sanitized_context: Some(String::from("ctx")),
    }
}

#[test]
fn child_attempt_frame_bounds_in_memory_bytes_and_spills_on_depth1_and_depth2() {
    let max_batch_bytes = 1024u64;
    let mut depth1 = ChildAttemptFrame::new(max_batch_bytes);
    let mut depth2_keep = ChildAttemptFrame::new(max_batch_bytes);

    for i in 0..20u64 {
        depth2_keep
            .push_finding(dummy_child_finding(i, &format!("keep_{i:02}@example.com")))
            .unwrap();
        assert!(
            depth2_keep.storage.pending_bytes <= max_batch_bytes,
            "depth2_keep pending_bytes {} exceeded {}",
            depth2_keep.storage.pending_bytes,
            max_batch_bytes
        );
    }
    assert!(
        depth2_keep.storage.spill.is_some(),
        "depth2_keep must spill beyond max_batch_bytes"
    );
    depth2_keep
        .push_fault(PluginFaultSummary {
            plugin_id: String::from("plugin.keep"),
            fault_count: 1,
            disabled_faulted: false,
            last_error: Some(String::from("warn")),
        })
        .unwrap();

    depth2_keep
        .storage
        .drain_into(|item| match item {
            SpilledChildItem::Fault(fault) => depth1.push_fault(fault),
            SpilledChildItem::Finding(record) => {
                assert!(
                    depth1.storage.pending_bytes <= max_batch_bytes,
                    "depth1 pending_bytes {} exceeded {}",
                    depth1.storage.pending_bytes,
                    max_batch_bytes
                );
                depth1.push_finding(record)
            }
        })
        .unwrap();
    assert!(depth1.storage.pending_bytes <= max_batch_bytes);
    assert!(
        depth1.storage.spill.is_some(),
        "depth1 parent must also spill rather than accumulating unbounded Vec"
    );

    let mut depth2_rollback = ChildAttemptFrame::new(max_batch_bytes);
    for i in 100..120u64 {
        depth2_rollback
            .push_finding(dummy_child_finding(i, &format!("stale_{i}@example.com")))
            .unwrap();
        assert!(depth2_rollback.storage.pending_bytes <= max_batch_bytes);
    }
    assert!(depth2_rollback.storage.spill.is_some());
    drop(depth2_rollback);

    let mut drained_raws = Vec::new();
    let mut drained_faults = Vec::new();
    depth1
        .storage
        .drain_into(|item| {
            match item {
                SpilledChildItem::Fault(fault) => drained_faults.push(fault),
                SpilledChildItem::Finding(record) => {
                    if let Some(raw) = record.raw_value {
                        drained_raws.push(raw);
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(drained_raws.len(), 20);
    assert!(drained_raws.iter().all(|r| r.starts_with("keep_")));
    assert_eq!(drained_faults.len(), 1);
    assert_eq!(drained_faults[0].plugin_id, "plugin.keep");
}

#[test]
fn commit_child_attempt_noops_after_fatal_sink_error_preserving_first_error() {
    use std::sync::atomic::AtomicBool;

    use ads_detect::{DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget};
    use ads_extract::ExtractorRegistry;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_sink::{FindingBatch, TelemetryTracker, WorkerResultWriter};

    struct FailSecondEmitWriter {
        fail: bool,
        emitted_batches: usize,
    }

    impl WorkerResultWriter for FailSecondEmitWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }

        fn emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
            self.emitted_batches += 1;
            if self.fail {
                return Err(SinkError::Io(String::from("second failure")));
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    let caps = PoolCapacities {
        compute_scratch: 1024 * 1024,
        chunk_slab_arena: 1024 * 1024,
        container_state: 1024 * 1024,
        findings_stream: 4 * 1024,
    };
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 16 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 16 * 1024 * 1024,
        total_budget_bytes: 4 * 1024 * 1024 + 4 * 1024,
        pools: caps,
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 2,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let plan = Arc::new(
        DetectionPlan::from_sources_with_options(
            Vec::new(),
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap(),
    );
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let cfg = PipelineConfig::default();
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(ads_sink::MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let shared = PipelineShared::new(
        &cfg,
        plan,
        Arc::new(ExtractorRegistry::new()),
        governor,
        mem_sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
        true,
    );
    let mut writer = FailSecondEmitWriter {
        fail: true,
        emitted_batches: 0,
    };
    let mut sink = PipelineExtractSink {
        object_id: 1,
        source_uri: "file:///a.zip",
        shared: &shared,
        scratch: &mut scratch,
        active_handle: None,
        watchdog: None,
        emitter: BatchEmitter::new(&mut writer, 256),
        allow_midstream_flush: true,
        stats: ObjectScanAccum::default(),
        root_pending_tail: PendingTailState::default(),
        child_frames: Vec::new(),
        norm_buf: String::new(),
        fatal_sink_error: Some(SinkError::Closed),
        fatal_detect_error: None,
        deferred_object_error: None,
    };

    sink.begin_child_attempt();
    sink.child_frames
        .last_mut()
        .unwrap()
        .push_finding(dummy_child_finding(1, "ignored@example.com"))
        .unwrap();
    sink.commit_child_attempt();

    assert!(sink.child_frames.is_empty());
    assert_eq!(sink.fatal_sink_error, Some(SinkError::Closed));
    assert_eq!(sink.stats.occurrence_count, 0);
    assert_eq!(writer.emitted_batches, 0);
}

fn make_test_email_plan(sig_literal: &str) -> Arc<ads_detect::DetectionPlan> {
    use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
    use ads_mask::MaskConfig;

    let mut opts = PlanOptions::default();
    opts.user_signatures.push(UserSignature {
        key: String::from("test.sig"),
        literal: String::from(sig_literal),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
    });
    Arc::new(DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap())
}

fn make_test_shared(
    cfg: &PipelineConfig,
    plan: Arc<ads_detect::DetectionPlan>,
) -> PipelineShared<'_> {
    use ads_extract::ExtractorRegistry;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_sink::TelemetryTracker;
    use std::sync::atomic::AtomicBool;

    let caps = PoolCapacities {
        compute_scratch: 1024 * 1024,
        chunk_slab_arena: 1024 * 1024,
        container_state: 1024 * 1024,
        findings_stream: 4 * 1024,
    };
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 16 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 16 * 1024 * 1024,
        total_budget_bytes: 4 * 1024 * 1024 + 4 * 1024,
        pools: caps,
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 2,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(ads_sink::MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    PipelineShared::new(
        cfg,
        plan,
        Arc::new(ExtractorRegistry::new()),
        governor,
        mem_sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
        true,
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn commit_child_attempt_flushes_pending_tail_before_drain_and_propagates_errors() {
    use ads_detect::{DetectionScratch, ScratchBudget};
    use ads_sink::{FindingBatch, WorkerResultWriter};

    struct RecordingWriter {
        fail_on_emit: bool,
        emitted: Vec<FindingRecord>,
    }

    impl WorkerResultWriter for RecordingWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }
        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            if self.fail_on_emit {
                return Err(SinkError::Io(String::from("child emit failure")));
            }
            self.emitted.extend(batch.findings);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    let plan = make_test_email_plan("SECRET-CHILD-TAIL");
    let cfg = PipelineConfig::default();
    let shared = make_test_shared(&cfg, Arc::clone(&plan));

    // 1. Normal commit flushes child pending_tail strictly before drain_into.
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let mut writer = RecordingWriter {
        fail_on_emit: false,
        emitted: Vec::new(),
    };
    let mut sink = PipelineExtractSink {
        object_id: 1,
        source_uri: "file:///a.zip",
        shared: &shared,
        scratch: &mut scratch,
        active_handle: None,
        watchdog: None,
        emitter: BatchEmitter::new(&mut writer, 64 * 1024),
        allow_midstream_flush: true,
        stats: ObjectScanAccum::default(),
        root_pending_tail: PendingTailState::default(),
        child_frames: Vec::new(),
        norm_buf: String::new(),
        fatal_sink_error: None,
        fatal_detect_error: None,
        deferred_object_error: None,
    };
    sink.begin_child_attempt();
    sink.on_event(ExtractEvent::TextChunk {
        text: "prefix SECRET-CHILD-TAIL suffix".into(),
        locator_segments: vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("inner.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 31 },
        ],
        base_offset: Some(0),
        encoding: Some(String::from("UTF-8")),
        offset_map: None,
    })
    .unwrap();
    assert!(
        !sink.child_frames[0].pending_tail.is_empty(),
        "small child chunk must stay buffered in child pending_tail until commit"
    );
    assert!(
        sink.child_frames[0].storage.pending_findings.is_empty(),
        "no findings should be staged before commit_child_attempt"
    );
    sink.commit_child_attempt();
    assert!(sink.fatal_detect_error.is_none());
    assert!(sink.fatal_sink_error.is_none());
    assert_eq!(sink.stats.occurrence_count, 1);

    // 2. DetectError::PlanMismatch during commit_child_attempt propagates to fatal_detect_error.
    let other_plan = make_test_email_plan("OTHER-SIG");
    let mut bad_scratch = DetectionScratch::new(&other_plan, ScratchBudget::default()).unwrap();
    let mut writer2 = RecordingWriter {
        fail_on_emit: false,
        emitted: Vec::new(),
    };
    let mut sink2 = PipelineExtractSink {
        object_id: 2,
        source_uri: "file:///b.zip",
        shared: &shared,
        scratch: &mut bad_scratch,
        active_handle: None,
        watchdog: None,
        emitter: BatchEmitter::new(&mut writer2, 64 * 1024),
        allow_midstream_flush: true,
        stats: ObjectScanAccum::default(),
        root_pending_tail: PendingTailState::default(),
        child_frames: Vec::new(),
        norm_buf: String::new(),
        fatal_sink_error: None,
        fatal_detect_error: None,
        deferred_object_error: None,
    };
    sink2.begin_child_attempt();
    sink2
        .on_event(ExtractEvent::TextChunk {
            text: "SECRET-CHILD-TAIL".into(),
            locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 17 }],
            base_offset: Some(0),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
        .unwrap();
    sink2.commit_child_attempt();
    assert!(matches!(
        sink2.fatal_detect_error,
        Some(DetectError::PlanMismatch { .. })
    ));
    assert_eq!(sink2.stats.occurrence_count, 0);

    // 3. SinkError during drain_into after flushing child pending_tail propagates to fatal_sink_error.
    let mut scratch3 = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let mut writer3 = RecordingWriter {
        fail_on_emit: true,
        emitted: Vec::new(),
    };
    let mut sink3 = PipelineExtractSink {
        object_id: 3,
        source_uri: "file:///c.zip",
        shared: &shared,
        scratch: &mut scratch3,
        active_handle: None,
        watchdog: None,
        emitter: BatchEmitter::new(&mut writer3, 1),
        allow_midstream_flush: true,
        stats: ObjectScanAccum::default(),
        root_pending_tail: PendingTailState::default(),
        child_frames: Vec::new(),
        norm_buf: String::new(),
        fatal_sink_error: None,
        fatal_detect_error: None,
        deferred_object_error: None,
    };
    sink3.begin_child_attempt();
    // Push two findings (one immediate via RecordBatch or two chunks) so push_finding triggers flush_pending_batches.
    sink3
        .on_event(ExtractEvent::TextChunk {
            text: "SECRET-CHILD-TAIL and SECRET-CHILD-TAIL".into(),
            locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 39 }],
            base_offset: Some(0),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
        .unwrap();
    sink3.commit_child_attempt();
    assert_eq!(
        sink3.fatal_sink_error,
        Some(SinkError::Io(String::from("child emit failure")))
    );
}

#[test]
fn rollback_child_attempt_drops_child_tail_without_scanning_or_touching_root() {
    use ads_detect::{DetectionScratch, ScratchBudget};
    use ads_sink::{FindingBatch, WorkerResultWriter};

    struct NoopWriter;
    impl WorkerResultWriter for NoopWriter {
        fn try_emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
            Ok(())
        }
        fn emit_batch(&mut self, _batch: FindingBatch) -> Result<(), SinkError> {
            Ok(())
        }
        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    let plan = make_test_email_plan("ROOT-SECRET-TOKEN");
    let cfg = PipelineConfig::default();
    let shared = make_test_shared(&cfg, Arc::clone(&plan));
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let mut writer = NoopWriter;
    let mut sink = PipelineExtractSink {
        object_id: 1,
        source_uri: "file:///a.zip",
        shared: &shared,
        scratch: &mut scratch,
        active_handle: None,
        watchdog: None,
        emitter: BatchEmitter::new(&mut writer, 64 * 1024),
        allow_midstream_flush: true,
        stats: ObjectScanAccum::default(),
        root_pending_tail: PendingTailState::default(),
        child_frames: Vec::new(),
        norm_buf: String::new(),
        fatal_sink_error: None,
        fatal_detect_error: None,
        deferred_object_error: None,
    };

    // Child attempt buffers a match in its pending_tail, then rolls back.
    sink.begin_child_attempt();
    sink.on_event(ExtractEvent::TextChunk {
        text: "ROOT-SECRET-TOKEN".into(),
        locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 17 }],
        base_offset: Some(0),
        encoding: Some(String::from("UTF-8")),
        offset_map: None,
    })
    .unwrap();
    assert!(!sink.child_frames[0].pending_tail.is_empty());
    sink.rollback_child_attempt();
    assert!(sink.child_frames.is_empty());
    assert_eq!(sink.stats.occurrence_count, 0);
    assert_eq!(sink.emitter.pending_findings.len(), 0);
}

#[test]
fn pending_tail_overlap_clamps_512_to_8192_and_mode_b_continuity_enforces_bounds() {
    let small_plan = make_test_email_plan("A");
    let huge_lit = "X".repeat(12_000);
    let huge_plan = make_test_email_plan(&huge_lit);

    let cfg = PipelineConfig::default();
    let small_shared = make_test_shared(&cfg, small_plan);
    let huge_shared = make_test_shared(&cfg, huge_plan);

    assert_eq!(compute_text_overlap_bytes(&small_shared), 512);
    assert_eq!(compute_text_overlap_bytes(&huge_shared), 8192);

    // Mode B HTML continuity: merges within 256 KiB, rejects > 256 KiB gap, rejects SpreadsheetCell/DocumentPage.
    let h1 = classify_chunk_meta(
        100,
        &[LocatorSegment::FileByteRange {
            start: 0,
            end: 66_000,
        }],
        None,
        None,
    );
    let h2 = classify_chunk_meta(
        100,
        &[LocatorSegment::FileByteRange {
            start: 66_000,
            end: 132_000,
        }],
        None,
        None,
    );
    let h_far = classify_chunk_meta(
        100,
        &[LocatorSegment::FileByteRange {
            start: 262_145,
            end: 300_000,
        }],
        None,
        None,
    );
    assert!(h1.is_continuous_with(&h2, None));
    assert!(!h1.is_continuous_with(&h_far, None));

    let cell_meta = classify_chunk_meta(
        10,
        &[
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("s"),
                row: 0,
                col: 0,
            },
            LocatorSegment::FileByteRange { start: 0, end: 10 },
        ],
        None,
        None,
    );
    assert!(matches!(cell_meta, StreamLocatorMeta::Isolated));

    // F5: Mode A without OffsetMap where trailing FileByteRange length != text_len falls back to Isolated.
    let mismatched_mode_a = classify_chunk_meta(
        10,
        &[LocatorSegment::FileByteRange { start: 0, end: 25 }],
        Some(0),
        None,
    );
    assert!(matches!(mismatched_mode_a, StreamLocatorMeta::Isolated));

    // F2: LogicalFileRange preserves exact 1:1 raw span narrowing when end - start == text_len.
    let exact_html = classify_chunk_meta(
        20,
        &[LocatorSegment::FileByteRange {
            start: 100,
            end: 120,
        }],
        None,
        None,
    );
    assert_eq!(
        super::text_overlap::build_test_segments(&exact_html, 4, 12),
        vec![LocatorSegment::FileByteRange {
            start: 104,
            end: 112,
        }]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn commit_child_attempt_quota_exceeded_marks_only_object_errored_not_fatal_detect() {
    use ads_detect::{
        DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, UserSigBoundary, UserSignature,
    };
    use ads_extract::{
        AttemptEmitter, ExtractContext, ExtractEvent, ExtractInput, ExtractOutcome,
        ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, ProbeInfo,
        ProbeMatch,
    };
    use ads_mask::MaskConfig;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_sink::{FindingBatch, TelemetryTracker, WorkerResultWriter};
    use std::sync::atomic::AtomicBool;

    struct ChildQuotaZipExtractor;
    impl FormatExtractor for ChildQuotaZipExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "test.quota_arc",
                "test_quota",
                ExtractorTier::BuiltinStandard,
            )
            .with_container(true)
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"QARC") {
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
            emitter.emit(ExtractEvent::ChildStream {
                entry_path: String::from("inner.qchild"),
                data: ads_extract::ChildStreamData::Bytes(b"QCHILDpayload".to_vec()),
                known_len: Some(13),
                locator_segment: LocatorSegment::ArchiveEntry {
                    path: String::from("inner.qchild"),
                },
            })?;
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: None,
                detected_format: None,
            })
        }
    }

    struct InnerChildExtractor;
    impl FormatExtractor for InnerChildExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "test.quota_child",
                "test_qchild",
                ExtractorTier::BuiltinStandard,
            )
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"QCHILD") {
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
            let big = "Q".repeat(500);
            emitter.emit(ExtractEvent::TextChunk {
                text: big.into(),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 500 }],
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

    struct SummaryWriter(Vec<ObjectScanSummary>);
    impl WorkerResultWriter for SummaryWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }
        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.0.extend(batch.object_summaries);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    let mut opts = PlanOptions::default();
    opts.user_signatures.push(UserSignature {
        key: String::from("q.sig"),
        literal: String::from("Q"),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('*'),
    });
    let plan = Arc::new(
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
    );
    // Very tight ScratchBudget triggers ScratchLimitExceeded inside commit_child_attempt.
    let mut scratch = DetectionScratch::new(
        &plan,
        ScratchBudget::new(ads_detect::ADS_SCRATCH_MIN_BYTES).unwrap(),
    )
    .unwrap();

    let mut reg = ExtractorRegistry::new();
    reg.register(Arc::new(ChildQuotaZipExtractor));
    reg.register(Arc::new(InnerChildExtractor));

    let caps = PoolCapacities {
        compute_scratch: 1024 * 1024,
        chunk_slab_arena: 1024 * 1024,
        container_state: 1024 * 1024,
        findings_stream: 4 * 1024,
    };
    let mem_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 16 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 16 * 1024 * 1024,
        total_budget_bytes: 4 * 1024 * 1024 + 4 * 1024,
        pools: caps,
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 2,
    };
    let governor = Arc::new(MemoryGovernor::from_plan(mem_plan));
    let telemetry = Arc::new(TelemetryTracker::new());
    let mem_sink = Arc::new(ads_sink::MemoryBackedResultSink::with_telemetry(
        Arc::clone(&governor),
        Arc::clone(&telemetry),
    ));
    let cfg = PipelineConfig::default();
    let shared = PipelineShared::new(
        &cfg,
        plan,
        Arc::new(reg),
        governor,
        mem_sink,
        telemetry,
        Arc::new(AtomicBool::new(false)),
        true,
    );
    let obj = DiscoveredObject {
        uri: String::from("file:///q.qarc"),
        source_id: String::from("fs"),
        file_name: Some(String::from("q.qarc")),
        extension: Some(String::from("qarc")),
        mime_hint: None,
        total_bytes: 4,
        source_fingerprint: None,
        opaque_key: String::from("q"),
    };
    let raw = b"QARC";
    let head = &raw[..];
    let mut input = ExtractInput::from_slice(raw);
    let mut writer = SummaryWriter(Vec::new());
    let res = run_and_finalize_extract(
        1,
        obj,
        head,
        None,
        None,
        &mut input,
        &shared,
        &mut scratch,
        &mut writer,
        64 * 1024,
        true,
    );
    assert!(
        res.is_ok(),
        "QuotaExceeded in child commit must not abort pipeline: {res:?}"
    );
    assert_eq!(writer.0.len(), 1);
    assert_eq!(writer.0[0].status, ObjectStatus::Errored);
    assert_eq!(writer.0[0].error_kind, Some(ErrorKind::QuotaExceeded));
}

#[test]
fn pending_meta_preserves_distinct_detectors_with_identical_span_across_core_end() {
    use ads_detect::{
        DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, UserSigBoundary, UserSignature,
    };
    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_sink::{FindingBatch, WorkerResultWriter};

    struct CollectFindingsWriter(Vec<FindingRecord>);
    impl WorkerResultWriter for CollectFindingsWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }
        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.0.extend(batch.findings);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    // Two zero-length or same-span detectors? Two UserSignatures with identical literal?
    // Actually UserSignatures with identical literal have identical span (start, end) and different DetectorId!
    // Note: resolve_conflicts normally picks one winner for non-zero-length overlapping spans,
    // EXCEPT two zero-length spans or when testing retain_pending_candidate_meta directly!
    let mut opts = PlanOptions::default();
    opts.user_signatures.push(UserSignature {
        key: String::from("sig.alpha"),
        literal: String::from("SHARED-TOKEN"),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
        mask_default: MaskConfig {
            strategy: MaskStrategy::KeepFirst,
            keep_first: 2,
            keep_last: 0,
            mask_char: '*',
        },
    });
    opts.user_signatures.push(UserSignature {
        key: String::from("sig.beta"),
        literal: String::from("SHARED-TOKEN"),
        severity: Severity::High,
        boundary_mode: UserSigBoundary::Substring,
        case_insensitive: false,
        mask_default: MaskConfig::redact('#'),
    });
    let plan = Arc::new(
        DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &opts).unwrap(),
    );
    let cfg = PipelineConfig {
        context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 16 },
        ..Default::default()
    };
    let shared = make_test_shared(&cfg, Arc::clone(&plan));
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let mut writer = CollectFindingsWriter(Vec::new());
    let mut stats = ObjectScanAccum::default();
    let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
    let mut target = FindingsStageTarget::Root {
        active_handle: None,
        stats: &mut stats,
        emitter: &mut emitter,
        flush_when_full: true,
    };

    // Simulate two zero-length surviving candidates from different detectors at the same (start, end)
    // crossing a window shift so both are resolved from `pending_meta` on flush!
    let mut tail = PendingTailState::default();
    let d0 = plan.find_detector("sig.alpha").unwrap();
    let d1 = plan.find_detector("sig.beta").unwrap();
    tail.insert_test_pending_zero_len_pair(10, d0, d1);
    tail.flush(1, "file:///z.txt", &shared, &mut scratch, &mut target)
        .unwrap();
    emitter.flush_pending_batches().unwrap();
    assert_eq!(writer.0.len(), 2, "both zero-length findings must survive");
    let keys: BTreeSet<&str> = writer.0.iter().map(|r| r.detector_key.as_str()).collect();
    assert!(keys.contains("sig.alpha") && keys.contains("sig.beta"));
}

fn make_dummy_finding(start: usize, end: usize, flags: FindingFlags) -> Finding {
    Finding {
        detector_id: DetectorId(0),
        detector_key: String::from("ru.full_name"),
        severity: Severity::High,
        field_index: Some(0),
        flags,
        validator_strength: ads_validate::ValidatorStrength::None,
        start,
        end,
        confidence: 0.9,
        confidence_bp: 9000,
    }
}

#[test]
fn external_analyzer_appends_utf8_span_for_csv_escaped_cell_and_leaves_non_ml_unchanged() {
    let field = OwnedRecordField {
        name: String::from("name"),
        value: String::from("He said \"Иван Иванов\""),
        locator_segments: vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 2,
            },
            LocatorSegment::FileByteRange { start: 10, end: 60 },
        ],
        offset_map: None,
    };
    let ml_finding = make_dummy_finding(9, 30, FindingFlags::EXTERNAL_ANALYZER);
    let ml_segs = build_field_finding_segments(&field, &ml_finding);
    assert_eq!(
        ml_segs,
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 2,
            },
            LocatorSegment::FileByteRange { start: 10, end: 60 },
            LocatorSegment::Utf8Span { start: 9, end: 30 },
        ]
    );

    let regex_finding = make_dummy_finding(9, 30, FindingFlags::EMPTY);
    let regex_segs = build_field_finding_segments(&field, &regex_finding);
    assert_eq!(regex_segs, field.locator_segments);
}

#[test]
#[allow(clippy::too_many_lines)]
fn external_analyzer_appends_utf8_span_for_structured_leaves_and_skips_exact_ranges() {
    let ml_finding = make_dummy_finding(5, 17, FindingFlags::EXTERNAL_ANALYZER);
    let regex_finding = make_dummy_finding(5, 17, FindingFlags::EMPTY);

    // SpreadsheetCell (XLSX)
    let xlsx_field = OwnedRecordField {
        name: String::from("B2"),
        value: String::from("Name: Ivan Petrov"),
        locator_segments: vec![LocatorSegment::SpreadsheetCell {
            sheet: String::from("Sheet1"),
            row: 2,
            col: 1,
        }],
        offset_map: None,
    };
    assert_eq!(
        build_field_finding_segments(&xlsx_field, &ml_finding),
        vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 2,
                col: 1,
            },
            LocatorSegment::Utf8Span { start: 5, end: 17 },
        ]
    );
    assert_eq!(
        build_field_finding_segments(&xlsx_field, &regex_finding),
        xlsx_field.locator_segments
    );

    // JsonPath (field)
    let json_field = OwnedRecordField {
        name: String::from("user"),
        value: String::from("Name: Ivan Petrov"),
        locator_segments: vec![LocatorSegment::JsonPath {
            path: String::from("$.user.name"),
        }],
        offset_map: None,
    };
    assert_eq!(
        build_field_finding_segments(&json_field, &ml_finding),
        vec![
            LocatorSegment::JsonPath {
                path: String::from("$.user.name"),
            },
            LocatorSegment::Utf8Span { start: 5, end: 17 },
        ]
    );
    assert_eq!(
        build_field_finding_segments(&json_field, &regex_finding),
        json_field.locator_segments
    );

    // DocumentPage with chunk base_offset
    let page_base = vec![LocatorSegment::DocumentPage { page: 3 }];
    assert_eq!(
        build_text_finding_segments(40, &page_base, Some(100), None, &ml_finding),
        vec![
            LocatorSegment::DocumentPage { page: 3 },
            LocatorSegment::Utf8Span {
                start: 105,
                end: 117,
            },
        ]
    );
    assert_eq!(
        build_text_finding_segments(40, &page_base, Some(100), None, &regex_finding),
        page_base
    );

    // ArchiveEntry without FileByteRange, with chunk base_offset
    let archive_base = vec![LocatorSegment::ArchiveEntry {
        path: String::from("notes.txt"),
    }];
    assert_eq!(
        build_text_finding_segments(40, &archive_base, Some(200), None, &ml_finding),
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("notes.txt"),
            },
            LocatorSegment::Utf8Span {
                start: 205,
                end: 217,
            },
        ]
    );
    assert_eq!(
        build_text_finding_segments(40, &archive_base, Some(200), None, &regex_finding),
        archive_base
    );

    // DbRecord uses its own byte_range without extra Utf8Span
    let db_field = OwnedRecordField {
        name: String::from("notes"),
        value: String::from("Name: Ivan Petrov"),
        locator_segments: vec![LocatorSegment::DbRecord {
            schema: None,
            table: String::from("users"),
            row_locator: String::from("id=1"),
            column: String::from("notes"),
            byte_range: None,
        }],
        offset_map: None,
    };
    assert_eq!(
        build_field_finding_segments(&db_field, &ml_finding),
        vec![LocatorSegment::DbRecord {
            schema: None,
            table: String::from("users"),
            row_locator: String::from("id=1"),
            column: String::from("notes"),
            byte_range: Some((5, 17)),
        }]
    );

    // Flat FileByteRange narrows in place without extra Utf8Span
    let flat_base = vec![LocatorSegment::FileByteRange { start: 50, end: 90 }];
    assert_eq!(
        build_text_finding_segments(40, &flat_base, Some(50), None, &ml_finding),
        vec![LocatorSegment::FileByteRange { start: 55, end: 67 }]
    );

    // When offset_map is Some and base_offset is non-zero, Utf8Span must NOT add raw base_offset
    let offset_map = OffsetMap::Identity {
        raw_start: 200,
        len: 40,
    };
    assert_eq!(
        build_text_finding_segments(40, &page_base, Some(200), Some(&offset_map), &ml_finding),
        vec![
            LocatorSegment::DocumentPage { page: 3 },
            LocatorSegment::Utf8Span { start: 5, end: 17 },
        ]
    );

    // XML [JsonPath, FileByteRange]: EXTERNAL_ANALYZER appends Utf8Span; non-ML stays unchanged
    let xml_base = vec![
        LocatorSegment::JsonPath {
            path: String::from("$.root.note[0]"),
        },
        LocatorSegment::FileByteRange { start: 20, end: 80 },
    ];
    let xml_field = OwnedRecordField {
        name: String::from("note"),
        value: String::from("Name: Ivan Petrov"),
        locator_segments: xml_base.clone(),
        offset_map: None,
    };
    assert_eq!(
        build_field_finding_segments(&xml_field, &ml_finding),
        vec![
            LocatorSegment::JsonPath {
                path: String::from("$.root.note[0]"),
            },
            LocatorSegment::FileByteRange { start: 20, end: 80 },
            LocatorSegment::Utf8Span { start: 5, end: 17 },
        ]
    );
    assert_eq!(
        build_field_finding_segments(&xml_field, &regex_finding),
        xml_base
    );
    assert_eq!(
        build_text_finding_segments(17, &xml_base, None, None, &ml_finding),
        vec![
            LocatorSegment::JsonPath {
                path: String::from("$.root.note[0]"),
            },
            LocatorSegment::FileByteRange { start: 20, end: 80 },
            LocatorSegment::Utf8Span { start: 5, end: 17 },
        ]
    );
    assert_eq!(
        build_text_finding_segments(17, &xml_base, None, None, &regex_finding),
        xml_base
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pending_tail_state_long_entity_right_lookahead_bounded_left_pad_and_mask_all_findings() {
    use ads_detect::{
        AnalyzerBackend, AnalyzerOutput, DetectionPlan, DetectionScratch, ExternalSpanSignal,
        ScratchBudget,
    };
    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_pack::{
        ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
        compute_pack_key_id,
    };
    use ads_pattern::{BoundaryRule, BoundarySpec};
    use ads_sink::{FindingBatch, WorkerResultWriter};
    use ads_types::Normalizer;
    use ads_validate::InMemoryDictionaryProvider;
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct RecordingOrgAnalyzer {
        entity: String,
        seen_slices: Arc<Mutex<Vec<String>>>,
    }
    impl AnalyzerBackend for RecordingOrgAnalyzer {
        fn backend_id(&self) -> &'static str {
            "recording-org"
        }
        fn analyze_text(&self, text: &str) -> AnalyzerOutput {
            self.seen_slices.lock().unwrap().push(text.to_owned());
            let signals = text
                .find(&self.entity)
                .map(|pos| ExternalSpanSignal {
                    detector_key: String::from("ru.legal_entity_name"),
                    start: pos,
                    end: pos + self.entity.len(),
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 4.0,
                    boost_only: false,
                })
                .into_iter()
                .collect();
            AnalyzerOutput {
                signals,
                fault: None,
            }
        }
    }

    struct CollectFindingsWriter(Vec<FindingRecord>);
    impl WorkerResultWriter for CollectFindingsWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }
        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.0.extend(batch.findings);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    fn make_det(
        key: &str,
        pattern: &str,
        prior: f64,
        pattern_llr: f64,
        external: Option<&ExternalPolicy>,
    ) -> ciborium::Value {
        let mut map = vec![
            (
                ciborium::Value::Text(String::from("key")),
                ciborium::Value::Text(key.to_owned()),
            ),
            (
                ciborium::Value::Text(String::from("version")),
                ciborium::Value::Text(String::from("1.0.0")),
            ),
            (
                ciborium::Value::Text(String::from("severity")),
                ciborium::Value::serialized(&Severity::High).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("category")),
                ciborium::Value::Text(String::from("pii")),
            ),
            (
                ciborium::Value::Text(String::from("tags")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("pattern")),
                ciborium::Value::Text(pattern.to_owned()),
            ),
            (
                ciborium::Value::Text(String::from("capabilities_required")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("boundary")),
                ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode))
                    .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer")),
                ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer_version")),
                ciborium::Value::Integer(1u16.into()),
            ),
            (
                ciborium::Value::Text(String::from("validators")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("recognizer")),
                ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("scoring")),
                cbor!({
                    "prior" => prior,
                    "report_threshold" => 0.5f64,
                    "pattern_llr" => pattern_llr,
                    "left_ctx" => 0usize,
                    "right_ctx" => 0usize,
                    "context_weights" => BTreeMap::<String, f64>::new(),
                    "field_weights" => BTreeMap::<String, f64>::new(),
                    "external_llr_weight" => 1.0f64,
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("mask_default")),
                ciborium::Value::serialized(&MaskConfig {
                    strategy: MaskStrategy::PreserveFormat,
                    keep_first: 2,
                    keep_last: 2,
                    mask_char: '*',
                })
                .unwrap(),
            ),
        ];
        if let Some(ext) = external {
            map.push((
                ciborium::Value::Text(String::from("external")),
                ciborium::Value::serialized(ext).unwrap(),
            ));
        }
        ciborium::Value::Map(map)
    }

    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    // Standalone detector with linear max_match_bytes = 16 + 620 = 636 B (> 512 B)
    let d_org = make_det(
        "ru.legal_entity_name",
        r"NEVER_MATCH_ORG_[A-Za-z]{1,620}",
        -5.0,
        0.0,
        Some(&ExternalPolicy {
            allow_standalone: true,
            standalone_prior: Some(-1.0),
            standalone_llr_weight: Some(1.0),
            ..ExternalPolicy::default()
        }),
    );
    let d_secret = make_det("test.secret_marker", r"SECRET-\d{4}", 1.0, 1.0, None);
    let d_long_secret = make_det(
        "test.long_secret_marker",
        r"LONGSECRET-[A-Za-z0-9]{169}",
        1.0,
        1.0,
        None,
    );

    let payload = cbor!({
        "pack_version" => "1.0.0",
        "min_engine_abi" => 2u16,
        "detectors" => [d_org, d_secret, d_long_secret],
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
    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);
    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    let pack = Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
    let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());
    assert_eq!(plan.max_standalone_match_bytes(), 636);

    // 190 B organization entity (> 128 B)
    let entity = format!("{}OrgEnd1234", "LongOrgToken1234567 ".repeat(9));
    assert_eq!(entity.len(), 190);

    let seen_slices = Arc::new(Mutex::new(Vec::new()));
    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(RecordingOrgAnalyzer {
        entity: entity.clone(),
        seen_slices: Arc::clone(&seen_slices),
    });

    // 1. Check compute_text_overlap_bytes with ContextStorePolicy::Off + active analyzer:
    //    must be >= max(128, plan.max_standalone_match_bytes()) == 636.
    let cfg_off = PipelineConfig {
        context_store_policy: ContextStorePolicy::Off,
        analyzer_backends: vec![Arc::clone(&analyzer)],
        ..Default::default()
    };
    let shared_off = make_test_shared(&cfg_off, Arc::clone(&plan));
    assert!(
        compute_text_overlap_bytes(&shared_off) >= 636,
        "overlap_bytes with active analyzer must be >= max_standalone_match_bytes (636), got {}",
        compute_text_overlap_bytes(&shared_off)
    );

    // 2. Full PendingTailState streaming test with SanitizedAllFindings (8 KiB context window):
    let cfg = PipelineConfig {
        context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 1500 },
        analyzer_backends: vec![Arc::clone(&analyzer)],
        ..Default::default()
    };
    let shared = make_test_shared(&cfg, Arc::clone(&plan));
    let overlap_bytes = compute_text_overlap_bytes(&shared);
    assert!(
        overlap_bytes >= 1500,
        "unexpected overlap_bytes={overlap_bytes}"
    );

    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let mut writer = CollectFindingsWriter(Vec::new());
    let mut stats = ObjectScanAccum::default();
    let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
    let mut target = FindingsStageTarget::Root {
        active_handle: None,
        stats: &mut stats,
        emitter: &mut emitter,
        flush_when_full: true,
    };

    // Construct a continuous stream where:
    // - chunk1 has length `overlap_bytes + 4000`, so window 1 has core [0..4000) and
    //   window 2 has core [4000..7000) with tail_prefix [4000 - overlap_bytes .. 4000).
    // - flush (window 3) has core [7000..7000+overlap_bytes) with tail_prefix [7000 - overlap_bytes .. 7000).
    // - "SECRET-1111" sits at offset 2600 (1400 B left of window 2's core_start=4000, > 128 B).
    // - "SECRET-2222" sits at offset 3955 (15 B left of entity_start=3970, inside org_findings[0]'s 33 B left context).
    // - `entity` (190 B) starts at offset 3970 (30 B before window 1's `core_end` = 4000!).
    // - `long_secret` (180 B: "LONGSECRET-" + 169 'X's) sits at 6810..6990: its start (6810) is 190 B left of
    //   window 3's core_start=7000 (beyond the 128 B analyzer left_pad!), while its tail (6883..6990) overlaps
    //   the 256 B sanitized_context of "SECRET-4444" at 7005..7016!
    let mut full_stream = String::new();
    while full_stream.len() < 2600 {
        full_stream.push_str("aa ");
    }
    full_stream.push_str("SECRET-1111 ");
    while full_stream.len() < 3955 {
        full_stream.push_str("bb ");
    }
    full_stream.push_str("SECRET-2222 ");
    while full_stream.len() < 3970 {
        full_stream.push_str("dd ");
    }
    let entity_start = full_stream.len();
    full_stream.push_str(&entity);
    let entity_end = full_stream.len();
    full_stream.push(' ');
    // Add enough bytes so chunk 1 has length `overlap_bytes + 4000`, then chunk 2 has another 3000 B
    // (placing window 3's core_start at 7000).
    let chunk1_len = overlap_bytes + 4000;
    let window3_core_start = 7000usize;
    assert!(chunk1_len < window3_core_start);
    while full_stream.len() < window3_core_start - 190 {
        full_stream.push_str("cc ");
    }
    let long_secret = format!("LONGSECRET-{}", "X".repeat(169));
    assert_eq!(long_secret.len(), 180);
    full_stream.push_str(&long_secret);
    while full_stream.len() < window3_core_start + 5 {
        full_stream.push(' ');
    }
    full_stream.push_str("SECRET-4444 ");
    while full_stream.len() < chunk1_len + 3000 {
        full_stream.push_str("ee ");
    }

    let chunk1 = &full_stream[..chunk1_len];
    let chunk2 = &full_stream[chunk1_len..];

    let mut tail = PendingTailState::default();
    let loc1 = vec![LocatorSegment::FileByteRange {
        start: 0,
        end: chunk1.len() as u64,
    }];
    let meta1 = classify_chunk_meta(chunk1.len(), &loc1, Some(0), None);
    tail.push_and_maybe_scan(
        1,
        "file:///stream.txt",
        chunk1,
        meta1,
        Some(0),
        overlap_bytes,
        &shared,
        &mut scratch,
        &mut target,
    )
    .unwrap();

    let loc2 = vec![LocatorSegment::FileByteRange {
        start: chunk1.len() as u64,
        end: full_stream.len() as u64,
    }];
    let meta2 = classify_chunk_meta(chunk2.len(), &loc2, Some(chunk1.len() as u64), None);
    tail.push_and_maybe_scan(
        1,
        "file:///stream.txt",
        chunk2,
        meta2,
        Some(chunk1.len() as u64),
        overlap_bytes,
        &shared,
        &mut scratch,
        &mut target,
    )
    .unwrap();

    tail.flush(1, "file:///stream.txt", &shared, &mut scratch, &mut target)
        .unwrap();
    emitter.flush_pending_batches().unwrap();

    // A. Entity (190 B > 128 B starting 30 B before core_end) emitted EXACTLY ONCE with EXTERNAL_ANALYZER!
    let org_findings: Vec<_> = writer
        .0
        .iter()
        .filter(|r| r.detector_key == "ru.legal_entity_name")
        .collect();
    assert_eq!(
        org_findings.len(),
        1,
        "190 B entity across core_end must be emitted exactly once, got {}",
        org_findings.len()
    );
    assert!(
        org_findings[0]
            .flags
            .contains(FindingFlags::EXTERNAL_ANALYZER)
    );
    assert_eq!(
        org_findings[0].locator.segments,
        vec![LocatorSegment::FileByteRange {
            start: entity_start as u64,
            end: entity_end as u64,
        }]
    );

    // B. SanitizedAllFindings (MaskAllFindings):
    //    1) masks nearby SECRET-2222 inside org_findings[0]'s sanitized_context;
    //    2) masks `long_secret` (starting 190 B left of window 3's core_start=7000, beyond 128 B
    //       analyzer left_pad!) inside SECRET-4444's sanitized_context, proving full_window keeps >128 B!
    let ctx = org_findings[0]
        .sanitized_context
        .as_deref()
        .expect("sanitized_context must be present");
    assert!(
        ctx.contains("SE****-**22"),
        "MaskAllFindings must include masked neighbor SECRET-2222 in sanitized_context: {ctx}"
    );
    assert!(
        !ctx.contains("SECRET-2222"),
        "MaskAllFindings must not leak raw SECRET-2222 in sanitized_context: {ctx}"
    );

    let secret4444_finding = writer
        .0
        .iter()
        .find(|r| {
            r.detector_key == "test.secret_marker"
                && matches!(
                    r.locator.segments.as_slice(),
                    [LocatorSegment::FileByteRange { start, .. }] if *start == (window3_core_start + 5) as u64
                )
        })
        .expect("SECRET-4444 finding in window 3 must be emitted");
    let ctx4 = secret4444_finding
        .sanitized_context
        .as_deref()
        .expect("SECRET-4444 sanitized_context must be present");
    assert!(
        ctx4.contains("****XX"),
        "MaskAllFindings must mask tail of long_secret (starting 190 B left of core_start, >128 B) in SECRET-4444 context: {ctx4}"
    );
    assert!(
        !ctx4.contains("XXXXXX"),
        "MaskAllFindings must not leak raw XXXXXX from long_secret in SECRET-4444 context: {ctx4}"
    );

    // C. Analyzer was NOT called on the distant left prefix (>128 B: SECRET-1111 in window 2+
    //    and LONGSECRET- starting 190 B left of core_start in window 3)!
    let slices = seen_slices.lock().unwrap();
    assert!(
        slices.len() >= 3,
        "expected at least 3 analyzer window calls, got {}",
        slices.len()
    );
    for (idx, s) in slices.iter().enumerate().skip(1) {
        assert!(
            !s.contains("SECRET-1111"),
            "window {idx} analyzer slice must NOT re-scan distant left context (SECRET-1111)"
        );
    }
    assert!(
        !slices[2].contains("LONGSECRET-"),
        "window 3 analyzer slice must NOT re-scan LONGSECRET- starting 190 B left of core_start (>128 B)"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pending_tail_sanitized_all_findings_masks_standalone_ml_neighbors_across_core_boundaries() {
    use ads_detect::{
        AnalyzerBackend, AnalyzerOutput, DetectionPlan, DetectionScratch, ExternalSpanSignal,
        ScratchBudget,
    };
    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_pack::{
        ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
        compute_pack_key_id,
    };
    use ads_pattern::{BoundaryRule, BoundarySpec};
    use ads_sink::{FindingBatch, WorkerResultWriter};
    use ads_types::Normalizer;
    use ads_validate::InMemoryDictionaryProvider;
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::collections::{BTreeMap, BTreeSet};

    struct MultiTermAnalyzer {
        terms: Vec<String>,
    }

    impl AnalyzerBackend for MultiTermAnalyzer {
        fn backend_id(&self) -> &'static str {
            "test.multi_term_ml"
        }

        fn analyze_text(&self, text: &str) -> AnalyzerOutput {
            let mut signals = Vec::new();
            for term in &self.terms {
                let mut search_from = 0;
                while let Some(rel) = text[search_from..].find(term.as_str()) {
                    let start = search_from + rel;
                    let end = start + term.len();
                    signals.push(ExternalSpanSignal {
                        detector_key: String::from("ru.person_name"),
                        start,
                        end,
                        field_index: None,
                        confidence_bp: 9200,
                        external_llr: 4.0,
                        boost_only: false,
                    });
                    search_from = end;
                }
            }
            AnalyzerOutput {
                signals,
                fault: None,
            }
        }
    }

    struct CollectFindingsWriter(Vec<FindingRecord>);
    impl WorkerResultWriter for CollectFindingsWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.emit_batch(batch)
        }
        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            self.0.extend(batch.findings);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), SinkError> {
            Ok(())
        }
    }

    let sk = SigningKey::from_bytes(&[43u8; 32]);
    let dicts = InMemoryDictionaryProvider::new();
    let d_person = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text(String::from("key")),
            ciborium::Value::Text(String::from("ru.person_name")),
        ),
        (
            ciborium::Value::Text(String::from("version")),
            ciborium::Value::Text(String::from("1.0.0")),
        ),
        (
            ciborium::Value::Text(String::from("severity")),
            ciborium::Value::serialized(&Severity::High).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("category")),
            ciborium::Value::Text(String::from("pii")),
        ),
        (
            ciborium::Value::Text(String::from("tags")),
            ciborium::Value::Array(Vec::new()),
        ),
        (
            ciborium::Value::Text(String::from("pattern")),
            ciborium::Value::Text(String::from(r"NEVER_MATCH_PERSON_[A-Za-z]{1,64}")),
        ),
        (
            ciborium::Value::Text(String::from("capabilities_required")),
            ciborium::Value::Array(Vec::new()),
        ),
        (
            ciborium::Value::Text(String::from("boundary")),
            ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode))
                .unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("normalizer")),
            ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("normalizer_version")),
            ciborium::Value::Integer(1u16.into()),
        ),
        (
            ciborium::Value::Text(String::from("validators")),
            ciborium::Value::Array(Vec::new()),
        ),
        (
            ciborium::Value::Text(String::from("recognizer")),
            ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("scoring")),
            cbor!({
                "prior" => -5.0f64,
                "report_threshold" => 0.5f64,
                "pattern_llr" => 0.0f64,
                "left_ctx" => 0usize,
                "right_ctx" => 0usize,
                "context_weights" => BTreeMap::<String, f64>::new(),
                "field_weights" => BTreeMap::<String, f64>::new(),
                "external_llr_weight" => 1.0f64,
            })
            .unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("mask_default")),
            ciborium::Value::serialized(&MaskConfig {
                strategy: MaskStrategy::PreserveFormat,
                keep_first: 2,
                keep_last: 2,
                mask_char: '*',
            })
            .unwrap(),
        ),
        (
            ciborium::Value::Text(String::from("external")),
            ciborium::Value::serialized(&ExternalPolicy {
                allow_standalone: true,
                standalone_prior: Some(-1.0),
                standalone_llr_weight: Some(1.0),
                ..ExternalPolicy::default()
            })
            .unwrap(),
        ),
    ]);

    let payload = cbor!({
        "pack_version" => "1.0.0",
        "min_engine_abi" => 2u16,
        "detectors" => [d_person],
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
    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);
    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).unwrap();
    let pack = Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
    let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());

    let left_person = "AliceLeftNeighbor";
    let right_person = "BobRightNeighbor";
    let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(MultiTermAnalyzer {
        terms: vec![left_person.to_owned(), right_person.to_owned()],
    });

    let cfg = PipelineConfig {
        context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 120 },
        analyzer_backends: vec![analyzer],
        ..Default::default()
    };
    let shared = make_test_shared(&cfg, Arc::clone(&plan));
    let overlap_bytes = compute_text_overlap_bytes(&shared);

    // Place `left_person` just before window 1's `core_end` (4000) and `right_person`
    // just after window 1's `core_end` (within the 128 B analyzer right/left pad):
    // - In window 1 (`core = 0..4000`): `left_person` is in core, `right_person` is in right pad.
    // - In window 2 (`core = 4000..end`): `left_person` is in left pad, `right_person` is in core.
    let boundary = 4000usize;
    let mut full_stream = String::new();
    while full_stream.len() < boundary - 30 {
        full_stream.push_str("aa ");
    }
    let left_start = full_stream.len();
    full_stream.push_str(left_person);
    let left_end = full_stream.len();
    assert!(left_end < boundary);
    while full_stream.len() < boundary + 10 {
        full_stream.push(' ');
    }
    let right_start = full_stream.len();
    full_stream.push_str(right_person);
    let right_end = full_stream.len();
    full_stream.push(' ');
    assert!(right_start > boundary && right_end < boundary + 128);
    let chunk1_len = boundary + overlap_bytes;
    while full_stream.len() < chunk1_len + 300 {
        full_stream.push_str("bb ");
    }

    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
    let mut writer = CollectFindingsWriter(Vec::new());
    let mut stats = ObjectScanAccum::default();
    let mut emitter = BatchEmitter::new(&mut writer, 64 * 1024);
    let mut target = FindingsStageTarget::Root {
        active_handle: None,
        stats: &mut stats,
        emitter: &mut emitter,
        flush_when_full: true,
    };

    let chunk1 = &full_stream[..chunk1_len];
    let chunk2 = &full_stream[chunk1_len..];
    let mut tail = PendingTailState::default();
    let loc1 = vec![LocatorSegment::FileByteRange {
        start: 0,
        end: chunk1.len() as u64,
    }];
    let meta1 = classify_chunk_meta(chunk1.len(), &loc1, Some(0), None);
    tail.push_and_maybe_scan(
        1,
        "file:///ml_neighbors.txt",
        chunk1,
        meta1,
        Some(0),
        overlap_bytes,
        &shared,
        &mut scratch,
        &mut target,
    )
    .unwrap();

    let loc2 = vec![LocatorSegment::FileByteRange {
        start: chunk1.len() as u64,
        end: full_stream.len() as u64,
    }];
    let meta2 = classify_chunk_meta(chunk2.len(), &loc2, Some(chunk1.len() as u64), None);
    tail.push_and_maybe_scan(
        1,
        "file:///ml_neighbors.txt",
        chunk2,
        meta2,
        Some(chunk1.len() as u64),
        overlap_bytes,
        &shared,
        &mut scratch,
        &mut target,
    )
    .unwrap();
    tail.flush(
        1,
        "file:///ml_neighbors.txt",
        &shared,
        &mut scratch,
        &mut target,
    )
    .unwrap();
    emitter.flush_pending_batches().unwrap();

    // Both standalone ML entities must be emitted exactly once (no duplicates!).
    assert_eq!(
        writer.0.len(),
        2,
        "expected exactly 2 standalone ML findings without duplication, got {}",
        writer.0.len()
    );

    let left_finding = writer
        .0
        .iter()
        .find(|r| {
            r.locator.segments
                == vec![LocatorSegment::FileByteRange {
                    start: left_start as u64,
                    end: left_end as u64,
                }]
        })
        .expect("left standalone ML finding must be emitted");
    let right_finding = writer
        .0
        .iter()
        .find(|r| {
            r.locator.segments
                == vec![LocatorSegment::FileByteRange {
                    start: right_start as u64,
                    end: right_end as u64,
                }]
        })
        .expect("right standalone ML finding must be emitted");

    let left_ctx = left_finding
        .sanitized_context
        .as_deref()
        .expect("left finding sanitized_context must be present");
    assert!(
        !left_ctx.contains(right_person),
        "left finding sanitized_context must mask right-padding standalone ML neighbor: {left_ctx}"
    );
    assert!(
        left_ctx.contains("Bo************or"),
        "left finding sanitized_context must contain masked right neighbor: {left_ctx}"
    );

    let right_ctx = right_finding
        .sanitized_context
        .as_deref()
        .expect("right finding sanitized_context must be present");
    assert!(
        !right_ctx.contains(left_person),
        "right finding sanitized_context must mask left-padding standalone ML neighbor: {right_ctx}"
    );
    assert!(
        right_ctx.contains("Al*************or"),
        "right finding sanitized_context must contain masked left neighbor: {right_ctx}"
    );
}

#[test]
fn object_scan_accum_flags_summary_and_reset() {
    use ads_types::ObjectFlags;
    let mut accum = ObjectScanAccum::default();
    accum.extracted_flags.insert(ObjectFlags::DIGITALLY_SIGNED);
    accum.record_finding(
        DetectorId(0),
        synth_hmac(1),
        Severity::High,
        FindingFlags::UNVERIFIED_PLUGIN_ERROR,
    );

    let obj = DiscoveredObject {
        uri: String::from("mem://signed.docx"),
        source_id: String::from("mem"),
        file_name: Some(String::from("signed.docx")),
        extension: Some(String::from("docx")),
        mime_hint: None,
        total_bytes: 512,
        source_fingerprint: None,
        opaque_key: String::from("k_flags"),
    };

    let (_, completed) = build_completed_summary(
        1,
        obj.clone(),
        &accum,
        String::from("docx"),
        true,
        Some(String::from("UTF-8")),
    );
    assert!(completed.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert!(
        completed
            .object_flags
            .contains(ObjectFlags::DIGITALLY_SIGNED)
    );
    assert!(
        completed
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS)
    );

    let errored = build_errored_summary(2, obj.clone(), &accum, ErrorKind::Io, String::from("err"));
    assert!(!errored.object_flags.contains(ObjectFlags::FAST_SCANNED));
    assert!(errored.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));
    assert!(
        errored
            .object_flags
            .contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS)
    );

    accum.reset();
    let (_, after_reset) =
        build_completed_summary(3, obj, &accum, String::from("docx"), false, None);
    assert_eq!(after_reset.object_flags, ObjectFlags::EMPTY);
}

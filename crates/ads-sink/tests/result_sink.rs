//! Contract and concurrency tests for `ads-sink`.

use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

use ads_mem::{MemoryGovernor, MemoryProfile, PoolKind};
use ads_sink::{
    ActiveObjectHandle, ActiveObjectProgress, AtomicCountBytes, BaselineObjectEntry, CountBytes,
    DiscoveryStats, ErrorKind, FindingBatch, FindingRecord, GiantFileCheckpoint,
    IncrementalBaseline, MemoryBackedResultSink, ObjectScanSummary, ObjectStatus, ResultSink,
    ResumeState, ScanLifecycleState, ScanProgressSnapshot, ScanSummary, ScanTrigger, SinkError,
    SkipReason, SourceCheckpoint, StructuralProgress, StructuralUnit, TelemetryTracker,
    aggregate_plugin_faults, compute_byte_progress_ratio,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview,
    NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, PluginFaultSummary, Severity,
    SourceFingerprint,
};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

fn make_governor(findings_stream_budget: u64) -> Arc<MemoryGovernor> {
    // EmbeddedUdf allocates 5% of total_budget to FindingsStream.
    let explicit_budget = findings_stream_budget.saturating_mul(20);
    let gov = MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(explicit_budget),
        },
        explicit_budget.max(1024 * MIB),
        None,
        4,
    );
    assert_eq!(
        gov.pool_stats(PoolKind::FindingsStream).capacity_bytes,
        findings_stream_budget
    );
    Arc::new(gov)
}

fn sample_finding(object_id: u64, byte_start: u64) -> FindingRecord {
    FindingRecord {
        object_id,
        detector_id: DetectorId(0),
        severity: Severity::High,
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256([u8::try_from(object_id & 0xFF).unwrap_or(0); 32]),
        masked_preview: MaskedPreview::new("4276 **** **** 5679"),
        locator: Locator::file_byte_range(
            format!("file:///obj/{object_id}"),
            byte_start,
            byte_start + 19,
        ),
        confidence_bp: 9_500,
        detector_key: String::from("card.pan"),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: None,
        sanitized_context: None,
    }
}

fn sample_summary(object_id: u64, status: ObjectStatus, occurrences: u64) -> ObjectScanSummary {
    ObjectScanSummary {
        object_id,
        uri: format!("file:///obj/{object_id}"),
        status,
        total_bytes: 1024,
        scanned_bytes: if status == ObjectStatus::Skipped {
            0
        } else {
            1024
        },
        detector_ids: if status == ObjectStatus::Affected {
            vec![DetectorId(0)]
        } else {
            Vec::new()
        },
        distinct_value_count: u64::from(status == ObjectStatus::Affected),
        occurrence_count: occurrences,
        error_message: (status == ObjectStatus::Errored).then(|| String::from("read i/o error")),
        ..ObjectScanSummary::default()
    }
}

#[test]
fn weighted_byte_progress_matches_spec_scenario_and_completes_to_one() {
    let tracker = TelemetryTracker::new();

    for id in 0..98 {
        tracker.record_discovered(KIB);
        tracker.record_selected(KIB);
        tracker.start_active_object(id, format!("file:///clean/{id}"), KIB);
        tracker.finish_object(id, ObjectStatus::Clean, KIB);
    }

    // 1 errored 1 KiB file
    tracker.record_discovered(KIB);
    tracker.record_selected(KIB);
    tracker.start_active_object(98, "file:///errored/98", KIB);
    tracker.finish_object(98, ObjectStatus::Errored, KIB);

    // 1 active 10 GiB file with 5 GiB scanned
    let ten_gib = 10 * GIB;
    let five_gib = 5 * GIB;
    tracker.record_discovered(ten_gib);
    tracker.record_selected(ten_gib);
    tracker.start_active_object(99, "file:///huge/99.bin", ten_gib);
    tracker.update_active_object(
        99,
        five_gib,
        Some(StructuralProgress::new("records", 500_000, Some(1_000_000))),
        3,
    );
    tracker.mark_discovery_finished();

    let snap: ScanProgressSnapshot = tracker.snapshot();
    assert_eq!(snap.stats.discovered_total.count, 100);
    assert_eq!(snap.stats.selected_for_scan.count, 100);
    assert_eq!(snap.stats.completed_scanned.count, 98);
    assert_eq!(snap.stats.completed_scanned.bytes, 98 * KIB);
    assert_eq!(snap.stats.errored_during_scan.count, 1);
    assert_eq!(snap.stats.errored_during_scan.bytes, KIB);
    assert_eq!(snap.active_objects.len(), 1);
    assert_eq!(snap.active_objects[0].preliminary_hits, 3);
    assert!(
        (snap.byte_progress_ratio - 0.50).abs() <= 0.01,
        "expected ratio ~0.50, got {}",
        snap.byte_progress_ratio
    );

    tracker.finish_object(99, ObjectStatus::Affected, ten_gib);
    let done = tracker.snapshot();
    assert_eq!(done.active_objects.len(), 0);
    assert!((done.byte_progress_ratio - 1.0).abs() < f64::EPSILON);
}

#[test]
fn byte_progress_ratio_edge_cases() {
    // 1. selected_for_scan.bytes == 0 during and after discovery
    let mut stats = DiscoveryStats::default();
    assert_eq!(compute_byte_progress_ratio(&stats, &[]), 0.0);
    stats.discovery_finished = true;
    assert_eq!(compute_byte_progress_ratio(&stats, &[]), 1.0);

    // 1b. selected_for_scan.bytes == 0 with selected_for_scan.count > 0 tracks terminal object ratio
    let mut db_stats = DiscoveryStats {
        selected_for_scan: CountBytes::new(10, 0),
        discovery_finished: true,
        ..DiscoveryStats::default()
    };
    db_stats.completed_scanned.count = 2;
    db_stats.skipped_during_scan.count = 1;
    assert!(
        (compute_byte_progress_ratio(&db_stats, &[]) - 0.3).abs() < 1e-12,
        "expected 0.3 for 3/10 terminal zero-byte objects, got {}",
        compute_byte_progress_ratio(&db_stats, &[])
    );
    db_stats.errored_during_scan.count = 7;
    assert!(
        (compute_byte_progress_ratio(&db_stats, &[]) - 1.0).abs() < 1e-12,
        "expected 1.0 for 10/10 terminal zero-byte objects, got {}",
        compute_byte_progress_ratio(&db_stats, &[])
    );

    // 2. scanned_bytes > total_bytes is clamped to total_bytes
    let stats_over = DiscoveryStats {
        selected_for_scan: CountBytes::new(1, 1000),
        ..DiscoveryStats::default()
    };
    let active_over = vec![ActiveObjectProgress {
        object_id: 1,
        uri: String::from("file:///a"),
        scanned_bytes: 5000,
        total_bytes: 500,
        structural_progress: None,
        preliminary_hits: 0,
    }];
    assert!((compute_byte_progress_ratio(&stats_over, &active_over) - 0.5).abs() < f64::EPSILON);

    // 3. total_bytes == 0 for active object contributes 0 bytes
    let active_unknown_size = vec![ActiveObjectProgress {
        object_id: 2,
        uri: String::from("file:///stream"),
        scanned_bytes: 999,
        total_bytes: 0,
        structural_progress: None,
        preliminary_hits: 1,
    }];
    assert_eq!(
        compute_byte_progress_ratio(&stats_over, &active_unknown_size),
        0.0
    );

    // 4. skipped_during_scan contributes to terminal_selected_bytes
    let mut stats_skipped = DiscoveryStats {
        selected_for_scan: CountBytes::new(2, 1000),
        ..DiscoveryStats::default()
    };
    stats_skipped.completed_scanned.add(400);
    stats_skipped.skipped_during_scan.add(600);
    assert!((compute_byte_progress_ratio(&stats_skipped, &[]) - 1.0).abs() < f64::EPSILON);

    // 5. terminal_selected_bytes + active_contribution > selected_for_scan.bytes clamps to 1.0
    let mut stats_grown = DiscoveryStats {
        selected_for_scan: CountBytes::new(2, 1000),
        ..DiscoveryStats::default()
    };
    stats_grown.completed_scanned.add(900);
    let active_grown = vec![ActiveObjectProgress {
        object_id: 3,
        uri: String::from("file:///grown"),
        scanned_bytes: 500,
        total_bytes: 500,
        structural_progress: None,
        preliminary_hits: 0,
    }];
    assert!((compute_byte_progress_ratio(&stats_grown, &active_grown) - 1.0).abs() < f64::EPSILON);
}

#[test]
fn index_excludes_clean_and_retains_affected_skipped_errored() {
    assert!(ObjectStatus::Affected.is_indexed());
    assert!(ObjectStatus::Skipped.is_indexed());
    assert!(ObjectStatus::Errored.is_indexed());
    assert!(!ObjectStatus::Clean.is_indexed());

    let gov = make_governor(64 * KIB);
    let sink = MemoryBackedResultSink::new(gov);
    let mut writer = sink.open_worker_writer(0).expect("open worker");

    let batch = FindingBatch::new(
        vec![sample_finding(1, 10), sample_finding(1, 40)],
        vec![
            sample_summary(1, ObjectStatus::Affected, 2),
            sample_summary(2, ObjectStatus::Clean, 0),
            sample_summary(3, ObjectStatus::Skipped, 0),
            sample_summary(4, ObjectStatus::Errored, 0),
        ],
        Vec::new(),
    );
    assert!(batch.byte_size() > 0);
    writer.try_emit_batch(batch).expect("enqueue batch");

    let drained = sink.drain_all();
    assert_eq!(drained, 1);

    let indexed = sink.indexed_objects();
    assert_eq!(indexed.len(), 3);
    assert!(indexed.iter().all(|o| o.status != ObjectStatus::Clean));
    assert!(sink.indexed_object(2).is_none());
    assert_eq!(
        sink.indexed_object(1).map(|o| o.status),
        Some(ObjectStatus::Affected)
    );
    assert_eq!(
        sink.indexed_object(3).map(|o| o.status),
        Some(ObjectStatus::Skipped)
    );
    assert_eq!(
        sink.indexed_object(4).map(|o| o.status),
        Some(ObjectStatus::Errored)
    );

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.affected_objects, 1);
    assert_eq!(summary.clean_objects, 1);
    assert_eq!(summary.skipped_objects, 1);
    assert_eq!(summary.errored_objects, 1);
    assert_eq!(summary.total_occurrences, 2);
}

#[test]
fn plugin_faults_are_deterministically_aggregated_by_plugin_id() {
    let gov = make_governor(64 * KIB);
    let sink = MemoryBackedResultSink::new(gov);
    let mut writer = sink.open_worker_writer(0).expect("open worker");

    sink.report_plugin_fault(PluginFaultSummary {
        plugin_id: String::from("zeta-validator"),
        fault_count: 1,
        disabled_faulted: false,
        last_error: Some(String::from("timeout")),
    })
    .expect("report zeta 1");

    writer
        .try_emit_batch(FindingBatch::new(
            Vec::new(),
            Vec::new(),
            vec![
                PluginFaultSummary {
                    plugin_id: String::from("alpha-validator"),
                    fault_count: 2,
                    disabled_faulted: false,
                    last_error: Some(String::from("bad payload")),
                },
                PluginFaultSummary {
                    plugin_id: String::from("zeta-validator"),
                    fault_count: 2,
                    disabled_faulted: true,
                    last_error: Some(String::from("crashed")),
                },
            ],
        ))
        .expect("emit batch");

    sink.report_plugin_fault(PluginFaultSummary {
        plugin_id: String::from("alpha-validator"),
        fault_count: 1,
        disabled_faulted: false,
        last_error: None,
    })
    .expect("report alpha extra");

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.plugin_faults.len(), 2);

    assert_eq!(summary.plugin_faults[0].plugin_id, "alpha-validator");
    assert_eq!(summary.plugin_faults[0].fault_count, 3);
    assert!(!summary.plugin_faults[0].disabled_faulted);
    assert_eq!(
        summary.plugin_faults[0].last_error.as_deref(),
        Some("bad payload")
    );

    assert_eq!(summary.plugin_faults[1].plugin_id, "zeta-validator");
    assert_eq!(summary.plugin_faults[1].fault_count, 3);
    assert!(summary.plugin_faults[1].disabled_faulted);
    assert_eq!(
        summary.plugin_faults[1].last_error.as_deref(),
        Some("crashed")
    );
}

#[test]
fn oversize_batch_fails_immediately_for_try_and_blocking_emit() {
    let gov = make_governor(1024);
    let sink = MemoryBackedResultSink::new(Arc::clone(&gov));
    let mut writer = sink.open_worker_writer(0).expect("open worker");

    let oversize = FindingBatch::new(vec![sample_finding(1, 0)], Vec::new(), Vec::new())
        .with_batch_bytes(2048);

    assert_eq!(
        writer.try_emit_batch(oversize.clone()),
        Err(SinkError::BatchExceedsPoolCapacity {
            batch_bytes: 2048,
            pool_capacity_bytes: 1024,
        })
    );

    let start = Instant::now();
    assert_eq!(
        writer.emit_batch(oversize),
        Err(SinkError::BatchExceedsPoolCapacity {
            batch_bytes: 2048,
            pool_capacity_bytes: 1024,
        })
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);
}

#[test]
fn backpressure_full_and_blocking_emit_unblocks_on_drain() {
    let gov = make_governor(1024);
    let sink = Arc::new(MemoryBackedResultSink::new(Arc::clone(&gov)));
    let mut writer_a = sink.open_worker_writer(0).expect("worker 0");

    let first = FindingBatch::new(
        vec![sample_finding(1, 0)],
        vec![sample_summary(1, ObjectStatus::Affected, 1)],
        Vec::new(),
    )
    .with_batch_bytes(768);
    writer_a.try_emit_batch(first).expect("first batch fits");
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 768);

    let second = FindingBatch::new(
        vec![sample_finding(2, 0)],
        vec![sample_summary(2, ObjectStatus::Affected, 1)],
        Vec::new(),
    )
    .with_batch_bytes(512);
    assert_eq!(
        writer_a.try_emit_batch(second.clone()),
        Err(SinkError::BackpressureFull {
            batch_bytes: 512,
            available_bytes: 256,
        })
    );

    let sink_worker = Arc::clone(&sink);
    let entered = Arc::new(AtomicBool::new(false));
    let entered_worker = Arc::clone(&entered);
    let (done_tx, done_rx) = mpsc::channel();

    let handle = thread::spawn(move || {
        let mut writer_b = sink_worker.open_worker_writer(1).expect("worker 1");
        entered_worker.store(true, Ordering::SeqCst);
        let res = writer_b.emit_batch(second);
        let _ = done_tx.send(res);
    });

    while !entered.load(Ordering::SeqCst) {
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(30));
    assert!(
        done_rx.try_recv().is_err(),
        "emit_batch must block while FindingsStream quota is held"
    );

    // Draining first batch drops its BufferLease and unblocks worker 1.
    assert!(sink.drain_one().is_some());

    let res = done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("worker 1 should unblock after drain");
    assert_eq!(res, Ok(()));
    handle.join().expect("join worker");

    assert_eq!(sink.drain_all(), 1);
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.affected_objects, 2);
    assert_eq!(summary.total_occurrences, 2);
}

#[test]
fn blocked_emit_batch_wakes_immediately_with_closed_and_releases_all_leases() {
    let gov = make_governor(1024);
    let sink = Arc::new(MemoryBackedResultSink::new(Arc::clone(&gov)));
    let mut writer_a = sink.open_worker_writer(0).expect("worker 0");

    // Fill pool completely so subsequent workers block.
    writer_a
        .try_emit_batch(
            FindingBatch::new(vec![sample_finding(1, 0)], Vec::new(), Vec::new())
                .with_batch_bytes(1024),
        )
        .expect("fill pool");
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 1024);

    let barrier = Arc::new(Barrier::new(3));
    let (tx, rx) = mpsc::channel();

    let mut handles = Vec::new();
    for worker_id in 1..=2 {
        let sink_c = Arc::clone(&sink);
        let bar_c = Arc::clone(&barrier);
        let tx_c = tx.clone();
        handles.push(thread::spawn(move || {
            let mut w = sink_c.open_worker_writer(worker_id).expect("open writer");
            bar_c.wait();
            let res = w.emit_batch(
                FindingBatch::new(
                    vec![sample_finding(worker_id as u64 + 10, 0)],
                    Vec::new(),
                    Vec::new(),
                )
                .with_batch_bytes(256),
            );
            let _ = tx_c.send(res);
        }));
    }

    barrier.wait();
    thread::sleep(Duration::from_millis(30));

    let close_start = Instant::now();
    sink.close();
    // Pool must already be closed with zero leased bytes before workers even finish joining.
    assert!(gov.pool_stats(PoolKind::FindingsStream).closed);
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);

    for _ in 0..2 {
        let res = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("blocked emit_batch must wake promptly on sink.close()");
        assert_eq!(res, Err(SinkError::Closed));
    }
    assert!(close_start.elapsed() < Duration::from_secs(2));

    for h in handles {
        h.join().expect("join blocked worker");
    }

    assert!(sink.is_closed());
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);
    assert!(gov.pool_stats(PoolKind::FindingsStream).closed);
    assert_eq!(
        writer_a.try_emit_batch(FindingBatch::default()),
        Err(SinkError::Closed)
    );
    assert_eq!(sink.finalize(), Err(SinkError::Closed));
}

#[test]
fn finding_batch_byte_size_non_zero_for_non_empty_and_zero_for_empty() {
    let empty = FindingBatch::default();
    assert!(empty.is_empty());
    assert_eq!(empty.byte_size(), 0);

    let fault_only = FindingBatch::new(
        Vec::new(),
        Vec::new(),
        vec![PluginFaultSummary {
            plugin_id: String::new(),
            fault_count: 1,
            disabled_faulted: false,
            last_error: None,
        }],
    );
    assert!(!fault_only.is_empty());
    assert!(fault_only.byte_size() > 0);

    let finding_only = FindingBatch::new(vec![sample_finding(1, 0)], Vec::new(), Vec::new());
    assert!(finding_only.byte_size() > 0);

    let db_cell_finding = FindingRecord {
        object_id: 2,
        detector_id: DetectorId(1),
        severity: Severity::Medium,
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256([2u8; 32]),
        masked_preview: MaskedPreview::new("***"),
        locator: Locator::new(
            "postgres://db/public",
            vec![LocatorSegment::DbCell {
                table: String::from("users"),
                pk_hash: [7u8; 16],
                column: String::from("email"),
            }],
        ),
        confidence_bp: 8_000,
        detector_key: String::from("pii.email"),
        normalizer: Normalizer::AsciiLower,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: None,
        sanitized_context: None,
    };
    let db_batch = FindingBatch::new(vec![db_cell_finding], Vec::new(), Vec::new());
    assert!(db_batch.byte_size() > 0);
}

#[test]
fn aggregate_plugin_faults_merges_and_sorts_deterministically() {
    let raw = vec![
        PluginFaultSummary {
            plugin_id: String::from("plugin-b"),
            fault_count: 1,
            disabled_faulted: false,
            last_error: Some(String::from("err-1")),
        },
        PluginFaultSummary {
            plugin_id: String::from("plugin-a"),
            fault_count: 2,
            disabled_faulted: false,
            last_error: None,
        },
        PluginFaultSummary {
            plugin_id: String::from("plugin-b"),
            fault_count: 3,
            disabled_faulted: true,
            last_error: None,
        },
    ];
    let agg = aggregate_plugin_faults(&raw);
    assert_eq!(agg.len(), 2);
    assert_eq!(agg[0].plugin_id, "plugin-a");
    assert_eq!(agg[0].fault_count, 2);
    assert!(!agg[0].disabled_faulted);
    assert_eq!(agg[0].last_error, None);

    assert_eq!(agg[1].plugin_id, "plugin-b");
    assert_eq!(agg[1].fault_count, 4);
    assert!(agg[1].disabled_faulted);
    assert_eq!(agg[1].last_error.as_deref(), Some("err-1"));
}

#[test]
fn multithreaded_workers_and_consumer_deliver_all_batches_without_deadlock() {
    let gov = make_governor(2048);
    let sink = Arc::new(MemoryBackedResultSink::new(Arc::clone(&gov)));
    let telemetry = Arc::clone(sink.telemetry());

    let workers = 4usize;
    let batches_per_worker = 25u64;
    let done = Arc::new(AtomicBool::new(false));
    let done_consumer = Arc::clone(&done);
    let sink_consumer = Arc::clone(&sink);

    let consumer = thread::spawn(move || {
        while !done_consumer.load(Ordering::Acquire) || sink_consumer.queued_batches() > 0 {
            if sink_consumer.drain_one().is_none() {
                thread::yield_now();
            }
        }
    });

    let mut handles = Vec::new();
    for worker_id in 0..workers {
        let sink_w = Arc::clone(&sink);
        let tel_w = Arc::clone(&telemetry);
        handles.push(thread::spawn(move || {
            let mut writer = sink_w.open_worker_writer(worker_id).expect("open writer");
            for seq in 0..batches_per_worker {
                let obj_id = (worker_id as u64) * 100 + seq;
                tel_w.record_discovered(100);
                tel_w.record_selected(100);
                tel_w.start_active_object(obj_id, format!("file:///obj/{obj_id}"), 100);
                tel_w.update_active_object(obj_id, 50, None, 1);

                let status = if obj_id % 5 == 0 {
                    ObjectStatus::Clean
                } else {
                    ObjectStatus::Affected
                };
                let findings = if status == ObjectStatus::Clean {
                    Vec::new()
                } else {
                    vec![sample_finding(obj_id, 0)]
                };
                let occ = u64::from(status != ObjectStatus::Clean);
                let batch = FindingBatch::new(
                    findings,
                    vec![sample_summary(obj_id, status, occ)],
                    Vec::new(),
                )
                .with_batch_bytes(512);
                writer.emit_batch(batch).expect("emit batch");
                tel_w.finish_object(obj_id, status, 100);
            }
            writer.flush().expect("flush");
        }));
    }

    for h in handles {
        h.join().expect("worker join");
    }
    telemetry.mark_discovery_finished();
    done.store(true, Ordering::Release);
    consumer.join().expect("consumer join");

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.stats.discovered_total.count, 100);
    assert_eq!(summary.stats.selected_for_scan.count, 100);
    assert_eq!(summary.clean_objects, 20);
    assert_eq!(summary.affected_objects, 80);
    assert_eq!(summary.total_occurrences, 80);
    assert_eq!(sink.indexed_objects().len(), 80);
    assert_eq!(sink.indexed_findings().len(), 80);
    assert!((summary.byte_progress_ratio - 1.0).abs() < f64::EPSILON);
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);
}

#[test]
fn concurrent_active_object_handle_is_lossless_and_strictly_monotonic_across_finish() {
    const THREADS: usize = 16;
    const CHUNKS_PER_THREAD: usize = 1024;
    let ten_gib = 10 * GIB;
    let total_chunks = (THREADS * CHUNKS_PER_THREAD) as u64;
    let chunk_bytes = ten_gib / total_chunks;
    assert_eq!(chunk_bytes * total_chunks, ten_gib);

    for round in 0..8 {
        let tracker = Arc::new(TelemetryTracker::new());

        for id in 0..98 {
            tracker.record_discovered(KIB);
            tracker.record_selected(KIB);
            tracker.start_active_object(id, format!("file:///clean/{id}"), KIB);
            tracker.finish_object(id, ObjectStatus::Clean, KIB);
        }
        tracker.record_discovered(KIB);
        tracker.record_selected(KIB);
        tracker.start_active_object(98, "file:///err/98", KIB);
        tracker.finish_object(98, ObjectStatus::Errored, KIB);

        tracker.record_discovered(ten_gib);
        tracker.record_selected(ten_gib);
        let handle: ActiveObjectHandle =
            tracker.start_active_object_handle(99, "file:///huge/99.bin", ten_gib, 1_234);
        assert_eq!(handle.object_id(), 99);
        tracker.mark_discovery_finished();

        let stop_reader = Arc::new(AtomicBool::new(false));
        let stop_reader_c = Arc::clone(&stop_reader);
        let tracker_reader = Arc::clone(&tracker);
        let reader = thread::spawn(move || {
            let mut prev_ratio = 0.0_f64;
            let mut observations = 0usize;
            while !stop_reader_c.load(Ordering::Acquire) {
                let snap = tracker_reader.snapshot();
                assert!(
                    snap.byte_progress_ratio >= prev_ratio,
                    "round {round}: byte_progress_ratio dropped from {prev_ratio} to {}",
                    snap.byte_progress_ratio
                );
                assert!(snap.byte_progress_ratio <= 1.0);
                if let Some(active) = snap.active_objects.first()
                    && let Some(sp) = &active.structural_progress
                {
                    assert_eq!(sp.unit_label, "pages");
                    assert_eq!(sp.total, Some(total_chunks));
                }
                prev_ratio = snap.byte_progress_ratio;
                observations += 1;
            }
            (prev_ratio, observations)
        });

        let start_barrier = Arc::new(Barrier::new(THREADS));
        let mut workers = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let h = handle.clone();
            let bar = Arc::clone(&start_barrier);
            workers.push(thread::spawn(move || {
                bar.wait();
                for step in 0..CHUNKS_PER_THREAD {
                    h.add_scanned_bytes(chunk_bytes);
                    h.add_preliminary_hits(1);
                    let page = ((tid * CHUNKS_PER_THREAD + step) + 1) as u64;
                    h.set_structural(StructuralUnit::Pages, page, Some(total_chunks));
                }
            }));
        }

        for w in workers {
            w.join().expect("join stripe worker");
        }

        assert_eq!(handle.scanned_bytes(), ten_gib);
        assert_eq!(handle.preliminary_hits(), total_chunks);

        tracker.finish_object(99, ObjectStatus::Affected, ten_gib);

        // Give the reader thread a moment to observe the terminal 1.0 state too.
        thread::sleep(Duration::from_millis(5));
        stop_reader.store(true, Ordering::Release);
        let (last_ratio, observations) = reader.join().expect("join reader");
        assert!(observations > 0);
        assert!(last_ratio <= 1.0);

        let final_snap = tracker.snapshot();
        assert_eq!(final_snap.active_objects, Vec::new());
        assert!((final_snap.byte_progress_ratio - 1.0).abs() < f64::EPSILON);
    }
}

#[test]
fn active_object_handle_set_scanned_bytes_and_legacy_update_compat() {
    let tracker = TelemetryTracker::new();
    tracker.record_selected(2000);

    let handle = tracker.start_active_object_handle(1, "file:///one", 1000, 50);
    handle.set_scanned_bytes(250);
    assert_eq!(handle.scanned_bytes(), 250);
    handle.set_structural(StructuralUnit::Sheets, 2, None);

    // Legacy object started with start_active_object and updated with update_active_object
    tracker.start_active_object(2, "file:///two", 1000);
    tracker.update_active_object(
        2,
        400,
        Some(StructuralProgress::new("records", 10, Some(25))),
        7,
    );

    let active = tracker.active_objects();
    assert_eq!(active.len(), 2);
    assert_eq!(active[0].object_id, 1);
    assert_eq!(active[0].scanned_bytes, 250);
    assert_eq!(
        active[0].structural_progress,
        Some(StructuralProgress::new("sheets", 2, None))
    );

    assert_eq!(active[1].object_id, 2);
    assert_eq!(active[1].scanned_bytes, 400);
    assert_eq!(active[1].preliminary_hits, 7);
    assert_eq!(
        active[1].structural_progress,
        Some(StructuralProgress::new("records", 10, Some(25)))
    );

    // Clearing structural progress on legacy object works
    tracker.update_active_object(2, 600, None, 8);
    let active2 = tracker.active_objects();
    assert_eq!(active2[1].structural_progress, None);
    assert_eq!(active2[1].scanned_bytes, 600);
}

#[test]
fn finding_record_debug_redacts_raw_value_and_sanitized_context() {
    let mut finding = sample_finding(7, 128);
    finding.raw_value = Some(String::from("4242-SECRET-4242"));
    finding.sanitized_context = Some(String::from("secret context"));

    let compact = format!("{finding:?}");
    let pretty = format!("{finding:#?}");

    for formatted in [&compact, &pretty] {
        assert!(!formatted.contains("4242-SECRET-4242"));
        assert!(!formatted.contains("secret context"));
        assert!(formatted.contains("[REDACTED]"));
    }

    let empty = sample_finding(8, 0);
    let empty_debug = format!("{empty:?}");
    assert!(empty_debug.contains("raw_value: None"));
    assert!(empty_debug.contains("sanitized_context: None"));

    // Byte estimation includes new string fields
    let base_bytes = FindingBatch::new(vec![empty], Vec::new(), Vec::new()).byte_size();
    let rich_bytes = FindingBatch::new(vec![finding], Vec::new(), Vec::new()).byte_size();
    assert!(rich_bytes > base_bytes);
}

fn assert_serde_contract<T: serde::Serialize + for<'de> serde::Deserialize<'de>>() {}

#[test]
fn structural_unit_serde_bounds_and_sink_io_error_work() {
    assert_eq!(StructuralUnit::from_u8(0), StructuralUnit::None);
    assert_eq!(StructuralUnit::from_u8(1), StructuralUnit::Pages);
    assert_eq!(StructuralUnit::from_u8(2), StructuralUnit::Rows);
    assert_eq!(StructuralUnit::from_u8(3), StructuralUnit::Entries);
    assert_eq!(StructuralUnit::from_u8(4), StructuralUnit::Sheets);
    assert_eq!(StructuralUnit::from_u8(255), StructuralUnit::None);

    assert_eq!(StructuralUnit::None.as_label(), None);
    assert_eq!(StructuralUnit::Pages.as_label(), Some("pages"));
    assert_eq!(StructuralUnit::Rows.as_label(), Some("rows"));
    assert_eq!(StructuralUnit::Entries.as_label(), Some("entries"));
    assert_eq!(StructuralUnit::Sheets.as_label(), Some("sheets"));

    assert_serde_contract::<ErrorKind>();
    assert_serde_contract::<SkipReason>();
    assert_serde_contract::<StructuralUnit>();
    assert_serde_contract::<GiantFileCheckpoint>();
    assert_serde_contract::<ScanLifecycleState>();
    assert_serde_contract::<ResumeState>();
    assert_serde_contract::<BaselineObjectEntry>();
    assert_serde_contract::<IncrementalBaseline>();
    assert_serde_contract::<ObjectScanSummary>();
    assert_serde_contract::<FindingRecord>();

    let err = SinkError::Io(String::from("disk full"));
    assert!(err.to_string().contains("disk full"));
}

#[test]
fn canonical_dtos_and_default_result_sink_methods_work() {
    let fp = SourceFingerprint {
        size_bytes: 4096,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("1:42")),
        content_sha256: None,
    };

    let checkpoint = GiantFileCheckpoint {
        object_id: 42,
        source_uri: String::from("file:///big.log"),
        source_fingerprint: Some(fp.clone()),
        watermark_byte: 512 * MIB,
        total_bytes: 2 * GIB,
        findings_count: 17,
        epoch: 1,
        has_unverified_findings: false,
    };

    let mut resume = ResumeState {
        epoch: 1,
        plan_fingerprint: [0xAB; 32],
        next_object_id: 100,
        ..ResumeState::default()
    };
    resume
        .completed_uris
        .insert(String::from("file:///done.txt"), ObjectStatus::Clean);
    resume
        .completed_uris
        .insert(String::from("file:///err.txt"), ObjectStatus::Errored);
    resume
        .giant_checkpoints
        .insert(checkpoint.source_uri.clone(), checkpoint.clone());

    let mut baseline = IncrementalBaseline {
        plan_fingerprint: [0xAB; 32],
        baseline_started_at_ns: 1_700_000_000_000_000_000,
        ..IncrementalBaseline::default()
    };
    baseline.entries.insert(
        String::from("file:///fast.txt"),
        BaselineObjectEntry {
            source_fingerprint: fp.clone(),
            object_flags: ObjectFlags::FAST_SCANNED,
            status: ObjectStatus::Clean,
        },
    );

    let summary = ObjectScanSummary {
        object_id: 55,
        uri: String::from("file:///doc.pdf"),
        status: ObjectStatus::Skipped,
        format: Some(String::from("pdf")),
        source_id: Some(String::from("fs:root")),
        max_severity: Some(Severity::High),
        object_flags: ObjectFlags::FAST_SCANNED,
        source_fingerprint: Some(fp),
        encoding: Some(String::from("utf-8")),
        estimated: true,
        skip_reason: Some(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("scanned image PDF"),
            suggested_plugin: Some(String::from("pdfium")),
        }),
        error_kind: Some(ErrorKind::StallTimeout),
        ..ObjectScanSummary::default()
    };
    assert_eq!(summary.object_id, 55);
    assert_eq!(summary.error_kind, Some(ErrorKind::StallTimeout));

    let gov = make_governor(64 * KIB);
    let sink = MemoryBackedResultSink::new(gov);
    assert_eq!(sink.record_giant_file_checkpoint(&checkpoint), Ok(()));
    assert_eq!(sink.discard_staged_object(42), Ok(()));
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Paused { epoch: 1 }),
        Ok(())
    );
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Resumed { epoch: 2 }),
        Ok(())
    );
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Completed),
        Ok(())
    );
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Cancelled),
        Ok(())
    );
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Failed),
        Ok(())
    );
}

#[test]
fn telemetry_handle_reset_and_serde_defaults_work() {
    use serde::Deserialize;
    use serde::de::value::{Error as DeError, MapDeserializer};

    assert_eq!(std::mem::align_of::<AtomicCountBytes>(), 64);

    let tracker = TelemetryTracker::new();
    let h = tracker.start_active_object_handle(1, "file:///x", 100, 10);
    h.add_scanned_bytes(50);
    h.add_preliminary_hits(2);
    h.set_structural(StructuralUnit::Entries, 3, Some(5));
    h.reset_progress();
    assert_eq!(h.scanned_bytes(), 0);
    assert_eq!(h.preliminary_hits(), 0);
    assert_eq!(tracker.active_objects()[0].structural_progress, None);

    let empty_resume = ResumeState::deserialize(MapDeserializer::<
        std::iter::Empty<(&str, &str)>,
        DeError,
    >::new(std::iter::empty()))
    .expect("deserialize default ResumeState");
    assert_eq!(empty_resume, ResumeState::default());

    let empty_baseline = IncrementalBaseline::deserialize(MapDeserializer::<
        std::iter::Empty<(&str, &str)>,
        DeError,
    >::new(std::iter::empty()))
    .expect("deserialize default IncrementalBaseline");
    assert_eq!(empty_baseline, IncrementalBaseline::default());

    let from_io = SinkError::from(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "pipe broken",
    ));
    assert!(matches!(from_io, SinkError::Io(ref msg) if msg.contains("pipe broken")));
}

#[test]
fn set_active_object_replaces_uri_and_total_bytes() {
    let tracker = TelemetryTracker::new();
    tracker.record_selected(2000);
    tracker.start_active_object(10, "file:///unknown", 0);
    assert!((tracker.snapshot().byte_progress_ratio - 0.0).abs() < f64::EPSILON);

    tracker.set_active_object(ActiveObjectProgress {
        object_id: 10,
        uri: String::from("file:///known"),
        scanned_bytes: 1000,
        total_bytes: 2000,
        structural_progress: Some(StructuralProgress::new("lines", 5, Some(10))),
        preliminary_hits: 2,
    });

    let active = tracker.active_objects();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].uri, "file:///known");
    assert_eq!(active[0].total_bytes, 2000);
    assert_eq!(active[0].scanned_bytes, 1000);
    assert_eq!(active[0].preliminary_hits, 2);
    assert!((tracker.snapshot().byte_progress_ratio - 0.5).abs() < f64::EPSILON);
}

#[test]
fn update_stats_preserves_concurrent_record_selected() {
    let tracker = Arc::new(TelemetryTracker::new());
    let writer_tracker = Arc::clone(&tracker);
    let barrier = Arc::new(Barrier::new(2));
    let writer_barrier = Arc::clone(&barrier);

    let writer = thread::spawn(move || {
        writer_barrier.wait();
        for _ in 0..5_000 {
            writer_tracker.record_selected(100);
        }
    });

    barrier.wait();
    for _ in 0..500 {
        tracker.update_stats(|s| {
            s.selected_for_scan.add(10);
        });
    }

    writer.join().expect("join writer");
    let stats = tracker.stats();
    assert_eq!(stats.selected_for_scan.count, 5_500);
    assert_eq!(stats.selected_for_scan.bytes, 5_000 * 100 + 500 * 10);
}

#[test]
fn snapshot_never_dips_across_record_selected_and_mark_discovery_finished() {
    for round in 0..400 {
        let tracker = Arc::new(TelemetryTracker::new());
        let stop = Arc::new(AtomicBool::new(false));
        let reader_tracker = Arc::clone(&tracker);
        let reader_stop = Arc::clone(&stop);
        let barrier = Arc::new(Barrier::new(2));
        let reader_barrier = Arc::clone(&barrier);

        let reader = thread::spawn(move || {
            let mut prev_ratio = 0.0_f64;
            reader_barrier.wait();
            while !reader_stop.load(Ordering::Acquire) {
                let snap = reader_tracker.snapshot();
                assert!(
                    snap.byte_progress_ratio >= prev_ratio,
                    "round {round}: byte_progress_ratio dipped from {prev_ratio} to {}",
                    snap.byte_progress_ratio
                );
                prev_ratio = snap.byte_progress_ratio;
            }
        });

        barrier.wait();
        tracker.record_selected(1024);
        tracker.mark_discovery_finished();
        tracker.start_active_object(1, "file:///obj", 1024);
        tracker.finish_object(1, ObjectStatus::Clean, 1024);
        stop.store(true, Ordering::Release);
        reader.join().expect("join reader");
    }
}

#[derive(Clone)]
enum TestDeVal {
    Bool(bool),
    F64(f64),
    U64(u64),
    U32(u32),
    U16(u16),
    U8(u8),
    Str(String),
    None,
    Seq(Vec<TestDeVal>),
    Map(Vec<(&'static str, TestDeVal)>),
    UnitEnum(&'static str),
}

impl serde::de::IntoDeserializer<'_, serde::de::value::Error> for TestDeVal {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self::Deserializer {
        self
    }
}

struct TestSeq(std::vec::IntoIter<TestDeVal>);

impl<'de> serde::de::SeqAccess<'de> for TestSeq {
    type Error = serde::de::value::Error;

    fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.0.next().map(|val| seed.deserialize(val)).transpose()
    }
}

struct TestMap(
    std::vec::IntoIter<(&'static str, TestDeVal)>,
    Option<TestDeVal>,
);

impl<'de> serde::de::MapAccess<'de> for TestMap {
    type Error = serde::de::value::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if let Some((k, v)) = self.0.next() {
            self.1 = Some(v);
            seed.deserialize(serde::de::value::BorrowedStrDeserializer::new(k))
                .map(Some)
        } else {
            Ok(None)
        }
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let v = self.1.take().expect("map value");
        seed.deserialize(v)
    }
}

struct TestEnum(&'static str);

impl<'de> serde::de::EnumAccess<'de> for TestEnum {
    type Error = serde::de::value::Error;
    type Variant = Self;

    fn variant_seed<V: serde::de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let val = seed.deserialize(serde::de::value::BorrowedStrDeserializer::new(self.0))?;
        Ok((val, self))
    }
}

impl<'de> serde::de::VariantAccess<'de> for TestEnum {
    type Error = serde::de::value::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: serde::de::DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(serde::de::Error::custom("unexpected newtype variant"))
    }

    fn tuple_variant<V: serde::de::Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(serde::de::Error::custom("unexpected tuple variant"))
    }

    fn struct_variant<V: serde::de::Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(serde::de::Error::custom("unexpected struct variant"))
    }
}

struct MapEnum(&'static str, TestDeVal);

impl<'de> serde::de::EnumAccess<'de> for MapEnum {
    type Error = serde::de::value::Error;
    type Variant = TestDeVal;

    fn variant_seed<V: serde::de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let k = seed.deserialize(serde::de::value::BorrowedStrDeserializer::new(self.0))?;
        Ok((k, self.1))
    }
}

impl<'de> serde::de::VariantAccess<'de> for TestDeVal {
    type Error = serde::de::value::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: serde::de::DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: serde::de::Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        serde::Deserializer::deserialize_any(self, visitor)
    }

    fn struct_variant<V: serde::de::Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        serde::Deserializer::deserialize_any(self, visitor)
    }
}

impl<'de> serde::Deserializer<'de> for TestDeVal {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self {
            Self::Bool(v) => visitor.visit_bool(v),
            Self::F64(v) => visitor.visit_f64(v),
            Self::U64(v) => visitor.visit_u64(v),
            Self::U32(v) => visitor.visit_u32(v),
            Self::U16(v) => visitor.visit_u16(v),
            Self::U8(v) => visitor.visit_u8(v),
            Self::Str(s) => visitor.visit_string(s),
            Self::None => visitor.visit_none(),
            Self::Seq(s) => visitor.visit_seq(TestSeq(s.into_iter())),
            Self::Map(m) => visitor.visit_map(TestMap(m.into_iter(), None)),
            Self::UnitEnum(name) => visitor.visit_enum(TestEnum(name)),
        }
    }

    fn deserialize_option<V: serde::de::Visitor<'de>>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self {
            Self::None => visitor.visit_none(),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_enum<V: serde::de::Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self {
            Self::UnitEnum(name) => visitor.visit_enum(TestEnum(name)),
            Self::Map(mut m) if m.len() == 1 => {
                let (variant, payload) = m.remove(0);
                visitor.visit_enum(MapEnum(variant, payload))
            }
            other => Err(serde::de::Error::custom(format!(
                "expected enum, got {:?}",
                std::mem::discriminant(&other)
            ))),
        }
    }

    fn deserialize_newtype_struct<V: serde::de::Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_tuple<V: serde::de::Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_any(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple_struct map struct identifier ignored_any
    }
}

struct TestSer;
struct TestSeqSer(Vec<TestDeVal>);
struct TestMapSer(Vec<(&'static str, TestDeVal)>);
struct TestStructVariantSer(&'static str, Vec<(&'static str, TestDeVal)>);

impl serde::ser::SerializeSeq for TestSeqSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_element<T: ?Sized + serde::Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.0.push(value.serialize(TestSer)?);
        Ok(())
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Seq(self.0))
    }
}

impl serde::ser::SerializeTuple for TestSeqSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_element<T: ?Sized + serde::Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), Self::Error> {
        serde::ser::SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Seq(self.0))
    }
}

impl serde::ser::SerializeStruct for TestMapSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.0.push((key, value.serialize(TestSer)?));
        Ok(())
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Map(self.0))
    }
}

impl serde::ser::SerializeStructVariant for TestStructVariantSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.1.push((key, value.serialize(TestSer)?));
        Ok(())
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Map(vec![(self.0, TestDeVal::Map(self.1))]))
    }
}

impl serde::ser::SerializeMap for TestMapSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_key<T: ?Sized + serde::Serialize>(&mut self, _key: &T) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_value<T: ?Sized + serde::Serialize>(
        &mut self,
        _value: &T,
    ) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Map(self.0))
    }
}

impl serde::ser::SerializeTupleStruct for TestSeqSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        value: &T,
    ) -> Result<(), Self::Error> {
        serde::ser::SerializeSeq::serialize_element(self, value)
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Seq(self.0))
    }
}

impl serde::ser::SerializeTupleVariant for TestStructVariantSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    fn serialize_field<T: ?Sized + serde::Serialize>(
        &mut self,
        _value: &T,
    ) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn end(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Map(vec![(self.0, TestDeVal::Map(self.1))]))
    }
}

impl serde::Serializer for TestSer {
    type Ok = TestDeVal;
    type Error = serde::de::value::Error;
    type SerializeSeq = TestSeqSer;
    type SerializeTuple = TestSeqSer;
    type SerializeTupleStruct = TestSeqSer;
    type SerializeTupleVariant = TestStructVariantSer;
    type SerializeMap = TestMapSer;
    type SerializeStruct = TestMapSer;
    type SerializeStructVariant = TestStructVariantSer;

    fn serialize_bool(self, v: bool) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Bool(v))
    }
    fn serialize_i8(self, _v: i8) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_i16(self, _v: i16) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_i32(self, _v: i32) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_i64(self, _v: i64) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_u8(self, v: u8) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::U8(v))
    }
    fn serialize_u16(self, v: u16) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::U16(v))
    }
    fn serialize_u32(self, v: u32) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::U32(v))
    }
    fn serialize_u64(self, v: u64) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::U64(v))
    }
    fn serialize_f32(self, _v: f32) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_f64(self, _v: f64) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_char(self, _v: char) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_str(self, v: &str) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::Str(v.to_owned()))
    }
    fn serialize_bytes(self, _v: &[u8]) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_none(self) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::None)
    }
    fn serialize_some<T: ?Sized + serde::Serialize>(
        self,
        value: &T,
    ) -> Result<TestDeVal, Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _idx: u32,
        variant: &'static str,
    ) -> Result<TestDeVal, Self::Error> {
        Ok(TestDeVal::UnitEnum(variant))
    }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<TestDeVal, Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
        self,
        _name: &'static str,
        _idx: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<TestDeVal, Self::Error> {
        Err(serde::ser::Error::custom("unused"))
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<TestSeqSer, Self::Error> {
        Ok(TestSeqSer(Vec::new()))
    }
    fn serialize_tuple(self, _len: usize) -> Result<TestSeqSer, Self::Error> {
        Ok(TestSeqSer(Vec::new()))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<TestSeqSer, Self::Error> {
        Ok(TestSeqSer(Vec::new()))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _idx: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<TestStructVariantSer, Self::Error> {
        Ok(TestStructVariantSer(variant, Vec::new()))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<TestMapSer, Self::Error> {
        Ok(TestMapSer(Vec::new()))
    }
    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<TestMapSer, Self::Error> {
        Ok(TestMapSer(Vec::new()))
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _idx: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<TestStructVariantSer, Self::Error> {
        Ok(TestStructVariantSer(variant, Vec::new()))
    }
}

#[test]
fn legacy_object_summary_and_finding_record_deserialize_with_serde_defaults() {
    use serde::Deserialize;

    let legacy_summary = TestDeVal::Map(vec![
        ("object_id", TestDeVal::U64(7)),
        ("uri", TestDeVal::Str(String::from("file:///legacy.txt"))),
        ("status", TestDeVal::UnitEnum("Affected")),
        ("total_bytes", TestDeVal::U64(512)),
        ("scanned_bytes", TestDeVal::U64(512)),
        ("detector_ids", TestDeVal::Seq(vec![TestDeVal::U16(3)])),
        ("distinct_value_count", TestDeVal::U64(1)),
        ("occurrence_count", TestDeVal::U64(2)),
        ("error_message", TestDeVal::None),
    ]);
    let summary = ObjectScanSummary::deserialize(legacy_summary)
        .expect("deserialize legacy ObjectScanSummary");
    assert_eq!(summary.object_id, 7);
    assert_eq!(summary.status, ObjectStatus::Affected);
    assert_eq!(summary.format, None);
    assert_eq!(summary.source_id, None);
    assert_eq!(summary.max_severity, None);
    assert_eq!(summary.object_flags, ObjectFlags::EMPTY);
    assert_eq!(summary.source_fingerprint, None);
    assert_eq!(summary.encoding, None);
    assert!(!summary.estimated);
    assert_eq!(summary.skip_reason, None);
    assert_eq!(summary.error_kind, None);

    let legacy_finding = TestDeVal::Map(vec![
        ("object_id", TestDeVal::U64(7)),
        ("detector_id", TestDeVal::U16(3)),
        ("severity", TestDeVal::UnitEnum("high")),
        ("flags", TestDeVal::U32(0)),
        ("value_hmac", TestDeVal::Seq(vec![TestDeVal::U8(0x11); 32])),
        ("masked_preview", TestDeVal::Str(String::from("4242 ****"))),
        (
            "locator",
            TestDeVal::Map(vec![
                (
                    "source_uri",
                    TestDeVal::Str(String::from("file:///legacy.txt")),
                ),
                (
                    "segments",
                    TestDeVal::Seq(vec![TestDeVal::Map(vec![(
                        "FileByteRange",
                        TestDeVal::Map(vec![
                            ("start", TestDeVal::U64(10)),
                            ("end", TestDeVal::U64(26)),
                        ]),
                    )])]),
                ),
            ]),
        ),
    ]);
    let finding =
        FindingRecord::deserialize(legacy_finding).expect("deserialize legacy FindingRecord");
    assert_eq!(finding.object_id, 7);
    assert_eq!(finding.detector_id, DetectorId(3));
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.confidence_bp, 0);
    assert_eq!(finding.detector_key, "");
    assert_eq!(finding.normalizer, Normalizer::Raw);
    assert_eq!(finding.normalizer_version, 0);
    assert_eq!(finding.raw_value, None);
    assert_eq!(finding.sanitized_context, None);
}

#[test]
fn discard_staged_object_rolls_back_queued_and_drained_data_and_closed_sink_rejects_lifecycle_calls()
 {
    let gov = make_governor(2048);
    let sink = MemoryBackedResultSink::new(Arc::clone(&gov));
    let mut writer = sink.open_worker_writer(0).expect("open writer");

    // 1. Batch 1 for object 1 is already drained into findings_by_object & indexed_objects.
    writer
        .try_emit_batch(
            FindingBatch::new(
                vec![sample_finding(1, 0), sample_finding(1, 20)],
                vec![sample_summary(1, ObjectStatus::Affected, 2)],
                Vec::new(),
            )
            .with_batch_bytes(512),
        )
        .expect("emit batch 1");
    assert_eq!(sink.drain_all(), 1);
    assert!(sink.indexed_object(1).is_some());
    assert_eq!(sink.indexed_findings().len(), 2);

    // 2. Batch 2 for object 1 remains queued (holds 512 bytes of quota).
    writer
        .try_emit_batch(
            FindingBatch::new(vec![sample_finding(1, 100)], Vec::new(), Vec::new())
                .with_batch_bytes(512),
        )
        .expect("emit batch 2");

    // 3. Batch 3 mixes object 1 and object 2 in queue (holds 512 bytes of quota).
    writer
        .try_emit_batch(
            FindingBatch::new(
                vec![sample_finding(1, 200), sample_finding(2, 0)],
                vec![sample_summary(2, ObjectStatus::Affected, 1)],
                Vec::new(),
            )
            .with_batch_bytes(512),
        )
        .expect("emit batch 3");

    assert_eq!(sink.queued_batches(), 2);
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 1024);

    // Discard object 1 before Tier-2 re-emission.
    sink.discard_staged_object(1)
        .expect("discard staged object 1");

    // Emptied batch 2 must be removed and its BufferLease released; mixed batch 3 remains without object 1.
    assert_eq!(sink.queued_batches(), 1);
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 512);
    assert!(sink.indexed_object(1).is_none());
    assert_eq!(sink.indexed_findings(), Vec::<FindingRecord>::new());

    // Tier-2 re-emits object 1 cleanly.
    writer
        .try_emit_batch(
            FindingBatch::new(
                vec![sample_finding(1, 500)],
                vec![sample_summary(1, ObjectStatus::Affected, 1)],
                Vec::new(),
            )
            .with_batch_bytes(512),
        )
        .expect("emit tier-2 batch");

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.affected_objects, 2);
    assert_eq!(summary.total_occurrences, 2);
    assert_eq!(
        sink.indexed_findings()
            .into_iter()
            .filter(|f| f.object_id == 1)
            .count(),
        1
    );
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);

    // Lifecycle methods must return SinkError::Closed after close().
    sink.close();
    assert_eq!(sink.discard_staged_object(2), Err(SinkError::Closed));
    assert_eq!(
        sink.record_giant_file_checkpoint(&GiantFileCheckpoint::default()),
        Err(SinkError::Closed)
    );
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Completed),
        Err(SinkError::Closed)
    );
    assert_eq!(
        sink.record_source_checkpoint(&SourceCheckpoint::default()),
        Err(SinkError::Closed)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn interrupted_trigger_source_checkpoint_and_resume_state_serde_contracts() {
    use serde::de::value::{Error as DeError, MapDeserializer};
    use serde::{Deserialize, Serialize};

    // 1. ScanLifecycleState::Interrupted serde + Copy/Eq/Hash
    let interrupted = ScanLifecycleState::Interrupted { epoch: 3 };
    let interrupted_copy = interrupted;
    assert_eq!(interrupted, interrupted_copy);
    let ser_interrupted = interrupted
        .serialize(TestSer)
        .expect("serialize Interrupted");
    let roundtrip_interrupted =
        ScanLifecycleState::deserialize(ser_interrupted).expect("deserialize Interrupted");
    assert_eq!(roundtrip_interrupted, interrupted);

    // 2. ScanTrigger variants + Default
    assert_eq!(ScanTrigger::default(), ScanTrigger::Manual);
    for trigger in [
        ScanTrigger::Manual,
        ScanTrigger::Cli,
        ScanTrigger::Scheduled {
            schedule_id: String::from("nightly-pii"),
        },
        ScanTrigger::Resume,
    ] {
        let val = trigger.serialize(TestSer).expect("serialize ScanTrigger");
        let back = ScanTrigger::deserialize(val).expect("deserialize ScanTrigger");
        assert_eq!(back, trigger);
    }

    // 3. SourceCheckpoint serde roundtrip (new partial counters + backward-compatible defaults)
    let cp = SourceCheckpoint {
        object_id: 77,
        source_uri: String::from("s3://bucket/prefix"),
        epoch: 2,
        cursor: String::from("token-abc-123"),
        scanned_bytes: 12_345,
        row_count: 500,
        occurrence_count: 14,
        detector_ids: vec![DetectorId(1), DetectorId(3)],
        max_severity: Some(Severity::High),
        has_unverified_findings: true,
    };
    let cp_val = cp.serialize(TestSer).expect("serialize SourceCheckpoint");
    let cp_back = SourceCheckpoint::deserialize(cp_val).expect("deserialize SourceCheckpoint");
    assert_eq!(cp_back, cp);

    // 3b. Legacy SourceCheckpoint deserialization without new partial-counter fields
    let legacy_cp_val = TestDeVal::Map(vec![
        ("object_id", TestDeVal::U64(55)),
        (
            "source_uri",
            TestDeVal::Str(String::from("pg://db/legacy_table")),
        ),
        ("epoch", TestDeVal::U32(1)),
        ("cursor", TestDeVal::Str(String::from("pk:999"))),
    ]);
    let legacy_cp =
        SourceCheckpoint::deserialize(legacy_cp_val).expect("deserialize legacy SourceCheckpoint");
    assert_eq!(
        legacy_cp,
        SourceCheckpoint {
            object_id: 55,
            source_uri: String::from("pg://db/legacy_table"),
            epoch: 1,
            cursor: String::from("pk:999"),
            scanned_bytes: 0,
            row_count: 0,
            occurrence_count: 0,
            detector_ids: Vec::new(),
            max_severity: None,
            has_unverified_findings: false,
        }
    );

    // 4. ResumeState backward-compatible deserialization without `source_checkpoints`
    let legacy_resume_val = TestDeVal::Map(vec![
        ("epoch", TestDeVal::U32(1)),
        (
            "plan_fingerprint",
            TestDeVal::Seq(vec![TestDeVal::U8(7); 32]),
        ),
        (
            "completed_uris",
            TestDeVal::Map(vec![("file:///done.txt", TestDeVal::UnitEnum("Clean"))]),
        ),
        ("giant_checkpoints", TestDeVal::Map(Vec::new())),
        ("next_object_id", TestDeVal::U64(42)),
    ]);
    let legacy_resume =
        ResumeState::deserialize(legacy_resume_val).expect("deserialize legacy ResumeState");
    assert_eq!(legacy_resume.epoch, 1);
    assert_eq!(legacy_resume.next_object_id, 42);
    assert_eq!(
        legacy_resume.completed_uris.get("file:///done.txt"),
        Some(&ObjectStatus::Clean)
    );
    assert_eq!(
        legacy_resume.source_checkpoints,
        std::collections::BTreeMap::new()
    );

    let empty_resume = ResumeState::deserialize(MapDeserializer::<
        std::iter::Empty<(&str, &str)>,
        DeError,
    >::new(std::iter::empty()))
    .expect("deserialize empty ResumeState");
    assert_eq!(empty_resume, ResumeState::default());

    // 5. ResultSink::record_source_checkpoint on MemoryBackedResultSink
    let gov = make_governor(64 * KIB);
    let sink = MemoryBackedResultSink::new(gov);
    assert_eq!(sink.record_source_checkpoint(&cp), Ok(()));
    assert_eq!(
        sink.record_state_transition(ScanLifecycleState::Interrupted { epoch: 0 }),
        Ok(())
    );

    // 6. SinkError::ScanAlreadyActive and SinkError::InvalidStateTransition contracts
    let active_err = SinkError::ScanAlreadyActive {
        scan_ulid: String::from("01JEXAMPLETESTOK0000000001"),
    };
    assert_eq!(active_err.clone(), active_err);
    assert!(
        active_err
            .to_string()
            .contains("01JEXAMPLETESTOK0000000001")
    );

    let transition_err = SinkError::InvalidStateTransition {
        from: ScanLifecycleState::Completed,
        to: ScanLifecycleState::Resumed { epoch: 1 },
    };
    assert_eq!(transition_err.clone(), transition_err);
    assert!(transition_err.to_string().contains("Completed"));
    assert!(transition_err.to_string().contains("Resumed"));
}

#[test]
fn skip_reason_code_is_allowlisted_and_sanitized() {
    assert_eq!(SkipReason::Encrypted.reason_code(), "encrypted");
    assert_eq!(SkipReason::Encrypted.to_string(), "encrypted");
    assert_eq!(
        SkipReason::BinaryUnsupported.reason_code(),
        "binary_unsupported"
    );
    assert_eq!(
        SkipReason::PreScanFiltered.reason_code(),
        "pre_scan_filtered"
    );
    assert_eq!(
        SkipReason::UnchangedIncremental.reason_code(),
        "unchanged_incremental"
    );

    let font_skip = SkipReason::EscalationUnavailable {
        format: String::from("pdf"),
        reason: String::from("unmappable_font:/SecretFontName"),
        suggested_plugin: Some(String::from("ads-extractor-pdfium")),
    };
    assert_eq!(
        font_skip.reason_code(),
        "escalation_unavailable:pdf:unmappable_font"
    );
    assert_eq!(
        font_skip.to_string(),
        "escalation_unavailable:pdf:unmappable_font"
    );
    assert!(!font_skip.reason_code().contains("SecretFontName"));

    for cat in [
        "encrypted",
        "unsupported_filter",
        "unmappable_font",
        "scanned_image_only",
        "xfa_form",
        "complex_layout",
        "corrupt_structure",
        "legacy_office",
        "all_extractors_disabled",
        "other",
    ] {
        let skip = SkipReason::EscalationUnavailable {
            format: String::from("DOCX"),
            reason: format!("{cat}:arbitrary_secret_detail"),
            suggested_plugin: None,
        };
        assert_eq!(
            skip.reason_code(),
            format!("escalation_unavailable:docx:{cat}")
        );
    }

    let unknown_cat = SkipReason::EscalationUnavailable {
        format: String::from("PDF/1.7!!"),
        reason: String::from("custom_unknown_reason:/leak"),
        suggested_plugin: None,
    };
    assert_eq!(
        unknown_cat.reason_code(),
        "escalation_unavailable:pdf_1_7:other"
    );

    let empty_fmt = SkipReason::EscalationUnavailable {
        format: String::from("---"),
        reason: String::new(),
        suggested_plugin: None,
    };
    assert_eq!(
        empty_fmt.reason_code(),
        "escalation_unavailable:unknown:other"
    );
}

#[test]
fn memory_sink_aggregates_skipped_by_reason_with_invariant() {
    let gov = make_governor(64 * KIB);
    let sink = MemoryBackedResultSink::new(gov);
    let mut writer = sink.open_worker_writer(0).expect("open worker");

    let mut s_enc = sample_summary(1, ObjectStatus::Skipped, 0);
    s_enc.skip_reason = Some(SkipReason::Encrypted);
    let mut s_pdf = sample_summary(2, ObjectStatus::Skipped, 0);
    s_pdf.skip_reason = Some(SkipReason::EscalationUnavailable {
        format: String::from("pdf"),
        reason: String::from("unmappable_font:/SecretFontName"),
        suggested_plugin: Some(String::from("ads-extractor-pdfium")),
    });
    let mut s_none = sample_summary(3, ObjectStatus::Skipped, 0);
    s_none.skip_reason = None;
    let s_clean = sample_summary(4, ObjectStatus::Clean, 0);

    writer
        .emit_batch(FindingBatch::new(
            Vec::new(),
            vec![s_enc, s_pdf, s_none, s_clean],
            Vec::new(),
        ))
        .expect("emit batch");
    writer.flush().expect("flush");

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.skipped_objects, 3);
    assert_eq!(
        summary.skipped_by_reason.values().sum::<u64>(),
        summary.skipped_objects
    );
    assert_eq!(summary.skipped_by_reason.get("encrypted"), Some(&1));
    assert_eq!(
        summary
            .skipped_by_reason
            .get("escalation_unavailable:pdf:unmappable_font"),
        Some(&1)
    );
    assert_eq!(summary.skipped_by_reason.get("unknown"), Some(&1));
    assert_serde_contract::<ScanSummary>();
}

#[test]
fn memory_sink_accumulates_hybrid_gave_up_count() {
    let gov = make_governor(64 * KIB);
    let sink = MemoryBackedResultSink::new(gov);

    sink.report_hybrid_gave_up(0).expect("zero delta");
    sink.report_hybrid_gave_up(3).expect("first delta");
    sink.report_hybrid_gave_up(5).expect("second delta");

    let summary = sink.finalize().expect("finalize");
    assert_eq!(summary.hybrid_gave_up_count, 8);

    sink.close();
    assert_eq!(sink.report_hybrid_gave_up(1), Err(SinkError::Closed));
}

#[test]
fn scan_summary_deserializes_legacy_without_hybrid_gave_up_count() {
    use serde::Deserialize;

    let legacy_stats = TestDeVal::Map(vec![
        (
            "discovered_total",
            TestDeVal::Map(vec![
                ("count", TestDeVal::U64(1)),
                ("bytes", TestDeVal::U64(10)),
            ]),
        ),
        (
            "selected_for_scan",
            TestDeVal::Map(vec![
                ("count", TestDeVal::U64(1)),
                ("bytes", TestDeVal::U64(10)),
            ]),
        ),
        (
            "skipped_pre_scan",
            TestDeVal::Map(vec![
                ("count", TestDeVal::U64(0)),
                ("bytes", TestDeVal::U64(0)),
            ]),
        ),
        (
            "completed_scanned",
            TestDeVal::Map(vec![
                ("count", TestDeVal::U64(1)),
                ("bytes", TestDeVal::U64(10)),
            ]),
        ),
        (
            "skipped_during_scan",
            TestDeVal::Map(vec![
                ("count", TestDeVal::U64(0)),
                ("bytes", TestDeVal::U64(0)),
            ]),
        ),
        (
            "errored_during_scan",
            TestDeVal::Map(vec![
                ("count", TestDeVal::U64(0)),
                ("bytes", TestDeVal::U64(0)),
            ]),
        ),
        ("discovery_finished", TestDeVal::Bool(true)),
    ]);
    let legacy_summary = TestDeVal::Map(vec![
        ("stats", legacy_stats),
        ("affected_objects", TestDeVal::U64(0)),
        ("clean_objects", TestDeVal::U64(1)),
        ("skipped_objects", TestDeVal::U64(0)),
        ("errored_objects", TestDeVal::U64(0)),
        ("total_occurrences", TestDeVal::U64(0)),
        ("plugin_faults", TestDeVal::Seq(Vec::new())),
        ("byte_progress_ratio", TestDeVal::F64(1.0)),
    ]);
    let summary = ScanSummary::deserialize(legacy_summary).expect("deserialize legacy ScanSummary");
    assert_eq!(summary.clean_objects, 1);
    assert_eq!(summary.hybrid_gave_up_count, 0);
}

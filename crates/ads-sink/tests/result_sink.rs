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
    ActiveObjectProgress, CountBytes, DiscoveryStats, FindingBatch, FindingRecord,
    MemoryBackedResultSink, ObjectScanSummary, ObjectStatus, ResultSink, ScanProgressSnapshot,
    SinkError, StructuralProgress, TelemetryTracker, aggregate_plugin_faults,
    compute_byte_progress_ratio,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, PluginFaultSummary,
    Severity,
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

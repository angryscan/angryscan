//! Release performance baseline for `ads-store` (`PERF-09`).
//!
//! Run with:
//! `cargo test --release -p ads-store --test perf_baseline -- --ignored --nocapture`

#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, ScanStore, ScanStoreConfig,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, ReadPlan, Severity,
    SourceFingerprint, compute_key_id,
};
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;

#[derive(Default, Clone, Copy)]
struct ProcIo {
    syscr: u64,
    syscw: u64,
    read_bytes: u64,
    write_bytes: u64,
}

#[derive(Default, Clone, Copy)]
struct ProcMem {
    vm_rss_kb: u64,
    vm_hwm_kb: u64,
}

fn read_proc_io() -> ProcIo {
    let mut out = ProcIo::default();
    if let Ok(text) = fs::read_to_string("/proc/self/io") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let val = v.trim().parse::<u64>().unwrap_or(0);
                match k.trim() {
                    "syscr" => out.syscr = val,
                    "syscw" => out.syscw = val,
                    "read_bytes" => out.read_bytes = val,
                    "write_bytes" => out.write_bytes = val,
                    _ => {}
                }
            }
        }
    }
    out
}

fn read_proc_mem() -> ProcMem {
    let mut out = ProcMem::default();
    if let Ok(text) = fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let num = v
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                match k.trim() {
                    "VmRSS" => out.vm_rss_kb = num,
                    "VmHWM" => out.vm_hwm_kb = num,
                    _ => {}
                }
            }
        }
    }
    out
}

fn make_governor() -> Arc<MemoryGovernor> {
    let findings_stream_cap = 32 * MIB;
    let explicit_budget = findings_stream_cap * 20;
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(explicit_budget),
        },
        explicit_budget.max(1024 * MIB),
        None,
        8,
    ))
}

fn make_store_config() -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&[0x42; 32]),
        plan_fingerprint: [0xAB; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest: vec![
            DetectorManifestEntry {
                detector_id: DetectorId(0),
                key: String::from("ru.inn.12"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: Some(String::from("ru")),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
            },
            DetectorManifestEntry {
                detector_id: DetectorId(1),
                key: String::from("payment.card"),
                category: String::from("financial"),
                severity: Severity::Critical,
                jurisdiction: Some(String::from("global")),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
            },
        ],
        untrusted_packs_allowed: false,
        untrusted_pack_ids: Vec::new(),
        targets: Vec::new(),
        job_id: None,
        trigger: ads_sink::ScanTrigger::default(),
        active_analyzers: Vec::new(),
        active_engines: Vec::new(),
        display_name: None,
        retry_of_scan_ulid: None,
    }
}

fn make_finding(object_id: u64, uri: &str, detector_id: u16, offset: u64) -> FindingRecord {
    let mut hmac_bytes = [0u8; 32];
    let mixed = object_id
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(u64::from(detector_id))
        % 4096;
    hmac_bytes[..8].copy_from_slice(&mixed.to_le_bytes());
    FindingRecord {
        object_id,
        detector_id: DetectorId(detector_id),
        severity: if detector_id == 0 {
            Severity::High
        } else {
            Severity::Critical
        },
        flags: FindingFlags::EMPTY,
        value_hmac: Hmac256(hmac_bytes),
        masked_preview: MaskedPreview::new("****5679"),
        locator: Locator::file_byte_range(uri.to_owned(), offset, offset + 16),
        confidence_bp: 9600,
        detector_key: if detector_id == 0 {
            String::from("ru.inn.12")
        } else {
            String::from("payment.card")
        },
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: 1,
        raw_value: None,
        sanitized_context: None,
    }
}

#[test]
#[ignore = "release performance baseline (PERF-09): cargo test --release -p ads-store --test perf_baseline -- --ignored --nocapture"]
fn perf_09_multithreaded_scan_store_write_40k_x_2_8_threads() {
    let tmp = TempDir::new().expect("tempdir");
    let store = Arc::new(
        ScanStore::create(tmp.path(), make_store_config(), make_governor()).expect("create store"),
    );

    let num_threads = 8usize;
    let objects_per_thread = 5_000u64;
    let total_objects = (num_threads as u64) * objects_per_thread;
    let total_findings = total_objects * 2;

    let io_before = read_proc_io();
    let mem_before = read_proc_mem();
    let write_start = Instant::now();

    thread::scope(|s| {
        for tid in 0..num_threads {
            let store_ref = Arc::clone(&store);
            s.spawn(move || {
                let mut writer = store_ref
                    .open_worker_writer(tid)
                    .expect("open worker writer");
                let base_id = (tid as u64) * objects_per_thread + 1;
                for local_idx in 0..objects_per_thread {
                    let obj_id = base_id + local_idx;
                    let uri = format!(
                        "file:///corp/dept_{tid}/batch_{}/doc_{obj_id}.txt",
                        local_idx / 100
                    );
                    let f1 = make_finding(obj_id, &uri, 0, 64);
                    let f2 = make_finding(obj_id, &uri, 1, 256);

                    // Mirror BatchEmitter::emit_summary pattern (findings batch then summary commit).
                    writer
                        .emit_batch(FindingBatch::new(vec![f1, f2], Vec::new(), Vec::new()))
                        .expect("emit findings");

                    let mut summary = ObjectScanSummary::new(obj_id, uri, ObjectStatus::Affected);
                    summary.format = Some(String::from("txt"));
                    summary.total_bytes = 4096;
                    summary.scanned_bytes = 4096;
                    summary.detector_ids = vec![DetectorId(0), DetectorId(1)];
                    summary.occurrence_count = 2;
                    summary.distinct_value_count = 2;
                    summary.max_severity = Some(Severity::Critical);
                    summary.source_fingerprint = Some(SourceFingerprint {
                        size_bytes: 4096,
                        mtime_ns: Some(1_750_000_000_000),
                        etag_or_inode: Some(format!("dev1:{obj_id}")),
                        content_sha256: None,
                    });

                    writer
                        .emit_batch(FindingBatch::new(Vec::new(), vec![summary], Vec::new()))
                        .expect("emit summary");
                }
                writer.flush().expect("flush worker");
            });
        }
    });

    let write_elapsed = write_start.elapsed();
    let finalize_start = Instant::now();
    store.finalize().expect("finalize store");
    let finalize_elapsed = finalize_start.elapsed();
    let total_elapsed = write_start.elapsed();

    let io_after = read_proc_io();
    let mem_after = read_proc_mem();

    let snap = store.live_index_snapshot();
    assert_eq!(u64::from(snap.total_rows), total_objects);

    let total_secs = total_elapsed.as_secs_f64();
    let write_secs = write_elapsed.as_secs_f64();
    eprintln!(
        "[PERF-09] ScanStore_8threads_write: objects={total_objects}, findings={total_findings}, threads={num_threads}, write_wall_ms={:.2}, finalize_wall_ms={:.2}, total_wall_ms={:.2}, write_objs_per_sec={:.0}, total_objs_per_sec={:.0}, findings_per_sec={:.0}, syscr_delta={}, syscw_delta={}, write_mib={:.2}, vm_rss_kb={}->{}, vm_hwm_kb={}",
        write_secs * 1000.0,
        finalize_elapsed.as_secs_f64() * 1000.0,
        total_secs * 1000.0,
        total_objects as f64 / write_secs,
        total_objects as f64 / total_secs,
        total_findings as f64 / total_secs,
        io_after.syscr.saturating_sub(io_before.syscr),
        io_after.syscw.saturating_sub(io_before.syscw),
        io_after.write_bytes.saturating_sub(io_before.write_bytes) as f64 / (1024.0 * 1024.0),
        mem_before.vm_rss_kb,
        mem_after.vm_rss_kb,
        mem_after.vm_hwm_kb,
    );
}

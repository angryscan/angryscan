//! Release performance baselines for `ads-export` + `ads-store` (`PERF-13`).
//!
//! Run with:
//! `cargo test --release -p ads-export --test perf_baseline -- --ignored --nocapture`

#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

use std::fs;
use std::io::{self, BufWriter, Write};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use ads_config::Localizer;
use ads_export::stage_b::for_each_scanned_object;
use ads_export::{
    ExportError, ExportFormat, ExportFormatSelector, ExportGroupBy, ExporterRegistry,
    PostScanExportOptions, PostScanExporter, export_scan_to_writer,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{FindingBatch, FindingRecord, ObjectScanSummary, ObjectStatus, ResultSink};
use ads_store::{
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES, DetectorManifestEntry, ScanStore, ScanStoreConfig,
};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, ReadPlan, Severity,
    compute_key_id,
};
use tempfile::TempDir;

static BENCH_LOCK: Mutex<()> = Mutex::new(());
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

struct CountingSink {
    bytes: u64,
}

impl Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Stage-B full-object exporter exercising `for_each_scanned_object` -> `for_each_object_checkpoint`
/// identically to `PluginExporterAdapter` (`ads-exporter-parquet`).
struct StageBObjectsJsonlExporter;

impl PostScanExporter for StageBObjectsJsonlExporter {
    fn format_id(&self) -> &'static str {
        "stage_b_objects"
    }

    fn supports_streaming(&self) -> bool {
        true
    }

    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        _options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        for_each_scanned_object(store, |row, summary| {
            let scanned = summary.map_or(0, |s| s.scanned_bytes);
            writeln!(
                writer,
                "{{\"id\":{},\"status\":\"{:?}\",\"bytes\":{},\"scanned\":{},\"uri\":{:?}}}",
                row.object_id, row.status, row.size, scanned, row.uri
            )?;
            Ok(())
        })
    }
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
        4,
    ))
}

fn make_store_config() -> ScanStoreConfig {
    ScanStoreConfig {
        scan_ulid: None,
        started_at_ns: 1_750_000_000_000,
        key_id: compute_key_id(&[0x5A; 32]),
        plan_fingerprint: [0xCD; 32],
        read_plan: ReadPlan::Full,
        scan_profile: String::from("default"),
        include_raw_values: false,
        distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
        detector_manifest: vec![
            DetectorManifestEntry {
                detector_id: DetectorId(0),
                key: String::from("payment.card"),
                category: String::from("financial"),
                severity: Severity::High,
                jurisdiction: Some(String::from("global")),
                normalizer: Normalizer::DigitsOnly,
                normalizer_version: 1,
            },
            DetectorManifestEntry {
                detector_id: DetectorId(1),
                key: String::from("ru.inn.12"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: Some(String::from("ru")),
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

#[test]
#[ignore = "release performance baseline (PERF-13a affected): cargo test --release -p ads-export --test perf_baseline perf_13a_export_lazy_readonly_affected_20k_x_2 -- --ignored --nocapture"]
fn perf_13a_export_lazy_readonly_affected_20k_x_2() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_store_config(), make_governor())
        .expect("create ScanStore");
    let scan_dir = store.scan_dir().to_path_buf();

    let affected_objects = 20_000u64;
    let findings_per_obj = 2u64;
    {
        let mut writer = store.open_worker_writer(0).expect("open writer");
        let mut findings_batch = Vec::with_capacity(256);
        let mut summaries_batch = Vec::with_capacity(128);

        for obj_id in 1..=affected_objects {
            let uri = format!(
                "file:///corp/finance/shard_{}/doc_{obj_id}.txt",
                obj_id % 64
            );
            for f_idx in 0..findings_per_obj {
                let mut hmac = [0u8; 32];
                let tag = (obj_id * 2 + f_idx) % 2048;
                hmac[..8].copy_from_slice(&tag.to_le_bytes());
                let det_id = u16::try_from(f_idx % 2).expect("det_id fits u16");
                findings_batch.push(FindingRecord {
                    object_id: obj_id,
                    detector_id: DetectorId(det_id),
                    severity: Severity::High,
                    flags: FindingFlags::EMPTY,
                    value_hmac: Hmac256(hmac),
                    masked_preview: MaskedPreview::new("4276-****-****-5679"),
                    locator: Locator::file_byte_range(uri.clone(), f_idx * 128, f_idx * 128 + 19),
                    confidence_bp: 9500,
                    detector_key: if det_id == 0 {
                        String::from("payment.card")
                    } else {
                        String::from("ru.inn.12")
                    },
                    normalizer: Normalizer::DigitsOnly,
                    normalizer_version: 1,
                    raw_value: None,
                    sanitized_context: None,
                });
            }

            let mut summary = ObjectScanSummary::new(obj_id, uri, ObjectStatus::Affected);
            summary.format = Some(String::from("txt"));
            summary.total_bytes = 2048;
            summary.scanned_bytes = 2048;
            summary.occurrence_count = findings_per_obj;
            summary.distinct_value_count = findings_per_obj;
            summary.max_severity = Some(Severity::High);
            summary.detector_ids = vec![DetectorId(0), DetectorId(1)];
            summaries_batch.push(summary);

            if summaries_batch.len() >= 128 {
                writer
                    .emit_batch(FindingBatch::new(
                        std::mem::take(&mut findings_batch),
                        std::mem::take(&mut summaries_batch),
                        Vec::new(),
                    ))
                    .expect("emit batch");
            }
        }
        if !summaries_batch.is_empty() {
            writer
                .emit_batch(FindingBatch::new(
                    findings_batch,
                    summaries_batch,
                    Vec::new(),
                ))
                .expect("emit tail");
        }
        writer.flush().expect("flush");
    }
    store.finalize().expect("finalize");
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("reopen lazy_readonly ScanStore");
    let opts = PostScanExportOptions {
        format: ExportFormat::Jsonl,
        group_by: ExportGroupBy::Occurrence,
        localizer: Localizer::new("en"),
        include_raw_values: false,
        include_value_hmac: false,
        ..PostScanExportOptions::default()
    };

    let mut out_writer = BufWriter::with_capacity(64 * 1024, CountingSink { bytes: 0 });
    let io_before = read_proc_io();
    let mem_before = read_proc_mem();
    let started = Instant::now();

    export_scan_to_writer(&ro, &mut out_writer, &opts).expect("export_scan_to_writer affected");
    out_writer.flush().expect("flush writer");

    let elapsed = started.elapsed();
    let io_after = read_proc_io();
    let mem_after = read_proc_mem();
    let bytes_written = out_writer.get_ref().bytes;
    assert!(bytes_written > 1_000_000);

    let secs = elapsed.as_secs_f64();
    let read_syscalls = io_after.syscr.saturating_sub(io_before.syscr);
    let write_syscalls = io_after.syscw.saturating_sub(io_before.syscw);
    let total_findings = affected_objects * findings_per_obj;

    eprintln!(
        "[PERF-13a] export_lazy_readonly_affected: affected_objects={affected_objects}, findings={total_findings}, wall_ms={:.2}, objs_per_sec={:.0}, findings_per_sec={:.0}, out_mib={:.2}, syscr_delta={read_syscalls}, syscw_delta={write_syscalls}, syscr_per_obj={:.2}, vm_rss_kb={}->{}, vm_hwm_kb={}",
        secs * 1000.0,
        affected_objects as f64 / secs,
        total_findings as f64 / secs,
        bytes_written as f64 / (1024.0 * 1024.0),
        read_syscalls as f64 / affected_objects as f64,
        mem_before.vm_rss_kb,
        mem_after.vm_rss_kb,
        mem_after.vm_hwm_kb,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-13b clean): cargo test --release -p ads-export --test perf_baseline perf_13b_export_lazy_readonly_clean_80k -- --ignored --nocapture"]
fn perf_13b_export_lazy_readonly_clean_80k() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let tmp = TempDir::new().expect("tempdir");
    let store = ScanStore::create(tmp.path(), make_store_config(), make_governor())
        .expect("create ScanStore");
    let scan_dir = store.scan_dir().to_path_buf();

    let clean_objects = 80_000u64;
    {
        let mut writer = store.open_worker_writer(0).expect("open writer");
        let mut summaries_batch = Vec::with_capacity(256);
        for obj_id in 1..=clean_objects {
            let uri = format!(
                "file:///corp/archive/dir_{}/clean_{obj_id}.log",
                obj_id % 128
            );
            let mut summary = ObjectScanSummary::new(obj_id, uri, ObjectStatus::Clean);
            summary.format = Some(String::from("txt"));
            summary.total_bytes = 8192;
            summary.scanned_bytes = 8192;
            summaries_batch.push(summary);

            if summaries_batch.len() >= 256 {
                writer
                    .emit_batch(FindingBatch::new(
                        Vec::new(),
                        std::mem::take(&mut summaries_batch),
                        Vec::new(),
                    ))
                    .expect("emit clean batch");
            }
        }
        if !summaries_batch.is_empty() {
            writer
                .emit_batch(FindingBatch::new(Vec::new(), summaries_batch, Vec::new()))
                .expect("emit clean tail");
        }
        writer.flush().expect("flush");
    }
    store.finalize().expect("finalize");
    drop(store);

    let ro = ScanStore::open_readonly(&scan_dir).expect("reopen lazy_readonly ScanStore");
    let mut registry = ExporterRegistry::with_builtin_exporters();
    registry.register(Arc::new(StageBObjectsJsonlExporter));
    let selector = ExportFormatSelector::from_str("stage_b_objects").expect("selector");
    let opts = PostScanExportOptions {
        localizer: Localizer::new("en"),
        include_raw_values: false,
        include_value_hmac: false,
        ..PostScanExportOptions::default()
    };

    let mut out_writer = BufWriter::with_capacity(64 * 1024, CountingSink { bytes: 0 });
    let io_before = read_proc_io();
    let mem_before = read_proc_mem();
    let started = Instant::now();

    registry
        .export_to_writer(&ro, &selector, &mut out_writer, &opts)
        .expect("export clean objects via for_each_object_checkpoint");
    out_writer.flush().expect("flush");

    let elapsed = started.elapsed();
    let io_after = read_proc_io();
    let mem_after = read_proc_mem();
    let bytes_written = out_writer.get_ref().bytes;
    assert!(bytes_written > 4_000_000);

    let secs = elapsed.as_secs_f64();
    let read_syscalls = io_after.syscr.saturating_sub(io_before.syscr);
    let write_syscalls = io_after.syscw.saturating_sub(io_before.syscw);

    eprintln!(
        "[PERF-13b] export_lazy_readonly_clean: clean_objects={clean_objects}, wall_ms={:.2}, objs_per_sec={:.0}, out_mib={:.2}, syscr_delta={read_syscalls}, syscw_delta={write_syscalls}, syscr_per_obj={:.2}, vm_rss_kb={}->{}, vm_hwm_kb={}",
        secs * 1000.0,
        clean_objects as f64 / secs,
        bytes_written as f64 / (1024.0 * 1024.0),
        read_syscalls as f64 / clean_objects as f64,
        mem_before.vm_rss_kb,
        mem_after.vm_rss_kb,
        mem_after.vm_hwm_kb,
    );
}

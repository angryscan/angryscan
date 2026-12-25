//! Release performance baseline for `ads-extract` `XlsxExtractor` (`PERF-19`).
//!
//! Run with:
//! `cargo test --release -p ads-extract --test perf_baseline -- --ignored --nocapture --test-threads=1`

#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ads_extract::{
    AttemptEmitter, CpuThreadLimiter, ExtractContext, ExtractError, ExtractEvent, ExtractInput,
    ExtractOutcome, ExtractSink, FormatExtractor, OwnedRecordField, XlsxExtractor, ZipWriter,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_types::LocatorSegment;

const HEADERS: [&str; 10] = [
    "record_id",
    "full_name",
    "email",
    "phone",
    "department",
    "city",
    "account_no",
    "balance",
    "status",
    "notes",
];

const COL_LETTERS: [&str; 10] = ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J"];

#[derive(Default, Clone, Copy)]
struct ProcMem {
    vm_rss_kb: u64,
    vm_hwm_kb: u64,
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

#[derive(Default)]
struct CountingRecordSink {
    rows: u64,
    cells: u64,
    digest: u64,
}

impl CountingRecordSink {
    #[inline]
    fn observe_fields(&mut self, fields: &[OwnedRecordField]) {
        self.rows += 1;
        self.cells += fields.len() as u64;
        let mut acc = self.digest;
        for field in black_box(fields) {
            acc = acc
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(field.name.len() as u64)
                .wrapping_add((field.value.len() as u64) << 8)
                .wrapping_add((field.locator_segments.len() as u64) << 16);
            if let Some(LocatorSegment::SpreadsheetCell { row, col, sheet }) =
                field.locator_segments.get(1)
            {
                acc = acc
                    .wrapping_add(u64::from(*row))
                    .wrapping_add(u64::from(*col) << 20)
                    .wrapping_add((sheet.len() as u64) << 28);
            }
        }
        self.digest = black_box(acc);
    }
}

impl ExtractSink for CountingRecordSink {
    fn on_record_batch_slice(&mut self, fields: &[OwnedRecordField]) -> Result<(), ExtractError> {
        self.observe_fields(fields);
        Ok(())
    }

    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        if let ExtractEvent::RecordBatch { fields } = event {
            self.observe_fields(&fields);
        }
        Ok(())
    }
}

fn build_synthetic_xlsx(sheet_count: usize, rows_per_sheet: usize) -> (Vec<u8>, usize) {
    let mut sst = String::with_capacity(64 * 1024);
    sst.push_str(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
    );
    // 0..10: headers
    for hdr in HEADERS {
        let _ = write!(sst, "<si><t>{hdr}</t></si>");
    }
    // 10..266: 256 names
    for idx in 0..256usize {
        let _ = write!(sst, "<si><t>Employee Name {idx:04}</t></si>");
    }
    // 266..298: 32 departments
    for idx in 0..32usize {
        let _ = write!(sst, "<si><t>Department_{idx:02}_Operations</t></si>");
    }
    // 298..362: 64 cities
    for idx in 0..64usize {
        let _ = write!(sst, "<si><t>Metro_City_{idx:03}</t></si>");
    }
    // 362..370: 8 statuses
    for status in [
        "ACTIVE",
        "PENDING",
        "VERIFIED",
        "ARCHIVED",
        "SUSPENDED",
        "REVIEW",
        "LOCKED",
        "CLOSED",
    ] {
        let _ = write!(sst, "<si><t>{status}</t></si>");
    }
    sst.push_str("</sst>");

    let mut wb = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>"#,
    );
    let mut rels = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for s in 1..=sheet_count {
        let _ = write!(
            wb,
            r#"<sheet name="Ledger_{s}" sheetId="{s}" r:id="rId{s}"/>"#
        );
        let _ = write!(
            rels,
            r#"<Relationship Id="rId{s}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{s}.xml"/>"#,
        );
    }
    wb.push_str("</sheets></workbook>");
    rels.push_str("</Relationships>");

    let mut writer = ZipWriter::new(Cursor::new(Vec::with_capacity(8 * 1024 * 1024)));
    writer
        .write_deflated_bytes("[Content_Types].xml", None, b"<Types/>")
        .expect("write content types");
    writer
        .write_deflated_bytes("xl/workbook.xml", None, wb.as_bytes())
        .expect("write workbook");
    writer
        .write_deflated_bytes("xl/_rels/workbook.xml.rels", None, rels.as_bytes())
        .expect("write rels");
    writer
        .write_deflated_bytes("xl/sharedStrings.xml", None, sst.as_bytes())
        .expect("write sst");

    let mut total_xml_bytes = sst.len() + wb.len() + rels.len();
    for s in 1..=sheet_count {
        let mut xml = String::with_capacity(rows_per_sheet * 380 + 256);
        xml.push_str(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">"#,
        );
        for (c, letter) in COL_LETTERS.iter().enumerate() {
            let _ = write!(xml, r#"<c r="{letter}1" t="s"><v>{c}</v></c>"#);
        }
        xml.push_str("</row>");

        let base_id = (s - 1) * rows_per_sheet;
        for r in 0..rows_per_sheet {
            let xml_row = r + 2;
            let rec_id = base_id + r + 1;
            let mix = (rec_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let name_sst = 10 + (mix & 255);
            let dept_sst = 266 + ((mix >> 8) & 31);
            let city_sst = 298 + ((mix >> 13) & 63);
            let status_sst = 362 + ((mix >> 19) & 7);
            let phone_tail = (mix >> 22) % 10_000_000;
            let acct = 4081_7810_0000_0000u64 + (mix % 99_999_999);
            let cents = (mix >> 10) % 1_000_000;
            let ref_tag = (mix >> 32) & 0xFFFF_FFFF;

            let _ = write!(
                xml,
                r#"<row r="{xml_row}"><c r="A{xml_row}"><v>{rec_id}</v></c><c r="B{xml_row}" t="s"><v>{name_sst}</v></c><c r="C{xml_row}" t="inlineStr"><is><t>user_{rec_id:06}@corp.example.org</t></is></c><c r="D{xml_row}" t="str"><v>+7916{phone_tail:07}</v></c><c r="E{xml_row}" t="s"><v>{dept_sst}</v></c><c r="F{xml_row}" t="s"><v>{city_sst}</v></c><c r="G{xml_row}"><v>{acct}</v></c><c r="H{xml_row}"><v>{}.{cents:02}</v></c><c r="I{xml_row}" t="s"><v>{status_sst}</v></c><c r="J{xml_row}" t="inlineStr"><is><t>batch_ref_{ref_tag:08x}</t></is></c></row>"#,
                cents / 100,
            );
        }
        xml.push_str("</sheetData></worksheet>");
        total_xml_bytes += xml.len();

        let path = format!("xl/worksheets/sheet{s}.xml");
        writer
            .write_deflated_bytes(&path, None, xml.as_bytes())
            .expect("write sheet");
    }

    let zip_bytes = writer.finish().expect("finish zip").into_inner();
    (zip_bytes, total_xml_bytes)
}

fn run_single_pass(
    extractor: XlsxExtractor,
    xlsx_bytes: &[u8],
    ctx: &ExtractContext<'_>,
) -> CountingRecordSink {
    let mut sink = CountingRecordSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let mut input = ExtractInput::from_slice(xlsx_bytes);
    let outcome = extractor
        .extract(&mut input, ctx, &mut emitter)
        .expect("extract xlsx");
    assert_eq!(
        outcome,
        ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        }
    );
    sink
}

fn make_governor(cpu_threads: usize) -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        4 * 1024 * 1024 * 1024,
        None,
        cpu_threads,
    ))
}

#[test]
#[ignore = "release performance baseline (PERF-19): cargo test --release -p ads-extract --test perf_baseline -- --ignored --nocapture --test-threads=1"]
fn perf_19_xlsx_extract_100k_x_10_single_and_parallel() {
    let rows_total = 100_000usize;
    let cols = 10usize;
    let expected_cells = (rows_total * cols) as u64;
    let extractor = XlsxExtractor::new();

    // 1. Single-sheet 100k x 10 (sequential hot path)
    let build_start = Instant::now();
    let (single_xlsx, single_xml_bytes) = build_synthetic_xlsx(1, rows_total);
    let build_elapsed = build_start.elapsed();

    let seq_gov = make_governor(1);
    let seq_ctx = ExtractContext::new(seq_gov).with_max_cpu_threads(1);

    let warm = run_single_pass(extractor, &single_xlsx, &seq_ctx);
    assert_eq!(warm.rows, rows_total as u64);
    assert_eq!(warm.cells, expected_cells);

    let mem_before_seq = read_proc_mem();
    let mut seq_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let res = run_single_pass(extractor, &single_xlsx, &seq_ctx);
        seq_samples.push(t0.elapsed());
        assert_eq!(res.rows, rows_total as u64);
        assert_eq!(res.cells, expected_cells);
        assert_eq!(res.digest, warm.digest);
    }
    let mem_after_seq = read_proc_mem();
    seq_samples.sort_unstable();
    let seq_median: Duration = seq_samples[seq_samples.len() / 2];
    let seq_best: Duration = seq_samples[0];
    let seq_rows_per_sec = (rows_total as f64) / seq_median.as_secs_f64();
    let seq_cells_per_sec = (expected_cells as f64) / seq_median.as_secs_f64();
    let seq_xml_mib_per_sec =
        (single_xml_bytes as f64 / (1024.0 * 1024.0)) / seq_median.as_secs_f64();

    println!(
        "[PERF-19][single-sheet 100k x 10] zip={:.2} MiB xml={:.2} MiB (built in {:.1} ms) | median={:.2} ms best={:.2} ms | {:.0} rows/s ({:.2}M cells/s, {:.1} xml MiB/s) | VmRSS={} -> {} KiB, VmHWM={} KiB",
        single_xlsx.len() as f64 / (1024.0 * 1024.0),
        single_xml_bytes as f64 / (1024.0 * 1024.0),
        build_elapsed.as_secs_f64() * 1000.0,
        seq_median.as_secs_f64() * 1000.0,
        seq_best.as_secs_f64() * 1000.0,
        seq_rows_per_sec,
        seq_cells_per_sec / 1_000_000.0,
        seq_xml_mib_per_sec,
        mem_before_seq.vm_rss_kb,
        mem_after_seq.vm_rss_kb,
        mem_after_seq.vm_hwm_kb,
    );
    drop(single_xlsx);

    // 2. Multi-sheet 4 x 25k x 10 (parallel 4-worker hot path)
    let (multi_xlsx, multi_xml_bytes) = build_synthetic_xlsx(4, rows_total / 4);
    let par_gov = make_governor(4);
    let par_limiter = Arc::new(CpuThreadLimiter::new(4));
    let par_ctx = ExtractContext::new(par_gov)
        .with_max_cpu_threads(4)
        .with_cpu_thread_limiter(Arc::clone(&par_limiter));

    let warm_par = run_single_pass(extractor, &multi_xlsx, &par_ctx);
    assert_eq!(warm_par.rows, rows_total as u64);
    assert_eq!(warm_par.cells, expected_cells);
    assert!(par_limiter.peak_active_threads() > 1);

    let mem_before_par = read_proc_mem();
    let mut par_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let res = run_single_pass(extractor, &multi_xlsx, &par_ctx);
        par_samples.push(t0.elapsed());
        assert_eq!(res.rows, rows_total as u64);
        assert_eq!(res.cells, expected_cells);
    }
    let mem_after_par = read_proc_mem();
    par_samples.sort_unstable();
    let par_median: Duration = par_samples[par_samples.len() / 2];
    let par_best: Duration = par_samples[0];
    let par_rows_per_sec = (rows_total as f64) / par_median.as_secs_f64();
    let par_cells_per_sec = (expected_cells as f64) / par_median.as_secs_f64();
    let par_xml_mib_per_sec =
        (multi_xml_bytes as f64 / (1024.0 * 1024.0)) / par_median.as_secs_f64();

    println!(
        "[PERF-19][4-sheet parallel 100k x 10] zip={:.2} MiB xml={:.2} MiB | median={:.2} ms best={:.2} ms | {:.0} rows/s ({:.2}M cells/s, {:.1} xml MiB/s) | VmRSS={} -> {} KiB, VmHWM={} KiB",
        multi_xlsx.len() as f64 / (1024.0 * 1024.0),
        multi_xml_bytes as f64 / (1024.0 * 1024.0),
        par_median.as_secs_f64() * 1000.0,
        par_best.as_secs_f64() * 1000.0,
        par_rows_per_sec,
        par_cells_per_sec / 1_000_000.0,
        par_xml_mib_per_sec,
        mem_before_par.vm_rss_kb,
        mem_after_par.vm_rss_kb,
        mem_after_par.vm_hwm_kb,
    );
}

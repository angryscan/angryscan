#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use ads_app::{
    InMemoryKeystoreBackend, MemoryProfile, ObjectPageRequest, ObjectSort, ScanLifecycleState,
    ScanOutputTarget, ScanSource, StartScanOptions, TrustConfig, Workspace, WorkspaceOpenOptions,
    WorkspaceStore, start_scan,
};
use ads_extract::ZipWriter;
use ads_mem::{MemoryGovernor, MemoryPlan, QUIET_MAX_BUDGET_BYTES};
use ads_pack::ADSPACK_MAGIC;
use ads_pack::compute_pack_key_id;
use ads_store::ScanStore;
use ads_types::LocatorSegment;
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::TempDir;

const MIB: usize = 1024 * 1024;
const LARGE_FILE_BYTES: usize = 256 * MIB;
const QUIET_CEILING_BYTES: u64 = 256 * 1024 * 1024;
const CLEAN_SUBDIRS: usize = 500;
const CLEAN_FILES_PER_DIR: usize = 500;
const CLEAN_CORPUS_TOTAL: u64 = (CLEAN_SUBDIRS * CLEAN_FILES_PER_DIR) as u64;
const CLEAN_FILE_TEXT: &[u8] =
    b"Quarterly status memo without sensitive customer identifiers or secrets.\n";

fn cbor_detector(key: &str, pattern: &str) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => [],
        "max_match_bytes" => null,
        "boundary" => { "left" => "Digit", "right" => "Digit" },
        "normalizer" => "DigitsOnly",
        "normalizer_version" => 1,
        "validators" => [],
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => 0.35,
            "pattern_llr" => 3.5,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 32,
            "right_ctx" => 32
        },
        "mask_default" => {
            "strategy" => "PreserveFormat",
            "keep_first" => 2,
            "keep_last" => 2,
            "mask_char" => '*'
        }
    })
    .expect("detector cbor")
}

fn build_signed_pack_bytes(sk: &SigningKey, detectors: &[ciborium::Value]) -> Vec<u8> {
    let locales: BTreeMap<&str, &str> = BTreeMap::from([
        (
            "en",
            "detector-test-inn-name = Test INN\ndetector-global-payment-card-name = Card\n",
        ),
        (
            "ru",
            "detector-test-inn-name = Тестовый ИНН\ndetector-global-payment-card-name = Карта\n",
        ),
    ]);

    let payload = cbor!({
        "pack_id" => "pack.quiet_ceiling",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1,
        "detectors" => detectors,
        "dictionaries" => {
            "bin_tables" => {},
            "fst_sets" => {}
        },
        "locales" => locales
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let key_id = compute_pack_key_id(sk.verifying_key().as_bytes());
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

    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&compressed);
    out
}

fn setup_quiet_workspace(ws_dir: &Path) -> Workspace {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let store = WorkspaceStore::portable(ws_dir);
    store.init_dirs().expect("init workspace dirs");
    store
        .save_trust(&TrustConfig {
            schema_version: 1,
            use_builtin_keys: false,
            trusted_pubkeys: vec![hex::encode(sk.verifying_key().as_bytes())],
        })
        .expect("save trust");

    let pack_bytes = build_signed_pack_bytes(
        &sk,
        &[
            cbor_detector("test.inn", r"\d{12}"),
            cbor_detector("global.payment.card", r"\d{4}-\d{4}-\d{4}-\d{4}"),
        ],
    );
    fs::write(store.paths().packs_dir().join("quiet.adspack"), pack_bytes).expect("write pack");

    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace")
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    for (name, data) in entries {
        writer
            .write_deflated_entry(name, None, &mut Cursor::new(*data))
            .expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn write_office_and_archive_fixtures(corpus_dir: &Path) {
    // 3. Valid XLSX (with sharedStrings.xml + workbook.xml + sheet1.xml)
    let xlsx_bytes = build_zip_bytes(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
</Relationships>"#,
        ),
        (
            "xl/sharedStrings.xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>inn</t></si>
  <si><t>770708389313</t></si>
</sst>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>card</t></is></c></row>
    <row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="inlineStr"><is><t>4276-3800-1111-2222</t></is></c></row>
  </sheetData>
</worksheet>"#,
        ),
    ]);
    fs::write(corpus_dir.join("spreadsheet.xlsx"), xlsx_bytes).expect("write xlsx");

    // 4. Valid DOCX
    let docx_bytes = build_zip_bytes(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Contract INN 770708389314 card 4276-3800-3333-4444</w:t></w:r></w:p>
  </w:body>
</w:document>"#,
        ),
    ]);
    fs::write(corpus_dir.join("document.docx"), docx_bytes).expect("write docx");

    // 5. Valid ZIP with nested TXT and CSV
    let zip_bytes = build_zip_bytes(&[
        ("nested/info.txt", b"Nested text INN 770708389315\n"),
        ("nested/table.csv", b"id,card\n1,4276-3800-5555-6666\n"),
    ]);
    fs::write(corpus_dir.join("bundle.zip"), zip_bytes).expect("write zip");
}

fn write_large_256mib_file(corpus_dir: &Path) {
    // 6. Streaming 256 MiB file with PII at start, middle (~128 MiB), and end
    let large_path = corpus_dir.join("large_256mib.txt");
    let file = File::create(&large_path).expect("create 256 MiB file");
    let mut writer = BufWriter::with_capacity(MIB, file);

    let start_line = b"START_MARKER inn 770708389316 card 4276-3800-7777-0001\n";
    let middle_line = b"MIDDLE_MARKER inn 770708389317 card 4276-3800-7777-0002\n";
    let end_line = b"END_MARKER inn 770708389318 card 4276-3800-7777-0003\n";

    // Build a 1 MiB ASCII padding block composed of 64-byte lines (no digits).
    let mut pad_line = [b'a'; 64];
    pad_line[63] = b'\n';
    let mut chunk_1mib = Vec::with_capacity(MIB);
    for _ in 0..(MIB / 64) {
        chunk_1mib.extend_from_slice(&pad_line);
    }
    assert_eq!(chunk_1mib.len(), MIB);

    let mut written = 0usize;
    writer.write_all(start_line).expect("write start marker");
    written += start_line.len();

    let mid_target = LARGE_FILE_BYTES / 2;
    while written + MIB <= mid_target {
        writer.write_all(&chunk_1mib).expect("write pre-mid chunk");
        written += MIB;
    }
    let pre_mid_rem = mid_target - written;
    if pre_mid_rem > 0 {
        writer
            .write_all(&chunk_1mib[..pre_mid_rem])
            .expect("write pre-mid rem");
        written += pre_mid_rem;
    }

    writer.write_all(middle_line).expect("write middle marker");
    written += middle_line.len();

    let end_target = LARGE_FILE_BYTES - end_line.len();
    while written + MIB <= end_target {
        writer.write_all(&chunk_1mib).expect("write post-mid chunk");
        written += MIB;
    }
    let post_mid_rem = end_target - written;
    if post_mid_rem > 0 {
        writer
            .write_all(&chunk_1mib[..post_mid_rem])
            .expect("write post-mid rem");
        written += post_mid_rem;
    }

    writer.write_all(end_line).expect("write end marker");
    written += end_line.len();
    writer.flush().expect("flush 256 MiB file");
    assert_eq!(written, LARGE_FILE_BYTES);
    assert_eq!(
        fs::metadata(&large_path).expect("256 MiB metadata").len(),
        LARGE_FILE_BYTES as u64
    );
}

fn write_mixed_corpus(corpus_dir: &Path) {
    // 1. Plain TXT
    fs::write(
        corpus_dir.join("sample.txt"),
        "Customer record\nINN: 770708389312\nCard: 4276-3800-1234-5679\n",
    )
    .expect("write txt");

    // 2. CSV
    fs::write(
        corpus_dir.join("records.csv"),
        "id,name,inn,card\n1,Alice,500100732259,4276-3800-9999-0001\n",
    )
    .expect("write csv");

    write_office_and_archive_fixtures(corpus_dir);
    write_large_256mib_file(corpus_dir);
}

#[cfg(target_os = "linux")]
fn read_proc_vm_hwm_bytes() -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib_str = rest
                .trim()
                .strip_suffix("kB")
                .expect("VmHWM expected in kB")
                .trim();
            let kib: u64 = kib_str.parse().expect("parse VmHWM kB");
            return kib * 1024;
        }
    }
    panic!("VmHWM not found in /proc/self/status");
}

fn assert_all_corpus_findings(ws: &Workspace, scan_ulid: &str) {
    let view = ws.scan_view();
    let page = view
        .query_objects(
            scan_ulid,
            &ObjectPageRequest {
                sort: ObjectSort::UriAsc,
                limit: 100,
                ..ObjectPageRequest::default()
            },
        )
        .expect("query objects");
    assert_eq!(page.rows.len(), 6);

    let expected_files = [
        "sample.txt",
        "records.csv",
        "spreadsheet.xlsx",
        "document.docx",
        "bundle.zip",
        "large_256mib.txt",
    ];
    for name in expected_files {
        let row = page
            .rows
            .iter()
            .find(|r| r.uri.ends_with(name))
            .unwrap_or_else(|| panic!("missing scanned object for {name}"));
        let findings = view
            .object_findings(scan_ulid, row.object_id)
            .expect("object findings");
        assert!(!findings.is_empty(), "expected findings in {name}, got 0");

        if name == "large_256mib.txt" {
            let mut has_start = false;
            let mut has_middle = false;
            let mut has_end = false;
            for f in &findings {
                for seg in &f.locator.segments {
                    if let LocatorSegment::FileByteRange { start, .. } = seg {
                        if *start < MIB as u64 {
                            has_start = true;
                        } else if *start >= (127 * MIB) as u64 && *start <= (129 * MIB) as u64 {
                            has_middle = true;
                        } else if *start >= (255 * MIB) as u64 {
                            has_end = true;
                        }
                    }
                }
            }
            assert!(
                has_start && has_middle && has_end,
                "expected findings in start ({has_start}), middle ({has_middle}), and end ({has_end}) of 256 MiB file; findings={findings:?}"
            );
        }
    }
}

#[test]
fn quiet_profile_ram_ceiling_holds_under_256_mib_across_mixed_corpus() {
    const {
        assert!(QUIET_MAX_BUDGET_BYTES <= QUIET_CEILING_BYTES);
    }

    let theoretical_plan = MemoryPlan::compute(MemoryProfile::Quiet, u64::MAX, None, 16);
    assert!(
        theoretical_plan.total_budget_bytes <= QUIET_CEILING_BYTES,
        "Quiet budget {} exceeds 256 MiB ceiling {}",
        theoretical_plan.total_budget_bytes,
        QUIET_CEILING_BYTES
    );

    let governor = MemoryGovernor::from_system(MemoryProfile::Quiet);
    let plan = governor.plan();
    assert!(
        plan.total_budget_bytes <= QUIET_CEILING_BYTES,
        "System Quiet governor budget {} exceeds 256 MiB ceiling {}",
        plan.total_budget_bytes,
        QUIET_CEILING_BYTES
    );
    let pool_sum = plan.pools.compute_scratch
        + plan.pools.chunk_slab_arena
        + plan.pools.container_state
        + plan.pools.findings_stream;
    assert!(
        pool_sum <= plan.total_budget_bytes,
        "Quiet pool capacities sum ({pool_sum}) exceeds total budget ({})",
        plan.total_budget_bytes
    );

    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws");
    let corpus_dir = tmp.path().join("corpus");
    fs::create_dir_all(&corpus_dir).expect("mkdir corpus");

    write_mixed_corpus(&corpus_dir);
    let ws = setup_quiet_workspace(&ws_dir);

    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![corpus_dir]),
        StartScanOptions {
            memory_profile: Some(MemoryProfile::Quiet),
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start quiet scan")
    .wait()
    .expect("wait quiet scan");

    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.errored_objects, 0);
    assert_eq!(outcome.summary.affected_objects, 6);

    let scan_ulid = outcome.scan_ulid.as_deref().expect("scan_ulid");
    assert_all_corpus_findings(&ws, scan_ulid);

    #[cfg(target_os = "linux")]
    {
        let vm_hwm_bytes = read_proc_vm_hwm_bytes();
        assert!(vm_hwm_bytes > 0);
        let vm_hwm_mib_x100 = (vm_hwm_bytes * 100) / (1024 * 1024);
        assert!(
            vm_hwm_bytes <= QUIET_CEILING_BYTES,
            "Linux VmHWM {vm_hwm_bytes} bytes ({}.{:02} MiB) exceeded 256 MiB Quiet RAM ceiling ({QUIET_CEILING_BYTES} bytes)",
            vm_hwm_mib_x100 / 100,
            vm_hwm_mib_x100 % 100,
        );
    }
}

fn write_clean_250k_corpus(corpus_dir: &Path) {
    let mut sub_name = String::with_capacity(16);
    let mut file_name = String::with_capacity(16);
    let mut file_path = corpus_dir.to_path_buf();

    for dir_idx in 0..CLEAN_SUBDIRS {
        sub_name.clear();
        let _ = write!(&mut sub_name, "d_{dir_idx:03}");
        file_path.push(&sub_name);
        fs::create_dir(&file_path).expect("mkdir clean subdir");

        for file_idx in 0..CLEAN_FILES_PER_DIR {
            file_name.clear();
            let _ = write!(&mut file_name, "f_{file_idx:03}.txt");
            file_path.push(&file_name);
            let mut file = File::create(&file_path).expect("create clean file");
            file.write_all(CLEAN_FILE_TEXT).expect("write clean file");
            file_path.pop();
        }

        file_path.pop();
    }
}

#[test]
fn quiet_profile_ram_ceiling_holds_under_256_mib_on_250k_clean_files() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_dir = tmp.path().join("ws_250k");
    let corpus_dir = tmp.path().join("corpus_250k");
    fs::create_dir_all(&corpus_dir).expect("mkdir corpus_250k");

    let test_start = Instant::now();
    write_clean_250k_corpus(&corpus_dir);
    let ws = setup_quiet_workspace(&ws_dir);

    let scan_start = Instant::now();
    let outcome = start_scan(
        &ws,
        ScanSource::fs_paths(vec![corpus_dir]),
        StartScanOptions {
            memory_profile: Some(MemoryProfile::Quiet),
            output: ScanOutputTarget::Store,
            ..StartScanOptions::default()
        },
    )
    .expect("start quiet 250k scan")
    .wait()
    .expect("wait quiet 250k scan");
    let scan_elapsed = scan_start.elapsed();
    let total_elapsed = test_start.elapsed();

    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);
    assert_eq!(outcome.errored_objects, 0);
    assert_eq!(outcome.summary.clean_objects, CLEAN_CORPUS_TOTAL);
    assert_eq!(outcome.summary.affected_objects, 0);
    assert_eq!(outcome.summary.total_occurrences, 0);

    let scan_dir = outcome.scan_dir.as_deref().expect("scan_dir");
    let ro = ScanStore::open_readonly(scan_dir).expect("open_readonly 250k scan");
    let ro_summary = ro.scan_summary();
    assert_eq!(ro_summary.clean_objects, CLEAN_CORPUS_TOTAL);
    assert_eq!(ro_summary.affected_objects, 0);
    assert_eq!(ro_summary.total_occurrences, 0);

    assert!(
        scan_elapsed < Duration::from_secs(90) && total_elapsed < Duration::from_secs(120),
        "250k clean scan took too long: scan={scan_elapsed:?}, total={total_elapsed:?}"
    );

    #[cfg(target_os = "linux")]
    {
        let vm_hwm_bytes = read_proc_vm_hwm_bytes();
        assert!(vm_hwm_bytes > 0);
        let vm_hwm_mib_x100 = (vm_hwm_bytes * 100) / (1024 * 1024);
        assert!(
            vm_hwm_bytes <= QUIET_CEILING_BYTES,
            "Linux VmHWM {vm_hwm_bytes} bytes ({}.{:02} MiB) exceeded 256 MiB Quiet RAM ceiling ({QUIET_CEILING_BYTES} bytes)",
            vm_hwm_mib_x100 / 100,
            vm_hwm_mib_x100 % 100,
        );
    }
}

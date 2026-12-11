#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use ads_extract::{
    DocxExtractor, ExtractContext, ExtractError, ExtractEvent, ExtractInput, ExtractRouteOutcome,
    ExtractSink, ExtractorRegistry, FormatExtractor, OdpExtractor, OdsExtractor, OdtExtractor,
    Ole2Extractor, OwnedRecordField, PptxExtractor, ProbeInfo, ProbeMatch, SharedStringTable,
    XlsxExtractor, ZipArchive,
};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_sink::{SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, ReadPlan};
use flate2::Compression;
use flate2::write::DeflateEncoder;

type CapturedTextChunk = (String, Vec<LocatorSegment>, Option<u64>, Option<String>);
type StructuralSnapshot = (StructuralUnit, u64, Option<u64>);

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<CapturedTextChunk>,
    records: Vec<Vec<OwnedRecordField>>,
    progress: Vec<(u64, Option<StructuralSnapshot>)>,
    child_streams: Vec<(String, Option<u64>, LocatorSegment)>,
}

impl ExtractSink for CapturingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                encoding,
            } => {
                self.chunks
                    .push((text.into_owned(), locator_segments, base_offset, encoding));
            }
            ExtractEvent::RecordBatch { fields } => {
                self.records.push(fields);
            }
            ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            } => {
                self.progress.push((scanned_bytes_delta, structural));
            }
            ExtractEvent::ChildStream {
                entry_path,
                known_len,
                locator_segment,
                ..
            } => {
                self.child_streams
                    .push((entry_path, known_len, locator_segment));
            }
        }
        Ok(())
    }
}

fn governor_with_container_budget(container_state_bytes: u64, limits: AntiBombLimits) -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 16 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 2 * 1024 * 1024,
            chunk_slab_arena: 4 * 1024 * 1024,
            container_state: container_state_bytes,
            findings_stream: 2 * 1024 * 1024,
        },
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 4,
    };
    Arc::new(MemoryGovernor::from_plan(plan).with_anti_bomb_limits(limits))
}

fn default_governor() -> Arc<MemoryGovernor> {
    governor_with_container_budget(4 * 1024 * 1024, AntiBombLimits::default())
}

struct ZipEntrySpec<'a> {
    name: &'a str,
    data: &'a [u8],
    method: u16,
}

fn build_zip(entries: &[ZipEntrySpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for spec in entries {
        let compressed = if spec.method == 8 {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(spec.data).unwrap();
            enc.finish().unwrap()
        } else {
            spec.data.to_vec()
        };
        let crc = crc32_ieee(spec.data);
        let lfh_offset = out.len() as u32;
        let name_bytes = spec.name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let comp_len = compressed.len() as u32;
        let uncomp_len = spec.data.len() as u32;

        // LFH
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
        out.extend_from_slice(&spec.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        // CD entry
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0x0800u16.to_le_bytes());
        cd.extend_from_slice(&spec.method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_synthetic_ole2(entry_names: &[&str]) -> Vec<u8> {
    // Layout with 512-byte sectors:
    // Header (sector -1, offset 0..512)
    // Sector 0 (offset 512..1024): FAT sector
    // Sector 1..N (offset 1024..): Directory sectors (4 x 128-byte entries per sector)
    let sector_size = 512usize;
    let entries_per_dir_sector = sector_size / 128;
    let dir_sectors = entry_names.len().div_ceil(entries_per_dir_sector).max(1);
    let total_sectors = 1 + dir_sectors;
    let mut buf = vec![0u8; (total_sectors + 1) * sector_size];

    // OLE2 magic D0 CF 11 E0 A1 B1 1A E1
    buf[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    // Minor version = 0x003E, Major version = 0x0003
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&0x0003u16.to_le_bytes());
    // Byte order = 0xFFFE
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    // Sector shift = 9 (512 bytes)
    buf[30..32].copy_from_slice(&9u16.to_le_bytes());
    // Mini sector shift = 6 (64 bytes)
    buf[32..34].copy_from_slice(&6u16.to_le_bytes());
    // Total FAT sectors = 1
    buf[44..48].copy_from_slice(&1u32.to_le_bytes());
    // First directory sector = 1
    buf[48..52].copy_from_slice(&1u32.to_le_bytes());
    // Mini stream cutoff = 4096
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    // First mini FAT sector = ENDOFCHAIN (0xFFFFFFFE)
    buf[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    // First DIFAT sector = ENDOFCHAIN (0xFFFFFFFE)
    buf[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    // DIFAT[0] = sector 0, rest FREESECT (0xFFFFFFFF)
    buf[76..80].copy_from_slice(&0u32.to_le_bytes());
    for i in 1..109 {
        let off = 76 + i * 4;
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }

    // FAT at sector 0 (offset 512..1024): fill FREESECT
    for i in 0..(sector_size / 4) {
        let off = sector_size + i * 4;
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    // Sector 0 = FATSECT (0xFFFFFFFD)
    buf[sector_size..sector_size + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
    // Directory chain: sectors 1..=dir_sectors
    for s in 1..=dir_sectors {
        let next = if s < dir_sectors {
            (s + 1) as u32
        } else {
            0xFFFF_FFFEu32 // ENDOFCHAIN
        };
        let off = sector_size + s * 4;
        buf[off..off + 4].copy_from_slice(&next.to_le_bytes());
    }

    // Directory entries starting at sector 1 (offset 1024)
    for (idx, name) in entry_names.iter().enumerate() {
        let entry_off = 2 * sector_size + idx * 128;
        let utf16: Vec<u16> = name.encode_utf16().collect();
        assert!(utf16.len() < 32);
        for (j, ch) in utf16.iter().enumerate() {
            buf[entry_off + j * 2..entry_off + j * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let name_bytes_len = ((utf16.len() + 1) * 2) as u16;
        buf[entry_off + 64..entry_off + 66].copy_from_slice(&name_bytes_len.to_le_bytes());
        // Object type: 5 = Root Entry (idx 0 if "Root Entry"), else 2 = Stream
        buf[entry_off + 66] = if *name == "Root Entry" { 5 } else { 2 };
    }

    buf
}

fn build_test_xlsx_bytes(extra_shared_strings: usize, include_second_sheet: bool) -> Vec<u8> {
    let mut sst = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
    );
    // 0: name, 1: email, 2: note, 3: Alice, 4: alice@example.com
    sst.push_str("<si><t>name</t></si>");
    sst.push_str("<si><t>email</t></si>");
    sst.push_str("<si><t>note</t></si>");
    sst.push_str("<si><t>Alice</t></si>");
    sst.push_str("<si><t>alice@example.com</t></si>");
    for i in 0..extra_shared_strings {
        let _ = write!(
            sst,
            "<si><t>padding_shared_string_entry_{i:06}_abcdefghij</t></si>"
        );
    }
    let bob_idx = 5 + extra_shared_strings;
    sst.push_str("<si><r><t>Bob</t></r><r><t> Smith</t></r></si>");
    sst.push_str("</sst>");

    let workbook = if include_second_sheet {
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Users" sheetId="1" r:id="rId1"/><sheet name="Audit" sheetId="2" r:id="rId2"/></sheets></workbook>"#
    } else {
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Users" sheetId="1" r:id="rId1"/></sheets></workbook>"#
    };

    let rels = if include_second_sheet {
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet2.xml"/></Relationships>"#
    } else {
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#
    };

    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>
        <row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2" t="s"><v>4</v></c><c r="C2" t="inlineStr"><is><t>inline@corp.org</t></is></c></row>
        <row r="3"><c r="A3" t="s"><v>{bob_idx}</v></c><c r="B3" t="str"><v>bob@example.com</v></c><c r="C3"><v>4242</v></c></row>
        </sheetData></worksheet>"#
    );

    let sheet2 = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
        <row r="1"><c r="A1" t="inlineStr"><is><t>admin_email</t></is></c></row>
        <row r="2"><c r="A2" t="inlineStr"><is><t>root@audit.local</t></is></c></row>
        </sheetData></worksheet>"#;

    let mut entries = vec![
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: workbook.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: rels.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/sharedStrings.xml",
            data: sst.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: sheet1.as_bytes(),
            method: 8,
        },
    ];
    if include_second_sheet {
        entries.push(ZipEntrySpec {
            name: "xl/worksheets/sheet2.xml",
            data: sheet2.as_bytes(),
            method: 8,
        });
    }
    build_zip(&entries)
}

#[test]
fn probe_specializes_ooxml_odf_over_zip_and_ole2_over_extension() {
    let registry = ExtractorRegistry::with_builtin_extractors();

    // XLSX even with .zip or no extension wins via ContainerSpecialized
    let xlsx = build_test_xlsx_bytes(0, false);
    let xlsx_probe = ProbeInfo::new(&xlsx[..xlsx.len().min(8192)])
        .with_tail(&xlsx[xlsx.len().saturating_sub(8192)..])
        .with_file_name("report.zip");
    let chain = registry.escalation_chain(&xlsx_probe);
    assert_eq!(chain[0].capabilities.id, "builtin.xlsx");
    assert_eq!(chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // DOCX
    let docx = build_zip(&[
        ZipEntrySpec {
            name: "word/document.xml",
            data: b"<w:document><w:body><w:p><w:r><w:t>hi</w:t></w:r></w:p></w:body></w:document>",
            method: 8,
        },
    ]);
    let docx_probe = ProbeInfo::new(&docx);
    let docx_chain = registry.escalation_chain(&docx_probe);
    assert_eq!(docx_chain[0].capabilities.id, "builtin.docx");
    assert_eq!(docx_chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // PPTX
    let pptx = build_zip(&[
        ZipEntrySpec {
            name: "ppt/presentation.xml",
            data: b"<p:presentation/>",
            method: 8,
        },
    ]);
    let pptx_chain = registry.escalation_chain(&ProbeInfo::new(&pptx));
    assert_eq!(pptx_chain[0].capabilities.id, "builtin.pptx");
    assert_eq!(pptx_chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // ODF via uncompressed mimetype entry
    let ods = build_zip(&[
        ZipEntrySpec {
            name: "mimetype",
            data: b"application/vnd.oasis.opendocument.spreadsheet",
            method: 0,
        },
        ZipEntrySpec {
            name: "content.xml",
            data: b"<office:document-content/>",
            method: 8,
        },
    ]);
    let ods_chain = registry.escalation_chain(&ProbeInfo::new(&ods));
    assert_eq!(ods_chain[0].capabilities.id, "builtin.ods");
    assert_eq!(ods_chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // ODF via content.xml + extension (when mimetype absent)
    let odt_no_mime = build_zip(&[ZipEntrySpec {
        name: "content.xml",
        data: b"<office:document-content/>",
        method: 8,
    }]);
    let odt_chain = registry.escalation_chain(&ProbeInfo::new(&odt_no_mime).with_file_name("note.odt"));
    assert_eq!(odt_chain[0].capabilities.id, "builtin.odt");
    assert_eq!(odt_chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // Generic ZIP with content.xml but .zip extension must NOT hijack ZipExtractor
    let generic_zip_chain =
        registry.escalation_chain(&ProbeInfo::new(&odt_no_mime).with_file_name("bundle.zip"));
    assert_eq!(generic_zip_chain[0].capabilities.id, "builtin.zip");

    // OLE2 EncryptedPackage with .docx/.xlsx extension must route to Ole2Extractor, never DOCX/XLSX
    let ole2 = build_synthetic_ole2(&["Root Entry", "EncryptionInfo", "EncryptedPackage"]);
    let ole2_chain = registry.escalation_chain(&ProbeInfo::new(&ole2).with_file_name("locked.docx"));
    assert_eq!(ole2_chain[0].capabilities.id, "builtin.ole2");
    assert!(ole2_chain[0].probe_match >= ProbeMatch::Magic);

    // Sanity check direct probe on all extractors
    assert_eq!(XlsxExtractor::new().probe(&xlsx_probe), ProbeMatch::ContainerSpecialized);
    assert_eq!(DocxExtractor::new().probe(&docx_probe), ProbeMatch::ContainerSpecialized);
    assert_eq!(PptxExtractor::new().probe(&ProbeInfo::new(&pptx)), ProbeMatch::ContainerSpecialized);
    assert_eq!(OdsExtractor::new().probe(&ProbeInfo::new(&ods)), ProbeMatch::ContainerSpecialized);
    assert_eq!(
        OdtExtractor::new().probe(&ProbeInfo::new(&odt_no_mime).with_file_name("a.odt")),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        OdpExtractor::new().probe(&ProbeInfo::new(&odt_no_mime).with_file_name("a.odp")),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(Ole2Extractor::new().probe(&ProbeInfo::new(&ole2)), ProbeMatch::Magic);
}

#[test]
fn xlsx_shared_strings_spill_to_disk_under_small_child_budget_and_fast_scan() {
    // 1. Large xl/sharedStrings.xml (> 150 KiB) under small 16 KiB ContainerState budget -> SpillToDisk
    let xlsx = build_test_xlsx_bytes(4000, true);
    let small_gov = governor_with_container_budget(16 * 1024, AntiBombLimits::default());
    let small_ctx = ExtractContext::new(Arc::clone(&small_gov));

    // Verify SharedStringTable explicitly enters SpillToDisk mode under 16 KiB budget
    let zip = ZipArchive::open(Arc::new(xlsx.clone())).unwrap();
    let sst_entry = zip.find_entry("xl/sharedStrings.xml").unwrap();
    let mut sst_reader = zip.open_entry_reader(sst_entry).unwrap();
    let sst = SharedStringTable::from_xml_reader(&mut sst_reader, &small_ctx).unwrap();
    assert!(sst.is_spilled(), "sharedStrings > 16 KiB must spill to disk");
    assert_eq!(sst.get(0).unwrap().as_deref(), Some("name"));
    assert_eq!(sst.get(4).unwrap().as_deref(), Some("alice@example.com"));
    assert_eq!(sst.get(4005).unwrap().as_deref(), Some("Bob Smith"));

    // Verify full extraction through ExtractorRegistry succeeds under 16 KiB ChildBudget
    let registry = ExtractorRegistry::with_builtin_extractors();
    let probe = ProbeInfo::new(&xlsx[..xlsx.len().min(8192)])
        .with_tail(&xlsx[xlsx.len().saturating_sub(8192)..])
        .with_file_name("big.xlsx");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&xlsx);
    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &small_ctx, &mut sink)
        .unwrap();

    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ref format,
            estimated: false,
            ..
        } if extractor_id == "builtin.xlsx" && format == "xlsx"
    ));

    // Check exact RecordBatch fields and locators:
    // [ArchiveEntry("xl/worksheets/sheet1.xml"), SpreadsheetCell { sheet: "Users", row, col }]
    let all_fields: Vec<&OwnedRecordField> = sink.records.iter().flatten().collect();
    let alice_email = all_fields
        .iter()
        .find(|f| f.value == "alice@example.com")
        .expect("alice@example.com extracted");
    assert_eq!(alice_email.name, "email");
    assert_eq!(
        alice_email.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Users"),
                row: 2,
                col: 2,
            },
        ]
    );

    let bob_name = all_fields
        .iter()
        .find(|f| f.value == "Bob Smith")
        .expect("rich text shared string Bob Smith extracted");
    assert_eq!(bob_name.name, "name");
    assert_eq!(
        bob_name.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Users"),
                row: 3,
                col: 1,
            },
        ]
    );

    let audit_email = all_fields
        .iter()
        .find(|f| f.value == "root@audit.local")
        .expect("sheet2 Audit email extracted");
    assert_eq!(audit_email.name, "admin_email");
    assert_eq!(
        audit_email.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet2.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Audit"),
                row: 2,
                col: 1,
            },
        ]
    );

    // Progress must report StructuralUnit::Sheets
    assert!(sink.progress.iter().any(|(_, st)| {
        matches!(st, Some((StructuralUnit::Sheets, 2, Some(2))))
    }));

    // 2. FastScan with many rows & sheets -> estimated == true when truncated, false when small
    let mut big_sheet_xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>user</t></is></c><c r="B1" t="inlineStr"><is><t>email</t></is></c></row>"#,
    );
    for r in 2..=600u32 {
        let _ = write!(
            big_sheet_xml,
            r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>user_{r}</t></is></c><c r="B{r}" t="inlineStr"><is><t>u{r}@corp.example</t></is></c></row>"#
        );
    }
    big_sheet_xml.push_str("</sheetData></worksheet>");

    let large_xlsx = build_zip(&[
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Big" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: big_sheet_xml.as_bytes(),
            method: 8,
        },
    ]);

    let fast_ctx = ExtractContext::new(default_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 7,
        num_windows: 1,
        window_size: 4096,
    });
    let mut fast_sink = CapturingSink::default();
    let mut fast_input = ExtractInput::from_slice(&large_xlsx);
    let fast_probe = ProbeInfo::new(&large_xlsx).with_file_name("large.xlsx");
    let fast_outcome = registry
        .extract_with_escalation(&fast_probe, &mut fast_input, &fast_ctx, &mut fast_sink)
        .unwrap();
    assert!(matches!(
        fast_outcome,
        ExtractRouteOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    assert!(
        !fast_sink.records.is_empty() && fast_sink.records.len() < 599,
        "FastScan should emit some rows and truncate"
    );
}

#[test]
fn docx_canonical_stream_tables_headers_textbox_comments_footnotes_and_nested_xlsx() {
    let nested_xlsx = build_test_xlsx_bytes(0, false);

    let document_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Lead </w:t></w:r>
      <w:r><w:drawing><w:txbxContent>
        <w:p><w:r><w:t>TextboxLine1</w:t></w:r></w:p>
        <w:p><w:r><w:t>TextboxLine2</w:t></w:r></w:p>
      </w:txbxContent></w:drawing></w:r>
      <w:r><w:tab/><w:t>tail</w:t></w:r>
    </w:p>
    <w:tbl>
      <w:tr>
        <w:tc><w:p><w:r><w:t>CellA1</w:t></w:r></w:p></w:tc>
        <w:tc><w:p><w:r><w:t>CellB1</w:t><w:br/><w:t>table@example.com</w:t></w:r></w:p></w:tc>
      </w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;

    let header1_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>HeaderSecret 4111222233334444</w:t></w:r></w:p>
</w:hdr>"#;

    let comments_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="1"><w:p><w:r><w:t>CommentPII comment@example.org</w:t></w:r></w:p></w:comment>
</w:comments>"#;

    let footnotes_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:footnotes xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:footnote w:id="1"><w:p><w:r><w:t>FootnoteText</w:t></w:r></w:p></w:footnote>
</w:footnotes>"#;

    let docx = build_zip(&[
        ZipEntrySpec {
            name: "word/document.xml",
            data: document_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/header1.xml",
            data: header1_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/comments.xml",
            data: comments_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/footnotes.xml",
            data: footnotes_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/embeddings/nested.xlsx",
            data: &nested_xlsx,
            method: 8,
        },
    ]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&docx);
    let probe = ProbeInfo::new(&docx[..docx.len().min(8192)])
        .with_tail(&docx[docx.len().saturating_sub(8192)..])
        .with_file_name("contract.docx");

    let outcome = registry
        .extract_recursive(&probe, &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ref format,
            ..
        } if extractor_id == "builtin.docx" && format == "docx"
    ));

    // Reassemble logical UTF-8 stream per ArchiveEntry and verify exact FileByteRange offsets
    let mut by_part: BTreeMap<String, String> = BTreeMap::new();
    for (text, locators, base_offset, _) in &sink.chunks {
        assert_eq!(locators.len(), 2);
        let LocatorSegment::ArchiveEntry { path } = &locators[0] else {
            panic!("expected ArchiveEntry first segment");
        };
        let LocatorSegment::FileByteRange { start, end } = locators[1] else {
            panic!("expected FileByteRange second segment");
        };
        let part_buf = by_part.entry(path.clone()).or_default();
        assert_eq!(start, part_buf.len() as u64);
        assert_eq!(*base_offset, Some(start));
        assert_eq!(end - start, text.len() as u64);
        part_buf.push_str(text);
    }

    let doc_stream = by_part.get("word/document.xml").expect("word/document.xml");
    // Nested textbox paragraphs emitted cleanly without mixing outer "Lead \ttail"
    assert_eq!(
        doc_stream,
        "TextboxLine1\nTextboxLine2\nLead \ttail\nCellA1\nCellB1\ntable@example.com"
    );
    assert_eq!(
        by_part.get("word/header1.xml").map(String::as_str),
        Some("HeaderSecret 4111222233334444")
    );
    assert_eq!(
        by_part.get("word/comments.xml").map(String::as_str),
        Some("CommentPII comment@example.org")
    );
    assert_eq!(
        by_part.get("word/footnotes.xml").map(String::as_str),
        Some("FootnoteText")
    );

    // Verify nested word/embeddings/nested.xlsx yielded full recursive locator chain:
    // [ArchiveEntry("word/embeddings/nested.xlsx"), ArchiveEntry("xl/worksheets/sheet1.xml"), SpreadsheetCell { .. }]
    let all_fields: Vec<&OwnedRecordField> = sink.records.iter().flatten().collect();
    let nested_alice = all_fields
        .iter()
        .find(|f| f.value == "alice@example.com")
        .expect("nested xlsx email extracted");
    assert_eq!(
        nested_alice.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/embeddings/nested.xlsx"),
            },
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Users"),
                row: 2,
                col: 2,
            },
        ]
    );
}

#[test]
fn pptx_odt_odp_canonical_utf8_streams_and_exact_byte_ranges() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    // 1. PPTX
    let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody>
    <a:p><a:r><a:t>Title кириллица</a:t></a:r></a:p>
    <a:p><a:r><a:t>slide@example.com</a:t><a:br/><a:t>line2</a:t></a:r></a:p>
  </p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#.as_bytes();
    let notes1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody>
    <a:p><a:r><a:t>SpeakerNote</a:t></a:r></a:p>
  </p:txBody></p:sp></p:spTree></p:cSld>
</p:notes>"#;
    let pptx = build_zip(&[
        ZipEntrySpec {
            name: "ppt/presentation.xml",
            data: b"<p:presentation/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "ppt/slides/slide1.xml",
            data: slide1,
            method: 8,
        },
        ZipEntrySpec {
            name: "ppt/notesSlides/notesSlide1.xml",
            data: notes1,
            method: 8,
        },
    ]);

    let mut ppt_sink = CapturingSink::default();
    let mut ppt_input = ExtractInput::from_slice(&pptx);
    let ppt_out = registry
        .extract_with_escalation(&ProbeInfo::new(&pptx), &mut ppt_input, &ctx, &mut ppt_sink)
        .unwrap();
    assert!(matches!(
        ppt_out,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.pptx"
    ));

    let slide_chunk = ppt_sink
        .chunks
        .iter()
        .find(|(_, loc, _, _)| {
            loc[0]
                == LocatorSegment::ArchiveEntry {
                    path: String::from("ppt/slides/slide1.xml"),
                }
        })
        .expect("slide1 chunk");
    assert_eq!(slide_chunk.0, "Title кириллица\nslide@example.com\nline2");
    assert_eq!(
        slide_chunk.1[1],
        LocatorSegment::FileByteRange {
            start: 0,
            end: slide_chunk.0.len() as u64,
        }
    );

    // 2. ODT
    let odt_content = r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text>
    <text:h>Заголовок</text:h>
    <text:p>A<text:tab/>B<text:s text:c="3"/>C<text:line-break/>odt@example.com</text:p>
    <text:p>SpaceBomb:<text:s text:c="99999999"/>end</text:p>
  </office:text></office:body>
</office:document-content>"#.as_bytes();
    let odt_styles = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:master-styles><style:master-page><style:header><text:p>HeaderOdt</text:p></style:header></style:master-page></office:master-styles>
</office:document-styles>"#;
    let odt = build_zip(&[
        ZipEntrySpec {
            name: "mimetype",
            data: b"application/vnd.oasis.opendocument.text",
            method: 0,
        },
        ZipEntrySpec {
            name: "content.xml",
            data: odt_content,
            method: 8,
        },
        ZipEntrySpec {
            name: "styles.xml",
            data: odt_styles,
            method: 8,
        },
    ]);

    let mut odt_sink = CapturingSink::default();
    let mut odt_input = ExtractInput::from_slice(&odt);
    let odt_out = registry
        .extract_with_escalation(&ProbeInfo::new(&odt), &mut odt_input, &ctx, &mut odt_sink)
        .unwrap();
    assert!(matches!(
        odt_out,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.odt"
    ));

    let odt_content_chunk = odt_sink
        .chunks
        .iter()
        .find(|(_, loc, _, _)| {
            loc[0]
                == LocatorSegment::ArchiveEntry {
                    path: String::from("content.xml"),
                }
        })
        .expect("odt content.xml chunk");
    assert!(odt_content_chunk.0.starts_with("Заголовок\nA\tB   C\nodt@example.com\nSpaceBomb:"));
    assert!(odt_content_chunk.0.ends_with("end"));
    assert!(odt_content_chunk.0.len() < 4096, "text:s repeat count must be clamped");
    assert_eq!(
        odt_content_chunk.1[1],
        LocatorSegment::FileByteRange {
            start: 0,
            end: odt_content_chunk.0.len() as u64,
        }
    );
    assert!(odt_sink.chunks.iter().any(|(text, loc, _, _)| {
        text == "HeaderOdt"
            && loc[0]
                == LocatorSegment::ArchiveEntry {
                    path: String::from("styles.xml"),
                }
    }));

    // 3. ODP
    let odp_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:presentation>
    <text:p>SlideOne</text:p>
    <text:p>odp@example.com</text:p>
  </office:presentation></office:body>
</office:document-content>"#;
    let odp = build_zip(&[
        ZipEntrySpec {
            name: "mimetype",
            data: b"application/vnd.oasis.opendocument.presentation",
            method: 0,
        },
        ZipEntrySpec {
            name: "content.xml",
            data: odp_content,
            method: 8,
        },
    ]);

    let mut odp_sink = CapturingSink::default();
    let mut odp_input = ExtractInput::from_slice(&odp);
    let odp_out = registry
        .extract_with_escalation(&ProbeInfo::new(&odp), &mut odp_input, &ctx, &mut odp_sink)
        .unwrap();
    assert!(matches!(
        odp_out,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.odp"
    ));
    assert_eq!(odp_sink.chunks[0].0, "SlideOne\nodp@example.com");
    assert_eq!(
        odp_sink.chunks[0].1,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("content.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: odp_sink.chunks[0].0.len() as u64,
            },
        ]
    );
}

#[test]
fn ole2_encrypted_package_returns_skipped_encrypted_never_completed() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    let ole2 = build_synthetic_ole2(&["Root Entry", "\u{6}DataSpaces", "EncryptionInfo", "EncryptedPackage"]);
    for ext in ["docx", "xlsx", "pptx", "bin"] {
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(&ole2);
        let probe = ProbeInfo::new(&ole2).with_extension(ext);
        let outcome = registry
            .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
            .expect("EncryptedPackage must not error");
        assert_eq!(
            outcome,
            ExtractRouteOutcome::Skipped(SkipReason::Encrypted),
            "ext={ext} must return Skipped(Encrypted)"
        );
    }

    // Unencrypted legacy OLE2 (e.g. WordDocument without EncryptedPackage) escalates -> EscalationUnavailable
    let legacy_doc = build_synthetic_ole2(&["Root Entry", "WordDocument", "1Table"]);
    let mut legacy_sink = CapturingSink::default();
    let mut legacy_input = ExtractInput::from_slice(&legacy_doc);
    let legacy_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&legacy_doc).with_file_name("old.doc"),
            &mut legacy_input,
            &ctx,
            &mut legacy_sink,
        )
        .unwrap();
    assert!(matches!(
        legacy_out,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable { .. })
    ));
}

#[test]
fn ods_repeated_cell_bomb_runs_in_o1_and_preserves_exact_coordinates() {
    let ods_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:table table:name="Clients">
      <table:table-row>
        <table:table-cell><text:p>id</text:p></table:table-cell>
        <table:table-cell table:number-columns-repeated="1048576"/>
        <table:table-cell><text:p>email</text:p></table:table-cell>
      </table:table-row>
      <table:table-row table:number-rows-repeated="1048576">
        <table:table-cell table:number-columns-repeated="1048576"/>
      </table:table-row>
      <table:table-row>
        <table:table-cell><text:p>99</text:p></table:table-cell>
        <table:table-cell table:number-columns-repeated="1048576"/>
        <table:table-cell><text:p>vip@example.com</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;

    let ods = build_zip(&[
        ZipEntrySpec {
            name: "mimetype",
            data: b"application/vnd.oasis.opendocument.spreadsheet",
            method: 0,
        },
        ZipEntrySpec {
            name: "content.xml",
            data: ods_content,
            method: 8,
        },
    ]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&ods);

    let start = Instant::now();
    let outcome = registry
        .extract_with_escalation(&ProbeInfo::new(&ods), &mut input, &ctx, &mut sink)
        .unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_secs_f64() < 1.0,
        "ODS repeated-cell bomb took too long: {elapsed:?}"
    );
    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            estimated: false,
            ..
        } if extractor_id == "builtin.ods"
    ));

    let all_fields: Vec<&OwnedRecordField> = sink.records.iter().flatten().collect();
    let vip = all_fields
        .iter()
        .find(|f| f.value == "vip@example.com")
        .expect("vip@example.com found after 1M repeated empty rows and cols");
    assert_eq!(vip.name, "email");
    assert_eq!(
        vip.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("content.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Clients"),
                row: 1_048_578,
                col: 1_048_578,
            },
        ]
    );
}

#[test]
fn ooxml_and_odf_respect_cancellation() {
    let xlsx = build_test_xlsx_bytes(10, true);
    let cancel = AtomicBool::new(true);
    let ctx = ExtractContext::new(default_governor()).with_cancel_flag(&cancel);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&xlsx);
    let res = registry.extract_with_escalation(
        &ProbeInfo::new(&xlsx).with_file_name("cancel.xlsx"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert_eq!(res, Err(ExtractError::Cancelled));
}

#[test]
fn xlsx_fast_scan_small_returns_estimated_false_and_multisheet_samples_deterministically() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let small_xlsx = build_test_xlsx_bytes(0, true);
    let large_budget_ctx = ExtractContext::new(default_governor()).with_read_plan(
        ReadPlan::FastScan {
            seed: 1,
            num_windows: 4,
            window_size: 64 * 1024,
        },
    );
    let mut small_sink = CapturingSink::default();
    let mut small_input = ExtractInput::from_slice(&small_xlsx);
    let small_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&small_xlsx).with_file_name("small.xlsx"),
            &mut small_input,
            &large_budget_ctx,
            &mut small_sink,
        )
        .unwrap();
    assert!(matches!(
        small_out,
        ExtractRouteOutcome::Completed {
            estimated: false,
            ..
        }
    ));

    // Multi-sheet workbook with 6 sheets under num_windows=2 -> deterministic sheet sampling
    let mut entries = vec![
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>
            <sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/>
            <sheet name="S3" sheetId="3" r:id="rId3"/><sheet name="S4" sheetId="4" r:id="rId4"/>
            <sheet name="S5" sheetId="5" r:id="rId5"/><sheet name="S6" sheetId="6" r:id="rId6"/>
            </sheets></workbook>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
            <Relationship Id="rId1" Type="w" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="w" Target="worksheets/sheet2.xml"/>
            <Relationship Id="rId3" Type="w" Target="worksheets/sheet3.xml"/><Relationship Id="rId4" Type="w" Target="worksheets/sheet4.xml"/>
            <Relationship Id="rId5" Type="w" Target="worksheets/sheet5.xml"/><Relationship Id="rId6" Type="w" Target="worksheets/sheet6.xml"/>
            </Relationships>"#,
            method: 8,
        },
    ];
    let sheet_xmls: Vec<String> = (1..=6)
        .map(|i| {
            format!(
                r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>col</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>s{i}@example.com</t></is></c></row></sheetData></worksheet>"#
            )
        })
        .collect();
    let sheet_paths = [
        "xl/worksheets/sheet1.xml",
        "xl/worksheets/sheet2.xml",
        "xl/worksheets/sheet3.xml",
        "xl/worksheets/sheet4.xml",
        "xl/worksheets/sheet5.xml",
        "xl/worksheets/sheet6.xml",
    ];
    for (i, path) in sheet_paths.iter().enumerate() {
        entries.push(ZipEntrySpec {
            name: path,
            data: sheet_xmls[i].as_bytes(),
            method: 8,
        });
    }
    let multi_xlsx = build_zip(&entries);
    let sample_ctx = ExtractContext::new(default_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 99,
        num_windows: 2,
        window_size: 4096,
    });
    let mut s1 = CapturingSink::default();
    let mut i1 = ExtractInput::from_slice(&multi_xlsx);
    let out1 = registry
        .extract_with_escalation(
            &ProbeInfo::new(&multi_xlsx).with_file_name("multi.xlsx"),
            &mut i1,
            &sample_ctx,
            &mut s1,
        )
        .unwrap();
    assert!(matches!(
        out1,
        ExtractRouteOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    assert_eq!(s1.records.len(), 2);

    // Same seed produces identical sampled sheets (sorted canonically for multi-thread runs)
    let mut s2 = CapturingSink::default();
    let mut i2 = ExtractInput::from_slice(&multi_xlsx);
    let _ = registry
        .extract_with_escalation(
            &ProbeInfo::new(&multi_xlsx).with_file_name("multi.xlsx"),
            &mut i2,
            &sample_ctx,
            &mut s2,
        )
        .unwrap();
    let sort_fields = |records: Vec<Vec<OwnedRecordField>>| -> Vec<OwnedRecordField> {
        let mut flat: Vec<OwnedRecordField> = records.into_iter().flatten().collect();
        flat.sort_by(|a, b| a.locator_segments.cmp(&b.locator_segments));
        flat
    };
    assert_eq!(sort_fields(s1.records), sort_fields(s2.records));
}

#[test]
fn ods_non_empty_repeat_bomb_is_bounded_and_preserves_subsequent_column() {
    let ods_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:table table:name="Repeated">
      <table:table-row>
        <table:table-cell><text:p>k</text:p></table:table-cell>
        <table:table-cell table:number-columns-repeated="999999"/>
        <table:table-cell><text:p>target</text:p></table:table-cell>
      </table:table-row>
      <table:table-row>
        <table:table-cell table:number-columns-repeated="1000000"><text:p>spam</text:p></table:table-cell>
        <table:table-cell><text:p>after@example.com</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let ods = build_zip(&[
        ZipEntrySpec {
            name: "mimetype",
            data: b"application/vnd.oasis.opendocument.spreadsheet",
            method: 0,
        },
        ZipEntrySpec {
            name: "content.xml",
            data: ods_content,
            method: 8,
        },
    ]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&ods);
    let out = registry
        .extract_with_escalation(&ProbeInfo::new(&ods), &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(out.is_completed());
    let all_fields: Vec<&OwnedRecordField> = sink.records.iter().flatten().collect();
    assert!(all_fields.len() <= 100, "non-empty repeats must be capped");
    let after = all_fields
        .iter()
        .find(|f| f.value == "after@example.com")
        .expect("cell after repeated non-empty cell found");
    assert_eq!(after.name, "target");
    assert_eq!(
        after.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("content.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Repeated"),
                row: 2,
                col: 1_000_001,
            },
        ]
    );
}

#[test]
fn ooxml_quota_bomb_aborts_with_quota_error() {
    let mut giant_xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>"#,
    );
    giant_xml.push_str(&"A".repeat(256 * 1024));
    giant_xml.push_str("</w:t></w:r></w:p></w:body></w:document>");

    let docx = build_zip(&[ZipEntrySpec {
        name: "word/document.xml",
        data: giant_xml.as_bytes(),
        method: 8,
    }]);

    let tight_limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 32 * 1024,
        min_ratio_check_bytes: 16 * 1024,
        max_expansion_ratio: 100,
    };
    let gov = governor_with_container_budget(4 * 1024 * 1024, tight_limits);
    let ctx = ExtractContext::new(gov);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&docx);
    let res = registry.extract_with_escalation(
        &ProbeInfo::new(&docx).with_file_name("bomb.docx"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(matches!(res, Err(ExtractError::Quota(_))));
}

struct CancelMidStreamReader<'a> {
    data: &'a [u8],
    pos: usize,
    cancel: &'a AtomicBool,
    trigger_at: usize,
}

impl std::io::Read for CancelMidStreamReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(32).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        if self.pos >= self.trigger_at {
            self.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(n)
    }
}

#[test]
fn review_regressions_f1_f2_f3_f4_f5_f6_f7_f8_f9() {
    let registry = ExtractorRegistry::with_builtin_extractors();

    // F1: quota bomb inside xl/sharedStrings.xml returns ExtractError::Quota (not Io)
    let sst_bomb_xlsx = build_test_xlsx_bytes(4000, false);
    let tight_limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 32 * 1024,
        min_ratio_check_bytes: 16 * 1024,
        max_expansion_ratio: 100,
    };
    let f1_gov = governor_with_container_budget(4 * 1024 * 1024, tight_limits);
    let f1_ctx = ExtractContext::new(f1_gov);
    let mut f1_sink = CapturingSink::default();
    let mut f1_input = ExtractInput::from_slice(&sst_bomb_xlsx);
    let f1_res = registry.extract_with_escalation(
        &ProbeInfo::new(&sst_bomb_xlsx).with_file_name("sst_bomb.xlsx"),
        &mut f1_input,
        &f1_ctx,
        &mut f1_sink,
    );
    assert!(matches!(f1_res, Err(ExtractError::Quota(_))), "got {f1_res:?}");

    // F2: DOCX <w:pPr><w:tabs><w:tab .../></w:tabs></w:pPr> must NOT emit spurious '\t'
    let docx_tabs_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:pPr><w:tabs><w:tab w:val="right" w:pos="9360"/></w:tabs></w:pPr>
    </w:p>
    <w:p>
      <w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr>
      <w:r><w:t>Col1</w:t><w:tab/><w:t>Col2</w:t></w:r>
    </w:p>
  </w:body>
</w:document>"#;
    let nested_xlsx = build_test_xlsx_bytes(0, false);
    let docx_tabs = build_zip(&[
        ZipEntrySpec {
            name: "word/document.xml",
            data: docx_tabs_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/embeddings/nested.xlsx",
            data: &nested_xlsx,
            method: 8,
        },
    ]);
    let ctx = ExtractContext::new(default_governor());
    let mut f2_sink = CapturingSink::default();
    let mut f2_input = ExtractInput::from_slice(&docx_tabs);
    let f2_out = registry
        .extract_with_escalation(&ProbeInfo::new(&docx_tabs), &mut f2_input, &ctx, &mut f2_sink)
        .unwrap();
    assert!(f2_out.is_completed());
    assert_eq!(f2_sink.chunks.len(), 1);
    assert_eq!(f2_sink.chunks[0].0, "Col1\tCol2");
    assert_eq!(
        f2_sink.chunks[0].1,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 9 },
        ]
    );
    // F9 part 2: DOCX structural progress completes at total / total (including embeddings)
    assert!(f2_sink.progress.iter().any(|(_, st)| {
        matches!(st, Some((StructuralUnit::Entries, 2, Some(2))))
    }));

    // F3: cpu_threads == 0 (EmbeddedUdf) extracts multi-sheet XLSX sequentially without error
    let udf_plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 16 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 2 * 1024 * 1024,
            chunk_slab_arena: 4 * 1024 * 1024,
            container_state: 4 * 1024 * 1024,
            findings_stream: 2 * 1024 * 1024,
        },
        io_threads: 0,
        cpu_threads: 0,
        container_admission_slots: 4,
    };
    let udf_gov = Arc::new(MemoryGovernor::from_plan(udf_plan));
    let udf_ctx = ExtractContext::new(udf_gov);
    let multi_xlsx = build_test_xlsx_bytes(0, true);
    let mut f3_sink = CapturingSink::default();
    let mut f3_input = ExtractInput::from_slice(&multi_xlsx);
    let f3_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&multi_xlsx).with_file_name("udf.xlsx"),
            &mut f3_input,
            &udf_ctx,
            &mut f3_sink,
        )
        .unwrap();
    assert!(f3_out.is_completed());
    assert_eq!(f3_sink.records.len(), 3);

    // F4: Giant (>1 MiB) outer paragraph containing nested paragraph preserves '\n' separator
    let mut giant_nested_doc = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>"#,
    );
    giant_nested_doc.push_str(&"X".repeat(1_100_000));
    giant_nested_doc.push_str(
        r"</w:t></w:r><w:r><w:drawing><w:txbxContent><w:p><w:r><w:t>Inner</w:t></w:r></w:p></w:txbxContent></w:drawing></w:r><w:r><w:t>tail</w:t></w:r></w:p></w:body></w:document>",
    );
    let giant_nested_docx = build_zip(&[ZipEntrySpec {
        name: "word/document.xml",
        data: giant_nested_doc.as_bytes(),
        method: 8,
    }]);
    let mut f4_sink = CapturingSink::default();
    let mut f4_input = ExtractInput::from_slice(&giant_nested_docx);
    let _ = registry
        .extract_with_escalation(&ProbeInfo::new(&giant_nested_docx), &mut f4_input, &ctx, &mut f4_sink)
        .unwrap();
    let reassembled: String = f4_sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(reassembled.ends_with("XXX\nInner\ntail"));

    // F5: ODS non-empty col repeat at depth == 1 respects local_session & max_expanded_bytes
    let big_cell = "Z".repeat(4096);
    let ods_repeat_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:spreadsheet><table:table table:name="S"><table:table-row><table:table-cell><text:p>h</text:p></table:table-cell></table:table-row><table:table-row><table:table-cell table:number-columns-repeated="64"><text:p>{big_cell}</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet></office:body></office:document-content>"#
    );
    let ods_repeat = build_zip(&[
        ZipEntrySpec {
            name: "mimetype",
            data: b"application/vnd.oasis.opendocument.spreadsheet",
            method: 0,
        },
        ZipEntrySpec {
            name: "content.xml",
            data: ods_repeat_xml.as_bytes(),
            method: 8,
        },
    ]);
    let outer_zip = build_zip(&[ZipEntrySpec {
        name: "inner.ods",
        data: &ods_repeat,
        method: 0,
    }]);
    let ods_limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 48 * 1024,
        min_ratio_check_bytes: 16 * 1024,
        max_expansion_ratio: 100,
    };
    let f5_gov = governor_with_container_budget(4 * 1024 * 1024, ods_limits);
    let f5_ctx = ExtractContext::new(f5_gov);
    let mut f5_sink = CapturingSink::default();
    let mut f5_input = ExtractInput::from_slice(&outer_zip);
    let f5_res = registry.extract_recursive(&ProbeInfo::new(&outer_zip), &mut f5_input, &f5_ctx, &mut f5_sink);
    assert!(matches!(f5_res, Err(ExtractError::Quota(_))), "got {f5_res:?}");

    // F6: Ole2Extractor checks depth against max_depth
    let ole2 = build_synthetic_ole2(&["Root Entry", "EncryptedPackage"]);
    let f6_ctx = ExtractContext::new(default_governor()).with_depth(9);
    let mut f6_sink = CapturingSink::default();
    let mut f6_input = ExtractInput::from_slice(&ole2);
    let f6_res = registry.extract_with_escalation(&ProbeInfo::new(&ole2), &mut f6_input, &f6_ctx, &mut f6_sink);
    assert!(matches!(f6_res, Err(ExtractError::Quota(_))));

    // F7 part 1: ODF mimetype with LFH comp_size == 0 (data descriptor bit 3) still probes as ContainerSpecialized
    let mut odf_dd = Vec::new();
    odf_dd.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    odf_dd.extend_from_slice(&20u16.to_le_bytes());
    odf_dd.extend_from_slice(&0x0008u16.to_le_bytes()); // data descriptor flag, comp_size = 0
    odf_dd.extend_from_slice(&0u16.to_le_bytes()); // STORE
    odf_dd.extend_from_slice(&[0u8; 16]); // time/date/crc/comp_size=0/uncomp_size=0
    odf_dd.extend_from_slice(&8u16.to_le_bytes()); // name_len = 8 ("mimetype")
    odf_dd.extend_from_slice(&0u16.to_le_bytes()); // extra_len = 0
    odf_dd.extend_from_slice(b"mimetype");
    odf_dd.extend_from_slice(b"application/vnd.oasis.opendocument.text");
    assert_eq!(
        OdtExtractor::new().probe(&ProbeInfo::new(&odf_dd)),
        ProbeMatch::ContainerSpecialized
    );

    // F7 part 2: .xlsx with STORE-embedded .docx in first 8 KiB must route to builtin.xlsx
    let inner_docx = build_zip(&[ZipEntrySpec {
        name: "word/document.xml",
        data: b"<w:document/>",
        method: 8,
    }]);
    let xlsx_with_store_docx = build_zip(&[
        ZipEntrySpec {
            name: "xl/embeddings/embedded.docx",
            data: &inner_docx,
            method: 0,
        },
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: b"<workbook/>",
            method: 8,
        },
    ]);
    let f7_chain = registry.escalation_chain(
        &ProbeInfo::new(&xlsx_with_store_docx[..xlsx_with_store_docx.len().min(8192)])
            .with_file_name("report.xlsx"),
    );
    assert_eq!(f7_chain[0].capabilities.id, "builtin.xlsx");

    // F8: SharedStringTable::from_xml_reader cancels mid-stream on non-<si> XML events
    let mut non_si_xml = String::from("<sst><si><t>first</t></si><extLst>");
    let trigger_at = non_si_xml.len();
    for _ in 0..600 {
        non_si_xml.push_str("<ext uri=\"{0}\"/>");
    }
    non_si_xml.push_str("</extLst></sst>");
    let cancel = AtomicBool::new(false);
    let f8_ctx = ExtractContext::new(default_governor()).with_cancel_flag(&cancel);
    let mut mid_reader = CancelMidStreamReader {
        data: non_si_xml.as_bytes(),
        pos: 0,
        cancel: &cancel,
        trigger_at,
    };
    let f8_res = SharedStringTable::from_xml_reader(&mut mid_reader, &f8_ctx);
    assert_eq!(f8_res.unwrap_err(), ExtractError::Cancelled);

    // F9 part 1: XLSX empty <row/> advances cur_row for subsequent rows without r attribute
    let xlsx_empty_row = build_zip(&[
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: br#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: br#"<Relationships><Relationship Id="rId1" Type="w" Target="worksheets/sheet1.xml"/></Relationships>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: br#"<worksheet><sheetData><row><c t="inlineStr"><is><t>email</t></is></c></row><row/><row><c t="inlineStr"><is><t>row3@example.com</t></is></c></row></sheetData></worksheet>"#,
            method: 8,
        },
    ]);
    let mut f9_sink = CapturingSink::default();
    let mut f9_input = ExtractInput::from_slice(&xlsx_empty_row);
    let _ = registry
        .extract_with_escalation(
            &ProbeInfo::new(&xlsx_empty_row).with_file_name("empty_row.xlsx"),
            &mut f9_input,
            &ctx,
            &mut f9_sink,
        )
        .unwrap();
    assert_eq!(
        f9_sink.records[0][0].locator_segments[1],
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("S"),
            row: 3,
            col: 1,
        }
    );
}

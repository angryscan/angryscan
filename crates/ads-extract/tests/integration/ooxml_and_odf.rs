#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use ads_extract::{
    AttemptEmitter, CpuThreadLimiter, DEFAULT_SEQUENTIAL_REPLAY_CAP, DocxExtractor, ExtractContext,
    ExtractError, ExtractEvent, ExtractInput, ExtractOutcome, ExtractRouteOutcome, ExtractSink,
    ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, OdpExtractor,
    OdsExtractor, OdtExtractor, Ole2Extractor, OwnedRecordField, PptxExtractor, ProbeInfo,
    ProbeMatch, SharedStringTable, XlsxExtractor, ZipArchive, extract_recursive,
};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_sink::{SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, ObjectFlags, ReadPlan};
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
    object_flags: ObjectFlags,
    discard_committed_calls: usize,
}

impl ExtractSink for CapturingSink {
    fn on_object_flags(&mut self, flags: ObjectFlags) -> Result<(), ExtractError> {
        self.object_flags.insert(flags);
        Ok(())
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.discard_committed_calls += 1;
        self.chunks.clear();
        self.records.clear();
        self.progress.clear();
        self.child_streams.clear();
        self.object_flags = ObjectFlags::EMPTY;
        Ok(())
    }

    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                encoding,
                ..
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

fn governor_with_container_budget_and_threads(
    container_state_bytes: u64,
    limits: AntiBombLimits,
    cpu_threads: usize,
) -> Arc<MemoryGovernor> {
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
        cpu_threads,
        container_admission_slots: 4,
    };
    Arc::new(MemoryGovernor::from_plan(plan).with_anti_bomb_limits(limits))
}

fn governor_with_container_budget(
    container_state_bytes: u64,
    limits: AntiBombLimits,
) -> Arc<MemoryGovernor> {
    governor_with_container_budget_and_threads(container_state_bytes, limits, 1)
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
    let docx = build_zip(&[ZipEntrySpec {
        name: "word/document.xml",
        data: b"<w:document><w:body><w:p><w:r><w:t>hi</w:t></w:r></w:p></w:body></w:document>",
        method: 8,
    }]);
    let docx_probe = ProbeInfo::new(&docx);
    let docx_chain = registry.escalation_chain(&docx_probe);
    assert_eq!(docx_chain[0].capabilities.id, "builtin.docx");
    assert_eq!(docx_chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // PPTX
    let pptx = build_zip(&[ZipEntrySpec {
        name: "ppt/presentation.xml",
        data: b"<p:presentation/>",
        method: 8,
    }]);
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
    let odt_chain =
        registry.escalation_chain(&ProbeInfo::new(&odt_no_mime).with_file_name("note.odt"));
    assert_eq!(odt_chain[0].capabilities.id, "builtin.odt");
    assert_eq!(odt_chain[0].probe_match, ProbeMatch::ContainerSpecialized);

    // Generic ZIP with content.xml but .zip extension must NOT hijack ZipExtractor
    let generic_zip_chain =
        registry.escalation_chain(&ProbeInfo::new(&odt_no_mime).with_file_name("bundle.zip"));
    assert_eq!(generic_zip_chain[0].capabilities.id, "builtin.zip");

    // OLE2 EncryptedPackage with .docx/.xlsx extension must route to Ole2Extractor, never DOCX/XLSX
    let ole2 = build_synthetic_ole2(&["Root Entry", "EncryptionInfo", "EncryptedPackage"]);
    let ole2_chain =
        registry.escalation_chain(&ProbeInfo::new(&ole2).with_file_name("locked.docx"));
    assert_eq!(ole2_chain[0].capabilities.id, "builtin.ole2");
    assert!(ole2_chain[0].probe_match >= ProbeMatch::Magic);

    // Sanity check direct probe on all extractors
    assert_eq!(
        XlsxExtractor::new().probe(&xlsx_probe),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        DocxExtractor::new().probe(&docx_probe),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        PptxExtractor::new().probe(&ProbeInfo::new(&pptx)),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        OdsExtractor::new().probe(&ProbeInfo::new(&ods)),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        OdtExtractor::new().probe(&ProbeInfo::new(&odt_no_mime).with_file_name("a.odt")),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        OdpExtractor::new().probe(&ProbeInfo::new(&odt_no_mime).with_file_name("a.odp")),
        ProbeMatch::ContainerSpecialized
    );
    assert_eq!(
        Ole2Extractor::new().probe(&ProbeInfo::new(&ole2)),
        ProbeMatch::Magic
    );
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
    assert!(
        sst.is_spilled(),
        "sharedStrings > 16 KiB must spill to disk"
    );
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
    assert!(
        sink.progress
            .iter()
            .any(|(_, st)| { matches!(st, Some((StructuralUnit::Sheets, 2, Some(2)))) })
    );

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
    assert!(
        odt_content_chunk
            .0
            .starts_with("Заголовок\nA\tB   C\nodt@example.com\nSpaceBomb:")
    );
    assert!(odt_content_chunk.0.ends_with("end"));
    assert!(
        odt_content_chunk.0.len() < 4096,
        "text:s repeat count must be clamped"
    );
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

    let ole2 = build_synthetic_ole2(&[
        "Root Entry",
        "\u{6}DataSpaces",
        "EncryptionInfo",
        "EncryptedPackage",
    ]);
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
    let large_budget_ctx =
        ExtractContext::new(default_governor()).with_read_plan(ReadPlan::FastScan {
            seed: 1,
            num_windows: 4,
            window_size: 64 * 1024,
        });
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
            self.cancel
                .store(true, std::sync::atomic::Ordering::Relaxed);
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
    assert!(
        matches!(f1_res, Err(ExtractError::Quota(_))),
        "got {f1_res:?}"
    );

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
        .extract_with_escalation(
            &ProbeInfo::new(&docx_tabs),
            &mut f2_input,
            &ctx,
            &mut f2_sink,
        )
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
    assert!(
        f2_sink
            .progress
            .iter()
            .any(|(_, st)| { matches!(st, Some((StructuralUnit::Entries, 2, Some(2)))) })
    );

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
        .extract_with_escalation(
            &ProbeInfo::new(&giant_nested_docx),
            &mut f4_input,
            &ctx,
            &mut f4_sink,
        )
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
    let f5_res = registry.extract_recursive(
        &ProbeInfo::new(&outer_zip),
        &mut f5_input,
        &f5_ctx,
        &mut f5_sink,
    );
    assert!(
        matches!(f5_res, Err(ExtractError::Quota(_))),
        "got {f5_res:?}"
    );

    // F6: Ole2Extractor checks depth against max_depth
    let ole2 = build_synthetic_ole2(&["Root Entry", "EncryptedPackage"]);
    let f6_ctx = ExtractContext::new(default_governor()).with_depth(9);
    let mut f6_sink = CapturingSink::default();
    let mut f6_input = ExtractInput::from_slice(&ole2);
    let f6_res = registry.extract_with_escalation(
        &ProbeInfo::new(&ole2),
        &mut f6_input,
        &f6_ctx,
        &mut f6_sink,
    );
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

#[test]
fn gate6_f1_plain_zip_with_office_prefix_or_renamed_xlsx_routes_to_zip_and_extracts_pii() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    // 1. Ordinary .zip containing word/notes.txt and xl/export.csv with PII -> must route to builtin.zip
    let zip_with_office_dirs = build_zip(&[
        ZipEntrySpec {
            name: "word/notes.txt",
            data: b"customer_email=alice.zip@example.com\n",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/export.csv",
            data: b"name,email\nBob,bob.zip@example.com\n",
            method: 8,
        },
    ]);
    let probe1 = ProbeInfo::new(&zip_with_office_dirs[..zip_with_office_dirs.len().min(8192)])
        .with_file_name("archive.zip")
        .with_total_len(zip_with_office_dirs.len() as u64);
    let chain1 = registry.escalation_chain(&probe1);
    assert_eq!(chain1[0].capabilities.id, "builtin.zip");

    let mut sink1 = CapturingSink::default();
    let mut input1 = ExtractInput::from_slice(&zip_with_office_dirs);
    let out1 = registry
        .extract_recursive(&probe1, &mut input1, &ctx, &mut sink1)
        .unwrap();
    assert!(matches!(
        out1,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.zip"
    ));
    let chunks1: String = sink1.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(
        chunks1.contains("alice.zip@example.com"),
        "expected PII from word/notes.txt, got chunks={chunks1:?}"
    );
    let fields1: Vec<&str> = sink1
        .records
        .iter()
        .flatten()
        .map(|f| f.value.as_str())
        .collect();
    assert!(
        fields1.contains(&"bob.zip@example.com"),
        "expected PII from xl/export.csv, got fields={fields1:?}"
    );

    // 2. Ordinary .zip with secret.txt renamed to .xlsx fitting inside 8 KiB -> routes to builtin.zip
    let renamed_zip = build_zip(&[ZipEntrySpec {
        name: "secret.txt",
        data: b"secret_ssn=123-45-6789 email=renamed@example.org\n",
        method: 8,
    }]);
    assert!(renamed_zip.len() < 8192);
    let probe2 = ProbeInfo::new(&renamed_zip)
        .with_file_name("misnamed.xlsx")
        .with_total_len(renamed_zip.len() as u64);
    let chain2 = registry.escalation_chain(&probe2);
    assert_eq!(chain2[0].capabilities.id, "builtin.zip");

    let mut sink2 = CapturingSink::default();
    let mut input2 = ExtractInput::from_slice(&renamed_zip);
    let out2 = registry
        .extract_recursive(&probe2, &mut input2, &ctx, &mut sink2)
        .unwrap();
    assert!(matches!(
        out2,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.zip"
    ));
    let chunks2: String = sink2.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(
        chunks2.contains("renamed@example.org"),
        "expected PII from secret.txt inside misnamed.xlsx, got chunks={chunks2:?}"
    );

    // 3. F3 (review): 8192-byte ZIP with trailing byte (no EOCD at exact end), tail=None,
    // total_len=Some(8192), renamed to .xlsx -> entire file is in head, must NOT claim ContainerSpecialized.
    let mut padded_8k_zip = renamed_zip;
    padded_8k_zip.resize(8192, 0);
    let probe3 = ProbeInfo::new(&padded_8k_zip)
        .with_file_name("exact_8k.xlsx")
        .with_total_len(8192);
    assert_eq!(XlsxExtractor::new().probe(&probe3), ProbeMatch::None);
    assert_eq!(
        registry.escalation_chain(&probe3)[0].capabilities.id,
        "builtin.zip"
    );
}

#[test]
fn gate6_f2_odf_manifest_encryption_data_returns_skipped_encrypted() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let manifest_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2">
  <manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml" manifest:size="128">
    <manifest:encryption-data manifest:checksum-type="SHA256/1K" manifest:checksum="abc=">
      <manifest:algorithm manifest:algorithm-name="http://www.w3.org/2001/04/xmlenc#aes256-cbc" manifest:initialisation-vector="xyz="/>
      <manifest:key-derivation manifest:key-derivation-name="PBKDF2" manifest:salt="salt=" manifest:iteration-count="100000"/>
    </manifest:encryption-data>
  </manifest:file-entry>
</manifest:manifest>"#;
    let garbage_ciphertext = b"\x00\x01\x02<not-valid-xml\xff\xfe\xfd";

    for (mime, ext) in [
        (b"application/vnd.oasis.opendocument.text".as_slice(), "odt"),
        (
            b"application/vnd.oasis.opendocument.spreadsheet".as_slice(),
            "ods",
        ),
    ] {
        let odf = build_zip(&[
            ZipEntrySpec {
                name: "mimetype",
                data: mime,
                method: 0,
            },
            ZipEntrySpec {
                name: "META-INF/manifest.xml",
                data: manifest_xml,
                method: 8,
            },
            ZipEntrySpec {
                name: "content.xml",
                data: garbage_ciphertext,
                method: 8,
            },
        ]);
        let probe = ProbeInfo::new(&odf).with_file_name(if ext == "odt" {
            "locked.odt"
        } else {
            "locked.ods"
        });
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(&odf);
        let outcome = registry
            .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
            .expect("manifest-encrypted ODF must not error");
        assert_eq!(
            outcome,
            ExtractRouteOutcome::Skipped(SkipReason::Encrypted),
            "ext={ext} with manifest:encryption-data must return Skipped(Encrypted)"
        );
    }
}

#[test]
fn gate6_f4_ole2_sequential_beyond_replay_cap_escalates_and_rewinds_to_tier2() {
    struct Tier2LegacyOfficePlugin {
        expected_len: usize,
    }

    impl FormatExtractor for Tier2LegacyOfficePlugin {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "plugin.legacy_office",
                "legacy_office",
                ExtractorTier::PluginNative,
            )
            .with_extensions(["doc", "xls", "ppt"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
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
            let mut full = Vec::new();
            input.read_to_end(&mut full)?;
            assert_eq!(full.len(), self.expected_len);
            assert!(full.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"));
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed("tier2-legacy-doc"),
                locator_segments: vec![LocatorSegment::FileByteRange { start: 0, end: 16 }],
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

    // Build an OLE2 > 256 KiB (DEFAULT_SEQUENTIAL_REPLAY_CAP) where first_dir_sector is at ~266 KiB
    let sector_size = 512usize;
    let dir_sector: u32 = (DEFAULT_SEQUENTIAL_REPLAY_CAP / sector_size) as u32 + 10;
    let total_sectors = dir_sector as usize + 2;
    let mut ole2 = vec![0u8; total_sectors * sector_size];
    ole2[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    ole2[30..32].copy_from_slice(&9u16.to_le_bytes()); // sector_shift = 9 (512B)
    ole2[48..52].copy_from_slice(&dir_sector.to_le_bytes()); // first_dir_sector > 256 KiB
    ole2[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // ENDOFCHAIN
    // Place EncryptedPackage entry at dir_sector (beyond 256 KiB):
    let dir_off = (dir_sector as usize + 1) * sector_size;
    let utf16: Vec<u16> = "EncryptedPackage".encode_utf16().collect();
    for (j, ch) in utf16.iter().enumerate() {
        ole2[dir_off + j * 2..dir_off + j * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    ole2[dir_off + 64..dir_off + 66]
        .copy_from_slice(&(((utf16.len() + 1) * 2) as u16).to_le_bytes());
    ole2[dir_off + 66] = 2;

    // 1. Random-access input inspects dir_sector directly via read_exact_at -> Skipped(Encrypted)
    let mut ra_registry = ExtractorRegistry::with_builtin_extractors();
    ra_registry.register(Arc::new(Tier2LegacyOfficePlugin {
        expected_len: ole2.len(),
    }));
    let ctx = ExtractContext::new(default_governor());
    let probe = ProbeInfo::new(&ole2[..8192])
        .with_file_name("big.doc")
        .with_total_len(ole2.len() as u64);
    let mut ra_sink = CapturingSink::default();
    let mut ra_input = ExtractInput::from_slice(&ole2);
    let ra_out = ra_registry
        .extract_with_escalation(&probe, &mut ra_input, &ctx, &mut ra_sink)
        .unwrap();
    assert_eq!(ra_out, ExtractRouteOutcome::Skipped(SkipReason::Encrypted));

    // 2. Sequential input stops before overflowing DEFAULT_SEQUENTIAL_REPLAY_CAP, escalates,
    // and input.rewind() succeeds so Tier-2 receives the full stream from offset 0.
    let mut cursor = Cursor::new(ole2.as_slice());
    let mut seq_input = ExtractInput::from_sequential(&mut cursor, Some(ole2.len() as u64));
    let mut seq_sink = CapturingSink::default();
    let seq_out = ra_registry
        .extract_with_escalation(&probe, &mut seq_input, &ctx, &mut seq_sink)
        .unwrap();
    assert!(
        matches!(
            seq_out,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ..
            } if extractor_id == "plugin.legacy_office"
        ),
        "expected Tier-2 plugin completion after rewind, got {seq_out:?}"
    );
    assert_eq!(seq_sink.chunks[0].0, "tier2-legacy-doc");

    // 3. Unencrypted legacy OLE2 > 256 KiB (first_dir_sector = 1) on sequential stream also
    // escalates and rewinds cleanly without reading the entire stream in preflight.
    let mut big_legacy = build_synthetic_ole2(&["Root Entry", "WordDocument", "1Table"]);
    big_legacy.resize(DEFAULT_SEQUENTIAL_REPLAY_CAP + 64 * 1024, 0);
    let mut big_reg = ExtractorRegistry::with_builtin_extractors();
    big_reg.register(Arc::new(Tier2LegacyOfficePlugin {
        expected_len: big_legacy.len(),
    }));
    let big_probe = ProbeInfo::new(&big_legacy[..8192])
        .with_file_name("legacy_big.doc")
        .with_total_len(big_legacy.len() as u64);
    let mut big_cursor = Cursor::new(big_legacy.as_slice());
    let mut big_input =
        ExtractInput::from_sequential(&mut big_cursor, Some(big_legacy.len() as u64));
    let mut big_sink = CapturingSink::default();
    let big_out = big_reg
        .extract_with_escalation(&big_probe, &mut big_input, &ctx, &mut big_sink)
        .unwrap();
    assert!(
        matches!(
            big_out,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                ..
            } if extractor_id == "plugin.legacy_office"
        ),
        "expected Tier-2 plugin completion for unencrypted >256KiB sequential OLE2, got {big_out:?}"
    );
}

#[test]
fn gate6_f5_nested_alternate_content_and_multiple_choices_avoid_duplicates() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body>
    <mc:AlternateContent>
      <mc:Choice Requires="w14">
        <mc:AlternateContent>
          <mc:Choice Requires="wps">
            <w:p><w:r><w:t>NestedChoiceText</w:t></w:r></w:p>
          </mc:Choice>
          <mc:Fallback>
            <w:p><w:r><w:t>NestedFallbackDup</w:t></w:r></w:p>
          </mc:Fallback>
        </mc:AlternateContent>
      </mc:Choice>
      <mc:Fallback>
        <w:p><w:r><w:t>OuterFallbackDup</w:t></w:r></w:p>
      </mc:Fallback>
    </mc:AlternateContent>
    <mc:AlternateContent>
      <mc:Choice Requires="w15">
        <w:p><w:r><w:t>FirstChoiceText</w:t></w:r></w:p>
      </mc:Choice>
      <mc:Choice Requires="w14">
        <w:p><w:r><w:t>SecondChoiceDup</w:t></w:r></w:p>
      </mc:Choice>
      <mc:Fallback>
        <w:p><w:r><w:t>ThirdFallbackDup</w:t></w:r></w:p>
        <custom:Fallback><w:p><w:r><w:t>NestedCustomFallbackDup</w:t></w:r></w:p></custom:Fallback>
      </mc:Fallback>
    </mc:AlternateContent>
    <w:p><w:r><w:t>AfterAltContent</w:t></w:r></w:p>
  </w:body>
</w:document>"#;

    let docx = build_zip(&[ZipEntrySpec {
        name: "word/document.xml",
        data: doc_xml,
        method: 8,
    }]);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&docx);
    let out = registry
        .extract_with_escalation(&ProbeInfo::new(&docx), &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(out.is_completed());
    let text: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert_eq!(text, "NestedChoiceText\nFirstChoiceText\nAfterAltContent");
}

#[test]
fn gate6_f6_xlsx_parallel_cpu_threads_spilled_sst_and_error_abort() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let parallel_gov =
        governor_with_container_budget_and_threads(16 * 1024, AntiBombLimits::default(), 4);
    let parallel_ctx = ExtractContext::new(parallel_gov);

    // 1. Multi-sheet XLSX with spilled SharedStringTable under cpu_threads == 4
    let xlsx = build_test_xlsx_bytes(4000, true);
    let probe = ProbeInfo::new(&xlsx[..xlsx.len().min(8192)])
        .with_tail(&xlsx[xlsx.len().saturating_sub(8192)..])
        .with_file_name("parallel_spilled.xlsx");
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&xlsx);
    let out = registry
        .extract_with_escalation(&probe, &mut input, &parallel_ctx, &mut sink)
        .unwrap();
    assert!(out.is_completed());
    let all_values: Vec<&str> = sink
        .records
        .iter()
        .flatten()
        .map(|f| f.value.as_str())
        .collect();
    assert!(all_values.contains(&"alice@example.com"));
    assert!(all_values.contains(&"Bob Smith"));
    assert!(all_values.contains(&"root@audit.local"));

    // 2. Parallel worker error on one sheet aborts cleanly without returning synthetic Cancelled
    let mut big_ok_sheet = String::from(
        r#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>k</t></is></c></row>"#,
    );
    for r in 2..=300u32 {
        let _ = write!(
            big_ok_sheet,
            r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>v{r}</t></is></c></row>"#
        );
    }
    big_ok_sheet.push_str("</sheetData></worksheet>");
    let bad_xlsx = build_zip(&[
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/><sheet name="S3" sheetId="3" r:id="rId3"/><sheet name="S4" sheetId="4" r:id="rId4"/></sheets></workbook>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: br#"<?xml version="1.0" encoding="UTF-8"?><Relationships><Relationship Id="rId1" Type="w" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="w" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="w" Target="worksheets/sheet3.xml"/><Relationship Id="rId4" Type="w" Target="worksheets/sheet4.xml"/></Relationships>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: big_ok_sheet.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet2.xml",
            data: b"<worksheet><sheetData><row><c></worksheet>",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet3.xml",
            data: big_ok_sheet.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet4.xml",
            data: big_ok_sheet.as_bytes(),
            method: 8,
        },
    ]);
    for _ in 0..10 {
        let mut err_sink = CapturingSink::default();
        let mut err_input = ExtractInput::from_slice(&bad_xlsx);
        let err_res = registry.extract_with_escalation(
            &ProbeInfo::new(&bad_xlsx).with_file_name("bad_parallel.xlsx"),
            &mut err_input,
            &parallel_ctx,
            &mut err_sink,
        );
        assert!(
            matches!(err_res, Err(ExtractError::Corrupt(_))),
            "got {err_res:?}"
        );
    }
}

#[test]
fn gate6_f7_xlsx_workbook_and_rels_excessive_xml_depth_returns_corrupt() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    let deep_open: String = "<a>".repeat(300);
    let deep_close: String = "</a>".repeat(300);
    let deep_xml = format!("<?xml version=\"1.0\"?><root>{deep_open}{deep_close}</root>");

    let deep_wb = build_zip(&[ZipEntrySpec {
        name: "xl/workbook.xml",
        data: deep_xml.as_bytes(),
        method: 8,
    }]);
    let mut sink1 = CapturingSink::default();
    let mut input1 = ExtractInput::from_slice(&deep_wb);
    let res1 = registry.extract_with_escalation(
        &ProbeInfo::new(&deep_wb).with_file_name("deep_wb.xlsx"),
        &mut input1,
        &ctx,
        &mut sink1,
    );
    assert!(
        matches!(res1, Err(ExtractError::Corrupt(_))),
        "got {res1:?}"
    );

    let deep_rels = build_zip(&[
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: b"<workbook/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: deep_xml.as_bytes(),
            method: 8,
        },
    ]);
    let mut sink2 = CapturingSink::default();
    let mut input2 = ExtractInput::from_slice(&deep_rels);
    let res2 = registry.extract_with_escalation(
        &ProbeInfo::new(&deep_rels).with_file_name("deep_rels.xlsx"),
        &mut input2,
        &ctx,
        &mut sink2,
    );
    assert!(
        matches!(res2, Err(ExtractError::Corrupt(_))),
        "got {res2:?}"
    );
}

#[test]
fn gate7_f9_ole2_respects_custom_sequential_replay_cap_and_distinguishes_eof() {
    struct MockLegacyTier2 {
        expected: Vec<u8>,
        matched: std::sync::atomic::AtomicBool,
    }
    impl FormatExtractor for MockLegacyTier2 {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new(
                "plugin.legacy",
                "legacy_office",
                ExtractorTier::PluginNative,
            )
            .with_priority(10)
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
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
            use std::io::Read as _;
            let mut got = Vec::new();
            input.read_to_end(&mut got)?;
            self.matched
                .store(got == self.expected, std::sync::atomic::Ordering::SeqCst);
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: std::borrow::Cow::Borrowed("legacy-ok"),
                locator_segments: Vec::new(),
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

    let ole2 = build_synthetic_ole2(&["Root Entry", "WordDocument"]);
    let tier2 = Arc::new(MockLegacyTier2 {
        expected: ole2.clone(),
        matched: std::sync::atomic::AtomicBool::new(false),
    });
    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::clone(&tier2) as Arc<dyn FormatExtractor>);

    let ctx = ExtractContext::new(default_governor());
    let mut cursor = std::io::Cursor::new(ole2.clone());
    // Cap < 512 bytes: Ole2Extractor must stop at cap (CapExceeded -> Ok(false) -> Escalate)
    // without overflowing replay buffer, so rewind() delivers full document to Tier-2!
    let mut input =
        ExtractInput::from_sequential(&mut cursor, None).with_sequential_replay_cap(256);
    let mut sink = CapturingSink::default();
    let res = registry
        .extract_with_escalation(&ProbeInfo::new(&ole2), &mut input, &ctx, &mut sink)
        .expect("ole2 with small replay cap escalates and rewinds");
    assert!(
        matches!(&res, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == "plugin.legacy"),
        "got {res:?}"
    );
    assert!(tier2.matched.load(std::sync::atomic::Ordering::SeqCst));

    // Truly truncated OLE2 (< 512 bytes) with cap >= 512 still returns Corrupt (Eof vs CapExceeded)
    let short_ole2 = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1short";
    let mut short_cursor = std::io::Cursor::new(short_ole2.as_slice());
    let mut short_input =
        ExtractInput::from_sequential(&mut short_cursor, None).with_sequential_replay_cap(1024);
    let mut short_sink = CapturingSink::default();
    let err = registry
        .extract_with_escalation(
            &ProbeInfo::new(short_ole2),
            &mut short_input,
            &ctx,
            &mut short_sink,
        )
        .expect_err("truncated ole2 returns Corrupt");
    assert!(matches!(err, ExtractError::Corrupt(_)), "got {err:?}");
}

fn reassemble_canonical_streams(sink: &CapturingSink) -> BTreeMap<String, String> {
    let mut by_part: BTreeMap<String, String> = BTreeMap::new();
    for (text, locators, base_offset, encoding) in &sink.chunks {
        assert_eq!(encoding.as_deref(), Some("UTF-8"));
        assert_eq!(locators.len(), 2);
        let LocatorSegment::ArchiveEntry { path } = &locators[0] else {
            panic!("expected ArchiveEntry first segment, got {locators:?}");
        };
        let LocatorSegment::FileByteRange { start, end } = locators[1] else {
            panic!("expected FileByteRange second segment, got {locators:?}");
        };
        let part_buf = by_part.entry(path.clone()).or_default();
        assert_eq!(start, part_buf.len() as u64);
        assert_eq!(*base_offset, Some(start));
        assert_eq!(end - start, text.len() as u64);
        part_buf.push_str(text);
    }
    by_part
}

#[test]
fn docx_isolated_deletions_preserve_live_text_and_emit_del_text_segments() {
    let document_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>4276-3800-1234-567</w:t></w:r>
      <w:del w:id="1"><w:r><w:delText>8</w:delText></w:r></w:del>
      <w:ins w:id="2"><w:r><w:t>9</w:t></w:r></w:ins>
    </w:p>
    <w:p>
      <w:del w:id="3">
        <w:r><w:delText>4276-3800-</w:delText></w:r>
        <w:r><w:delText>9999-1111</w:delText></w:r>
      </w:del>
    </w:p>
    <w:p>
      <w:r><w:t>Before </w:t></w:r>
      <w:r><w:drawing><w:txbxContent>
        <w:p>
          <w:r><w:t>BoxLive</w:t></w:r>
          <w:del w:id="4"><w:r><w:delText>BoxDel</w:delText></w:r></w:del>
        </w:p>
      </w:txbxContent></w:drawing></w:r>
      <w:del w:id="5"><w:r><w:delText>OuterDel</w:delText><w:tab/><w:delText>End</w:delText></w:r></w:del>
      <w:r><w:t>After</w:t></w:r>
    </w:p>
  </w:body>
</w:document>"#;

    let header1_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p>
    <w:r><w:t>HeaderLive</w:t></w:r>
    <w:del w:id="10"><w:r><w:delText>4111-2222-3333-4444</w:delText></w:r></w:del>
  </w:p>
</w:hdr>"#;

    let comments_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:comment w:id="1">
    <w:p>
      <w:r><w:t>CommentLive</w:t></w:r>
      <w:del w:id="11"><w:r><w:delText>old@example.com</w:delText></w:r></w:del>
    </w:p>
  </w:comment>
</w:comments>"#;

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
    ]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&docx);
    let probe = ProbeInfo::new(&docx).with_file_name("revisions.docx");

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));

    let by_part = reassemble_canonical_streams(&sink);
    let doc_stream = by_part.get("word/document.xml").expect("document.xml");

    assert!(
        doc_stream.contains("4276-3800-1234-5679"),
        "live edited card must glue cleanly without deleted '8', got: {doc_stream:?}"
    );
    assert!(
        !doc_stream.contains("4276-3800-1234-5678"),
        "deleted digit must not corrupt live card: {doc_stream:?}"
    );
    assert!(
        doc_stream.contains("4276-3800-9999-1111"),
        "multi-run deleted card must be reassembled in isolated segment, got: {doc_stream:?}"
    );
    assert!(
        doc_stream.contains("BoxLive\nBoxDel"),
        "nested textbox deletion must emit cleanly after textbox paragraph: {doc_stream:?}"
    );
    assert!(
        doc_stream.contains("Before After\nOuterDel\tEnd"),
        "outer live text must stay contiguous and deletion follow paragraph: {doc_stream:?}"
    );

    let hdr_stream = by_part.get("word/header1.xml").expect("header1.xml");
    assert_eq!(hdr_stream, "HeaderLive\n4111-2222-3333-4444");

    let cmt_stream = by_part.get("word/comments.xml").expect("comments.xml");
    assert_eq!(cmt_stream, "CommentLive\nold@example.com");
}

#[test]
fn docx_giant_deletion_streams_without_splitting_or_corrupting_live_paragraph() {
    let del_part1 = "A".repeat(700 * 1024);
    let del_part2 = "B".repeat(700 * 1024);
    let del_part3 = "C".repeat(700 * 1024);
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>LiveStart-</w:t></w:r>
      <w:del w:id="1">
        <w:r><w:delText>{del_part1}</w:delText></w:r>
        <w:r><w:delText>{del_part2}</w:delText></w:r>
        <w:r><w:delText>{del_part3}</w:delText></w:r>
      </w:del>
      <w:r><w:t>LiveEnd</w:t></w:r>
    </w:p>
  </w:body>
</w:document>"#
    );

    let docx = build_zip(&[ZipEntrySpec {
        name: "word/document.xml",
        data: xml.as_bytes(),
        method: 8,
    }]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&docx);
    let probe = ProbeInfo::new(&docx).with_file_name("giant_del.docx");

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));

    let by_part = reassemble_canonical_streams(&sink);
    let doc_stream = by_part.get("word/document.xml").expect("document.xml");
    let expected_del = format!("{del_part1}{del_part2}{del_part3}");
    assert!(
        doc_stream.contains(&expected_del),
        "giant <w:del> must not have a spurious newline inserted at 1 MiB flush boundary"
    );
    assert!(
        doc_stream.contains("LiveStart-LiveEnd"),
        "live paragraph must remain contiguous around giant <w:del>"
    );
}

#[test]
fn xlsx_scans_revisions_comments_threaded_comments_and_pivot_caches() {
    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Main" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let sheet1_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>Name</t></is></c></row>
    <row r="2"><c r="A2" t="inlineStr"><is><t>Visible</t></is></c></row>
  </sheetData>
</worksheet>"#;
    let revision_log_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<revisions xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <rcc rId="1" sId="1">
    <oc r="B2" t="inlineStr"><is><r><t>4276-3800-</t></r><r><t>1111-2222</t></r></is></oc>
    <nc r="B2" t="str"><v>rev-new@example.com</v></nc>
  </rcc>
</revisions>"#;
    let comments_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <authors><author>Reviewer</author></authors>
  <commentList>
    <comment ref="A2" authorId="0">
      <text><r><t>Note: </t></r><r><t>comment-pii@example.org</t></r></text>
    </comment>
  </commentList>
</comments>"#;
    let threaded_comments_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<ThreadedComments xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments">
  <threadedComment ref="A2" id="{1}">
    <text>Threaded +79991234567</text>
  </threadedComment>
</ThreadedComments>"#;
    let pivot_def_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <cacheFields count="1">
    <cacheField name="CardField" numFmtId="0">
      <sharedItems count="1">
        <s v="5536-9137-0000-1234"/>
      </sharedItems>
    </cacheField>
  </cacheFields>
</pivotCacheDefinition>"#;
    let pivot_rec_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<pivotCacheRecords xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1">
  <r>
    <s v="pivot-record@example.net"/>
    <n v="42"/>
  </r>
</pivotCacheRecords>"#;

    let xlsx = build_zip(&[
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: workbook_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: rels_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: sheet1_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/revisions/revisionLog1.xml",
            data: revision_log_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/comments1.xml",
            data: comments_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/threadedComments/threadedComment1.xml",
            data: threaded_comments_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/pivotCache/pivotCacheDefinition1.xml",
            data: pivot_def_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/pivotCache/pivotCacheRecords1.xml",
            data: pivot_rec_xml,
            method: 8,
        },
    ]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&xlsx);
    let probe = ProbeInfo::new(&xlsx).with_file_name("audit.xlsx");

    let outcome = registry
        .extract_with_escalation(&probe, &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));

    let by_part = reassemble_canonical_streams(&sink);
    assert_eq!(
        by_part
            .get("xl/revisions/revisionLog1.xml")
            .map(String::as_str),
        Some("4276-3800-1111-2222\nrev-new@example.com")
    );
    assert_eq!(
        by_part.get("xl/comments1.xml").map(String::as_str),
        Some("Note: comment-pii@example.org")
    );
    assert_eq!(
        by_part
            .get("xl/threadedComments/threadedComment1.xml")
            .map(String::as_str),
        Some("Threaded +79991234567")
    );
    assert_eq!(
        by_part
            .get("xl/pivotCache/pivotCacheDefinition1.xml")
            .map(String::as_str),
        Some("CardField\n5536-9137-0000-1234")
    );
    assert_eq!(
        by_part
            .get("xl/pivotCache/pivotCacheRecords1.xml")
            .map(String::as_str),
        Some("pivot-record@example.net")
    );
}

#[test]
fn ods_scans_tracked_changes_and_annotations_without_corrupting_cells_or_bomb_guard() {
    let ods_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content
  xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
  xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"
  xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
  xmlns:dc="http://purl.org/dc/elements/1.1/">
  <office:body><office:spreadsheet>
    <table:tracked-changes table:track-changes="true">
      <table:cell-content-change table:id="ct1">
        <office:change-info><dc:creator>Auditor</dc:creator></office:change-info>
        <table:previous>
          <table:change-track-table-cell office:value-type="string">
            <text:p>4276-3800-<text:span>7777-8888</text:span></text:p>
          </table:change-track-table-cell>
        </table:previous>
      </table:cell-content-change>
    </table:tracked-changes>
    <table:table table:name="Sheet1">
      <table:table-row>
        <table:table-cell><text:p>col1</text:p></table:table-cell>
        <table:table-cell table:number-columns-repeated="1048576"/>
        <table:table-cell><text:p>email</text:p></table:table-cell>
      </table:table-row>
      <table:table-row>
        <table:table-cell>
          <office:annotation>
            <dc:creator>Alice</dc:creator>
            <text:p>Annotation card 5536-9137-1111-2222</text:p>
          </office:annotation>
          <text:p>cell-ok</text:p>
        </table:table-cell>
        <table:table-cell table:number-columns-repeated="1048576"/>
        <table:table-cell><text:p>live@example.com</text:p></table:table-cell>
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

    let outcome = registry
        .extract_with_escalation(&ProbeInfo::new(&ods), &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));

    // Live cells remain uncorrupted and keep exact 1-based coordinates despite tracked-changes & annotation
    let all_fields: Vec<&OwnedRecordField> = sink.records.iter().flatten().collect();
    let col1 = all_fields
        .iter()
        .find(|f| f.name == "col1")
        .expect("col1 cell present");
    assert_eq!(col1.value, "cell-ok");

    let live_email = all_fields
        .iter()
        .find(|f| f.value == "live@example.com")
        .expect("live email present");
    assert_eq!(
        live_email.locator_segments,
        vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("content.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 2,
                col: 1_048_578,
            },
        ]
    );

    let by_part = reassemble_canonical_streams(&sink);
    let content_stream = by_part
        .get("content.xml")
        .expect("content.xml canonical stream");
    assert_eq!(
        content_stream,
        "Auditor\n4276-3800-7777-8888\nAlice\nAnnotation card 5536-9137-1111-2222"
    );
}

fn build_multisheet_xlsx_for_concurrency(
    file_tag: &str,
    sheet_count: usize,
    rows_per_sheet: usize,
) -> Vec<u8> {
    let mut wb_sheets = String::new();
    let mut rels_entries = String::new();
    let mut zip_entries: Vec<(String, Vec<u8>)> = Vec::new();

    for idx in 1..=sheet_count {
        let _ = write!(
            wb_sheets,
            r#"<sheet name="S{idx}" sheetId="{idx}" r:id="rId{idx}"/>"#
        );
        let _ = write!(
            rels_entries,
            r#"<Relationship Id="rId{idx}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{idx}.xml"/>"#
        );

        let mut sheet_xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
        );
        let _ = write!(
            sheet_xml,
            r#"<row r="1"><c r="A1" t="inlineStr"><is><t>email</t></is></c></row>"#
        );
        let _ = write!(
            sheet_xml,
            r#"<row r="2"><c r="A2" t="inlineStr"><is><t>{file_tag}_s{idx}@example.com</t></is></c></row>"#
        );
        for row in 3..=(rows_per_sheet + 2) {
            let _ = write!(
                sheet_xml,
                r#"<row r="{row}"><c r="A{row}" t="inlineStr"><is><t>padding_{file_tag}_sheet{idx}_row{row}</t></is></c></row>"#
            );
        }
        sheet_xml.push_str("</sheetData></worksheet>");
        zip_entries.push((
            format!("xl/worksheets/sheet{idx}.xml"),
            sheet_xml.into_bytes(),
        ));
    }

    let workbook = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{wb_sheets}</sheets></workbook>"#
    );
    let rels = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels_entries}</Relationships>"#
    );

    let mut specs = vec![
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
    ];
    for (name, data) in &zip_entries {
        specs.push(ZipEntrySpec {
            name,
            data,
            method: 8,
        });
    }
    build_zip(&specs)
}

#[test]
fn xlsx_concurrency_respects_profiles_max_cpu_threads_and_shared_limiter() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let files: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| {
            let tag = format!("f{i}");
            let bytes = build_multisheet_xlsx_for_concurrency(&tag, 6, 40);
            (tag, bytes)
        })
        .collect();

    // 1. Quiet profile even with 8+ CPU threads in plan: 0 nested sheet threads
    let quiet_plan = MemoryPlan::compute(MemoryProfile::Quiet, 16 * 1024 * 1024 * 1024, None, 32);
    assert!(quiet_plan.cpu_threads >= 8);
    let quiet_gov = Arc::new(MemoryGovernor::from_plan(quiet_plan));
    let quiet_limiter = Arc::new(CpuThreadLimiter::new(8));
    let quiet_ctx =
        ExtractContext::new(quiet_gov).with_cpu_thread_limiter(Arc::clone(&quiet_limiter));
    let quiet_barrier = Arc::new(std::sync::Barrier::new(4));
    std::thread::scope(|scope| {
        for (tag, bytes) in &files {
            let reg = &registry;
            let ctx = &quiet_ctx;
            let bar = Arc::clone(&quiet_barrier);
            scope.spawn(move || {
                bar.wait();
                let mut sink = CapturingSink::default();
                let mut input = ExtractInput::from_slice(bytes);
                let file_name = format!("{tag}.xlsx");
                let probe = ProbeInfo::new(bytes).with_file_name(&file_name);
                let out = reg
                    .extract_with_escalation(&probe, &mut input, ctx, &mut sink)
                    .unwrap();
                assert!(out.is_completed());
            });
        }
    });
    assert_eq!(quiet_limiter.peak_active_threads(), 0);
    assert_eq!(quiet_limiter.total_acquired(), 0);

    // 2. EmbeddedUdf profile: 0 nested sheet threads
    let udf_gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: None,
        },
        64 * 1024 * 1024,
        None,
        16,
    ));
    let udf_limiter = Arc::new(CpuThreadLimiter::new(8));
    let udf_ctx = ExtractContext::new(udf_gov).with_cpu_thread_limiter(Arc::clone(&udf_limiter));
    let mut udf_sink = CapturingSink::default();
    let mut udf_input = ExtractInput::from_slice(&files[0].1);
    let udf_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&files[0].1).with_file_name("udf.xlsx"),
            &mut udf_input,
            &udf_ctx,
            &mut udf_sink,
        )
        .unwrap();
    assert!(udf_out.is_completed());
    assert_eq!(udf_limiter.peak_active_threads(), 0);
    assert_eq!(udf_limiter.total_acquired(), 0);

    // 3. Balanced profile with 4 concurrent multi-sheet XLSX and max_cpu_threads = 2:
    // peak active sheet threads across all 4 concurrent calls <= 2, and all PII extracted.
    let bal_gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        4 * 1024 * 1024 * 1024,
        None,
        8,
    ));
    let bal_limiter = Arc::new(CpuThreadLimiter::new(2));
    let bal_ctx = ExtractContext::new(Arc::clone(&bal_gov))
        .with_max_cpu_threads(2)
        .with_cpu_thread_limiter(Arc::clone(&bal_limiter));
    let bal_barrier = Arc::new(std::sync::Barrier::new(4));
    let extracted_emails: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for (tag, bytes) in &files {
            let reg = &registry;
            let ctx = &bal_ctx;
            let bar = Arc::clone(&bal_barrier);
            let emails_ref = &extracted_emails;
            scope.spawn(move || {
                bar.wait();
                let mut sink = CapturingSink::default();
                let mut input = ExtractInput::from_slice(bytes);
                let file_name = format!("{tag}.xlsx");
                let probe = ProbeInfo::new(bytes).with_file_name(&file_name);
                let out = reg
                    .extract_with_escalation(&probe, &mut input, ctx, &mut sink)
                    .unwrap();
                assert!(out.is_completed());
                let vals: Vec<String> = sink
                    .records
                    .iter()
                    .flatten()
                    .filter(|f| f.value.ends_with("@example.com"))
                    .map(|f| f.value.clone())
                    .collect();
                emails_ref.lock().unwrap().extend(vals);
            });
        }
    });
    assert!(bal_limiter.peak_active_threads() <= 2);
    assert!(bal_limiter.peak_active_threads() >= 1);
    assert_eq!(bal_limiter.active_threads(), 0);
    let found = extracted_emails.into_inner().unwrap();
    for i in 0..4 {
        for s in 1..=6 {
            let expected = format!("f{i}_s{s}@example.com");
            assert!(found.contains(&expected), "missing {expected}");
        }
    }

    // 4. Child context propagates max_cpu_threads and shared cpu_thread_limiter
    let child_ctx = bal_ctx.child_context(1);
    assert_eq!(child_ctx.max_cpu_threads, 2);
    assert!(Arc::ptr_eq(
        child_ctx.cpu_thread_limiter.as_ref().unwrap(),
        &bal_limiter
    ));

    // 5. Single large multi-sheet XLSX with free limiter of 4 uses > 1 and <= 4 threads
    let solo_limiter = Arc::new(CpuThreadLimiter::new(4));
    let solo_ctx = ExtractContext::new(bal_gov)
        .with_max_cpu_threads(4)
        .with_cpu_thread_limiter(Arc::clone(&solo_limiter));
    let big_xlsx = build_multisheet_xlsx_for_concurrency("solo", 8, 50);
    let mut solo_sink = CapturingSink::default();
    let mut solo_input = ExtractInput::from_slice(&big_xlsx);
    let solo_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&big_xlsx).with_file_name("solo.xlsx"),
            &mut solo_input,
            &solo_ctx,
            &mut solo_sink,
        )
        .unwrap();
    assert!(solo_out.is_completed());
    assert!(solo_limiter.peak_active_threads() > 1);
    assert!(solo_limiter.peak_active_threads() <= 4);
    assert_eq!(solo_limiter.active_threads(), 0);
}

#[test]
fn headerless_xlsx_and_ods_emit_row1_with_empty_name_and_preserve_explicit_headers() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    // 1. Headerless XLSX (row 1 has SharedString SNILS + phone)
    let hl_sst = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>112-233-445 95</t></si><si><t>+7 916 123 45 67</t></si><si><t>alice@example.com</t></si></sst>"#;
    let workbook = r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let hl_sheet = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
        <row r="2"><c r="A2" t="inlineStr"><is><t>223-344-556 12</t></is></c><c r="B2" t="s"><v>2</v></c></row>
    </sheetData></worksheet>"#;
    let hl_xlsx = build_zip(&[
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
            data: hl_sst.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: hl_sheet.as_bytes(),
            method: 8,
        },
    ]);
    let mut xlsx_sink = CapturingSink::default();
    let mut xlsx_input = ExtractInput::from_slice(&hl_xlsx);
    let xlsx_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&hl_xlsx),
            &mut xlsx_input,
            &ctx,
            &mut xlsx_sink,
        )
        .unwrap();
    assert!(xlsx_out.is_completed());
    assert_eq!(xlsx_sink.records.len(), 2);
    assert_eq!(xlsx_sink.records[0][0].name, "");
    assert_eq!(xlsx_sink.records[0][0].value, "112-233-445 95");
    assert_eq!(
        xlsx_sink.records[0][0].locator_segments[1],
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("Sheet1"),
            row: 1,
            col: 1,
        }
    );
    assert_eq!(xlsx_sink.records[0][1].name, "");
    assert_eq!(xlsx_sink.records[0][1].value, "+7 916 123 45 67");
    assert_eq!(xlsx_sink.records[1][0].name, "");
    assert_eq!(xlsx_sink.records[1][0].value, "223-344-556 12");

    // 2. Explicit SharedString header regression (`CardCol`, `inn`, `email`, `col_1`, `user_id`, `фио`)
    let hdr_sst = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>CardCol</t></si><si><t>inn</t></si><si><t>user_id</t></si><si><t>col_1</t></si><si><t>фио</t></si></sst>"#;
    let hdr_sheet = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
        <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c><c r="E1" t="s"><v>4</v></c></row>
        <row r="2"><c r="A2" t="inlineStr"><is><t>4111222233334444</t></is></c><c r="B2"><v>7707083893</v></c><c r="C2"><v>42</v></c><c r="D2" t="inlineStr"><is><t>val</t></is></c><c r="E2" t="inlineStr"><is><t>Иванов</t></is></c></row>
    </sheetData></worksheet>"#;
    let hdr_xlsx = build_zip(&[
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
            data: hdr_sst.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: hdr_sheet.as_bytes(),
            method: 8,
        },
    ]);
    let mut hdr_sink = CapturingSink::default();
    let mut hdr_input = ExtractInput::from_slice(&hdr_xlsx);
    registry
        .extract_with_escalation(
            &ProbeInfo::new(&hdr_xlsx),
            &mut hdr_input,
            &ctx,
            &mut hdr_sink,
        )
        .unwrap();
    assert_eq!(hdr_sink.records.len(), 1);
    assert_eq!(hdr_sink.records[0][0].name, "CardCol");
    assert_eq!(hdr_sink.records[0][1].name, "inn");
    assert_eq!(hdr_sink.records[0][2].name, "user_id");
    assert_eq!(hdr_sink.records[0][3].name, "col_1");
    assert_eq!(hdr_sink.records[0][4].name, "фио");

    // 3. Headerless ODS
    let ods_content = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet>
    <table:table table:name="NoHeader">
      <table:table-row>
        <table:table-cell><text:p>112-233-445 95</text:p></table:table-cell>
        <table:table-cell><text:p>+7 916 123 45 67</text:p></table:table-cell>
      </table:table-row>
      <table:table-row>
        <table:table-cell><text:p>223-344-556 12</text:p></table:table-cell>
        <table:table-cell><text:p>bob@example.org</text:p></table:table-cell>
      </table:table-row>
    </table:table>
  </office:spreadsheet></office:body>
</office:document-content>"#;
    let hl_ods = build_zip(&[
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
    let mut ods_sink = CapturingSink::default();
    let mut ods_input = ExtractInput::from_slice(&hl_ods);
    let ods_out = registry
        .extract_with_escalation(
            &ProbeInfo::new(&hl_ods),
            &mut ods_input,
            &ctx,
            &mut ods_sink,
        )
        .unwrap();
    assert!(ods_out.is_completed());
    assert_eq!(ods_sink.records.len(), 2);
    assert_eq!(ods_sink.records[0][0].name, "");
    assert_eq!(ods_sink.records[0][0].value, "112-233-445 95");
    assert_eq!(
        ods_sink.records[0][0].locator_segments[1],
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("NoHeader"),
            row: 1,
            col: 1,
        }
    );
    assert_eq!(ods_sink.records[0][1].name, "");
    assert_eq!(ods_sink.records[0][1].value, "+7 916 123 45 67");
    assert_eq!(ods_sink.records[1][0].name, "");
    assert_eq!(ods_sink.records[1][1].name, "");
}

#[test]
fn office_raster_media_gating_magic_filtering_safety_cap_and_fast_scan_across_all_six_formats() {
    type OdfRasterCase<'a> = (&'a str, &'a [u8], &'a [u8], &'a dyn FormatExtractor);
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-payload";
    let jpg_bytes = b"\xFF\xD8\xFF\xE0fake-jpg";
    let tiff_bytes = b"II*\0\x08\x00\x00\x00fake-tiff";
    let mut bmp_bytes = vec![0u8; 24];
    bmp_bytes[0..2].copy_from_slice(b"BM");
    bmp_bytes[14..18].copy_from_slice(&40u32.to_le_bytes());
    let webp_bytes = b"RIFF\x10\x00\x00\x00WEBPfake-webp";
    let svm_bytes = b"VCLMTF\x00\x01\x02\x03not-a-raster-image-at-all";

    let gov = default_governor();
    let ctx_off = ExtractContext::new(Arc::clone(&gov)).with_ocr_available(false);
    let ctx_on = ExtractContext::new(Arc::clone(&gov)).with_ocr_available(true);

    // 1. DOCX: filtering (.png/.jpg/.tiff/.bmp/.webp allowed; .svg/.wmf/unsafe ../ skipped),
    //    ocr_available gating, total_entries structural integrity, and FastScan budget == 0.
    let docx_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>DocxText</w:t></w:r></w:p></w:body>
</w:document>"#;
    let docx_bytes = build_zip(&[
        ZipEntrySpec {
            name: "word/document.xml",
            data: docx_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/img1.png",
            data: png_bytes,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/img2.JPG",
            data: jpg_bytes,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/img3.tiff",
            data: tiff_bytes,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/img4.bmp",
            data: &bmp_bytes,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/img5.webp",
            data: webp_bytes,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/vector.svg",
            data: b"<svg/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/meta.wmf",
            data: b"wmf-data",
            method: 8,
        },
        ZipEntrySpec {
            name: "word/media/../evil.png",
            data: png_bytes,
            method: 8,
        },
    ]);

    let docx_ext = DocxExtractor::new();
    {
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = docx_ext
            .extract(
                &mut ExtractInput::from_slice(&docx_bytes),
                &ctx_off,
                &mut emitter,
            )
            .expect("docx ocr off");
        assert!(matches!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ));
        assert!(
            sink.child_streams.is_empty(),
            "no raster emitted when ocr_available = false"
        );
    }
    {
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = docx_ext
            .extract(
                &mut ExtractInput::from_slice(&docx_bytes),
                &ctx_on,
                &mut emitter,
            )
            .expect("docx ocr on");
        assert!(matches!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ));
        let emitted_paths: Vec<&str> = sink.child_streams.iter().map(|c| c.0.as_str()).collect();
        assert_eq!(
            emitted_paths,
            vec![
                "word/media/img1.png",
                "word/media/img2.JPG",
                "word/media/img3.tiff",
                "word/media/img4.bmp",
                "word/media/img5.webp",
            ]
        );
        // Verify DocxExtractor structural total_entries is not exceeded by raster media progress events.
        for (_, structural) in &sink.progress {
            if let Some((unit, cur, total)) = structural {
                assert_eq!(*unit, StructuralUnit::Entries);
                assert_eq!(*total, Some(1));
                assert!(*cur <= 1);
            }
        }
    }
    // DOCX FastScan with budget exhausted exactly on word/document.xml -> skips raster & sets estimated = true
    {
        let exact_budget = u64::try_from(docx_xml.len()).unwrap();
        let ctx_fast = ExtractContext::new(Arc::clone(&gov))
            .with_ocr_available(true)
            .with_read_plan(ReadPlan::FastScan {
                window_size: exact_budget,
                num_windows: 1,
                seed: 1,
            });
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = docx_ext
            .extract(
                &mut ExtractInput::from_slice(&docx_bytes),
                &ctx_fast,
                &mut emitter,
            )
            .expect("docx fast scan");
        assert!(
            matches!(
                out,
                ExtractOutcome::Completed {
                    estimated: true,
                    ..
                }
            ),
            "exhausted budget with pending raster media must set estimated = true, got {out:?}"
        );
        assert_eq!(sink.child_streams.len(), 0);
    }

    // 2. XLSX: xl/media/*
    let xlsx_bytes = build_zip(&[
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: br#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Val</t></is></c></row></sheetData></worksheet>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/media/chart.png",
            data: png_bytes,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/media/logo.svg",
            data: b"<svg/>",
            method: 8,
        },
    ]);
    let xlsx_ext = XlsxExtractor::new();
    {
        let mut sink_off = CapturingSink::default();
        let mut em_off = AttemptEmitter::new(&mut sink_off, None);
        xlsx_ext
            .extract(
                &mut ExtractInput::from_slice(&xlsx_bytes),
                &ctx_off,
                &mut em_off,
            )
            .unwrap();
        assert_eq!(sink_off.child_streams.len(), 0);

        let mut sink_on = CapturingSink::default();
        let mut em_on = AttemptEmitter::new(&mut sink_on, None);
        xlsx_ext
            .extract(
                &mut ExtractInput::from_slice(&xlsx_bytes),
                &ctx_on,
                &mut em_on,
            )
            .unwrap();
        assert_eq!(
            sink_on
                .child_streams
                .iter()
                .map(|c| c.0.as_str())
                .collect::<Vec<_>>(),
            vec!["xl/media/chart.png"]
        );
    }

    // 3. PPTX: ppt/media/*
    let pptx_bytes = build_zip(&[
        ZipEntrySpec {
            name: "ppt/presentation.xml",
            data: b"<p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "ppt/slides/slide1.xml",
            data: b"<p:sld xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
            method: 8,
        },
        ZipEntrySpec {
            name: "ppt/media/slide_img.jpg",
            data: jpg_bytes,
            method: 8,
        },
    ]);
    let pptx_ext = PptxExtractor::new();
    {
        let mut sink_off = CapturingSink::default();
        let mut em_off = AttemptEmitter::new(&mut sink_off, None);
        pptx_ext
            .extract(
                &mut ExtractInput::from_slice(&pptx_bytes),
                &ctx_off,
                &mut em_off,
            )
            .unwrap();
        assert_eq!(sink_off.child_streams.len(), 0);

        let mut sink_on = CapturingSink::default();
        let mut em_on = AttemptEmitter::new(&mut sink_on, None);
        pptx_ext
            .extract(
                &mut ExtractInput::from_slice(&pptx_bytes),
                &ctx_on,
                &mut em_on,
            )
            .unwrap();
        assert_eq!(
            sink_on
                .child_streams
                .iter()
                .map(|c| c.0.as_str())
                .collect::<Vec<_>>(),
            vec!["ppt/media/slide_img.jpg"]
        );
    }

    // 4, 5, 6. ODT, ODS, ODP: Pictures/* including extensionless PNG magic vs extensionless SVM non-raster
    let odf_text_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text><text:p>OdfBody</text:p></office:text></office:body>
</office:document-content>"#;
    let odf_sheet_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:spreadsheet><table:table table:name="S1"><table:table-row><table:table-cell><text:p>Cell</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet></office:body>
</office:document-content>"#;

    let odf_cases: [OdfRasterCase<'_>; 3] = [
        (
            "odt",
            b"application/vnd.oasis.opendocument.text",
            odf_text_xml,
            &OdtExtractor::new(),
        ),
        (
            "ods",
            b"application/vnd.oasis.opendocument.spreadsheet",
            odf_sheet_xml,
            &OdsExtractor::new(),
        ),
        (
            "odp",
            b"application/vnd.oasis.opendocument.presentation",
            odf_text_xml,
            &OdpExtractor::new(),
        ),
    ];

    for (label, mime, content_xml, extractor) in odf_cases {
        let zip = build_zip(&[
            ZipEntrySpec {
                name: "mimetype",
                data: mime,
                method: 0,
            },
            ZipEntrySpec {
                name: "content.xml",
                data: content_xml,
                method: 8,
            },
            ZipEntrySpec {
                name: "Pictures/pic1.png",
                data: png_bytes,
                method: 8,
            },
            ZipEntrySpec {
                name: "Pictures/blob_no_ext",
                data: png_bytes,
                method: 8,
            },
            ZipEntrySpec {
                name: "Pictures/svm_no_ext",
                data: svm_bytes,
                method: 8,
            },
            ZipEntrySpec {
                name: "Pictures/vector.svg",
                data: b"<svg/>",
                method: 8,
            },
        ]);

        let mut sink_off = CapturingSink::default();
        let mut em_off = AttemptEmitter::new(&mut sink_off, None);
        extractor
            .extract(&mut ExtractInput::from_slice(&zip), &ctx_off, &mut em_off)
            .unwrap();
        assert!(
            sink_off.child_streams.is_empty(),
            "{label} ocr off must emit 0"
        );

        let mut sink_on = CapturingSink::default();
        let mut em_on = AttemptEmitter::new(&mut sink_on, None);
        extractor
            .extract(&mut ExtractInput::from_slice(&zip), &ctx_on, &mut em_on)
            .unwrap();
        assert_eq!(
            sink_on
                .child_streams
                .iter()
                .map(|c| c.0.as_str())
                .collect::<Vec<_>>(),
            vec!["Pictures/blob_no_ext", "Pictures/pic1.png"],
            "{label} must emit valid extensionless PNG + .png and skip svm_no_ext/.svg"
        );

        // Verify extensionless PNG child stream payload is intact (18-byte magic prefix + remainder)
        if label == "odt" {
            struct PayloadSink {
                payloads: Vec<(String, Vec<u8>)>,
            }
            impl ExtractSink for PayloadSink {
                fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
                    if let ExtractEvent::ChildStream {
                        entry_path, data, ..
                    } = event
                    {
                        let bytes = match data {
                            ads_extract::ChildStreamData::Bytes(b) => b,
                            ads_extract::ChildStreamData::RandomAccess(ra) => {
                                let len = usize::try_from(ra.len()).unwrap();
                                let mut buf = vec![0u8; len];
                                ra.read_exact_at(0, &mut buf).unwrap();
                                buf
                            }
                            ads_extract::ChildStreamData::Reader(mut r) => {
                                let mut buf = Vec::new();
                                r.read_to_end(&mut buf).unwrap();
                                buf
                            }
                        };
                        self.payloads.push((entry_path, bytes));
                    }
                    Ok(())
                }
            }
            let mut p_sink = PayloadSink {
                payloads: Vec::new(),
            };
            let mut p_em = AttemptEmitter::new(&mut p_sink, None);
            extractor
                .extract(&mut ExtractInput::from_slice(&zip), &ctx_on, &mut p_em)
                .unwrap();
            assert_eq!(p_sink.payloads.len(), 2);
            assert_eq!(p_sink.payloads[0].0, "Pictures/blob_no_ext");
            assert_eq!(p_sink.payloads[0].1.as_slice(), png_bytes);
            assert_eq!(p_sink.payloads[1].0, "Pictures/pic1.png");
            assert_eq!(p_sink.payloads[1].1.as_slice(), png_bytes);
        }
    }

    // 7. Verify MAX_OFFICE_RASTER_MEDIA_ENTRIES = 256 cap sets estimated = true when exceeded,
    //    and estimated = false when at or below 256 raster entries (even with trailing non-raster entries).
    let mut at_cap_names: Vec<String> = Vec::with_capacity(256);
    for i in 0..256 {
        at_cap_names.push(format!("word/media/img_{i:03}.png"));
    }
    let mut at_cap_entries = vec![ZipEntrySpec {
        name: "word/document.xml",
        data: docx_xml,
        method: 8,
    }];
    for name in &at_cap_names {
        at_cap_entries.push(ZipEntrySpec {
            name: name.as_str(),
            data: png_bytes,
            method: 0,
        });
    }
    at_cap_entries.push(ZipEntrySpec {
        name: "word/media/zz_vector.emf",
        data: b"not-a-raster",
        method: 0,
    });
    let at_cap_docx = build_zip(&at_cap_entries);
    let mut at_cap_sink = CapturingSink::default();
    let mut at_cap_em = AttemptEmitter::new(&mut at_cap_sink, None);
    let at_cap_out = docx_ext
        .extract(
            &mut ExtractInput::from_slice(&at_cap_docx),
            &ctx_on,
            &mut at_cap_em,
        )
        .unwrap();
    assert_eq!(at_cap_sink.child_streams.len(), 256);
    assert!(
        matches!(
            at_cap_out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ),
        "exactly 256 raster entries (+ non-raster) must keep estimated = false, got {at_cap_out:?}"
    );

    let mut cap_names: Vec<String> = Vec::with_capacity(270);
    for i in 0..270 {
        cap_names.push(format!("word/media/img_{i:03}.png"));
    }
    let mut cap_entries = vec![ZipEntrySpec {
        name: "word/document.xml",
        data: docx_xml,
        method: 8,
    }];
    for name in &cap_names {
        cap_entries.push(ZipEntrySpec {
            name: name.as_str(),
            data: png_bytes,
            method: 0,
        });
    }
    let big_docx = build_zip(&cap_entries);
    let mut cap_sink = CapturingSink::default();
    let mut cap_em = AttemptEmitter::new(&mut cap_sink, None);
    let cap_out = docx_ext
        .extract(
            &mut ExtractInput::from_slice(&big_docx),
            &ctx_on,
            &mut cap_em,
        )
        .unwrap();
    assert_eq!(
        cap_sink.child_streams.len(),
        256,
        "MAX_OFFICE_RASTER_MEDIA_ENTRIES must cap emitted raster media at 256"
    );
    assert!(
        matches!(
            cap_out,
            ExtractOutcome::Completed {
                estimated: true,
                ..
            }
        ),
        "exceeding MAX_OFFICE_RASTER_MEDIA_ENTRIES must report estimated = true, got {cap_out:?}"
    );
}

#[test]
fn xlsx_slot_reuse_preserves_sparse_columns_far_headers_attr_entities_and_parallel_chunks() {
    let sst_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>name</t></si>
  <si><t>email</t></si>
  <si><t>phone</t></si>
  <si><t>far_header</t></si>
  <si/>
  <si><t>   </t></si>
  <si><t>Alice</t></si>
  <si><t>alice@example.com</t></si>
</sst>"#;

    let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="SparseSheet" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

    // Leading blank row, sparse header row (A1=name, C1=email, E1=phone, XFD1(16384)=far_header),
    // entity-encoded r/t attributes on row 2, shifting sparse columns on rows 3 & 4,
    // empty SST (idx 4) skipped while whitespace SST (idx 5) preserved.
    let sheet1_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1"/></row>
    <row r="2">
      <c r="A2" t="s"><v>0</v></c>
      <c r="C2" t="s"><v>1</v></c>
      <c r="E2" t="s"><v>2</v></c>
      <c r="XFD2" t="s"><v>3</v></c>
    </row>
    <row r="&#51;">
      <c r="&#65;&#51;" t="&#115;"><v>6</v></c>
      <c r="B3" t="s"><v>4</v></c>
      <c r="E3" t="inlineStr"><is><t>+79990001122</t></is></c>
      <c r="XFC3"><v>9876</v></c>
      <c r="XFD3" t="inlineStr"><is><t>far_val</t></is></c>
    </row>
    <row r="4">
      <c r="B4" t="inlineStr"><is><t>unmapped_b</t></is></c>
      <c r="C4" t="s"><v>7</v></c>
      <c r="D4" t="s"><v>5</v></c>
    </row>
  </sheetData>
</worksheet>"#;

    let xlsx = build_zip(&[
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: wb_xml.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: rels_xml.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/sharedStrings.xml",
            data: sst_xml.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: sheet1_xml.as_bytes(),
            method: 8,
        },
    ]);

    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let out = XlsxExtractor::new()
        .extract(&mut ExtractInput::from_slice(&xlsx), &ctx, &mut emitter)
        .unwrap();
    assert!(matches!(
        out,
        ExtractOutcome::Completed {
            estimated: false,
            ..
        }
    ));

    assert_eq!(sink.records.len(), 2);

    // Row 3 (entity r="&#51;"): A3 (col 1, "name"="Alice"), B3 empty SST skipped,
    // E3 (col 5, "phone"="+79990001122"), XFC3 (col 16383, "col_16383"="9876"),
    // XFD3 (col 16384, "far_header"="far_val").
    let r3: Vec<(&str, &str, u32, u32)> = sink.records[0]
        .iter()
        .map(|f| {
            let LocatorSegment::SpreadsheetCell { row, col, sheet } = &f.locator_segments[1] else {
                panic!("expected SpreadsheetCell");
            };
            assert_eq!(sheet, "SparseSheet");
            assert_eq!(
                f.locator_segments[0],
                LocatorSegment::ArchiveEntry {
                    path: String::from("xl/worksheets/sheet1.xml"),
                }
            );
            (f.name.as_str(), f.value.as_str(), *row, *col)
        })
        .collect();
    assert_eq!(
        r3,
        vec![
            ("name", "Alice", 3, 1),
            ("phone", "+79990001122", 3, 5),
            ("col_16383", "9876", 3, 16_383),
            ("far_header", "far_val", 3, 16_384),
        ]
    );

    // Row 4 reuses slots 0..3 with shifted columns: B4 (col 2 -> "col_2"), C4 (col 3 -> "email"),
    // D4 (col 4 -> "col_4", whitespace-only SST preserved).
    let r4: Vec<(&str, &str, u32, u32)> = sink.records[1]
        .iter()
        .map(|f| {
            let LocatorSegment::SpreadsheetCell { row, col, .. } = &f.locator_segments[1] else {
                panic!("expected SpreadsheetCell");
            };
            (f.name.as_str(), f.value.as_str(), *row, *col)
        })
        .collect();
    assert_eq!(
        r4,
        vec![
            ("col_2", "unmapped_b", 4, 2),
            ("email", "alice@example.com", 4, 3),
            ("col_4", "   ", 4, 4),
        ]
    );

    // Multi-sheet parallel chunk recycling parity (6 sheets x 150 rows with varying row widths)
    let mut wb_multi = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>"#,
    );
    let mut rels_multi = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    let mut sheet_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    for s in 1..=6usize {
        let _ = write!(
            wb_multi,
            r#"<sheet name="Tab_{s}" sheetId="{s}" r:id="rId{s}"/>"#
        );
        let _ = write!(
            rels_multi,
            r#"<Relationship Id="rId{s}" Type="w" Target="worksheets/sheet{s}.xml"/>"#
        );
        let mut sxml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>email</t></is></c><c r="B1" t="inlineStr"><is><t>city</t></is></c><c r="C1" t="inlineStr"><is><t>code</t></is></c></row>"#,
        );
        for r in 2..=151usize {
            match r % 3 {
                0 => {
                    let _ = write!(
                        sxml,
                        r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>u_{s}_{r}@ex.org</t></is></c></row>"#
                    );
                }
                1 => {
                    let _ = write!(
                        sxml,
                        r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>u_{s}_{r}@ex.org</t></is></c><c r="B{r}" t="inlineStr"><is><t>city_{s}</t></is></c><c r="C{r}"><v>{r}</v></c><c r="D{r}"><v>extra_{s}</v></c></row>"#
                    );
                }
                _ => {
                    let _ = write!(
                        sxml,
                        r#"<row r="{r}"><c r="B{r}" t="inlineStr"><is><t>only_city_{s}_{r}</t></is></c><c r="D{r}"><v>only_extra_{r}</v></c></row>"#
                    );
                }
            }
        }
        sxml.push_str("</sheetData></worksheet>");
        sheet_blobs.push((format!("xl/worksheets/sheet{s}.xml"), sxml.into_bytes()));
    }
    wb_multi.push_str("</sheets></workbook>");
    rels_multi.push_str("</Relationships>");

    let mut specs = vec![
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: wb_multi.as_bytes(),
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: rels_multi.as_bytes(),
            method: 8,
        },
    ];
    for (p, b) in &sheet_blobs {
        specs.push(ZipEntrySpec {
            name: p.as_str(),
            data: b.as_slice(),
            method: 8,
        });
    }
    let multi_zip = build_zip(&specs);

    let seq_ctx = ExtractContext::new(governor_with_container_budget_and_threads(
        4 * 1024 * 1024,
        AntiBombLimits::default(),
        1,
    ))
    .with_max_cpu_threads(1);
    let mut seq_sink = CapturingSink::default();
    let mut seq_em = AttemptEmitter::new(&mut seq_sink, None);
    XlsxExtractor::new()
        .extract(
            &mut ExtractInput::from_slice(&multi_zip),
            &seq_ctx,
            &mut seq_em,
        )
        .unwrap();

    let limiter = Arc::new(CpuThreadLimiter::new(4));
    let par_ctx = ExtractContext::new(governor_with_container_budget_and_threads(
        4 * 1024 * 1024,
        AntiBombLimits::default(),
        4,
    ))
    .with_max_cpu_threads(4)
    .with_cpu_thread_limiter(Arc::clone(&limiter));
    let mut par_sink = CapturingSink::default();
    let mut par_em = AttemptEmitter::new(&mut par_sink, None);
    XlsxExtractor::new()
        .extract(
            &mut ExtractInput::from_slice(&multi_zip),
            &par_ctx,
            &mut par_em,
        )
        .unwrap();

    assert!(limiter.peak_active_threads() > 1);
    assert_eq!(seq_sink.records.len(), 6 * 150);
    assert_eq!(par_sink.records.len(), seq_sink.records.len());

    let mut seq_sorted = seq_sink.records;
    let mut par_sorted = par_sink.records;
    let key_fn = |row: &Vec<OwnedRecordField>| match &row[0].locator_segments[1] {
        LocatorSegment::SpreadsheetCell { sheet, row, col } => (sheet.clone(), *row, *col),
        other => panic!("unexpected locator {other:?}"),
    };
    seq_sorted.sort_by_key(key_fn);
    par_sorted.sort_by_key(key_fn);
    assert_eq!(par_sorted, seq_sorted);
}

#[test]
fn ooxml_digitally_signed_root_vs_nested_and_unsigned() {
    let docx_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Signed document body</w:t></w:r></w:p></w:body>
</w:document>"#;

    let signed_docx = build_zip(&[
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "word/document.xml",
            data: docx_xml,
            method: 8,
        },
        ZipEntrySpec {
            name: "_xmlsignatures/sig1.xml",
            data: b"<Signature/>",
            method: 8,
        },
    ]);

    let unsigned_docx = build_zip(&[
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "word/document.xml",
            data: docx_xml,
            method: 8,
        },
    ]);

    let signed_xlsx = build_zip(&[
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/workbook.xml",
            data: br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/_rels/workbook.xml.rels",
            data: br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "xl/worksheets/sheet1.xml",
            data: br#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>hello</t></is></c></row></sheetData></worksheet>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "_xmlsignatures/origin.sigs",
            data: b"",
            method: 8,
        },
    ]);

    // Signed PPTX detected via digital-signature relationship in _rels/.rels.
    let signed_pptx_rels = build_zip(&[
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: b"<Types/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "_rels/.rels",
            data: br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/></Relationships>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "ppt/presentation.xml",
            data: b"<presentation/>",
            method: 8,
        },
        ZipEntrySpec {
            name: "ppt/slides/slide1.xml",
            data: br#"<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide text</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
            method: 8,
        },
    ]);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let gov = governor_with_container_budget(4 * 1024 * 1024, AntiBombLimits::default());
    let ctx = ExtractContext::new(gov);

    // 1. Signed DOCX at depth == 0 -> DIGITALLY_SIGNED set.
    let mut sink = CapturingSink::default();
    let probe = ProbeInfo::new(&signed_docx).with_file_name("signed.docx");
    extract_recursive(
        &registry,
        &probe,
        &mut ExtractInput::from_slice(&signed_docx),
        &ctx,
        &mut sink,
    )
    .expect("signed docx extract");
    assert!(sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));

    // 2. Signed XLSX at depth == 0 -> DIGITALLY_SIGNED set.
    let mut sink = CapturingSink::default();
    let probe = ProbeInfo::new(&signed_xlsx).with_file_name("signed.xlsx");
    extract_recursive(
        &registry,
        &probe,
        &mut ExtractInput::from_slice(&signed_xlsx),
        &ctx,
        &mut sink,
    )
    .expect("signed xlsx extract");
    assert!(sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));

    // 3. Signed PPTX (via _rels/.rels digital-signature/origin) at depth == 0 -> DIGITALLY_SIGNED set.
    let mut sink = CapturingSink::default();
    let probe = ProbeInfo::new(&signed_pptx_rels).with_file_name("signed.pptx");
    extract_recursive(
        &registry,
        &probe,
        &mut ExtractInput::from_slice(&signed_pptx_rels),
        &ctx,
        &mut sink,
    )
    .expect("signed pptx extract");
    assert!(sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));

    // 3b. Signed DOCX detected solely via [Content_Types].xml digital-signature override -> DIGITALLY_SIGNED set.
    let signed_docx_content_types = build_zip(&[
        ZipEntrySpec {
            name: "[Content_Types].xml",
            data: br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/></Types>"#,
            method: 8,
        },
        ZipEntrySpec {
            name: "word/document.xml",
            data: docx_xml,
            method: 8,
        },
    ]);
    let mut sink = CapturingSink::default();
    let probe = ProbeInfo::new(&signed_docx_content_types).with_file_name("signed_ct.docx");
    extract_recursive(
        &registry,
        &probe,
        &mut ExtractInput::from_slice(&signed_docx_content_types),
        &ctx,
        &mut sink,
    )
    .expect("signed content_types docx extract");
    assert!(sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));

    // 4. Unsigned DOCX at depth == 0 -> DIGITALLY_SIGNED NOT set.
    let mut sink = CapturingSink::default();
    let probe = ProbeInfo::new(&unsigned_docx).with_file_name("unsigned.docx");
    extract_recursive(
        &registry,
        &probe,
        &mut ExtractInput::from_slice(&unsigned_docx),
        &ctx,
        &mut sink,
    )
    .expect("unsigned docx extract");
    assert!(!sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));

    // 5. Outer ZIP containing signed DOCX (depth == 1) -> DIGITALLY_SIGNED NOT set on outer ZIP.
    let outer_zip = build_zip(&[ZipEntrySpec {
        name: "nested/signed.docx",
        data: &signed_docx,
        method: 8,
    }]);
    let mut sink = CapturingSink::default();
    let probe = ProbeInfo::new(&outer_zip).with_file_name("bundle.zip");
    extract_recursive(
        &registry,
        &probe,
        &mut ExtractInput::from_slice(&outer_zip),
        &ctx,
        &mut sink,
    )
    .expect("outer zip extract");
    assert!(
        !sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED),
        "DIGITALLY_SIGNED must never bubble up from nested depth == 1 OOXML into outer ZIP"
    );
    assert!(
        sink.chunks
            .iter()
            .any(|(t, _, _, _)| t.contains("Signed document body")),
        "nested signed docx text must still be extracted"
    );
}

#[test]
fn attempt_emitter_object_flags_buffering_commit_and_discard() {
    // 1. Discard before commit drops buffered flags without calling sink.
    let mut sink = CapturingSink::default();
    {
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        emitter
            .emit_object_flags(ObjectFlags::DIGITALLY_SIGNED)
            .expect("buffer flag");
        emitter.discard().expect("discard uncommitted");
    }
    assert_eq!(sink.object_flags, ObjectFlags::EMPTY);
    assert_eq!(sink.discard_committed_calls, 0);

    // 2. Commit delivers buffered flags; post-commit emit delivers immediately; discard after commit resets sink.
    let mut sink = CapturingSink::default();
    {
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        emitter
            .emit_object_flags(ObjectFlags::DIGITALLY_SIGNED)
            .expect("buffer flag");
        emitter.mark_committed().expect("commit");
        emitter
            .emit_object_flags(ObjectFlags::FAST_SCANNED)
            .expect("post-commit flag");
        assert!(emitter.is_committed());
    }
    assert!(sink.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED));
    assert!(sink.object_flags.contains(ObjectFlags::FAST_SCANNED));

    let mut sink2 = CapturingSink::default();
    {
        let mut emitter = AttemptEmitter::new(&mut sink2, None);
        emitter
            .emit_object_flags(ObjectFlags::DIGITALLY_SIGNED)
            .expect("buffer flag");
        emitter.mark_committed().expect("commit");
        emitter.discard().expect("discard committed");
    }
    assert_eq!(sink2.object_flags, ObjectFlags::EMPTY);
    assert_eq!(sink2.discard_committed_calls, 1);
}
